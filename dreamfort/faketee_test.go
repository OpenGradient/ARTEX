package dreamfort

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// ── Fake TEE registry ABI encoder ───────────────────────────────────────────

func abiWord(v int) []byte {
	w := make([]byte, 32)
	binary.BigEndian.PutUint64(w[24:], uint64(v))
	return w
}

func abiBytes(data []byte) []byte {
	out := abiWord(len(data))
	out = append(out, data...)
	if rem := len(data) % 32; rem != 0 {
		out = append(out, make([]byte, 32-rem)...)
	}
	return out
}

// encodeRegistryBlob builds the eth_call result for getActiveTEEs(uint8) with
// exactly one TEEInfo tuple, mirroring the layout parseActiveTEEs decodes.
func encodeRegistryBlob(endpoint string, signingDER, hpkePub []byte, keyID int) []byte {
	// ohttp_config tuple: 4 static words + 2 dynamic bytes + 1 static word.
	ohttpTail := append(abiBytes(hpkePub), abiBytes(nil)...)
	ohttp := concat(
		abiWord(keyID), abiWord(kemIDX25519), abiWord(kdfIDHKDFSHA256), abiWord(aeadIDChaChaPoly),
		abiWord(7*32), abiWord(7*32+len(abiBytes(hpkePub))), abiWord(1),
	)
	ohttp = concat(ohttp, ohttpTail)

	// Main tuple: 11 slots; dynamic fields (string, bytes, bytes, tuple) are
	// offsets relative to the tuple base.
	headLen := 11 * 32
	str := abiBytes([]byte(endpoint))
	der := abiBytes(signingDER)
	empty := abiBytes(nil)
	off := headLen
	head := concat(
		abiWord(0), abiWord(0), abiWord(off),
	)
	off += len(str)
	head = concat(head, abiWord(off))
	off += len(der)
	head = concat(head, abiWord(off), abiWord(0), abiWord(0), abiWord(0), abiWord(0), abiWord(0))
	off += len(empty)
	head = concat(head, abiWord(off))
	tuple := concat(head, str, der, empty, ohttp)

	// Array: offset word, length word, one element offset (relative to the
	// elements base, i.e. after the length word).
	return concat(abiWord(32), abiWord(1), abiWord(32), tuple)
}

// ── Fake TEE enclave ────────────────────────────────────────────────────────

type fakeTEE struct {
	tee      TeeTarget
	privRSA  *rsa.PrivateKey
	privX    *ecdh.PrivateKey
	endpoint string
}

func newFakeTEE(t *testing.T, endpoint string) *fakeTEE {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tee := TeeTarget{
		TeeID:          teeIDForKey(der),
		Endpoint:       endpoint,
		SigningKeyDER:  der,
		OHTTPPublicKey: x.PublicKey().Bytes(),
		KeyID:          keyConfigID,
	}
	return &fakeTEE{tee: tee, privRSA: key, privX: x, endpoint: endpoint}
}

// recipientSecrets opens a sealed request as the enclave and returns the
// plaintext plus the response secrets of the sender context.
func (f *fakeTEE) recipientSecrets(t *testing.T, wire []byte) (plaintext []byte, responseSecret, chunkedSecret []byte) {
	t.Helper()
	if len(wire) < 39 {
		t.Fatal("wire too short")
	}
	keyID := int(wire[0])
	enc := wire[7:39]
	ciphertext := wire[39:]
	encPub, err := ecdh.X25519().NewPublicKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := f.privX.ECDH(encPub)
	if err != nil {
		t.Fatal(err)
	}
	kemContext := concat(enc, f.privX.PublicKey().Bytes())
	eaePRK := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	sharedSecret := labeledExpand(kemSuiteID, eaePRK, "shared_secret", kemContext, 32)

	info := concat([]byte(labelRequest), []byte{0x00}, headerBytes(keyID))
	pskIDHash := labeledExtract(hpkeSuiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuiteID, nil, "info_hash", info)
	ksContext := concat([]byte{0x00}, pskIDHash, infoHash)
	secret := labeledExtract(hpkeSuiteID, sharedSecret, "secret", nil)
	key := labeledExpand(hpkeSuiteID, secret, "key", ksContext, chacha20poly1305.KeySize)
	baseNonce := labeledExpand(hpkeSuiteID, secret, "base_nonce", ksContext, chacha20poly1305.NonceSize)
	exporterSecret := labeledExpand(hpkeSuiteID, secret, "exp", ksContext, 32)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err = aead.Open(nil, baseNonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	export := func(label string) []byte {
		return labeledExpand(hpkeSuiteID, exporterSecret, "sec", []byte(label), responseNonceLen)
	}
	return plaintext, export(labelResponse), export(labelChunkedResp)
}

// sign signs the response provenance exactly as the gateway does.
func (f *fakeTEE) sign(t *testing.T, canonical map[string]any, content string, timestamp uint64) map[string]any {
	t.Helper()
	reqHash := keccak256([]byte(canonicalJSON(canonical)))
	outHash := keccak256([]byte(content))
	tsBytes := make([]byte, 32)
	for i := 31; i >= 0; i-- {
		tsBytes[i] = byte(timestamp >> uint(8*(31-i)))
	}
	msgHash := keccak256(concat(reqHash, outHash, tsBytes))
	digest := sha256.Sum256(msgHash)
	sig, err := rsa.SignPSS(rand.Reader, f.privRSA, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"tee_signature":    base64.StdEncoding.EncodeToString(sig),
		"tee_request_hash": hex.EncodeToString(reqHash),
		"tee_output_hash":  hex.EncodeToString(outHash),
		"tee_timestamp":    json.Number(fmt.Sprint(timestamp)),
		"tee_id":           f.tee.TeeID,
	}
}

// sealSingle encrypts a single-shot OHTTP response.
func (f *fakeTEE) sealSingle(responseSecret, enc, plaintext []byte) []byte {
	nonce := make([]byte, responseNonceLen)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	key, baseNonce := deriveResponseKeys(responseSecret, enc, nonce)
	aead, _ := chacha20poly1305.New(key)
	return concat(nonce, aead.Seal(nil, baseNonce, plaintext, nil))
}

// sealChunked encrypts a chunked OHTTP response.
func (f *fakeTEE) sealChunked(chunkedSecret, enc []byte, chunks [][]byte) []byte {
	nonce := make([]byte, responseNonceLen)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	key, baseNonce := deriveResponseKeys(chunkedSecret, enc, nonce)
	aead, _ := chacha20poly1305.New(key)
	out := append([]byte{}, nonce...)
	for i, chunk := range chunks {
		final := i == len(chunks)-1
		n := make([]byte, len(baseNonce))
		copy(n, baseNonce)
		ctr := make([]byte, len(n))
		binary.BigEndian.PutUint64(ctr[len(ctr)-8:], uint64(i))
		for j := range n {
			n[j] ^= ctr[j]
		}
		var aad []byte
		if final {
			aad = []byte(chunkedFinalAAD)
		}
		sealed := aead.Seal(nil, n, chunk, aad)
		if final {
			out = append(out, 0)
		} else {
			hdr := make([]byte, 4)
			binary.BigEndian.PutUint32(hdr, 0x80000000|uint32(len(sealed)))
			out = append(out, hdr...)
		}
		out = append(out, sealed...)
	}
	return out
}

// canonicalFromWire recomputes the canonical dict from the wire dict: the
// gateway hashes what it received minus the unsigned stream flag.
func canonicalFromWire(wire map[string]any) map[string]any {
	c := deepCopyMap(wire)
	delete(c, "stream")
	return c
}
