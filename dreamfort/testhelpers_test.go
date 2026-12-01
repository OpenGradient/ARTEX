package dreamfort

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

type x25519Pair struct {
	priv *ecdh.PrivateKey
	pub  []byte
}

func generateX25519Pair() (*x25519Pair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &x25519Pair{priv: priv, pub: priv.PublicKey().Bytes()}, nil
}

// openAsRecipient implements the recipient (TEE) side of RFC 9180 base mode:
// decap, key schedule, and open of the single ciphertext at sequence 0.
func openAsRecipient(t *testing.T, wire []byte, kp *x25519Pair) []byte {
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
	dh, err := kp.priv.ECDH(encPub)
	if err != nil {
		t.Fatal(err)
	}
	kemContext := concat(enc, kp.pub)
	eaePRK := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	sharedSecret := labeledExpand(kemSuiteID, eaePRK, "shared_secret", kemContext, 32)

	info := concat([]byte(labelRequest), []byte{0x00}, headerBytes(keyID))
	pskIDHash := labeledExtract(hpkeSuiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuiteID, nil, "info_hash", info)
	ksContext := concat([]byte{0x00}, pskIDHash, infoHash)
	secret := labeledExtract(hpkeSuiteID, sharedSecret, "secret", nil)
	key := labeledExpand(hpkeSuiteID, secret, "key", ksContext, chacha20poly1305.KeySize)
	baseNonce := labeledExpand(hpkeSuiteID, secret, "base_nonce", ksContext, chacha20poly1305.NonceSize)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := aead.Open(nil, baseNonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

// sealChunked builds a chunked OHTTP response body for the plaintext chunks:
// response nonce, then varint(len)||sealed per chunk, then a zero-length
// varint marking an empty final chunk (AAD "final").
func sealChunked(t *testing.T, sealed *EncapsulatedRequest, chunks [][]byte) []byte {
	t.Helper()
	responseNonce := make([]byte, responseNonceLen)
	for i := range responseNonce {
		responseNonce[i] = byte(i * 3)
	}
	key, baseNonce := deriveResponseKeys(sealed.ChunkedResponseSecret, sealed.Enc, responseNonce)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{}, responseNonce...)
	for i, chunk := range chunks {
		final := i == len(chunks)-1
		nonce := make([]byte, len(baseNonce))
		copy(nonce, baseNonce)
		ctr := make([]byte, len(nonce))
		binary.BigEndian.PutUint64(ctr[len(ctr)-8:], uint64(i))
		for j := range nonce {
			nonce[j] ^= ctr[j]
		}
		var aad []byte
		if final {
			aad = []byte(chunkedFinalAAD)
		}
		sealed := aead.Seal(nil, nonce, chunk, aad)
		if final {
			// Zero-length varint marks the final chunk running to end-of-stream.
			out = append(out, 0)
		} else {
			// Non-final chunks use a 4-byte varint with the two high bits set.
			hdr := make([]byte, 4)
			binary.BigEndian.PutUint32(hdr, 0x80000000|uint32(len(sealed)))
			out = append(out, hdr...)
		}
		out = append(out, sealed...)
	}
	return out
}
