// Package dreamfort implements the client side of DreamFort's developer API
// (OpenGradient): an OpenAI chat-completions request is HPKE-sealed to a TEE
// gateway picked from the on-chain TEE registry, POSTed as ciphertext to the
// relay, and the encrypted reply is decrypted and verified against the TEE's
// RSA signature before it is released to the caller.
//
// The relay sees the API key and the client's IP but only ciphertext; the TEE
// enclave sees the prompt but not the caller. The trust chain is anchored in
// the registry, never in the relay: the HPKE key a request is sealed to and
// the RSA key a response is checked against both come from the chain.
//
// The protocol is a port of the Python opengradient-ohttp package (used by
// ghost): RFC 9180 HPKE base mode with DHKEM(X25519, HKDF-SHA256) /
// HKDF-SHA256 / ChaCha20-Poly1305, RFC 9458-style wire format for requests,
// and draft-ietf-ohai-chunked-ohttp for streamed responses.
package dreamfort

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Fixed ciphersuite, which must match the TEE's on-chain OHTTP config.
const (
	keyConfigID      = 0x01
	kemIDX25519      = 0x0020
	kdfIDHKDFSHA256  = 0x0001
	aeadIDChaChaPoly = 0x0003
	responseNonceLen = 32 // == AEAD key length
	aeadNonceLen     = 12
	chunkedFinalAAD  = "final"
	labelRequest     = "message/bhttp request"
	labelResponse    = "message/bhttp response"
	labelChunkedResp = "message/bhttp chunked response"
)

var (
	hpkeVersionPrefix = []byte("HPKE-v1")
	// Suite ids per RFC 9180: "KEM" + kem id for KEM-internal labels,
	// "HPKE" + kem/kdf/aead ids for the key schedule.
	kemSuiteID  = []byte{'K', 'E', 'M', 0x00, 0x20}
	hpkeSuiteID = []byte{'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03}
)

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func labeledExtract(suiteID, salt []byte, label string, ikm []byte) []byte {
	return hkdfExtract(salt, concat(hpkeVersionPrefix, suiteID, []byte(label), ikm))
}

func labeledExpand(suiteID, prk []byte, label string, info []byte, length int) []byte {
	buf := make([]byte, 2, 2+len(hpkeVersionPrefix)+len(suiteID)+len(label)+len(info))
	binary.BigEndian.PutUint16(buf, uint16(length))
	labeledInfo := concat(buf, hpkeVersionPrefix, suiteID, []byte(label), info)
	return hkdfExpand(prk, labeledInfo, length)
}

// headerBytes is the 7-byte OHTTP request header: key id + kem + kdf + aead.
func headerBytes(keyID int) []byte {
	b := make([]byte, 7)
	b[0] = byte(keyID)
	binary.BigEndian.PutUint16(b[1:], kemIDX25519)
	binary.BigEndian.PutUint16(b[3:], kdfIDHKDFSHA256)
	binary.BigEndian.PutUint16(b[5:], aeadIDChaChaPoly)
	return b
}

// EncapsulatedRequest is an HPKE-sealed request plus the secrets needed to
// open its response.
type EncapsulatedRequest struct {
	Wire                  []byte
	Enc                   []byte
	ResponseSecret        []byte
	ChunkedResponseSecret []byte
}

// encapsulateRequest HPKE-seals plaintext to a TEE's raw 32-byte X25519
// public key (RFC 9180 base mode).
func encapsulateRequest(publicKeyRaw, plaintext []byte, keyID int) (*EncapsulatedRequest, error) {
	if len(publicKeyRaw) != 32 {
		return nil, fmt.Errorf("dreamfort: X25519 public key must be 32 bytes, got %d", len(publicKeyRaw))
	}
	pkr, err := ecdh.X25519().NewPublicKey(publicKeyRaw)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: invalid TEE public key: %w", err)
	}
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: ephemeral key generation failed: %w", err)
	}
	enc := ek.PublicKey().Bytes()
	dh, err := ek.ECDH(pkr)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: X25519 exchange failed: %w", err)
	}
	kemContext := concat(enc, publicKeyRaw)
	eaePRK := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	sharedSecret := labeledExpand(kemSuiteID, eaePRK, "shared_secret", kemContext, 32)

	info := concat([]byte(labelRequest), []byte{0x00}, headerBytes(keyID))
	pskIDHash := labeledExtract(hpkeSuiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuiteID, nil, "info_hash", info)
	ksContext := concat([]byte{0x00}, pskIDHash, infoHash) // mode 0 = base
	secret := labeledExtract(hpkeSuiteID, sharedSecret, "secret", nil)
	key := labeledExpand(hpkeSuiteID, secret, "key", ksContext, chacha20poly1305.KeySize)
	baseNonce := labeledExpand(hpkeSuiteID, secret, "base_nonce", ksContext, chacha20poly1305.NonceSize)
	exporterSecret := labeledExpand(hpkeSuiteID, secret, "exp", ksContext, 32)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: AEAD init failed: %w", err)
	}
	// seq = 0, so the seal nonce is the base nonce unchanged.
	ciphertext := aead.Seal(nil, baseNonce, plaintext, nil)

	export := func(label string) []byte {
		return labeledExpand(hpkeSuiteID, exporterSecret, "sec", []byte(label), responseNonceLen)
	}
	return &EncapsulatedRequest{
		Wire:                  concat(headerBytes(keyID), enc, ciphertext),
		Enc:                   enc,
		ResponseSecret:        export(labelResponse),
		ChunkedResponseSecret: export(labelChunkedResp),
	}, nil
}

// deriveResponseKeys computes the AEAD key and base nonce protecting a
// response: HKDF-Extract(salt=enc||response_nonce, ikm=response_secret), then
// Expand "key" / "nonce".
func deriveResponseKeys(responseSecret, enc, responseNonce []byte) (key, nonce []byte) {
	prk := hkdfExtract(concat(enc, responseNonce), responseSecret)
	return hkdfExpand(prk, []byte("key"), chacha20poly1305.KeySize),
		hkdfExpand(prk, []byte("nonce"), chacha20poly1305.NonceSize)
}

// decryptResponse opens a single-shot OHTTP response (response nonce + one
// AEAD ciphertext).
func decryptResponse(responseSecret, enc, sealed []byte) ([]byte, error) {
	if len(sealed) <= responseNonceLen {
		return nil, fmt.Errorf("dreamfort: malformed OHTTP response")
	}
	key, nonce := deriveResponseKeys(responseSecret, enc, sealed[:responseNonceLen])
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, sealed[responseNonceLen:], nil)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: OHTTP response authentication failed: %w", err)
	}
	return pt, nil
}

// chunkedResponseDecrypter incrementally opens a chunked OHTTP response
// (draft-ietf-ohai-chunked-ohttp): a 32-byte response nonce, then
// varint(length)||sealed chunks, then a zero-length varint marking the final
// chunk, which runs to end-of-stream with AAD "final".
type chunkedResponseDecrypter struct {
	responseSecret []byte
	enc            []byte
	buffer         []byte
	aead           cipher.AEAD
	baseNonce      []byte
	counter        uint64
	sawFinal       bool
}

func newChunkedResponseDecrypter(responseSecret, enc []byte) *chunkedResponseDecrypter {
	return &chunkedResponseDecrypter{responseSecret: responseSecret, enc: enc}
}

// push feeds raw bytes as they arrive (done=true at end-of-stream) and
// returns newly decrypted plaintext chunks.
func (d *chunkedResponseDecrypter) push(chunk []byte, done bool) ([][]byte, error) {
	if len(chunk) > 0 {
		if d.sawFinal {
			return nil, fmt.Errorf("dreamfort: data after the final OHTTP chunk")
		}
		d.buffer = append(d.buffer, chunk...)
	}

	if d.aead == nil {
		if len(d.buffer) < responseNonceLen {
			if done {
				return nil, fmt.Errorf("dreamfort: chunked OHTTP response ended before its header")
			}
			return nil, nil
		}
		key, nonce := deriveResponseKeys(d.responseSecret, d.enc, d.buffer[:responseNonceLen])
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		d.aead = aead
		d.baseNonce = nonce
		d.buffer = d.buffer[responseNonceLen:]
	}

	var out [][]byte
	for len(d.buffer) > 0 {
		sealedLen, offset, ok := decodeVarint(d.buffer)
		if !ok {
			if done {
				return nil, fmt.Errorf("dreamfort: truncated chunk length in chunked OHTTP response")
			}
			break
		}
		if sealedLen == 0 {
			// A zero-length prefix marks the final chunk, which runs to end-of-stream.
			if !done {
				break
			}
			pt, err := d.openChunk(d.buffer[offset:], true)
			if err != nil {
				return nil, err
			}
			out = append(out, pt)
			d.buffer = d.buffer[:0]
			d.sawFinal = true
			break
		}
		if len(d.buffer) < offset+sealedLen {
			if done {
				return nil, fmt.Errorf("dreamfort: truncated chunk in chunked OHTTP response")
			}
			break
		}
		pt, err := d.openChunk(d.buffer[offset:offset+sealedLen], false)
		if err != nil {
			return nil, err
		}
		out = append(out, pt)
		d.buffer = d.buffer[offset+sealedLen:]
	}

	if done && !d.sawFinal {
		return nil, fmt.Errorf("dreamfort: chunked OHTTP response ended without its final chunk")
	}
	return out, nil
}

func (d *chunkedResponseDecrypter) openChunk(ciphertext []byte, final bool) ([]byte, error) {
	// Chunk nonce = base nonce XOR big-endian counter (12 bytes).
	nonce := make([]byte, len(d.baseNonce))
	copy(nonce, d.baseNonce)
	ctr := make([]byte, len(nonce))
	binary.BigEndian.PutUint64(ctr[len(ctr)-8:], d.counter)
	for i := range nonce {
		nonce[i] ^= ctr[i]
	}
	var aad []byte
	if final {
		aad = []byte(chunkedFinalAAD)
	}
	pt, err := d.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: encrypted stream chunk failed authentication: %w", err)
	}
	d.counter++
	return pt, nil
}

// decodeVarint parses one QUIC varint; returns (value, bytes-consumed, ok).
func decodeVarint(buf []byte) (int, int, bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	first := buf[0]
	length := 1 << (first >> 6)
	if len(buf) < length {
		return 0, 0, false
	}
	value := int(first & 0x3F)
	for i := 1; i < length; i++ {
		value = (value << 8) | int(buf[i])
	}
	return value, length, true
}
