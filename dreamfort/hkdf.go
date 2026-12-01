package dreamfort

import (
	"crypto/hmac"
	"crypto/sha256"
)

// hkdfExtract is HKDF-Extract (RFC 5869) with SHA-256. An empty salt means
// HMAC keyed with zero bytes, matching the Python hmac behaviour the
// protocol's reference implementation relies on.
func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpand is HKDF-Expand (RFC 5869) with SHA-256.
func hkdfExpand(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	for n := byte(1); len(out) < length; n++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{n})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}
