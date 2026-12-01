package dreamfort

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/crypto/sha3"
)

// TeeProof is the verified provenance of one response.
type TeeProof struct {
	TeeID       string
	RequestHash string
	OutputHash  string
	Timestamp   uint64
	Signature   string
	TeeHost     string
}

// keccak256 computes Ethereum-flavoured Keccak-256 (not FIPS SHA-3).
func keccak256(data []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	return h.Sum(nil)
}

// teeIDForKey computes "0x" + keccak256(DER SubjectPublicKeyInfo): the
// registry's and gateway's tee_id.
func teeIDForKey(signingKeyDER []byte) string {
	return "0x" + hex.EncodeToString(keccak256(signingKeyDER))
}

// responseContentForHash extracts the exact string the gateway signed for a
// single-shot response: json.dumps(tool_calls, sort_keys=True) for tool-call
// responses, otherwise the assistant text.
func responseContentForHash(body map[string]any) string {
	choice := firstChoice(body)
	message, _ := choice["message"].(map[string]any)
	if message == nil {
		return ""
	}
	if reason, _ := choice["finish_reason"].(string); reason == "tool_calls" {
		if calls, ok := message["tool_calls"].([]any); ok {
			return canonicalJSON(calls)
		}
	}
	return contentText(message["content"])
}

func firstChoice(body map[string]any) map[string]any {
	choices, _ := body["choices"].([]any)
	if len(choices) == 0 {
		return nil
	}
	choice, _ := choices[0].(map[string]any)
	return choice
}

// contentText flattens OpenAI message content (string or list of parts) to
// text.
func contentText(content any) string {
	if s, ok := content.(string); ok {
		return s
	}
	parts, ok := content.([]any)
	if !ok {
		return ""
	}
	var sb strings.Builder
	for _, part := range parts {
		if p, ok := part.(map[string]any); ok {
			if s, ok := p["text"].(string); ok {
				sb.WriteString(s)
			}
		}
	}
	return sb.String()
}

// verifyResponse checks a decrypted gateway response (single-shot body, or a
// stream's signed final frame) against the TEE's RSA signing key.
func verifyResponse(canonicalRequest map[string]any, responseBody map[string]any, responseContent string, signingKeyDER []byte, expectedTeeID string) (*TeeProof, error) {
	signatureB64, err := requireString(responseBody, "tee_signature")
	if err != nil {
		return nil, err
	}
	reportedRequestHash, err := requireString(responseBody, "tee_request_hash")
	if err != nil {
		return nil, err
	}
	reportedOutputHash, err := requireString(responseBody, "tee_output_hash")
	if err != nil {
		return nil, err
	}
	timestamp, err := requireUint(responseBody, "tee_timestamp")
	if err != nil {
		return nil, err
	}
	reportedTeeID, err := requireString(responseBody, "tee_id")
	if err != nil {
		return nil, err
	}

	keyTeeID := teeIDForKey(signingKeyDER)
	if normHash(reportedTeeID) != normHash(keyTeeID) {
		return nil, fmt.Errorf("dreamfort: tee_id mismatch: response says %s, signing key is %s", reportedTeeID, keyTeeID)
	}
	if normHash(reportedTeeID) != normHash(expectedTeeID) {
		return nil, fmt.Errorf("dreamfort: tee_id mismatch: response says %s, request was sealed to %s", reportedTeeID, expectedTeeID)
	}

	computedRequestHash := hex.EncodeToString(keccak256([]byte(canonicalJSON(canonicalRequest))))
	if computedRequestHash != normHash(reportedRequestHash) {
		return nil, fmt.Errorf("dreamfort: request hash mismatch: the gateway signed a different request than was sent (computed %s, signed %s)", computedRequestHash, reportedRequestHash)
	}

	computedOutputHash := hex.EncodeToString(keccak256([]byte(responseContent)))
	if computedOutputHash != normHash(reportedOutputHash) {
		return nil, fmt.Errorf("dreamfort: output hash mismatch: the response content does not match the signed output (computed %s, signed %s)", computedOutputHash, reportedOutputHash)
	}

	// msg_hash = keccak256(request_hash || output_hash || uint256(timestamp))
	reqHashBytes, _ := hex.DecodeString(computedRequestHash)
	outHashBytes, _ := hex.DecodeString(computedOutputHash)
	tsBytes := make([]byte, 32)
	ts := timestamp
	for i := 31; i >= 0 && ts > 0; i-- {
		tsBytes[i] = byte(ts)
		ts >>= 8
	}
	msgHash := keccak256(bytes.Join([][]byte{reqHashBytes, outHashBytes, tsBytes}, nil))

	pub, err := x509.ParsePKIXPublicKey(signingKeyDER)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: TEE signing key is not parseable: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("dreamfort: TEE signing key is not an RSA public key")
	}
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: tee_signature is not valid base64: %w", err)
	}
	// Python's cryptography hashes msg_hash with SHA-256 inside sign/verify;
	// replicate that here (PSS, MGF1-SHA256, salt length 32).
	digest := sha256.Sum256(msgHash)
	if err := rsa.VerifyPSS(rsaPub, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}); err != nil {
		return nil, fmt.Errorf("dreamfort: RSA-PSS signature verification failed: %w", err)
	}

	return &TeeProof{
		TeeID:       reportedTeeID,
		RequestHash: computedRequestHash,
		OutputHash:  computedOutputHash,
		Timestamp:   timestamp,
		Signature:   signatureB64,
	}, nil
}

func normHash(value string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(value), "0x"))
}

func requireString(body map[string]any, key string) (string, error) {
	v, ok := body[key].(string)
	if !ok {
		return "", fmt.Errorf("dreamfort: response is missing a string %q, so it cannot be verified", key)
	}
	return v, nil
}

// requireUint reads a tee_timestamp, which the gateway may encode as a JSON
// number or string.
func requireUint(body map[string]any, key string) (uint64, error) {
	switch v := body[key].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return uint64(n), nil
		}
	case string:
		var n uint64
		if _, err := fmt.Sscan(v, &n); err == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("dreamfort: response is missing an integer %q, so it cannot be verified", key)
}
