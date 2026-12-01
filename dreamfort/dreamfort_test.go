package dreamfort

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestCanonicalJSONVectors checks the serializer against Python's
// json.dumps(sort_keys=True) output byte-for-byte. The expected strings are
// the exact bytes Python emits (non-ASCII escaped as \uXXXX).
func TestCanonicalJSONVectors(t *testing.T) {
	vectors := []struct {
		src  string
		want string
	}{
		{`{"a": 1, "b": [1, 2.5, null, true, "x"], "c": {"z": 0.0, "y": "y"}}`,
			`{"a": 1, "b": [1, 2.5, null, true, "x"], "c": {"y": "y", "z": 0.0}}`},
		{`{"temperature": 0.0, "model": "glm-x", "messages": [{"role": "user", "content": "hello"}]}`,
			`{"messages": [{"content": "hello", "role": "user"}], "model": "glm-x", "temperature": 0.0}`},
		{`{"nested": {"list": [{"k": "v"}, {}], "empty": []}, "n": 8192}`,
			`{"n": 8192, "nested": {"empty": [], "list": [{"k": "v"}, {}]}}`},
		{`{"unicode": "héllo wörld ✓ emoji 🚀", "ctrl": "tab\tnewline\nquote\"back\\slash"}`,
			`{"ctrl": "tab\tnewline\nquote\"back\\slash", "unicode": "héllo wörld ✓ emoji 🚀"}`},
		{`{"float": 1.0, "small": 0.5, "big": 123456789, "zero": 0.0}`,
			`{"big": 123456789, "float": 1.0, "small": 0.5, "zero": 0.0}`},
	}
	// Python escapes every non-ASCII rune as \uXXXX (surrogate pairs for astral).
	vectors[3].want = `{"ctrl": "tab\tnewline\nquote\"back\\slash", "unicode": "h\u00e9llo w\u00f6rld \u2713 emoji \ud83d\ude80"}`
	for i, vec := range vectors {
		var v any
		dec := json.NewDecoder(strings.NewReader(vec.src))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if got := canonicalJSON(v); got != vec.want {
			t.Fatalf("vector %d:\n got: %s\nwant: %s", i, got, vec.want)
		}
	}
}

// TestParseActiveTEEs decodes a recorded getActiveTEEs(uint8) eth_call result.
func TestParseActiveTEEs(t *testing.T) {
	raw, err := os.ReadFile("testdata/getactive_tees.hex")
	if err != nil {
		t.Skip("no recorded registry blob")
	}
	blob, err := hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(string(raw), "0x")))
	if err != nil {
		t.Fatalf("fixture not hex: %v", err)
	}
	tees, err := parseActiveTEEs(blob, defaultExcludedTeeIDs)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(tees) == 0 {
		t.Fatal("no usable TEEs in fixture")
	}
	for _, tee := range tees {
		if len(tee.TeeID) != 66 || !strings.HasPrefix(tee.TeeID, "0x") {
			t.Fatalf("bad tee_id %q", tee.TeeID)
		}
		if len(tee.OHTTPPublicKey) != 32 {
			t.Fatalf("bad HPKE key length for %s", tee.TeeID)
		}
		if len(tee.SigningKeyDER) == 0 {
			t.Fatalf("missing signing key for %s", tee.TeeID)
		}
		if tee.Endpoint == "" {
			t.Fatalf("missing endpoint for %s", tee.TeeID)
		}
	}
	t.Logf("decoded %d usable TEEs", len(tees))
}

// TestHPKEFlowRoundTrip seals a request and opens it with the recipient-side
// key schedule, then verifies the chunked-response decrypter against a sealed
// multi-chunk stream.
func TestHPKEFlowRoundTrip(t *testing.T) {
	recipient, err := generateX25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := encapsulateRequest(recipient.pub, []byte(`{"hello":"world"}`), keyConfigID)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := openAsRecipient(t, sealed.Wire, recipient)
	if string(plaintext) != `{"hello":"world"}` {
		t.Fatalf("plaintext mismatch: %s", plaintext)
	}

	// Response side: seal a chunked response with the response keys derived
	// from the exported secret and open it with the decrypter.
	chunks := sealChunked(t, sealed, [][]byte{[]byte("data: hello\n\n"), []byte("data: [DONE]\n\n")})
	dec := newChunkedResponseDecrypter(sealed.ChunkedResponseSecret, sealed.Enc)
	mid := len(chunks) / 2
	out, err := dec.push(chunks[:mid], false)
	if err != nil {
		t.Fatal(err)
	}
	rest, err := dec.push(chunks[mid:], true)
	if err != nil {
		t.Fatal(err)
	}
	text := string(bytes.Join(append(out, rest...), nil))
	if text != "data: hello\n\ndata: [DONE]\n\n" {
		t.Fatalf("decrypted stream mismatch: %q", text)
	}
}

// TestChunkedDecrypterTruncated ensures an unfinished stream is reported.
func TestChunkedDecrypterTruncated(t *testing.T) {
	recipient, err := generateX25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := encapsulateRequest(recipient.pub, []byte("{}"), keyConfigID)
	if err != nil {
		t.Fatal(err)
	}
	dec := newChunkedResponseDecrypter(sealed.ChunkedResponseSecret, sealed.Enc)
	if _, err := dec.push([]byte{1, 2, 3}, true); err == nil {
		t.Fatal("expected truncation error")
	}
}
