package dreamfort

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeDreamfort is a stand-in for DreamFort on one httptest server: it serves
// the TEE registry RPC (POST /rpc) and the developer relay (POST
// /api/v1/developer/ohttp), sealing replies like the real enclave does.
type fakeDreamfort struct {
	tee              *fakeTEE
	srv              *httptest.Server
	tr               *Transport
	tamperOutputHash bool // when true, the signed output hash is forged
}

func newFakeDreamfort(t *testing.T, apiKey string) *fakeDreamfort {
	t.Helper()
	f := &fakeDreamfort{tee: newFakeTEE(t, "https://enclave.test")}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	blob := encodeRegistryBlob(f.tee.endpoint, f.tee.tee.SigningKeyDER, f.tee.tee.OHTTPPublicKey, f.tee.tee.KeyID)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.handleRegistry(w, r, blob)
	})
	resolver := &Resolver{
		RPCURL:     f.srv.URL + "/rpc",
		Pinned:     &f.tee.tee,
		TTL:        time.Minute,
		HTTPClient: f.srv.Client(),
	}
	f.tr = &Transport{
		Base:     f.srv.Client().Transport,
		APIKey:   apiKey,
		RelayURL: f.srv.URL + developerOHTTPPath,
		Resolver: resolver,
	}
	return f
}

func (f *fakeDreamfort) handleRegistry(w http.ResponseWriter, r *http.Request, blob []byte) {
	if strings.HasSuffix(r.URL.Path, "/rpc") {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, blob)
		return
	}
	f.handle(w, r)
}

func (f *fakeDreamfort) handle(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, developerOHTTPPath) {
		http.Error(w, "not found", 404)
		return
	}
	wire, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if r.Header.Get("X-TEE-ID") != f.tee.tee.TeeID {
		w.WriteHeader(502)
		fmt.Fprintf(w, `{"detail": {"code": "tee_not_active", "message": "Selected TEE is not active"}}`)
		return
	}
	plaintext, responseSecret, chunkedSecret := f.tee.recipientSecrets(&testing.T{}, wire)
	var request map[string]any
	dec := json.NewDecoder(strings.NewReader(string(plaintext)))
	dec.UseNumber()
	if err := dec.Decode(&request); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	enc := wire[7:39]
	canonical := canonicalFromWire(request)

	replyText := "OK from fake enclave"
	timestamp := uint64(1796156000)
	proof := f.tee.sign(&testing.T{}, canonical, replyText, timestamp)
	if f.tamperOutputHash {
		proof["tee_output_hash"] = "deadbeef"
	}

	if request["stream"] == true {
		head := `{"choices": [{"delta": {"content": "` + replyText + `", "role": "assistant"}, "index": 0, "finish_reason": null}], "model": "fake-model"}`
		final := map[string]any{
			"choices": []any{map[string]any{"delta": map[string]any{}, "index": json.Number("0"), "finish_reason": "stop"}},
			"model":   "fake-model",
			"usage":   map[string]any{"prompt_tokens": json.Number("3"), "completion_tokens": json.Number("5")},
		}
		for k, v := range proof {
			final[k] = v
		}
		finalJSON, _ := json.Marshal(final)
		chunks := [][]byte{
			[]byte("data: " + head + "\n\n"),
			[]byte("data: " + string(finalJSON) + "\n\n"),
			[]byte("data: [DONE]\n\n"),
		}
		w.Header().Set("Content-Type", ohttpChunkedResponseMediaType)
		w.Write(f.tee.sealChunked(chunkedSecret, enc, chunks))
		return
	}

	body := map[string]any{
		"id":      "chatcmpl-fake",
		"object":  "chat.completion",
		"created": json.Number(fmt.Sprint(timestamp)),
		"model":   "fake-model",
		"choices": []any{map[string]any{
			"index":         json.Number("0"),
			"message":       map[string]any{"role": "assistant", "content": replyText},
			"finish_reason": "stop",
		}},
		"usage": map[string]any{"prompt_tokens": json.Number("3"), "completion_tokens": json.Number("5")},
	}
	for k, v := range proof {
		body[k] = v
	}
	payload, _ := json.Marshal(body)
	w.Header().Set("Content-Type", ohttpResponseMediaType)
	w.Write(f.tee.sealSingle(responseSecret, enc, payload))
}

func newFakeChatRequest(t *testing.T, stream bool, key string) *http.Request {
	t.Helper()
	body := `{"model": "fake/fake-model", "messages": [{"role": "user", "content": "hi"}], "temperature": 0, "max_tokens": 128, "stream": ` + fmt.Sprint(stream) + `}`
	req, err := http.NewRequest(http.MethodPost, PlaceholderBaseURL+"/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	return req
}

// TestTransportSingleShot runs the full seal→relay→decrypt→verify flow
// against the fake enclave.
func TestTransportSingleShot(t *testing.T) {
	f := newFakeDreamfort(t, "df_sk_test")
	resp, err := f.tr.RoundTrip(newFakeChatRequest(t, false, "df_sk_test"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-TEE-Verified") != "true" {
		t.Fatal("missing verified header")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "OK from fake enclave") {
		t.Fatalf("unexpected body: %s", body)
	}
}

// TestTransportStream runs the streaming flow and expects verified SSE output.
func TestTransportStream(t *testing.T) {
	f := newFakeDreamfort(t, "df_sk_test")
	resp, err := f.tr.RoundTrip(newFakeChatRequest(t, true, "df_sk_test"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	sse, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("stream read: %v", err)
	}
	text := string(sse)
	if !strings.Contains(text, "OK from fake enclave") || !strings.Contains(text, "[DONE]") {
		t.Fatalf("unexpected SSE: %s", text)
	}
}

// TestTransportRejectsForgery: a forged signed output hash must fail
// verification.
func TestTransportRejectsForgery(t *testing.T) {
	f := newFakeDreamfort(t, "df_sk_test")
	f.tamperOutputHash = true
	resp, err := f.tr.RoundTrip(newFakeChatRequest(t, false, "df_sk_test"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("forged response was accepted")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "output hash mismatch") {
		t.Fatalf("unexpected error: %s", body)
	}
}

// TestTransportRejectsForgedStream: a forged signed output hash mid-stream
// must surface as a read error at stream end.
func TestTransportRejectsForgedStream(t *testing.T) {
	f := newFakeDreamfort(t, "df_sk_test")
	f.tamperOutputHash = true
	resp, err := f.tr.RoundTrip(newFakeChatRequest(t, true, "df_sk_test"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sse, err := io.ReadAll(resp.Body)
	if err == nil {
		t.Fatalf("forged stream accepted: %s", sse)
	}
	if !strings.Contains(err.Error(), "output hash mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestTransportRelayError maps a relay error (bad TEE id) after retry.
func TestTransportRelayError(t *testing.T) {
	f := newFakeDreamfort(t, "df_sk_test")
	// Point at a non-existent TEE id so the fake relay returns tee_not_active;
	// with a pinned resolver there is no second pick, so the error surfaces.
	f.tr.Resolver.Pinned.TeeID = "0xdead"
	resp, err := f.tr.RoundTrip(newFakeChatRequest(t, false, "df_sk_test"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 502 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}
