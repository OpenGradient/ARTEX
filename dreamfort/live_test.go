package dreamfort

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// liveKey returns the df_sk_ key for live tests, or skips the test.
func liveKey(t *testing.T) string {
	t.Helper()
	key := os.Getenv("DREAMFORT_LIVE_KEY")
	if key == "" {
		t.Skip("DREAMFORT_LIVE_KEY not set; skipping live test")
	}
	return key
}

func newLiveRequest(t *testing.T, stream bool) *http.Request {
	t.Helper()
	body := `{"model": "abliteration/abliterated-model-large-v2", "messages": [{"role": "user", "content": "Reply with exactly: OK"}], "temperature": 0, "max_tokens": 2048, "stream": ` + boolLit(stream) + `}`
	req, err := http.NewRequest(http.MethodPost, PlaceholderBaseURL+"/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+liveKey(t))
	return req
}

func boolLit(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestLiveResolver(t *testing.T) {
	_ = liveKey(t)
	r := NewResolver(nil)
	tee, err := r.Get(t.Context())
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	t.Logf("picked TEE %s at %s", tee.TeeID, tee.Endpoint)
}

func TestLiveChatCompletion(t *testing.T) {
	key := liveKey(t)
	tr := NewTransport(nil, key)

	req := newLiveRequest(t, true)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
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
	t.Logf("SSE output:\n%s", sse)
	if !strings.Contains(string(sse), "OK") {
		t.Fatalf("expected OK in reply")
	}
	if !strings.Contains(string(sse), "[DONE]") {
		t.Fatalf("expected [DONE]")
	}
}

func TestLiveChatCompletionSingleShot(t *testing.T) {
	key := liveKey(t)
	tr := NewTransport(nil, key)

	req := newLiveRequest(t, false)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	t.Logf("verified by tee=%s", resp.Header.Get("X-TEE-ID"))
	var completion map[string]any
	if err := json.Unmarshal(body, &completion); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	choices, _ := completion["choices"].([]any)
	if len(choices) == 0 {
		t.Fatalf("no choices in %s", body)
	}
	t.Logf("reply: %s", body)
}

func TestLiveFetchModels(t *testing.T) {
	_ = liveKey(t)
	models, err := FetchModels(t.Context(), "", nil)
	if err != nil {
		t.Fatalf("FetchModels: %v", err)
	}
	if len(models) == 0 {
		t.Fatal("empty catalog")
	}
	found := false
	for _, m := range models {
		if m.ID == DefaultModel {
			found = true
			t.Logf("default model present: %s (%s)", m.ID, m.Name)
		}
	}
	if !found {
		t.Fatalf("default model %s not in catalog", DefaultModel)
	}
}
