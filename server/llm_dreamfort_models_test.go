package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
)

// TestDreamfortModelsEndpoint: provider=dreamfort fetches the public model
// catalog from the code-owned chat-api endpoint — keylessly, through the
// usual URL guard seams.
func TestDreamfortModelsEndpoint(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	srv, pool := newTestTLSServer(t, []string{"chat-api.memchat.io"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/models/catalog" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models": [
			{"id": "abliteration/abliterated-model-large-v2", "name": "Abliterated GLM-5.3", "enabled": true, "hidden": false},
			{"id": "nous/hermes-4-405b", "name": "Hermes 4 405B", "enabled": true, "hidden": false},
			{"id": "hidden/model", "name": "hidden", "enabled": true, "hidden": true},
			{"id": "disabled/model", "name": "disabled", "enabled": false, "hidden": false}
		]}`))
	}))
	s := &Server{
		modelRootCAs: pool,
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "chat-api.memchat.io" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host}
		},
	}
	s.modelDialContext = dialTestServerForHosts(
		map[string]string{"chat-api.memchat.io:443": srv.Listener.Addr().String()},
		(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
	)

	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "dreamfort",
	})
	if resp["ok"] != true {
		t.Fatalf("expected ok, got %v", resp)
	}
	raw, _ := resp["models"].([]any)
	if len(raw) != 2 {
		t.Fatalf("hidden/disabled models must be filtered: %v", raw)
	}
	if hits.Load() != 1 {
		t.Fatalf("catalog hits=%d", hits.Load())
	}
}
