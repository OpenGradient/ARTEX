package agent

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestDreamfortLiveConfigFromSmoke verifies the dreamfort format builds a
// working provider end-to-end through TestConnection.
func TestDreamfortLiveConfigFromSmoke(t *testing.T) {
	key := os.Getenv("DREAMFORT_LIVE_KEY")
	if key == "" {
		t.Skip("DREAMFORT_LIVE_KEY not set")
	}
	cfg := ConfigFrom("dreamfort", "", "", key, "")
	if cfg.Format != FormatDreamfort {
		t.Fatalf("format: %v", cfg.Format)
	}
	if cfg.Model != DefaultDreamfortModel {
		t.Fatalf("default model: %v", cfg.Model)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lat, reply, err := TestConnection(ctx, cfg)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	t.Logf("latency=%s reply=%q", lat, reply)
}
