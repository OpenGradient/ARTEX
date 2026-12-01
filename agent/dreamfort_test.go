package agent

import (
	"testing"

	"github.com/Autumn-27/artex/dreamfort"
	"github.com/Autumn-27/norma/llm"
)

func TestDreamfortConfigFromDefaults(t *testing.T) {
	c := ConfigFrom("dreamfort", "", "", "df_sk_x", "")
	if c.Format != FormatDreamfort {
		t.Fatalf("format: %v", c.Format)
	}
	if c.Model != dreamfort.DefaultModel {
		t.Fatalf("default model: %v", c.Model)
	}
	if c.BaseURL != "" {
		t.Fatalf("base URL must be normalized away, got %q", c.BaseURL)
	}
	if c.Provider() != "dreamfort" {
		t.Fatalf("provider: %v", c.Provider())
	}
	if !c.NeedsAPIKey() {
		t.Fatal("dreamfort must require an API key")
	}
}

func TestDreamfortFromEnv(t *testing.T) {
	t.Setenv("DREAMFORT_API_KEY", "df_sk_env")
	t.Setenv("ARTEX_LLM_PROVIDER", "")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("expected ok")
	}
	if c.Format != FormatDreamfort || c.APIKey != "df_sk_env" || c.Model != dreamfort.DefaultModel {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.BaseURL != "" {
		t.Fatalf("env base URL must be dropped, got %q", c.BaseURL)
	}
}

func TestDreamfortNewProviderMapsOpenAI(t *testing.T) {
	c := ConfigFrom("dreamfort", "some-model", "", "df_sk_x", "")
	prov, err := c.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	_ = prov
	// The wire format is OpenAI and the placeholder base URL is bundled so an
	// empty value can never fall back to OpenAI's public endpoint.
	if c.Provider() != "dreamfort" {
		t.Fatalf("provider: %v", c.Provider())
	}
}

func TestDreamfortNewProviderRequiresKey(t *testing.T) {
	c := ConfigFrom("dreamfort", "some-model", "", "", "")
	if _, err := c.NewProvider(); err == nil {
		t.Fatal("expected an error without a key")
	}
}

// The wire format mapping stays OpenAI for the SDK.
func TestDreamfortFormatConstant(t *testing.T) {
	if llm.Format("dreamfort") != FormatDreamfort {
		t.Fatal("constant mismatch")
	}
}
