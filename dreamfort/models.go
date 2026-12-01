package dreamfort

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// DefaultModel is the model ARTEX defaults to: Abliterated GLM-5.3, an
// unrestricted open model suited to offensive-security orchestration.
const DefaultModel = "abliteration/abliterated-model-large-v2"

// CatalogModel is one entry of chat-api's public model catalog.
type CatalogModel struct {
	ID       string
	Name     string
	Provider string // the id prefix before the first slash
	Vision   bool
}

// FetchModels reads the model catalog from chat-api (GET, no key required)
// and returns the enabled, non-hidden models. transport carries proxy
// settings; nil uses http.DefaultTransport.
func FetchModels(ctx context.Context, catalogURL string, transport http.RoundTripper) ([]CatalogModel, error) {
	if catalogURL == "" {
		catalogURL = CatalogURL
	}
	if transport == nil {
		transport = http.DefaultTransport
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, catalogURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: could not fetch the model catalog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dreamfort: model catalog returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Models []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Vision  bool   `json:"vision"`
			Hidden  bool   `json:"hidden"`
			Enabled bool   `json:"enabled"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		return nil, fmt.Errorf("dreamfort: model catalog is not valid JSON: %w", err)
	}
	var out []CatalogModel
	for _, m := range catalog.Models {
		if m.Hidden || !m.Enabled {
			continue
		}
		provider := ""
		if i := strings.Index(m.ID, "/"); i >= 0 {
			provider = m.ID[:i]
		}
		out = append(out, CatalogModel{ID: m.ID, Name: m.Name, Provider: provider, Vision: m.Vision})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
