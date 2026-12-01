package dreamfort

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRPCURL is the JSON-RPC endpoint of the chain the TEE registry
	// lives on.
	DefaultRPCURL = "https://ogevmdevnet.opengradient.ai"
	// DefaultRegistryAddress is the TEERegistry contract address.
	DefaultRegistryAddress = "0x703cB174AEadB35D611858369B4b1111dC9Abda6"

	teeTypeLLMProxy = 0
	teeCacheTTL     = 5 * time.Minute
)

// defaultExcludedTeeIDs are gateways the chat-app and the dashboard never
// route to; keep in step with them (mirrors opengradient-ohttp).
var defaultExcludedTeeIDs = map[string]bool{
	"381a4c1d64f4b00791881b58ffaec635ce7a1b2d1af6af49ef1c162282e46edf": true,
}

// RegistryError is returned when the on-chain TEE registry cannot be read.
type RegistryError struct{ msg string }

func (e *RegistryError) Error() string { return e.msg }

// TeeTarget is one TEE gateway a request can be sealed to.
type TeeTarget struct {
	// TeeID is "0x" + keccak256 of the TEE's signing-key DER (lowercase hex).
	TeeID string
	// Endpoint is the gateway URL, for display only (the relay picks the route).
	Endpoint string
	// SigningKeyDER is the RSA key responses must be signed with.
	SigningKeyDER []byte
	// OHTTPPublicKey is the 32-byte X25519 key requests are sealed to.
	OHTTPPublicKey []byte
	// KeyID is the OHTTP key-config id that goes in the request header.
	KeyID int
}

// getActiveTEECallData is the eth_call input for getActiveTEEs(uint8=0).
func getActiveTEECallData() []byte {
	selector := keccak256([]byte("getActiveTEEs(uint8)"))[:4]
	data := make([]byte, 36)
	copy(data, selector)
	// uint8 0 in the last 32 bytes — already zero.
	return data
}

// Resolver picks a TEE gateway from the on-chain registry, cached for a few
// minutes. A pinned target skips the registry (tests).
type Resolver struct {
	RPCURL          string
	RegistryAddress string
	Pinned          *TeeTarget
	ExcludedTeeIDs  map[string]bool
	TTL             time.Duration
	HTTPClient      *http.Client
	mu              sync.Mutex
	cached          *TeeTarget
	expires         time.Time
}

// NewResolver builds a resolver with the production defaults. base is the
// transport used for the registry RPC call (carries proxy settings).
func NewResolver(base http.RoundTripper) *Resolver {
	return &Resolver{
		RPCURL:          DefaultRPCURL,
		RegistryAddress: DefaultRegistryAddress,
		ExcludedTeeIDs:  defaultExcludedTeeIDs,
		TTL:             teeCacheTTL,
		HTTPClient:      &http.Client{Transport: base, Timeout: 15 * time.Second},
	}
}

// Get returns a TEE target, preferring a fresh cache entry.
func (r *Resolver) Get(ctx context.Context) (*TeeTarget, error) {
	if r.Pinned != nil {
		return r.Pinned, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && time.Now().Before(r.expires) {
		return r.cached, nil
	}
	tees, err := r.fetch(ctx)
	if err != nil {
		return nil, err
	}
	if len(tees) == 0 {
		return nil, &RegistryError{msg: "dreamfort: the TEE registry lists no active TEE with a usable OHTTP config"}
	}
	pick := tees[rand.N(len(tees))]
	r.cached = &pick
	r.expires = time.Now().Add(r.TTL)
	return &pick, nil
}

// Invalidate drops the cached pick when chat-api says it is stale. teeID may
// be empty to drop whatever is cached.
func (r *Resolver) Invalidate(teeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && (teeID == "" || r.cached.TeeID == teeID) {
		r.cached = nil
	}
}

func (r *Resolver) fetch(ctx context.Context) ([]TeeTarget, error) {
	rpcURL := r.RPCURL
	registry := r.RegistryAddress
	if rpcURL == "" {
		rpcURL = DefaultRPCURL
	}
	if registry == "" {
		registry = DefaultRegistryAddress
	}
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "eth_call",
		"params": []any{
			map[string]any{"to": registry, "data": "0x" + hex.EncodeToString(getActiveTEECallData())},
			"latest",
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, &RegistryError{msg: fmt.Sprintf("dreamfort: could not build registry RPC request: %v", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	client := r.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, &RegistryError{msg: fmt.Sprintf("dreamfort: could not read the TEE registry at %s: %v", rpcURL, err)}
	}
	defer resp.Body.Close()
	var rpcResp struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Result string `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return nil, &RegistryError{msg: fmt.Sprintf("dreamfort: TEE registry RPC returned undecodable JSON: %v", err)}
	}
	if rpcResp.Error != nil {
		return nil, &RegistryError{msg: fmt.Sprintf("dreamfort: TEE registry RPC error: %s", rpcResp.Error.Message)}
	}
	if !strings.HasPrefix(rpcResp.Result, "0x") {
		return nil, &RegistryError{msg: "dreamfort: TEE registry RPC returned no result"}
	}
	data, err := hex.DecodeString(strings.TrimPrefix(rpcResp.Result, "0x"))
	if err != nil || len(data) == 0 {
		return nil, &RegistryError{msg: "dreamfort: could not decode getActiveTEEs result"}
	}
	return parseActiveTEEs(data, r.ExcludedTeeIDs)
}

// ── ABI decoding ────────────────────────────────────────────────────────────
// getActiveTEEs returns TEEInfo[]:
//   (address, address, string, bytes, bytes, bytes32, uint8, bool, uint256,
//    uint256, (uint8,uint16,uint16,uint16,bytes,bytes,uint256))[]
// Only the endpoint (string), the signing key (bytes) and the OHTTP config
// tuple matter here, but every head/tail must be walked to reach them.

type abiDecoder struct {
	data []byte
}

func (d abiDecoder) word(off int) ([]byte, error) {
	if off < 0 || off+32 > len(d.data) {
		return nil, &RegistryError{msg: "dreamfort: malformed ABI blob (word out of range)"}
	}
	return d.data[off : off+32], nil
}

func (d abiDecoder) uint(off int) (int, error) {
	w, err := d.word(off)
	if err != nil {
		return 0, err
	}
	// All offsets and lengths we touch fit comfortably in an int.
	v := int(0)
	for i := 24; i < 32; i++ {
		v = (v << 8) | int(w[i])
	}
	// Reject anything bigger than the blob (offsets pointing nowhere), while
	// allowing the high zero-padding of addresses etc. to be ignored by callers.
	if v > len(d.data) {
		return 0, &RegistryError{msg: "dreamfort: malformed ABI blob (offset out of range)"}
	}
	return v, nil
}

func (d abiDecoder) bytes(off int) ([]byte, error) {
	n, err := d.uint(off)
	if err != nil {
		return nil, err
	}
	start := off + 32
	if start+n > len(d.data) {
		return nil, &RegistryError{msg: "dreamfort: malformed ABI blob (dynamic value out of range)"}
	}
	return d.data[start : start+n], nil
}

// dynamicField resolves a head slot that points at a length-prefixed value.
func (d abiDecoder) dynamicField(base, slot int) ([]byte, error) {
	rel, err := d.uint(base + slot*32)
	if err != nil {
		return nil, err
	}
	return d.bytes(base + rel)
}

func (d abiDecoder) uintHead(base, slot int) (int, error) {
	return d.uint(base + slot*32)
}

func parseActiveTEEs(blob []byte, excluded map[string]bool) ([]TeeTarget, error) {
	d := abiDecoder{data: blob}
	arrayOff, err := d.uint(0)
	if err != nil {
		return nil, &RegistryError{msg: "dreamfort: malformed ABI blob (no array offset)"}
	}
	count, err := d.uint(arrayOff)
	if err != nil {
		return nil, &RegistryError{msg: "dreamfort: malformed ABI blob (no array length)"}
	}
	elemsBase := arrayOff + 32
	if count > 256 {
		return nil, &RegistryError{msg: "dreamfort: malformed ABI blob (absurd TEE count)"}
	}

	var out []TeeTarget
	for i := 0; i < count; i++ {
		rel, err := d.uint(elemsBase + i*32)
		if err != nil {
			return nil, err
		}
		tupleBase := elemsBase + rel
		endpointRaw, err := d.dynamicField(tupleBase, 2)
		if err != nil {
			return nil, err
		}
		signingDER, err := d.dynamicField(tupleBase, 3)
		if err != nil {
			return nil, err
		}
		ohttpRel, err := d.uintHead(tupleBase, 10)
		if err != nil {
			return nil, err
		}
		ohttpBase := tupleBase + ohttpRel
		keyID, err := d.uintHead(ohttpBase, 0)
		if err != nil {
			return nil, err
		}
		kemID, err := d.uintHead(ohttpBase, 1)
		if err != nil {
			return nil, err
		}
		kdfID, err := d.uintHead(ohttpBase, 2)
		if err != nil {
			return nil, err
		}
		aeadID, err := d.uintHead(ohttpBase, 3)
		if err != nil {
			return nil, err
		}
		hpkePub, err := d.dynamicField(ohttpBase, 4)
		if err != nil {
			return nil, err
		}

		if len(signingDER) == 0 || len(hpkePub) != 32 {
			continue
		}
		if kemID != kemIDX25519 || kdfID != kdfIDHKDFSHA256 || aeadID != aeadIDChaChaPoly {
			continue
		}
		teeID := teeIDForKey(signingDER)
		if excluded[strings.ToLower(strings.TrimPrefix(teeID, "0x"))] {
			continue
		}
		out = append(out, TeeTarget{
			TeeID:          teeID,
			Endpoint:       string(endpointRaw),
			SigningKeyDER:  signingDER,
			OHTTPPublicKey: hpkePub,
			KeyID:          keyID,
		})
	}
	return out, nil
}
