package dreamfort

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	// DefaultRelayOrigin is chat-api's origin; the developer OHTTP relay path
	// is appended when no path is given.
	DefaultRelayOrigin = "https://chat-api.memchat.io"
	developerOHTTPPath = "/api/v1/developer/ohttp"
	// CatalogURL is chat-api's public model catalog (GET, no key), used for the
	// model picker.
	CatalogURL = DefaultRelayOrigin + "/api/v1/models/catalog"

	ohttpRequestMediaType         = "message/ohttp-req"
	ohttpResponseMediaType        = "message/ohttp-res"
	ohttpChunkedResponseMediaType = "message/ohttp-chunked-res"

	// relayCodeTEENotActive is chat-api's code when the TEE a request was
	// sealed to has left the registry.
	relayCodeTEENotActive = "tee_not_active"

	userAgent = "artex/dreamfort"
)

// PlaceholderBaseURL is the OpenAI base URL the wire provider resolves
// against; requests never reach this host — the Transport routes them through
// the relay instead. A ".invalid" host makes a misconfigured client (one
// built without this transport) fail instead of sending plaintext anywhere.
const PlaceholderBaseURL = "https://dreamfort.invalid/v1"

var statusHints = map[int]string{
	401: "The API key is invalid or revoked, or its creator has left the developer account.",
	402: "The developer account for this API key is out of credits.",
	403: "This API key's account is not allowed to make requests.",
	429: "Rate limit reached for this developer account.",
}

// Transport is an http.RoundTripper that turns OpenAI chat-completions calls
// into sealed OHTTP calls against DreamFort's developer relay. The request's
// host is ignored; the base URL only has to end in a path the caller appends
// /chat/completions to.
type Transport struct {
	// Base is the underlying transport used for the outer hop to chat-api
	// (and, through the Resolver, for registry RPC calls). Defaults to
	// http.DefaultTransport.
	Base http.RoundTripper
	// APIKey is the df_sk_ developer key. Optional: by default the
	// Authorization header the caller put on the request is used.
	APIKey string
	// RelayURL is chat-api's developer relay, or just its origin.
	RelayURL string
	// Resolver picks the TEE a request is sealed to (cached).
	Resolver *Resolver
}

// NewTransport builds a Transport with the production relay and a resolver
// backed by the same base transport (so proxy settings carry over to registry
// lookups).
func NewTransport(base http.RoundTripper, apiKey string) *Transport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &Transport{
		Base:     base,
		APIKey:   apiKey,
		RelayURL: relayURLFrom(DefaultRelayOrigin),
		Resolver: NewResolver(base),
	}
}

func relayURLFrom(url string) string {
	u := strings.TrimRight(url, "/")
	if !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "/") {
		return u + developerOHTTPPath
	}
	return u
}

func isChatCompletions(req *http.Request) bool {
	return req.Method == http.MethodPost && strings.HasSuffix(strings.TrimRight(req.URL.Path, "/"), "/chat/completions")
}

// errorResponse returns an OpenAI-shaped error response. retry=false sets
// x-should-retry:false on anything a retry cannot fix or might bill twice.
func errorResponse(req *http.Request, status int, message string, code string, errorType string, retry *bool) *http.Response {
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": message, "type": errorType, "code": code, "param": nil},
	})
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	if retry != nil {
		h.Set("x-should-retry", strconv.FormatBool(*retry))
	}
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// relayError is one of chat-api's error shapes decoded into message + code.
type relayError struct {
	Status     int
	Message    string
	Code       string
	RetryAfter string
}

// parseRelayError reads chat-api's error shapes: {"detail": "..."} (FastAPI),
// {"detail": {"code", "message"}} (TEE relay errors), {"error": "..."} or
// {"error": {...}}.
func parseRelayError(status int, content []byte, headers http.Header) relayError {
	var message, code string
	var body map[string]any
	if json.Unmarshal(content, &body) == nil {
		switch detail := body["detail"].(type) {
		case string:
			message = detail
		case map[string]any:
			message, _ = detail["message"].(string)
			code, _ = detail["code"].(string)
		case []any: // FastAPI validation errors
			parts := make([]string, len(detail))
			for i, item := range detail {
				if m, ok := item.(map[string]any); ok {
					parts[i], _ = m["msg"].(string)
				}
			}
			message = strings.Join(parts, "; ")
		}
		if message == "" {
			switch e := body["error"].(type) {
			case string:
				message = e
			case map[string]any:
				message, _ = e["message"].(string)
				if code == "" {
					code, _ = e["code"].(string)
				}
			}
		}
		if message == "" {
			message, _ = body["message"].(string)
		}
	}
	if message == "" {
		text := strings.TrimSpace(string(content))
		if len(text) > 500 {
			text = text[:500]
		}
		if text == "" {
			text = fmt.Sprintf("relay returned HTTP %d", status)
		}
		message = text
	}
	if hint, ok := statusHints[status]; ok && !strings.Contains(message, hint) {
		message = fmt.Sprintf("%s (relay: %s)", hint, message)
	}
	return relayError{Status: status, Message: message, Code: code, RetryAfter: headers.Get("retry-after")}
}

func (t *Transport) resolver() *Resolver {
	if t.Resolver != nil {
		return t.Resolver
	}
	r := NewResolver(t.base())
	t.Resolver = r
	return r
}

func (t *Transport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

// RoundTrip implements http.RoundTripper. Only POST /chat/completions is
// supported; anything else gets a 404 so a miswired caller fails loudly
// instead of leaking a request to the placeholder host.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isChatCompletions(req) {
		return errorResponse(req, 404, "Only POST /chat/completions is supported over OHTTP.", "unsupported_endpoint", "invalid_request_error", boolPtr(false)), nil
	}
	rawBody, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	_ = req.Body.Close()
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return errorResponse(req, 400, "dreamfort: chat-completions request body must be valid JSON: "+err.Error(), "unsupported_request", "invalid_request_error", boolPtr(false)), nil
	}
	call, err := buildInnerRequest(body)
	if err != nil {
		return errorResponse(req, 400, err.Error(), "unsupported_request", "invalid_request_error", boolPtr(false)), nil
	}

	// Authorization: the explicit key wins; otherwise the key the OpenAI
	// client put on the request.
	authorization := "Bearer " + t.APIKey
	if t.APIKey == "" {
		authorization = req.Header.Get("Authorization")
	}

	attempts := 1
	resolver := t.resolver()
	if resolver.Pinned == nil {
		attempts = 2
	}
	for attempt := 0; attempt < attempts; attempt++ {
		tee, err := resolver.Get(req.Context())
		if err != nil {
			return errorResponse(req, 503, err.Error(), "tee_registry_unavailable", "ohttp_error", nil), nil
		}
		wire, err := json.Marshal(call.Wire)
		if err != nil {
			return errorResponse(req, 400, "dreamfort: could not serialize the request: "+err.Error(), "unsupported_request", "invalid_request_error", boolPtr(false)), nil
		}
		sealed, err := encapsulateRequest(tee.OHTTPPublicKey, wire, tee.KeyID)
		if err != nil {
			return errorResponse(req, 500, err.Error(), "ohttp_error", "ohttp_error", boolPtr(false)), nil
		}
		outer := t.buildOuter(req, call, tee, sealed.Wire, authorization)
		resp, err := t.base().RoundTrip(outer)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode >= 400 {
			content, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			relayErr := parseRelayError(resp.StatusCode, content, resp.Header)
			if relayErr.Code != "" && strings.HasPrefix(relayErr.Code, "tee_") && resp.StatusCode >= 500 {
				resolver.Invalidate(tee.TeeID)
			}
			if relayErr.Code == relayCodeTEENotActive && attempt+1 < attempts {
				continue // chat-api didn't forward or bill; reseal to a fresh registry pick
			}
			if readErr != nil {
				relayErr.Message = "dreamfort: could not read the relay's error response"
			}
			var retry *bool
			if resp.StatusCode != 408 && resp.StatusCode != 429 && resp.StatusCode < 500 {
				retry = boolPtr(false)
			}
			return errorResponse(req, relayErr.Status, relayErr.Message, firstNonEmpty(relayErr.Code, fmt.Sprintf("relay_http_%d", relayErr.Status)), "relay_error", retry), nil
		}

		if call.Stream {
			verifier := newStreamVerifier(call, tee, sealed)
			resp.Body = &verifiedStream{upstream: resp.Body, verifier: verifier}
			resp.Header.Set("Content-Type", "text/event-stream")
			resp.Header.Set("X-TEE-ID", tee.TeeID)
			return resp, nil
		}

		content, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		return t.singleResponse(req, call, tee, sealed, content, resp.Header.Get("Content-Type"))
	}
	return errorResponse(req, 503, "dreamfort: unreachable relay state", "ohttp_error", "ohttp_error", boolPtr(false)), nil
}

func (t *Transport) buildOuter(req *http.Request, call *preparedCall, tee *TeeTarget, wire []byte, authorization string) *http.Request {
	relay := t.RelayURL
	if relay == "" {
		relay = relayURLFrom(DefaultRelayOrigin)
	}
	accept := ohttpResponseMediaType
	if call.Stream {
		accept = ohttpChunkedResponseMediaType
	}
	outer, _ := http.NewRequestWithContext(req.Context(), http.MethodPost, relay, bytes.NewReader(wire))
	outer.Header.Set("Content-Type", ohttpRequestMediaType)
	outer.Header.Set("Accept", accept)
	outer.Header.Set("X-TEE-ID", tee.TeeID)
	outer.Header.Set("User-Agent", userAgent)
	if call.Stream {
		outer.Header.Set("X-OHTTP-Stream", "true")
	}
	if authorization != "" {
		outer.Header.Set("Authorization", authorization)
	}
	return outer
}

// innerError means the gateway answered, but the model call itself failed
// (inner status >= 400).
type innerError struct {
	Status  int
	Message string
}

func (e *innerError) Error() string { return e.Message }

// teeVerificationError means the relay's reply could not be decrypted or its
// signature did not verify.
type teeVerificationError struct{ msg string }

func (e *teeVerificationError) Error() string { return e.msg }

// singleResponse decrypts and verifies a single-shot response.
func (t *Transport) singleResponse(req *http.Request, call *preparedCall, tee *TeeTarget, sealed *EncapsulatedRequest, content []byte, contentType string) (*http.Response, error) {
	innerBytes, err := decryptResponse(sealed.ResponseSecret, sealed.Enc, content)
	if err != nil {
		return errorResponse(req, 502, fmt.Sprintf("TEE response failed verification: could not decrypt the relay's response (content-type %q)", contentType), "tee_verification_failed", "tee_verification_error", boolPtr(false)), nil
	}
	var decoded map[string]any
	dec := json.NewDecoder(bytes.NewReader(innerBytes))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return errorResponse(req, 502, "TEE response failed verification: decrypted response is not JSON", "tee_verification_failed", "tee_verification_error", boolPtr(false)), nil
	}
	status := 200
	inner := decoded
	if s, ok := decoded["status"].(json.Number); ok {
		if bodyMap, ok := decoded["body"].(map[string]any); ok {
			n, _ := s.Int64()
			status = int(n)
			inner = bodyMap
		}
	}
	if status >= 400 {
		var message string
		if e, ok := inner["error"].(map[string]any); ok {
			message, _ = e["message"].(string)
		} else if e, ok := inner["error"].(string); ok {
			message = e
		}
		if message == "" {
			message, _ = inner["message"].(string)
		}
		if message == "" {
			message = "TEE gateway error"
		}
		return errorResponse(req, status, message, "tee_inner_error", "upstream_error", boolPtr(false)), nil
	}

	proof, err := verifyResponse(call.Canonical, inner, responseContentForHash(inner), tee.SigningKeyDER, tee.TeeID)
	if err != nil {
		return errorResponse(req, 502, "TEE response failed verification: "+err.Error(), "tee_verification_failed", "tee_verification_error", boolPtr(false)), nil
	}
	body, _ := json.Marshal(inner)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	proofHeaders(h, proof)
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    200,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

// proofHeaders exposes the proof on the response.
func proofHeaders(h http.Header, proof *TeeProof) {
	h.Set("X-TEE-ID", proof.TeeID)
	h.Set("X-TEE-Request-Hash", proof.RequestHash)
	h.Set("X-TEE-Output-Hash", proof.OutputHash)
	h.Set("X-TEE-Timestamp", strconv.FormatUint(proof.Timestamp, 10))
	h.Set("X-TEE-Signature", proof.Signature)
	h.Set("X-TEE-Verified", "true")
	if proof.TeeHost != "" {
		h.Set("X-TEE-Host", proof.TeeHost)
	}
}

func boolPtr(b bool) *bool { return &b }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
