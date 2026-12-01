package dreamfort

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ── Canonical JSON ──────────────────────────────────────────────────────────
// The TEE gateway hashes the canonical request as Python's
// json.dumps(sort_keys=True) would serialize it: keys sorted, separators
// (", ", ": "), non-ASCII escaped as \uXXXX (surrogate pairs for astral
// runes), ints as ints and floats formatted like repr(). Every byte of this
// serialization has to match or the request hash will not verify.

// rawNumber is a pre-normalized number literal emitted verbatim by both the
// canonical serializer and encoding/json (the wire serialization).
type rawNumber string

// MarshalJSON emits the literal as-is instead of quoting it as a string.
func (n rawNumber) MarshalJSON() ([]byte, error) { return []byte(n), nil }

// canonicalJSON serializes a decoded JSON value exactly like Python's
// json.dumps(v, sort_keys=True) with default settings.
func canonicalJSON(v any) string {
	var sb strings.Builder
	writeCanonical(&sb, v)
	return sb.String()
}

func writeCanonical(sb *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if t {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case string:
		writePythonString(sb, t)
	case json.Number:
		sb.WriteString(pythonNumber(t))
	case rawNumber:
		sb.WriteString(string(t))
	case float64:
		sb.WriteString(pythonFloat(t))
	case map[string]any:
		keys := sortedKeys(t)
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteString(", ")
			}
			writePythonString(sb, k)
			sb.WriteString(": ")
			writeCanonical(sb, t[k])
		}
		sb.WriteByte('}')
	case []any:
		sb.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				sb.WriteString(", ")
			}
			writeCanonical(sb, e)
		}
		sb.WriteByte(']')
	default:
		panic(fmt.Sprintf("dreamfort: canonical JSON: unsupported type %T", v))
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Python sorts by code point; Go's string comparison is by byte, which for
	// UTF-8 preserves code-point order.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// writePythonString quotes a string like Python's json.dumps ensure_ascii=True:
// JSON's short escapes, \uXXXX for other control characters and every
// non-ASCII rune, with surrogate pairs for astral runes. Go's json.Marshal
// is unusable here because it escapes <, > and & instead.
func writePythonString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || r == 0x7f:
				fmt.Fprintf(sb, `\u%04x`, r)
			case r > 0x7f:
				if r > 0xFFFF {
					hi, lo := utf16.EncodeRune(r)
					fmt.Fprintf(sb, `\u%04x\u%04x`, hi, lo)
				} else {
					fmt.Fprintf(sb, `\u%04x`, r)
				}
			default:
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
}

// pythonFloat formats a float64 like Python's repr()/json.dumps: shortest
// round-trip decimal, integral values keep a trailing ".0".
func pythonFloat(f float64) string {
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eE") && !strings.Contains(s, "inf") && s != "NaN" {
		s += ".0"
	}
	return s
}

// pythonNumber normalizes a json-decoded number the way Python would reserialize
// it: integer literals stay integer literals, anything with a fraction or
// exponent is parsed to a float and repr()'d.
func pythonNumber(n json.Number) string {
	s := string(n)
	if strings.ContainsAny(s, ".eE") {
		if f, err := n.Float64(); err == nil {
			return pythonFloat(f)
		}
	}
	return s
}

// ── Request canonicalization (mirrors the gateway's request hashing) ────────

// signedOptionalFields are the optional request fields the gateway folds into
// its signed request hash.
var signedOptionalFields = []string{"stop", "tools", "response_format", "aspect_ratio", "resolution"}

// wireOnlyFields are forwarded on the wire but not signed.
var wireOnlyFields = []string{"tool_choice"}

// preparedCall is one OpenAI chat-completions call, canonicalized for the wire
// and for the request hash.
type preparedCall struct {
	Wire      map[string]any // sealed and sent
	Canonical map[string]any // what the gateway hashes
	Stream    bool
	Model     string // bare model id (provider prefix stripped)
}

// buildInnerRequest splits an OpenAI chat-completions body into the wire dict
// (what gets sealed and sent) and the canonical dict (what the gateway hashes
// with json.dumps(sort_keys=True)). Fields the gateway does not handle are
// dropped, mirroring the Python opengradient-ohttp reference.
func buildInnerRequest(body map[string]any) (*preparedCall, error) {
	model, _ := body["model"].(string)
	if model == "" {
		return nil, fmt.Errorf("dreamfort: request is missing a 'model'")
	}
	messages, ok := body["messages"].([]any)
	if !ok || len(messages) == 0 {
		return nil, fmt.Errorf("dreamfort: request is missing 'messages'")
	}
	if n, ok := body["n"]; ok && n != nil {
		f, err := asFloat(n)
		if err != nil || f != 1 {
			return nil, fmt.Errorf("dreamfort: only n=1 is supported over OHTTP")
		}
	}

	canonicalMsgs, err := canonicalMessages(messages)
	if err != nil {
		return nil, err
	}
	bareModel := splitModel(model)
	canonical := map[string]any{
		"model":    bareModel,
		"messages": canonicalMsgs,
	}
	if t, ok := body["temperature"]; ok && t != nil {
		f, err := asFloat(t)
		if err != nil {
			return nil, fmt.Errorf("dreamfort: 'temperature' must be a number")
		}
		// Python float(temperature): even an int literal becomes "1.0".
		canonical["temperature"] = rawNumber(pythonFloat(f))
	} else {
		canonical["temperature"] = rawNumber("0.0")
	}
	if maxTokens := firstNonNil(body["max_tokens"], body["max_completion_tokens"]); maxTokens != nil {
		f, err := asFloat(maxTokens)
		if err != nil || f != float64(int64(f)) {
			return nil, fmt.Errorf("dreamfort: 'max_tokens' must be an integer")
		}
		// Preserve the int-vs-float shape: Python keeps the parsed JSON type.
		canonical["max_tokens"] = rawNumber(pythonNumber(toNumber(f)))
	}
	for _, field := range signedOptionalFields {
		if v, ok := body[field]; ok && isTruthy(v) {
			canonical[field] = v
		}
	}
	if tools, ok := canonical["tools"]; ok {
		if _, isList := tools.([]any); !isList {
			return nil, fmt.Errorf("dreamfort: 'tools' must be a list")
		}
	}
	if ws, ok := body["web_search"]; ok && isTruthy(ws) {
		canonical["web_search"] = true
	}
	if effort, ok := body["reasoning_effort"]; ok && effort != nil {
		canonical["reasoning_effort"] = effort
	}

	wire := deepCopyMap(canonical)
	// Restore full user content (attachment bytes) on the wire; only the hash
	// strips it.
	wireMsgs := wire["messages"].([]any)
	for i, cm := range wireMsgs {
		msg := cm.(map[string]any)
		if msg["role"] != "user" {
			continue
		}
		if orig, ok := messages[i].(map[string]any); ok {
			if content, exists := orig["content"]; exists {
				msg["content"] = content
			}
		}
	}
	for _, field := range wireOnlyFields {
		if v, ok := body[field]; ok && v != nil {
			wire[field] = v
		}
	}
	stream, _ := body["stream"].(bool)
	if stream {
		wire["stream"] = true
	}
	return &preparedCall{Wire: wire, Canonical: canonical, Stream: stream, Model: bareModel}, nil
}

func canonicalMessages(messages []any) ([]any, error) {
	out := make([]any, len(messages))
	for i, m := range messages {
		msg, err := canonicalMessage(m)
		if err != nil {
			return nil, err
		}
		out[i] = msg
	}
	return out, nil
}

// canonicalMessage normalizes one message exactly as the gateway does for its
// request hash.
func canonicalMessage(m any) (map[string]any, error) {
	msg, _ := m.(map[string]any)
	role, _ := msg["role"].(string)
	switch role {
	case "system", "developer": // the gateway treats developer as system
		return map[string]any{"role": "system", "content": msg["content"]}, nil
	case "user":
		return map[string]any{"role": "user", "content": canonicalUserContent(msg["content"])}, nil
	case "assistant":
		content := msg["content"]
		if content == nil {
			content = ""
		}
		out := map[string]any{"role": "assistant", "content": content}
		if calls, ok := msg["tool_calls"].([]any); ok && len(calls) > 0 {
			norm := make([]any, len(calls))
			for i, tc := range calls {
				call, _ := tc.(map[string]any)
				fn, _ := call["function"].(map[string]any)
				id, _ := call["id"].(string)
				typ, _ := call["type"].(string)
				if typ == "" {
					typ = "function"
				}
				name, _ := fn["name"].(string)
				args, _ := fn["arguments"].(string)
				norm[i] = map[string]any{
					"id":   id,
					"type": typ,
					"function": map[string]any{
						"name":      name,
						"arguments": args,
					},
				}
			}
			out["tool_calls"] = norm
		}
		return out, nil
	case "tool":
		return map[string]any{"role": "tool", "content": msg["content"], "tool_call_id": msg["tool_call_id"]}, nil
	case "function":
		return map[string]any{"role": "function", "content": msg["content"], "name": msg["name"]}, nil
	}
	// Unknown roles would desynchronize the request hash; the gateway rejects
	// them, so refuse to send them at all.
	return nil, fmt.Errorf("dreamfort: unknown message role: %q", role)
}

// canonicalUserContent keeps text verbatim and reduces every attachment to
// {type[, filename]} (bytes are never hashed).
func canonicalUserContent(content any) any {
	if s, ok := content.(string); ok {
		return s
	}
	parts, ok := content.([]any)
	if !ok {
		return fmt.Sprint(content)
	}
	canonical := make([]any, len(parts))
	for i, part := range parts {
		p, ok := part.(map[string]any)
		if !ok {
			canonical[i] = map[string]any{"type": "text", "text": fmt.Sprint(part)}
			continue
		}
		if p["type"] == "text" {
			text, _ := p["text"].(string)
			canonical[i] = map[string]any{"type": "text", "text": text}
			continue
		}
		entry := map[string]any{"type": p["type"]}
		var filename string
		if fileObj, ok := p["file"].(map[string]any); ok {
			filename, _ = fileObj["filename"].(string)
		}
		if filename == "" {
			filename, _ = p["filename"].(string)
		}
		if filename != "" {
			entry["filename"] = filename
		}
		canonical[i] = entry
	}
	return canonical
}

// splitModel reduces a "provider/model" id to the bare model name, as the
// dashboard and the gateway do.
func splitModel(model string) string {
	if i := strings.Index(model, "/"); i >= 0 {
		return model[i+1:]
	}
	return model
}

func firstNonNil(a, b any) any {
	if a != nil {
		return a
	}
	return b
}

func isTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case json.Number:
		return string(t) != "0"
	}
	return true
}

// asFloat converts a JSON-decoded number (json.Number or float64) to float64.
func asFloat(v any) (float64, error) {
	switch t := v.(type) {
	case float64:
		return t, nil
	case json.Number:
		return t.Float64()
	}
	return 0, fmt.Errorf("not a number: %v", v)
}

// toNumber renders a whole-valued float as an integer literal json.Number.
func toNumber(f float64) json.Number {
	return json.Number(strconv.FormatFloat(f, 'g', -1, 64))
}

func deepCopyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCopyValue(v)
	}
	return out
}

func deepCopyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return deepCopyMap(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopyValue(e)
		}
		return out
	}
	return v
}
