package dreamfort

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// streamVerifier decrypts a chunked OHTTP response and checks it as SSE lines
// go by. Lines are passed on as soon as they are complete; the TEE's signed
// final frame is verified before it is passed on, and data: [DONE] is only
// passed on after that, so a consumer that stops at [DONE] cannot receive an
// unverified stream without an error. Content after the signed frame is
// rejected.
type streamVerifier struct {
	call      *preparedCall
	tee       *TeeTarget
	decrypter *chunkedResponseDecrypter
	pending   string
	content   strings.Builder
	toolCalls map[int]*streamToolCall
	proof     *TeeProof
	errored   bool
}

type streamToolCall struct {
	ID        string
	Type      string
	Name      string
	Arguments strings.Builder
}

func newStreamVerifier(call *preparedCall, tee *TeeTarget, sealed *EncapsulatedRequest) *streamVerifier {
	return &streamVerifier{
		call:      call,
		tee:       tee,
		decrypter: newChunkedResponseDecrypter(sealed.ChunkedResponseSecret, sealed.Enc),
		toolCalls: map[int]*streamToolCall{},
	}
}

// verifiedStream turns an upstream body of chunked-OHTTP bytes into a stream
// of verified SSE bytes. Read returns the verification error at stream end.
type verifiedStream struct {
	upstream io.ReadCloser
	verifier *streamVerifier
	out      []byte // decrypted, verified SSE bytes not yet read
	err      error
}

func (s *verifiedStream) Read(p []byte) (int, error) {
	if len(s.out) == 0 && s.err == nil {
		s.pull()
	}
	if len(s.out) > 0 {
		n := copy(p, s.out)
		s.out = s.out[n:]
		return n, nil
	}
	if s.err != nil {
		err := s.err
		s.err = nil // report once, then EOF
		return 0, err
	}
	return 0, io.EOF
}

func (s *verifiedStream) Close() error {
	return s.upstream.Close()
}

// pull reads upstream chunks until some verified output is available or the
// stream ends.
func (s *verifiedStream) pull() {
	buf := make([]byte, 32*1024)
	for len(s.out) == 0 {
		n, err := s.upstream.Read(buf)
		if n > 0 {
			out, verr := s.verifier.feed(buf[:n])
			if verr != nil {
				s.err = verr
				_ = s.upstream.Close()
				return
			}
			s.out = out
		}
		if err != nil {
			// The relay sometimes closes the HTTP/2 stream abruptly instead of
			// a clean EOF; the decrypter itself knows whether the encrypted
			// stream completed (its final chunk was seen), so delegate the
			// verdict to finish().
			out, verr := s.verifier.finish()
			if verr != nil {
				s.err = fmt.Errorf("%w (upstream read: %v)", verr, err)
			}
			s.out = append(s.out, out...)
			_ = s.upstream.Close()
			return
		}
	}
}

// feed consumes raw bytes; returns SSE bytes ready to hand on (maybe empty).
func (v *streamVerifier) feed(raw []byte) ([]byte, error) {
	chunks, err := v.decrypter.push(raw, false)
	if err != nil {
		return nil, fmt.Errorf("dreamfort: malformed encrypted stream: %w", err)
	}
	return v.consume(chunks, false)
}

// finish signals end-of-stream and returns any remaining SSE bytes.
func (v *streamVerifier) finish() ([]byte, error) {
	chunks, err := v.decrypter.push(nil, true)
	if err != nil {
		if v.errored {
			return v.consume(nil, true)
		}
		return nil, fmt.Errorf("dreamfort: the encrypted stream ended early (%w); the reply is incomplete and unverified", err)
	}
	out, err := v.consume(chunks, true)
	if err != nil {
		return nil, err
	}
	if v.proof == nil && !v.errored {
		return nil, fmt.Errorf("dreamfort: the stream ended without the TEE's signed final frame; the reply is unverified")
	}
	return out, nil
}

func (v *streamVerifier) consume(chunks [][]byte, final bool) ([]byte, error) {
	var text strings.Builder
	for _, c := range chunks {
		text.Write(c)
	}
	data := v.pending + text.String()
	var complete string
	if final {
		complete, v.pending = data, ""
	} else {
		cut := strings.LastIndex(data, "\n")
		if cut < 0 {
			v.pending = data
			return nil, nil
		}
		complete, v.pending = data[:cut+1], data[cut+1:]
	}

	var out strings.Builder
	lines := strings.SplitAfter(complete, "\n")
	for i, line := range lines {
		// An unterminated last line (end of stream only): terminate the event.
		if i == len(lines)-1 && !strings.HasSuffix(line, "\n") {
			if line == "" {
				break
			}
			line += "\n"
		}
		handled, err := v.handleLine(line)
		if err != nil {
			return nil, err
		}
		out.WriteString(handled)
	}
	return []byte(out.String()), nil
}

func (v *streamVerifier) handleLine(line string) (string, error) {
	stripped := strings.TrimSpace(line)
	if !strings.HasPrefix(stripped, "data:") {
		return line, nil
	}
	payload := strings.TrimSpace(stripped[len("data:"):])
	if payload == "[DONE]" {
		if v.proof == nil && !v.errored {
			return "", fmt.Errorf("dreamfort: the stream finished without the TEE's signed final frame; the reply is unverified")
		}
		return line, nil
	}
	if payload == "" {
		return line, nil
	}
	var frame map[string]any
	dec := json.NewDecoder(strings.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&frame); err != nil {
		return line, nil
	}

	if frame["error"] != nil {
		// In-band failure after the stream started; wrap plain strings into an
		// object so clients that read error.message can see it.
		v.errored = true
		if msg, ok := frame["error"].(string); ok {
			wrapped, _ := json.Marshal(map[string]any{"error": map[string]any{"message": msg, "type": "tee_stream_error", "code": nil}})
			return "data: " + string(wrapped) + "\n\n", nil
		}
		return line, nil
	}

	if v.proof != nil {
		if deltaContent(frame) != "" || len(deltaToolCalls(frame)) > 0 {
			return "", fmt.Errorf("dreamfort: the stream carried content after the TEE's signed final frame")
		}
		return line, nil
	}

	v.content.WriteString(deltaContent(frame))
	v.accumulateToolCalls(frame)
	if _, ok := frame["tee_signature"].(string); ok {
		if _, ok := frame["tee_output_hash"].(string); ok {
			if err := v.verify(frame); err != nil {
				return "", err
			}
		}
	}
	return line, nil
}

func (v *streamVerifier) verify(finalFrame map[string]any) error {
	// The gateway signs the text, or for tool calls
	// json.dumps(tool_calls, sort_keys=True).
	var content string
	if reason := finishReason(finalFrame); reason == "tool_calls" && len(v.toolCalls) > 0 {
		keys := make([]int, 0, len(v.toolCalls))
		for k := range v.toolCalls {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		calls := make([]any, len(keys))
		for i, k := range keys {
			c := v.toolCalls[k]
			calls[i] = map[string]any{
				"id":   c.ID,
				"type": c.Type,
				"function": map[string]any{
					"name":      c.Name,
					"arguments": c.Arguments.String(),
				},
			}
		}
		content = canonicalJSON(calls)
	} else {
		content = v.content.String()
	}
	proof, err := verifyResponse(v.call.Canonical, finalFrame, content, v.tee.SigningKeyDER, v.tee.TeeID)
	if err != nil {
		return err
	}
	v.proof = proof
	return nil
}

func deltaContent(frame map[string]any) string {
	choice := firstChoice(frame)
	if choice == nil {
		return ""
	}
	delta, _ := choice["delta"].(map[string]any)
	if delta == nil {
		return ""
	}
	content := delta["content"]
	if s, ok := content.(string); ok {
		return s
	}
	if parts, ok := content.([]any); ok {
		var sb strings.Builder
		for _, part := range parts {
			if p, ok := part.(map[string]any); ok {
				if s, ok := p["text"].(string); ok {
					sb.WriteString(s)
				}
			}
		}
		return sb.String()
	}
	return ""
}

func deltaToolCalls(frame map[string]any) []any {
	choice := firstChoice(frame)
	if choice == nil {
		return nil
	}
	delta, _ := choice["delta"].(map[string]any)
	calls, _ := delta["tool_calls"].([]any)
	return calls
}

func finishReason(frame map[string]any) string {
	choice := firstChoice(frame)
	if choice == nil {
		return ""
	}
	reason, _ := choice["finish_reason"].(string)
	return reason
}

// accumulateToolCalls folds streamed delta.tool_calls fragments into the
// verifier's buffer, as the gateway does.
func (v *streamVerifier) accumulateToolCalls(frame map[string]any) {
	for _, frag := range deltaToolCalls(frame) {
		f, ok := frag.(map[string]any)
		if !ok {
			continue
		}
		idx := 0
		if n, ok := f["index"].(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				idx = int(i)
			}
		}
		slot := v.toolCalls[idx]
		if slot == nil {
			slot = &streamToolCall{Type: "function"}
			v.toolCalls[idx] = slot
		}
		if id, ok := f["id"].(string); ok && id != "" {
			slot.ID = id
		}
		if typ, ok := f["type"].(string); ok && typ != "" {
			slot.Type = typ
		}
		if fn, ok := f["function"].(map[string]any); ok {
			if name, ok := fn["name"].(string); ok && name != "" {
				slot.Name = name
			}
			if args, ok := fn["arguments"].(string); ok {
				slot.Arguments.WriteString(args)
			}
		}
	}
}
