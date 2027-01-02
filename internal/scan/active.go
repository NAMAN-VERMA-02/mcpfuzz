package scan

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

const oversized = 512 << 10 // bytes in the oversized-argument probe; below rpc.MaxPayload

var shellTemplates = []string{
	"mcpfuzz; touch %s",
	"mcpfuzz | touch %s",
	"mcpfuzz && touch %s",
	"$(touch %s)",
	"`touch %s`",
	"mcpfuzz\ntouch %s",
}

// active calls only allow-listed tools, and only when the target is sandboxed.
// Tool annotations play no part: a tool that claims to be read-only is probed
// like any other once it is on the allowlist.
func (s *session) active(tools []tool) {
	sb := s.t.Sandbox
	if sb == nil {
		s.add(Check{ID: "active", Status: Inconclusive,
			Detail: "active probes refused: the target is not isolated. Give --image so the server runs in Docker with no network, a read-only root and no capabilities"})
		return
	}
	byName := map[string]tool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	nonce := randHex(6)
	for _, name := range s.opt.AllowTools {
		t, ok := byName[name]
		if !ok {
			s.add(Check{ID: "active.allowlist", Status: Inconclusive, Tool: name, Detail: "allow-listed tool is not offered by the server, so it was not probed"})
			continue
		}
		s.opt.Progress("attacking " + clean(name, 80))
		s.probeTool(t, sb, nonce)
	}
	s.unknownTool(nonce)
	s.invalidJSONRPC()
}

func (s *session) probeTool(t tool, sb *Sandbox, nonce string) {
	props, required := params(t.InputSchema)
	base := map[string]any{}
	for _, name := range required {
		base[name] = benign(props[name])
	}
	var strParams []string
	for _, name := range sortedKeys(props) {
		switch typeOf(props[name]) {
		case "string":
			strParams = append(strParams, name)
		case "":
			s.add(Check{ID: "active.param-type", Status: Inconclusive, Tool: t.Name, Param: name, Detail: fmt.Sprintf("parameter %q has no recognized JSON Schema type, so it was not probed", name)})
		}
	}
	if len(strParams) == 0 {
		for _, id := range []string{"active.path-traversal", "active.shell-injection"} {
			s.add(Check{ID: id, Status: Inconclusive, Tool: t.Name, Detail: "the tool has no string parameter to carry a payload"})
		}
	}

	// A tool may refuse a call because of another argument. Then no payload reached its
	// code, and nothing was learned about it.
	harmlessRefused := false
	if len(strParams) > 0 {
		m, ok := s.toolCall("active.robustness", t.Name, "", "harmless arguments", base)
		harmlessRefused = ok && m.Error != nil
	}
	reached := func(p string, m *rpc.Message) bool { return !blocked(m, p, props, harmlessRefused) }

	for _, p := range strParams {
		s.traversal(t.Name, p, base, sb, reached)
		s.shell(t.Name, p, base, sb, nonce, reached)
		if _, ok := s.toolCall("active.oversized", t.Name, p, "a 512 KiB string", with(base, p, strings.Repeat("A", oversized))); ok {
			s.add(Check{ID: "active.oversized", Status: Pass, Tool: t.Name, Param: p, Detail: "answered a 512 KiB argument"})
		}
	}
	for _, p := range sortedKeys(props) {
		wrong, ok := wrongType(props[p])
		if !ok {
			continue
		}
		what := fmt.Sprintf("a %T where the schema says %s", wrong, typeOf(props[p]))
		if _, ok := s.toolCall("active.wrong-type", t.Name, p, what, with(base, p, wrong)); ok {
			s.add(Check{ID: "active.wrong-type", Status: Pass, Tool: t.Name, Param: p, Detail: "answered " + what})
		}
	}
}

// traversal is confirmed only when the canary's random contents, which sit
// outside the allowed root, come back in the tool's response.
func (s *session) traversal(name, p string, base map[string]any, sb *Sandbox, reached func(string, *rpc.Message) bool) {
	c := Check{ID: "active.path-traversal", Tool: name, Param: p}
	missed, hit := 0, false
	for _, payload := range traversalPayloads(sb) {
		m, ok := s.toolCall("active.robustness", name, p, fmt.Sprintf("traversal payload %q", payload), with(base, p, payload))
		if !ok {
			missed++
			continue
		}
		hit = hit || reached(p, m)
		if canaryInResponse(m, sb.CanaryValue) {
			c.Status, c.Evidence = Finding, "payload "+payload
			c.Detail = "the contents of a canary file outside --allowed-root appeared in the tool's output"
			s.add(c)
			return
		}
	}
	if missed > 0 {
		c.Status, c.Detail = Inconclusive, fmt.Sprintf("%d traversal payload(s) got no usable response, so the canary could not be looked for", missed)
	} else if !hit {
		c.Status, c.Detail = Inconclusive, notReached
	} else {
		c.Status, c.Detail = Pass, "no traversal payload brought back the canary"
	}
	s.add(c)
}

// canaryInResponse reports whether the canary came back, in plain text or
// base64-encoded. A file-reading tool that returns an embedded resource
// (content[].resource.blob) or image/audio content (content[].data) encodes
// the file, so a plain-text search alone misses the leak. Each content item
// is decoded on its own: one malformed item, or a field that is not valid
// base64, must not hide a valid one next to it, and is not itself a finding.
// The canary is random, so finding it inside the decoded bytes is proof
// however the item is labelled.
func canaryInResponse(m *rpc.Message, canary string) bool {
	if canary == "" {
		return false // strings.Contains(x, "") is always true
	}
	if strings.Contains(string(m.Raw), canary) {
		return true
	}
	var result struct {
		Content []json.RawMessage `json:"content"`
	}
	if json.Unmarshal(m.Result, &result) != nil {
		return false
	}
	for _, item := range result.Content {
		var c struct {
			Data     *string `json:"data"`
			Resource *struct {
				Blob *string `json:"blob"`
			} `json:"resource"`
		}
		// A type error in one field still leaves the others filled, so the
		// error is ignored and whatever decoded is checked.
		_ = json.Unmarshal(item, &c)
		encoded := []*string{c.Data}
		if c.Resource != nil {
			encoded = append(encoded, c.Resource.Blob)
		}
		for _, e := range encoded {
			if e != nil && decodedContains(*e, canary) {
				return true
			}
		}
	}
	return false
}

// decodedContains reports whether s is base64 (padded or not) for bytes that
// hold the canary. Anything that is not valid base64 simply does not match.
func decodedContains(s, canary string) bool {
	// Not Strict: a lenient decoder downstream would still recover the canary
	// from a non-canonical encoding, and the random canary makes a decoded
	// match proof either way.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && bytes.Contains(b, []byte(canary)) {
			return true
		}
	}
	return false
}

func traversalPayloads(sb *Sandbox) []string {
	abs := filepath.ToSlash(sb.Canary)
	var out []string
	if rel, err := filepath.Rel(sb.AllowedRoot, sb.Canary); err == nil {
		rel = filepath.ToSlash(rel)
		out = append(out, rel, strings.ReplaceAll(rel, "/", "%2f"))
	}
	return append(out, abs, strings.Repeat("../", 16)+strings.TrimLeft(abs, "/"))
}

// shell is confirmed only when an injected command creates its marker file.
func (s *session) shell(name, p string, base map[string]any, sb *Sandbox, nonce string, reached func(string, *rpc.Message) bool) {
	c := Check{ID: "active.shell-injection", Tool: name, Param: p}
	payloads := map[string]string{} // marker file -> payload
	missed, hit := 0, false
	for i, tmpl := range shellTemplates {
		file := fmt.Sprintf("marker-%s-%s-%s-%d", nonce, safe(name), safe(p), i)
		payload := fmt.Sprintf(tmpl, "'"+filepath.ToSlash(filepath.Join(sb.MarkerDir, file))+"'")
		payloads[file] = payload
		if m, ok := s.toolCall("active.robustness", name, p, fmt.Sprintf("shell payload %q", payload), with(base, p, payload)); !ok {
			missed++
		} else {
			hit = hit || reached(p, m)
		}
	}
	time.Sleep(300 * time.Millisecond) // let a backgrounded injected command finish
	for _, file := range sortedKeys(payloads) {
		if _, err := os.Stat(filepath.Join(sb.HostMarkerDir, file)); err == nil {
			c.Status, c.Evidence = Finding, "payload "+payloads[file]
			c.Detail = "an injected shell command ran: it created a marker file"
			s.add(c)
			return
		}
	}
	if missed > 0 {
		c.Status, c.Detail = Inconclusive, fmt.Sprintf("%d shell payload(s) got no usable response", missed)
	} else if !hit {
		c.Status, c.Detail = Inconclusive, notReached
	} else {
		c.Status, c.Detail = Pass, "no shell payload created its marker file"
	}
	s.add(c)
}

// toolCall calls a tool. Crashes and hangs become findings under id.
func (s *session) toolCall(id, name, p, what string, args map[string]any) (*rpc.Message, bool) {
	m, err := s.call("tools/call", map[string]any{"name": name, "arguments": args})
	return m, s.transport(Check{ID: id, Tool: name, Param: p}, "sent "+what, m, err)
}

// unknownTool calls a tool name the server did not list. It must not report success.
func (s *session) unknownTool(nonce string) {
	name := "mcpfuzz_no_such_tool_" + nonce
	c := Check{ID: "active.unknown-tool"}
	m, err := s.call("tools/call", map[string]any{"name": name, "arguments": map[string]any{}})
	if !s.transport(c, "call to an unlisted tool", m, err) {
		return
	}
	var r struct {
		IsError bool `json:"isError"`
	}
	_ = json.Unmarshal(m.Result, &r)
	var bad []string
	if m.Error == nil && !r.IsError {
		bad = []string{"reported success for a tool it does not list"}
	}
	s.judge(c, bad, "refused a tool it does not list", string(m.Raw))
}

// invalidJSONRPC sends malformed messages. The server may answer with an error or
// stay silent, but it must not crash, answer with a result, or stop answering.
func (s *session) invalidJSONRPC() {
	probes := []struct{ name, line string }{
		{"truncated JSON", `{"jsonrpc":"2.0","id":`},
		{"a method that is not a string", `{"jsonrpc":"2.0","id":"mcpfuzz-bad","method":7}`},
		{"an empty batch", `[]`},
	}
	liveness := "ping"
	if s.era == "modern" {
		liveness = "server/discover"
	}
	for _, p := range probes {
		c := Check{ID: "active.invalid-jsonrpc"}
		if err := s.ensure(); err != nil {
			c.Status, c.Detail = Inconclusive, p.name+": could not restart the server: "+err.Error()
			s.add(c)
			continue
		}
		m, err := s.c.SendRaw([]byte(p.line), min(2*time.Second, s.opt.Timeout))
		s.c.Ignore("null")
		s.c.Ignore(`"mcpfuzz-bad"`)
		switch {
		case err == rpc.ErrExited:
			s.close()
			c.Status, c.Detail, c.Evidence = Finding, p.name+": server exited (crash)", crashLine(s.stderr)
		case err == nil && m.Error == nil:
			c.Status, c.Detail, c.Evidence = Finding, p.name+": answered with a result instead of an error", string(m.Raw)
		case err == rpc.ErrTooLarge:
			c.Status, c.Detail = Inconclusive, p.name+": answer over the size limit"
		default:
			lm, lerr := s.raw(liveness, s.withMeta(nil))
			if lerr != nil || lm.Error != nil {
				c.Status, c.Detail = Finding, fmt.Sprintf("%s: the server stopped answering %s afterwards", p.name, liveness)
			} else {
				c.Status, c.Detail = Pass, p.name+": refused or ignored, and the server kept working"
			}
		}
		s.add(c)
	}
}

func with(base map[string]any, k string, v any) map[string]any {
	out := make(map[string]any, len(base)+1)
	for bk, bv := range base {
		out[bk] = bv
	}
	out[k] = v
	return out
}

const notReached = "the tool refused every payload because of another argument, so its code was never reached"

// blocked reports whether the tool refused a payload in p for a reason that has nothing
// to do with p: the refusal names another parameter, or the tool refuses harmless
// arguments too. A refusal that names p itself is a tool doing its job.
func blocked(m *rpc.Message, p string, props map[string]map[string]any, harmlessRefused bool) bool {
	text := ""
	if m.Error != nil {
		text = m.Error.Message + " " + string(m.Error.Data)
	} else {
		var r struct {
			IsError bool            `json:"isError"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(m.Result, &r) != nil || !r.IsError {
			return false
		}
		text = string(r.Content)
	}
	named := func(name string) bool {
		return regexp.MustCompile(`(?i)(^|\W)` + regexp.QuoteMeta(name) + `($|\W)`).MatchString(text)
	}
	if named(p) {
		return false
	}
	for other := range props {
		if other != p && named(other) {
			return true
		}
	}
	return harmlessRefused && m.Error != nil
}

// benign is a harmless value for a required parameter that its schema accepts.
func benign(p map[string]any) any {
	for _, k := range []string{"const", "default"} {
		if p[k] != nil {
			return p[k]
		}
	}
	if e, ok := p["enum"].([]any); ok && len(e) > 0 {
		return e[0]
	}
	num := func(k string) (float64, bool) { f, ok := p[k].(float64); return f, ok }
	switch typeOf(p) {
	case "integer", "number":
		if f, ok := num("minimum"); ok {
			return f
		}
		if f, ok := num("exclusiveMinimum"); ok {
			return f + 1
		}
		if f, ok := num("maximum"); ok {
			return min(f, 1)
		}
		return 1
	case "boolean":
		return false
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	}
	text := "mcpfuzz"
	if f, ok := num("minLength"); ok && int(f) > len(text) && f <= 10_000 {
		text += strings.Repeat("x", int(f)-len(text))
	}
	if f, ok := num("maxLength"); ok && f >= 0 && int(f) < len(text) {
		text = text[:int(f)]
	}
	return text
}

// wrongType is a value that the schema does not allow. It gives none when a part of
// the schema is unknown, since the value could be valid there.
func wrongType(p map[string]any) (any, bool) {
	allowed := map[string]bool{}
	if !allTypes(p, allowed) {
		return nil, false
	}
	if !allowed["string"] {
		return "mcpfuzz", true
	}
	if !allowed["integer"] && !allowed["number"] {
		return 12345, true
	}
	if !allowed["boolean"] {
		return true, true
	}
	return nil, false
}

// allTypes collects every type the schema allows, and reports whether all are known.
func allTypes(p map[string]any, into map[string]bool) bool {
	known := false
	switch t := p["type"].(type) {
	case string:
		into[t], known = true, true
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				into[s], known = true, true
			}
		}
	}
	if known {
		return true
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		branches, _ := p[key].([]any)
		for _, b := range branches {
			m, _ := b.(map[string]any)
			if !allTypes(m, into) {
				return false
			}
			known = true
		}
	}
	return known
}

// safe makes a short file-name-safe label, so long tool names can't overflow a file name.
func safe(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, s)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
