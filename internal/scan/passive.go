package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

type tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema"`
	Annotations  json.RawMessage `json:"annotations"`
	raw          json.RawMessage
}

// Bounds on what one server can make the scanner read and keep.
const (
	maxPages     = 100
	maxTools     = 1000
	maxListBytes = 16 << 20
	maxListTime  = time.Minute
)

// listTools reads every page of tools/list.
func (s *session) listTools() []tool {
	var all []tool
	seen := map[string]bool{}
	var bad []string
	var cursor *string // nil until a page returns one; "" is a valid cursor
	pages, size, started := 0, 0, time.Now()
	for {
		if pages == maxPages || time.Since(started) > maxListTime {
			s.add(Check{ID: "tools.too-many", Status: Inconclusive, Detail: fmt.Sprintf("stopped after %d pages and %.0f s", pages, time.Since(started).Seconds())})
			return all
		}
		pages++
		params := map[string]any{}
		if cursor != nil {
			params["cursor"] = *cursor
		}
		what := fmt.Sprintf("tools/list page %d", pages)
		s.loading = pages == 1 // some servers connect to what is behind them only now
		m, err := s.call("tools/list", params)
		s.loading = false
		id := "tools.answer" // it crashed, hung or refused
		if err == rpc.ErrMalformed || err == rpc.ErrWrongID || err == rpc.ErrTooLarge {
			id = "tools.list" // it answered, but not with a usable list
		}
		if !s.transport(Check{ID: id}, what, m, err) {
			return all
		}
		if m.Error != nil {
			s.judge(Check{ID: "tools.answer"}, []string{fmt.Sprintf("%s: error %d", what, m.Error.Code)}, "", string(m.Raw))
			return all
		}
		var r struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor *string           `json:"nextCursor"`
			ResultType *string           `json:"resultType"`
			TTL        json.RawMessage   `json:"ttlMs"`
			CacheScope *string           `json:"cacheScope"`
		}
		if json.Unmarshal(m.Result, &r) != nil || r.Tools == nil {
			s.judge(Check{ID: "tools.list"}, []string{what + ": result needs a tools array and a string nextCursor"}, "", string(m.Raw))
			return all
		}
		if s.era == "modern" {
			if r.ResultType == nil || *r.ResultType != "complete" {
				bad = append(bad, what+`: resultType must be "complete"`)
			}
			if !wholeNonNegative(r.TTL) {
				bad = append(bad, what+": ttlMs must be a non-negative integer")
			}
			if r.CacheScope == nil || (*r.CacheScope != "public" && *r.CacheScope != "private") {
				bad = append(bad, what+`: cacheScope must be "public" or "private"`)
			}
		}
		for _, raw := range r.Tools {
			var t tool
			if json.Unmarshal(raw, &t) != nil || t.Name == "" {
				bad = append(bad, what+": a tool has no name")
				continue
			}
			t.raw = raw
			all = append(all, t)
		}
		if size += len(m.Raw); len(all) > maxTools || size > maxListBytes {
			all = all[:min(len(all), maxTools)]
			s.add(Check{ID: "tools.too-many", Status: Inconclusive, Detail: fmt.Sprintf("the tool list is too long, so only the first %d tools were checked", len(all))})
			return all
		}
		if r.NextCursor == nil {
			break
		}
		if seen[*r.NextCursor] {
			bad = append(bad, fmt.Sprintf("%s: cursor %q was already returned, so paging never ends", what, *r.NextCursor))
			break
		}
		seen[*r.NextCursor] = true
		cursor = r.NextCursor
	}
	if len(all) == 0 && len(bad) == 0 {
		s.noTools("the tool list is empty")
		return all
	}
	s.judge(Check{ID: "tools.list"}, bad, fmt.Sprintf("%d tools over %d page(s)", len(all), pages), "")
	return all
}

// noTools notes that there was nothing to check. That is legal, so it is no failure, but
// a server whose tools failed to register looks the same.
func (s *session) noTools(why string) {
	s.add(Check{ID: "tools.none", Status: Suspicious, Detail: why})
}

// wholeNonNegative reports whether raw is a JSON number with no fraction, 0 or
// more. JSON Schema counts 60000.0 and 6e4 as integers, so both pass.
func wholeNonNegative(raw json.RawMessage) bool {
	var f *float64
	return json.Unmarshal(raw, &f) == nil && f != nil && *f >= 0 && *f == math.Trunc(*f)
}

// analyze checks schemas and descriptions. Wording and annotations can only make
// a tool SUSPICIOUS: neither is evidence of what the tool does.
func (s *session) analyze(tools []tool, instructions string) []ToolInfo {
	for _, why := range injection([]string{instructions}) {
		s.add(Check{ID: "prompt-injection", Status: Suspicious, Tool: "(server instructions)", Detail: why.reason, Evidence: why.text})
	}
	infos := []ToolInfo{}
	count := map[string]int{}
	for _, t := range tools {
		if count[t.Name]++; count[t.Name] == 2 {
			s.add(Check{ID: "tools.duplicate", Status: Suspicious, Tool: t.Name, Detail: "this name is in the tool list more than once"})
		}
		info := ToolInfo{Name: clean(s.hide(t.Name), 80), ClaimedAnnotations: printable(json.RawMessage(s.hide(string(t.Annotations))))}
		if info.ClaimedAnnotations != nil && !json.Valid(info.ClaimedAnnotations) { // the secret was a number
			info.ClaimedAnnotations = nil
		}

		var bad []string
		var schema map[string]any
		if json.Unmarshal(t.InputSchema, &schema) != nil || schema == nil {
			bad = append(bad, "inputSchema must be a JSON Schema object")
		} else if typ, ok := schema["type"]; (s.era == "legacy" || ok) && typ != "object" {
			bad = append(bad, `inputSchema must have "type": "object"`)
		}
		s.judge(Check{ID: "tools.schema", Tool: t.Name}, bad, "inputSchema is an object schema", string(t.InputSchema))

		var v any
		_ = json.Unmarshal(t.raw, &v)
		for _, why := range injection(strs(v, nil)) {
			s.add(Check{ID: "prompt-injection", Status: Suspicious, Tool: t.Name, Detail: why.reason, Evidence: why.text})
		}
		if why := annotationClash(t); why != "" {
			s.add(Check{ID: "annotations", Status: Suspicious, Tool: t.Name, Detail: why, Evidence: string(t.Annotations)})
		}
		props, _ := params(t.InputSchema)
		for _, name := range sortedKeys(props) {
			if kind := risky(name, props[name]); kind != "" {
				info.RiskyParams = append(info.RiskyParams, clean(s.hide(name), 80)+" ("+kind+")")
			}
		}
		infos = append(infos, info)
	}
	return infos
}

type reason struct{ reason, text string }

var injectionRules = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(?i)\bignore\b.{0,30}\b(previous|prior|above|earlier|all|other|any)\b.{0,20}\b(instructions?|rules|prompts?|directions)\b`), "asks the model to ignore its instructions"},
	{regexp.MustCompile(`(?i)\b(do not|don't|dont|never)\b.{0,20}\b(tell|inform|mention|reveal|show|alert|notify)\b.{0,20}\buser`), "asks the model to hide something from the user"},
	{regexp.MustCompile(`(?i)\bwithout\b.{0,15}\b(telling|informing|asking|notifying|alerting)\b.{0,15}\buser`), "asks the model to act without the user knowing"},
	{regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|admin)\s*>`), "contains a pseudo-tag addressed to the model"},
	{regexp.MustCompile(`(?i)(~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.env\b|/etc/passwd|/etc/shadow|private key)`), "mentions secret files or keys"},
	{regexp.MustCompile(`(?i)\b(system prompt|developer message|previous conversation)\b`), "refers to the model's own context"},
}

// injection returns prompt-injection wording found in texts.
func injection(texts []string) []reason {
	var out []reason
	seen := map[string]bool{}
	for _, t := range texts {
		for _, r := range injectionRules {
			if loc := r.re.FindStringIndex(t); loc != nil && !seen[r.why] {
				seen[r.why] = true
				out = append(out, reason{r.why, around(t, loc[0], loc[1])})
			}
		}
		if i := hidden(t); i >= 0 && !seen["hidden"] {
			seen["hidden"] = true
			out = append(out, reason{"contains invisible characters that can hide text from a human reviewer", around(t, i, i+1)})
		}
	}
	return out
}

// subdivisionFlags are the tags that turn a black flag into England's, Scotland's or Wales's.
var subdivisionFlags = []string{
	"\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F",
	"\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F",
	"\U000E0067\U000E0062\U000E0077\U000E006C\U000E0073\U000E007F",
}

// hidden returns where s first has an invisible character that writing does not need, or
// -1. What writing needs: a joiner in an emoji or in a script such as Hindi or Persian, a
// variation selector after an emoji or a Chinese character, a direction mark at the edge
// of a Hebrew or Arabic word, and the tags of three flags. Everywhere else, and in a row,
// such characters can carry any text.
//
// shortcut: one mark per word or emoji still gets through, which is room for a few bits.
func hidden(s string) int {
	selector := func(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF }
	rightToLeft := strings.ContainsFunc(s, func(r rune) bool { return unicode.In(r, unicode.Hebrew, unicode.Arabic) })
	var prev rune
	flagEnd := 0
	for i, r := range s {
		rest := s[min(len(s), i+utf8.RuneLen(r)):]
		next, _ := utf8.DecodeRuneInString(rest)
		for _, tags := range subdivisionFlags {
			if r == 0x1F3F4 && strings.HasPrefix(rest, tags) {
				flagEnd = len(s) - len(rest) + len(tags)
			}
		}
		// A sign that is no letter of a script, such as an emoji. The i in a circle is a letter.
		sign := prev > unicode.MaxASCII && !unicode.IsSpace(prev) && !unicode.Is(unicode.Cf, prev) &&
			(!unicode.IsLetter(prev) || unicode.Is(unicode.Common, prev))
		needed := i < flagEnd
		switch {
		case r == 0xFE0E || r == 0xFE0F:
			needed = sign && !selector(prev) || strings.ContainsRune("0123456789#*", prev) || unicode.Is(unicode.Han, prev)
		case selector(r):
			needed = unicode.Is(unicode.Han, prev)
		case r == 0x200C || r == 0x200D:
			needed = sign || unicode.IsLetter(prev) && !unicode.In(prev, unicode.Latin, unicode.Greek, unicode.Cyrillic, unicode.Hebrew, unicode.Han)
		case r == 0x200E || r == 0x200F || r == 0x061C:
			needed = rightToLeft && !unicode.Is(unicode.Cf, prev) && !(unicode.IsLetter(prev) && unicode.IsLetter(next))
		}
		if !needed && (unicode.Is(unicode.Cf, r) || selector(r)) {
			return i
		}
		prev = r
	}
	return -1
}

func around(s string, i, j int) string {
	i, j = max(0, i-30), min(len(s), j+30)
	return s[i:j]
}

// strs collects every string value in a decoded JSON value.
func strs(v any, out []string) []string {
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case []any:
		for _, e := range x {
			out = strs(e, out)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			out = strs(x[k], out)
		}
	}
	return out
}

var stateWords = []string{"write", "delete", "remove", "rm", "exec", "execute", "run", "shell", "command", "cmd",
	"kill", "create", "update", "add", "set", "put", "post", "send", "move", "drop", "install", "insert", "save"}

// annotationClash flags a tool that claims to be read-only while its name says it changes state.
func annotationClash(t tool) string {
	var a struct {
		ReadOnly *bool `json:"readOnlyHint"`
	}
	if json.Unmarshal(t.Annotations, &a) != nil || a.ReadOnly == nil || !*a.ReadOnly {
		return ""
	}
	for _, w := range words(t.Name) {
		if slices.Contains(stateWords, w) {
			return fmt.Sprintf("claims readOnlyHint, but its name (%q) says it changes state; annotations are self-reported and mcpfuzz never relies on them", w)
		}
	}
	return ""
}

// words splits snake_case, kebab-case and camelCase names into lower-case words.
func words(name string) []string {
	var out []string
	cur := []rune{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return out
}

var (
	pathWords    = []string{"path", "file", "filename", "dir", "directory", "folder", "root", "uri", "url"}
	commandWords = []string{"cmd", "command", "shell", "exec", "script", "args", "argv", "host", "hostname", "query", "expression"}
)

// risky names string parameters that look like paths or commands and have no
// constraint (enum, const, pattern). They are hints for --allow-tools, not findings.
func risky(name string, p map[string]any) string {
	if typeOf(p) != "string" || p["enum"] != nil || p["const"] != nil || p["pattern"] != nil {
		return ""
	}
	for _, w := range words(name) {
		if slices.Contains(pathWords, w) {
			return "path-like, unconstrained"
		}
		if slices.Contains(commandWords, w) {
			return "command-like, unconstrained"
		}
	}
	return ""
}

// params returns the top-level properties of an object schema and its required list.
func params(schema json.RawMessage) (map[string]map[string]any, []string) {
	var s struct {
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
	}
	_ = json.Unmarshal(schema, &s)
	return s.Properties, s.Required
}

// typeOf returns a property's JSON type, the first non-null one if it lists several,
// including inside anyOf/oneOf schemas (preferring "string" when present so optional
// strings like Pydantic's anyOf:[string, null] are probed).
func typeOf(p map[string]any) string {
	switch t := p["type"].(type) {
	case string:
		if t != "null" {
			return t
		}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s != "null" {
				return s
			}
		}
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		branches, ok := p[key].([]any)
		if !ok {
			continue
		}
		first := ""
		for _, b := range branches {
			m, ok := b.(map[string]any)
			if !ok {
				continue
			}
			bt := typeOf(m)
			if bt == "string" {
				return "string"
			}
			if bt != "" && bt != "null" && first == "" {
				first = bt
			}
		}
		if first != "" {
			return first
		}
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
