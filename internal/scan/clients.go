package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// clientRule is one thing an official client or API says about a tool definition.
//
// To add one: write the rule here with a tool that breaks it and a tool that does not,
// and explain it in Rules with a link to the official text. TestClientRules runs every
// rule on both examples and on all the other good ones.
type clientRule struct {
	id     string
	status Status // Finding: a client refuses the tool. Advice: it works, but a directory or some clients want more
	what   string // completes "3 of 5 tools ..."
	broken func(t tool, era string) string
	bad    string
	good   string
}

var (
	propertyNameRE = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	toolNameRE     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

var clientRules = []clientRule{
	{
		id: "client.schema-root", status: Finding, what: "have a schema that Claude and OpenAI refuse",
		broken: func(t tool, _ string) string {
			for _, k := range []string{"anyOf", "oneOf", "allOf"} {
				if object(t.InputSchema)[k] != nil {
					return fmt.Sprintf("inputSchema has %q at the top level", k)
				}
			}
			return ""
		},
		bad:  `{"name":"find","title":"Find","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"type":"string"},"url":{"type":"string"}},"anyOf":[{"required":["id"]},{"required":["url"]}]}}`,
		good: `{"name":"find","title":"Find","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"anyOf":[{"type":"string"},{"type":"null"}]}}}}`,
	},
	{
		id: "client.openai-root", status: Finding, what: "have a schema that OpenAI refuses",
		broken: func(t tool, era string) string {
			schema := object(t.InputSchema)
			for _, k := range []string{"enum", "not"} {
				if schema[k] != nil {
					return fmt.Sprintf("inputSchema has %q at the top level", k)
				}
			}
			if schema != nil && schema["type"] == nil && era == "modern" { // tools.schema reports it for older servers
				return `inputSchema has no "type": "object" at the top level`
			}
			return ""
		},
		bad:  `{"name":"find","title":"Find","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","not":{"required":["id","url"]},"properties":{"id":{"type":"string"},"url":{"type":"string"}}}}`,
		good: `{"name":"find","title":"Find","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"enum":["a","b"],"not":{"const":"c"}}}}}`,
	},
	{
		id: "client.array-items", status: Finding, what: "have an array without an item type",
		broken: func(t tool, _ string) string {
			if at := arrayWithoutItems(map[string]any(object(t.InputSchema)), "inputSchema"); at != "" {
				return at + ` is an array without one "items" schema`
			}
			return ""
		},
		bad:  `{"name":"tag","title":"Tag","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"tags":{"type":"array"}}}}`,
		good: `{"name":"tag","title":"Tag","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string"}},"any":{"type":"array","items":{}}}}}`,
	},
	{
		id: "client.property-name", status: Finding, what: "have a parameter name that Claude refuses",
		broken: func(t tool, _ string) string {
			props, _ := params(t.InputSchema)
			for _, k := range sortedKeys(props) {
				if !propertyNameRE.MatchString(k) {
					return fmt.Sprintf("parameter name %q is not allowed", k)
				}
			}
			return ""
		},
		bad:  `{"name":"list","title":"List","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"page[size]":{"type":"integer"}}}}`,
		good: `{"name":"list","title":"List","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"page.size":{"type":"integer"},"sort-by_1":{"type":"integer"}}}}`,
	},
	{
		id: "client.schema-invalid", status: Finding, what: "have an invalid schema",
		broken: func(t tool, _ string) string {
			schema := object(t.InputSchema)
			if schema == nil { // tools.schema reports that one
				return ""
			}
			if d, ok := schema["$schema"].(string); ok && strings.TrimSuffix(d, "#") != "https://json-schema.org/draft/2020-12/schema" {
				return "" // Claude Code does not check other drafts
			}
			return schemaError(map[string]any(schema), "inputSchema")
		},
		bad:  `{"name":"add","title":"Add","annotations":{"destructiveHint":true},"inputSchema":{"type":"object","properties":{"text":{"type":"string","required":true}}}}`,
		good: `{"name":"add","title":"Add","annotations":{"destructiveHint":true},"inputSchema":{"type":"object","properties":{"text":{"type":"string"},"pair":{"type":"array","prefixItems":[{"type":"number"}],"items":{"type":"number"}}},"required":["text"],"additionalProperties":false}}`,
	},
	{
		id: "client.output-schema", status: Finding, what: "have an outputSchema that is not an object schema",
		broken: func(t tool, era string) string {
			if len(t.OutputSchema) == 0 || string(t.OutputSchema) == "null" || era != "legacy" {
				return "" // 2026-07-28 allows any schema here
			}
			if object(t.OutputSchema)["type"] != "object" {
				return `outputSchema needs "type": "object" at the top level`
			}
			return ""
		},
		bad:  `{"name":"sum","title":"Sum","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"},"outputSchema":{"type":"array"}}`,
		good: `{"name":"sum","title":"Sum","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"},"outputSchema":{"type":"object"}}`,
	},
	{
		id: "client.tool-name", status: Advice, what: "have a name that some clients cannot use",
		broken: func(t tool, _ string) string {
			if !toolNameRE.MatchString(t.Name) {
				return "name"
			}
			return ""
		},
		bad:  `{"name":"admin.tools.list","title":"List","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}}`,
		good: `{"name":"admin_tools-list","title":"List","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}}`,
	},
	{
		id: "publish.title", status: Advice, what: "have no title",
		broken: func(t tool, _ string) string {
			var a struct {
				Title string `json:"title"`
			}
			_ = json.Unmarshal(t.Annotations, &a)
			if t.Title == "" && a.Title == "" {
				return "no title"
			}
			return ""
		},
		bad:  `{"name":"get","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}}`,
		good: `{"name":"get","annotations":{"readOnlyHint":true,"title":"Get"},"inputSchema":{"type":"object"}}`,
	},
	{
		id: "publish.hints", status: Advice, what: "have neither readOnlyHint nor destructiveHint",
		broken: func(t tool, _ string) string {
			var a struct {
				ReadOnly    *bool `json:"readOnlyHint"`
				Destructive *bool `json:"destructiveHint"`
			}
			_ = json.Unmarshal(t.Annotations, &a)
			if a.ReadOnly == nil && a.Destructive == nil {
				return "no hint"
			}
			return ""
		},
		bad:  `{"name":"drop","title":"Drop","inputSchema":{"type":"object"}}`,
		good: `{"name":"drop","title":"Drop","annotations":{"readOnlyHint":false,"destructiveHint":false},"inputSchema":{"type":"object"}}`,
	},
}

// clients judges every tool by clientRules. A refused tool gets its own line; advice is
// one line per rule, because it usually holds for most tools of a server at once.
func (s *session) clients(tools []tool) {
	if len(tools) == 0 {
		return
	}
	for _, r := range clientRules {
		var names []string
		for _, t := range tools {
			why := r.broken(t, s.era)
			if why == "" {
				continue
			}
			names = append(names, clean(t.Name, 80))
			if r.status == Finding {
				s.add(Check{ID: r.id, Status: Finding, Tool: t.Name, Detail: why, Evidence: string(t.InputSchema)})
			}
		}
		switch {
		case len(names) == 0:
			s.add(Check{ID: r.id, Status: Pass, Detail: fmt.Sprintf("none of %d tools %s", len(tools), r.what)})
		case r.status != Finding:
			list := strings.Join(names[:min(4, len(names))], ", ")
			if n := len(names) - 4; n > 0 {
				list += fmt.Sprintf(" and %d more", n)
			}
			s.add(Check{ID: r.id, Status: r.status, Detail: fmt.Sprintf("%d of %d tools %s: %s", len(names), len(tools), r.what, list)})
		}
	}
}

// slowStart is a third of the 30 s after which Claude Code gives up on a server.
const slowStart = 10 * time.Second

func (s *session) startTime() {
	c := Check{ID: "start.slow", Status: Pass, Detail: fmt.Sprintf("first answer after %.1f s", s.startup.Seconds())}
	if s.untimed {
		c.Detail = "the server ignored server/discover, which newer clients send first, so its start was not timed"
	} else if s.startup > slowStart {
		c.Status = Advice
	}
	s.add(c)
}

func object(raw json.RawMessage) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

// What the JSON Schema 2020-12 meta-schema demands of each keyword.
var (
	schemaWords  = wordSet("additionalProperties unevaluatedProperties unevaluatedItems items contains not if then else propertyNames contentSchema")
	schemaLists  = wordSet("allOf anyOf oneOf prefixItems")
	schemaMaps   = wordSet("properties patternProperties dependentSchemas $defs definitions")
	stringWords  = wordSet("$id $schema $ref $anchor $dynamicRef $dynamicAnchor $comment title description format pattern contentEncoding contentMediaType")
	booleanWords = wordSet("uniqueItems deprecated readOnly writeOnly")
	numberWords  = wordSet("minimum maximum exclusiveMinimum exclusiveMaximum multipleOf")
	countWords   = wordSet("minLength maxLength minItems maxItems minProperties maxProperties minContains maxContains")
	schemaTypes  = wordSet("array boolean integer null number object string")
)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// arrayWithoutItems returns the first place where an array has no single schema for what
// is in it, or "". The OpenAI API refuses every way to write a tuple, and "items": true
// or false: "array schema items is not an object".
func arrayWithoutItems(v any, at string) string {
	schema, _ := v.(map[string]any)
	types, _ := schema["type"].([]any)
	_, one := schema["items"].(map[string]any)
	if (schema["type"] == "array" || slices.Contains(types, any("array"))) && !one {
		return at
	}
	for _, k := range sortedKeys(schema) {
		here := at + "." + k
		switch {
		case schemaWords[k]:
			if found := arrayWithoutItems(schema[k], here); found != "" {
				return found
			}
		case schemaLists[k]:
			list, _ := schema[k].([]any)
			for i, e := range list {
				if found := arrayWithoutItems(e, fmt.Sprintf("%s[%d]", here, i)); found != "" {
					return found
				}
			}
		case schemaMaps[k]:
			m, _ := schema[k].(map[string]any)
			for _, name := range sortedKeys(m) {
				if found := arrayWithoutItems(m[name], here+"."+name); found != "" {
					return found
				}
			}
		}
	}
	return ""
}

// schemaError returns the first place where v is not a valid JSON Schema 2020-12, or "".
func schemaError(v any, at string) string {
	if _, ok := v.(bool); ok {
		return ""
	}
	schema, ok := v.(map[string]any)
	if !ok {
		return at + " must be a schema (an object, true or false)"
	}
	for _, k := range sortedKeys(schema) {
		x, here := schema[k], at+"."+k
		switch {
		case schemaWords[k]:
			if e := schemaError(x, here); e != "" {
				return e
			}
		case schemaLists[k]:
			list, ok := x.([]any)
			if !ok || len(list) == 0 {
				return here + " must be a non-empty array of schemas"
			}
			for i, e := range list {
				if e := schemaError(e, fmt.Sprintf("%s[%d]", here, i)); e != "" {
					return e
				}
			}
		case schemaMaps[k]:
			m, ok := x.(map[string]any)
			if !ok {
				return here + " must be an object of schemas"
			}
			for _, name := range sortedKeys(m) {
				if e := schemaError(m[name], here+"."+name); e != "" {
					return e
				}
			}
		case k == "type":
			if !validType(x) {
				return here + " must be one or more of array, boolean, integer, null, number, object, string"
			}
		case k == "required":
			if !uniqueStrings(x) {
				return here + " must be an array of property names"
			}
		case k == "enum" || k == "examples":
			if _, ok := x.([]any); !ok {
				return here + " must be an array"
			}
		case stringWords[k]:
			if _, ok := x.(string); !ok {
				return here + " must be a string"
			}
		case booleanWords[k]:
			if _, ok := x.(bool); !ok {
				return here + " must be true or false"
			}
		case numberWords[k]:
			if n, ok := x.(float64); !ok || k == "multipleOf" && n <= 0 {
				return here + " must be a number"
			}
		case countWords[k]:
			if n, ok := x.(float64); !ok || n < 0 || n != math.Trunc(n) {
				return here + " must be a whole number, 0 or more"
			}
		}
	}
	return ""
}

func validType(v any) bool {
	if s, ok := v.(string); ok {
		return schemaTypes[s]
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 || !uniqueStrings(v) {
		return false
	}
	for _, e := range list {
		if !schemaTypes[e.(string)] {
			return false
		}
	}
	return true
}

func uniqueStrings(v any) bool {
	list, ok := v.([]any)
	seen := map[string]bool{}
	for _, e := range list {
		s, isString := e.(string)
		if !isString || seen[s] {
			return false
		}
		seen[s] = true
	}
	return ok
}
