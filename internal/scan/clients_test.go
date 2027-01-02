package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func decodeTool(t *testing.T, def string) tool {
	t.Helper()
	var tl tool
	if err := json.Unmarshal([]byte(def), &tl); err != nil {
		t.Fatalf("%v in %s", err, def)
	}
	return tl
}

// Every client rule must catch its own bad example and stay silent on every good one.
func TestClientRules(t *testing.T) {
	for _, r := range clientRules {
		t.Run(r.id, func(t *testing.T) {
			if Rules[r.id].Source == "" {
				t.Error("a client rule needs a link to the official text in Rules")
			}
			if r.broken(decodeTool(t, r.bad), "legacy") == "" {
				t.Errorf("the bad example was not caught: %s", r.bad)
			}
			for _, other := range clientRules {
				if why := r.broken(decodeTool(t, other.good), "legacy"); why != "" {
					t.Errorf("false alarm on the good example of %s: %s", other.id, why)
				}
			}
		})
	}
}

func TestSourceFitsTheProtocol(t *testing.T) {
	for id, want := range map[string]string{
		"tools.list":          specModern + "server/tools",
		"stdio.output":        specModern + "basic/transports/stdio",
		"http.origin":         specModern + "basic/transports/streamable-http",
		"client.array-items":  Rules["client.array-items"].Source,
		"http.missing-header": specModern + "basic/transports/streamable-http#server-validation",
	} {
		if got := Rules[id].source("modern"); got != want {
			t.Errorf("%s: got %s, want %s", id, got, want)
		}
	}
	if got := Rules["tools.list"].source("legacy"); got != specLegacy+"server/tools" {
		t.Errorf("legacy: got %s", got)
	}
}

func TestArrayWithoutItems(t *testing.T) {
	for schema, want := range map[string]string{
		`{"properties":{"tags":{"type":"array"}}}`:                                                                               "s.properties.tags",
		`{"properties":{"a":{"anyOf":[{"type":"null"},{"type":["array","null"]}]}}}`:                                             "s.properties.a.anyOf[1]",
		`{"properties":{"a":{"type":"array","items":{"type":"array"}}}}`:                                                         "s.properties.a.items",
		`{"$defs":{"p":{"type":"array","prefixItems":[{"type":"number"}]}}}`:                                                     "s.$defs.p",
		`{"properties":{"a":{"type":"array","items":[{"type":"number"}]}}}`:                                                      "s.properties.a", // the draft-07 tuple
		`{"properties":{"a":{"type":"array","items":{}},"b":{"type":"string","items":false}}}`:                                   "",
		`{"properties":{"a":{"type":"array","prefixItems":[{"type":"number"}],"items":false}}}`:                                  "s.properties.a", // z.tuple
		`{"properties":{"a":{"type":"array","items":true}}}`:                                                                     "s.properties.a",
		`{"properties":{"type":{"type":"string"},"items":{"type":"string","default":"array"},"d":{"default":{"type":"array"}}}}`: "",
	} {
		var v any
		if err := json.Unmarshal([]byte(schema), &v); err != nil {
			t.Fatal(err)
		}
		if got := arrayWithoutItems(v, "s"); got != want {
			t.Errorf("%s: got %q, want %q", schema, got, want)
		}
	}
}

// A schema of 1 KB must not keep the scanner busy for years.
func TestDeepSchemaIsFast(t *testing.T) {
	schema := strings.Repeat(`{"type":"array","items":`, 200) + `{"type":"string"}` + strings.Repeat("}", 200)
	var v any
	if err := json.Unmarshal([]byte(schema), &v); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- arrayWithoutItems(v, "s") + schemaError(v, "s") }()
	select {
	case at := <-done:
		if at != "" {
			t.Errorf("a correct schema, but got %q", at)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still not done after 5 s")
	}
}

func TestSchemaError(t *testing.T) {
	for schema, want := range map[string]string{
		`{"type":"object","properties":{"a":true,"b":{}}}`:               "",
		`{"type":["string","null"],"enum":["a",null],"default":null}`:    "",
		`{"$defs":{"p":{"type":"number"}},"items":{"$ref":"#/$defs/p"}}`: "",
		`{"x-mcp-header":5,"someFutureKeyword":[1]}`:                     "", // unknown keywords are allowed
		`{"minLength":2.0,"multipleOf":0.5}`:                             "",
		`{"type":"str"}`:                                                 "s.type",
		`{"type":["string","string"]}`:                                   "s.type",
		`{"required":true}`:                                              "s.required",
		`{"required":["a","a"]}`:                                         "s.required",
		`{"properties":{"a":{"items":[{"type":"string"}]}}}`:             "s.properties.a.items", // a tuple of older drafts
		`{"properties":{"a":{"exclusiveMinimum":true}}}`:                 "s.properties.a.exclusiveMinimum",
		`{"properties":{"a":"string"}}`:                                  "s.properties.a",
		`{"properties":[]}`:                                              "s.properties",
		`{"anyOf":[]}`:                                                   "s.anyOf",
		`{"allOf":[{"not":{"type":"int"}}]}`:                             "s.allOf[0].not.type",
		`{"minItems":-1}`:                                                "s.minItems",
		`{"description":null}`:                                           "s.description",
		`{"enum":"a"}`:                                                   "s.enum",
	} {
		var v any
		if err := json.Unmarshal([]byte(schema), &v); err != nil {
			t.Fatal(err)
		}
		got := schemaError(v, "s")
		if want == "" && got != "" || want != "" && !strings.HasPrefix(got, want+" ") {
			t.Errorf("%s: got %q, want a problem at %q", schema, got, want)
		}
	}
}

// A check nobody explains is a dead end for the reader, and a rule nobody uses is noise.
func TestEveryCheckHasARule(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	used := map[string]bool{}
	idRE := regexp.MustCompile(`"((?:start|stdio|era|protocol|client|publish|legacy|modern|tools|http|active|prompt|annotations|unknown)[a-z.-]*)"`)
	idUse := regexp.MustCompile(`(?:ID: |id: |toolCall\(|\{|\bid := range \[\]string\{)("[^"]+"(?:, "[^"]+")*)`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "rules.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, use := range idUse.FindAllStringSubmatch(string(src), -1) {
			for _, id := range idRE.FindAllStringSubmatch(use[1], -1) {
				used[id[1]] = true
			}
		}
	}
	for id, r := range Rules {
		if !used[id] {
			t.Errorf("rule %q belongs to no check", id)
		}
		if r.Area == "" || r.Title == "" || r.Fix == "" || r.Source != "" && !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("rule %q is incomplete", id)
		}
	}
	// run() in scan_test.go fails on any reported check without a rule.
}
