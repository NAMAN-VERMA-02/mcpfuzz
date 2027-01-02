package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/scan"
)

// Active mode must refuse to start unless every authorisation flag is given.
func TestActiveNeedsEveryFlag(t *testing.T) {
	for _, args := range []string{
		"--active -- srv",
		"--active --allow-tools a --allowed-root /work -- srv",
		"--active --allow-tools a --i-own-this-target -- srv",
		"--active --allowed-root /work --i-own-this-target -- srv",
		"--allow-tools a -- srv",
		"--active --allow-tools a --allowed-root /work --i-own-this-target",
		"--active --allow-tools a --allowed-root /work --i-own-this-target -- srv", // not isolated
		"--image img",
		"--run-on-host --image img -- srv",
		"--url http://127.0.0.1:1/mcp -- srv",
		"--url http://127.0.0.1:1/mcp --run-on-host",
		"--url http://127.0.0.1:1/mcp --active --allow-tools a --allowed-root /work --i-own-this-target",
	} {
		if code := run(strings.Fields(args), strings.NewReader(""), io.Discard, io.Discard); code != 3 {
			t.Errorf("%q: exit %d, want 3", args, code)
		}
	}
}

// A server on another machine is only scanned when the user vouches for it.
func TestRemoteURLNeedsTheOwnerFlag(t *testing.T) {
	for raw, ok := range map[string]bool{
		"http://localhost:3000/mcp":         true,
		"http://127.0.0.1:3000/mcp":         true,
		"http://[::1]:3000/mcp":             true,
		"https://mcp.example.com/mcp":       false,
		"http://192.168.1.5/mcp":            false,
		"http://localhost.example.com/mcp":  false,
		"http://127.0.0.1@evil.example/mcp": false,
		"file:///etc/passwd":                false,
		"localhost:3000":                    false,
	} {
		if err := checkURL(raw, false); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if err := checkURL("https://mcp.example.com/mcp", true); err != nil {
		t.Error(err)
	}
}

// project writes a folder with the given files and makes it the working directory.
func project(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
}

func TestDetect(t *testing.T) {
	const node = `"dependencies":{"@modelcontextprotocol/sdk":"^1"}`
	venv, venvPython := ".venv/bin/notes", ".venv/bin/python"
	if runtime.GOOS == "windows" {
		venv, venvPython = ".venv/Scripts/notes.exe", ".venv/Scripts/python.exe"
	}
	for name, c := range map[string]struct {
		files map[string]string
		want  string // the command, or a part of the error after "!"
	}{
		"node bin":             {map[string]string{"package.json": `{"bin":"dist/a.js",` + node + `}`, "dist/a.js": ""}, "node dist/a.js"},
		"node named bin":       {map[string]string{"package.json": `{"bin":{"a":"./a.js"},` + node + `}`, "a.js": ""}, "node ./a.js"},
		"node main":            {map[string]string{"package.json": `{"main":"a.js",` + node + `}`, "a.js": ""}, "node a.js"},
		"node mcp bin":         {map[string]string{"package.json": `{"bin":{"cli":"c.js","x-mcp":"m.js"},` + node + `}`, "c.js": "", "m.js": ""}, "node m.js"},
		"node two bins":        {map[string]string{"package.json": `{"bin":{"a":"a.js","b":"b.js"},` + node + `}`}, "!mcpfuzz node b.js"},
		"node not built":       {map[string]string{"package.json": `{"bin":"dist/a.js","scripts":{"build":"tsc"},` + node + `}`}, "!npm run build"},
		"node no file":         {map[string]string{"package.json": `{` + node + `}`}, "!no bin, main"},
		"a site, no server":    {map[string]string{"package.json": `{"main":"a.js","dependencies":{"mcp-client-ui":"1"}}`, "a.js": ""}, "!no MCP server found"},
		"node with BOM":        {map[string]string{"package.json": "\ufeff" + `{"main":"a.js",` + node + `}`, "a.js": ""}, "node a.js"},
		"node start script":    {map[string]string{"package.json": `{"scripts":{"start":"tsx src/index.ts"},` + node + `}`, "src/index.ts": ""}, "npm --silent start"},
		"node default main":    {map[string]string{"package.json": `{"main":"index.js","scripts":{"start":"node src/s.js"},` + node + `}`, "src/s.js": ""}, "npm --silent start"},
		"node start not built": {map[string]string{"package.json": `{"main":"dist/a.js","scripts":{"build":"tsc","start":"node ./dist/a.js"},` + node + `}`}, "!npm run build"},
		"monorepo": {map[string]string{"package.json": `{"workspaces":["packages/*"],"devDependencies":{"@modelcontextprotocol/inspector":"1"}}`,
			"packages/web/package.json": `{"main":"a.js"}`, "packages/server/package.json": `{"main":"a.js",` + node + `}`}, "!cd " + filepath.Join("packages", "server")},
		"node not mcp":      {map[string]string{"package.json": `{"main":"a.js"}`, "a.js": ""}, "!no MCP server found"},
		"node broken json":  {map[string]string{"package.json": `{`}, "!not valid JSON"},
		"python venv":       {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"mcp>=1\"]\n[project.scripts]\nnotes = \"notes:main\"\n[tool.x]\ny = \"z\"\n", venv: ""}, venv},
		"python no scripts": {map[string]string{"pyproject.toml": "[project]\ndependencies = ['fastmcp']\n"}, "![project.scripts]"},
		"python inline":     {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"mcp\"]\nscripts = { notes = \"notes:main\" }\n", venv: ""}, venv},
		"python poetry":     {map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\nmcp = \"^1.2\"\n[tool.poetry.scripts]\nnotes = \"notes:main\"\n", venv: ""}, venv},
		"python file": {map[string]string{"requirements.txt": "httpx\nmcp>=1.2\n", "server.py": "from mcp.server.fastmcp import FastMCP\nFastMCP('x').run()\n",
			"client.py": "from mcp import ClientSession\n", venvPython: ""}, venvPython + " server.py"},
		"python two files": {map[string]string{"requirements.txt": "fastmcp\n", "a.py": "import fastmcp\nx.run()\n", "b.py": "import fastmcp\nx.run()\n"}, "!python b.py"},
		"go root":          {map[string]string{"go.mod": "require github.com/modelcontextprotocol/go-sdk v1", "main.go": ""}, "go run ."},
		"go cmd":           {map[string]string{"go.mod": "require github.com/mark3labs/mcp-go v1", "cmd/srv/main.go": ""}, "go run ./cmd/srv"},
		"web page beside a python server": {map[string]string{"package.json": `{"main":"a.js"}`,
			"pyproject.toml": "dependencies = [\"mcp\"]\n[project.scripts]\nnotes = \"n:m\"\n", venv: ""}, venv},
		"empty": {nil, "!no MCP server found"},
	} {
		t.Run(name, func(t *testing.T) {
			project(t, c.files)
			argv, _, err := detect(".")
			got := filepath.ToSlash(strings.Join(argv, " "))
			if want, isErr := strings.CutPrefix(c.want, "!"); isErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("got %q, %v; want an error with %q", got, err, want)
				}
			} else if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

// The folder may be a project the user only just downloaded.
func TestAFoundServerOnlyRunsAfterAYes(t *testing.T) {
	project(t, map[string]string{
		"package.json": `{"main":"a.js","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
		"a.js":         `require("fs").writeFileSync("ran", "")`,
	})
	for _, answer := range []string{"", "n\n", "what\n", "y"} { // the last one ends without Enter
		var out bytes.Buffer
		if code := run(nil, strings.NewReader(answer), &out, &out); code != 3 || !strings.Contains(out.String(), "nothing was run") {
			t.Errorf("%q: exit %d\n%s", answer, code, out.String())
		}
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	run(nil, null, io.Discard, io.Discard)
	if _, err := os.Stat("ran"); err == nil {
		t.Fatal("the server ran without a yes")
	}
}

func TestHelpVersionAndMistakes(t *testing.T) {
	project(t, map[string]string{"server.py": ""})
	for args, want := range map[string]struct {
		code int
		text string
	}{
		"--help":                        {0, "mcpfuzz http://localhost:3000/mcp"},
		"help":                          {0, "--html"},
		"scan --help":                   {0, "--html"},
		"--version":                     {0, "mcpfuzz " + scan.Version},
		"version":                       {0, "mcpfuzz " + scan.Version},
		"--nope":                        {3, "--help"},
		"server.py --x":                 {3, "mcpfuzz python server.py --x"},
		"no-such-command!":              {3, "no-such-command!"},
		"":                              {3, "no MCP server found"},
		"http://127.0.0.1:1/mcp extra":  {3, "already running"},
		"http://example.com/mcp":        {3, "--i-own-this-target"},
		"http://127.0.0.1:1/mcp --nope": {3, "--help"},
	} {
		var out bytes.Buffer
		if code := run(strings.Fields(args), strings.NewReader(""), &out, &out); code != want.code || !strings.Contains(out.String(), want.text) {
			t.Errorf("%q: exit %d, want %d and %q\n%s", args, code, want.code, want.text, out.String())
		}
	}
}

// One command, the way a user types it, against the two demo servers.
func TestOneCommand(t *testing.T) {
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "../../testservers/fixed", "../../testservers/vulnerable")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	html, report := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.json")
	for srv, want := range map[string]struct {
		code int
		text string
	}{
		"fixed":      {0, "No problems found"},
		"vulnerable": {1, "to fix"},
	} {
		var out, errs bytes.Buffer
		code := run([]string{"--html", html, "--json", report, filepath.Join(dir, srv), "-era", "modern"}, strings.NewReader(""), &out, &errs)
		if code != want.code || !strings.Contains(out.String(), want.text) {
			t.Errorf("%s: exit %d\n%s%s", srv, code, out.String(), errs.String())
		}
		page, _ := os.ReadFile(html)
		b, _ := os.ReadFile(report)
		var rep scan.Report
		if err := json.Unmarshal(b, &rep); err != nil || rep.ExitCode != code || !strings.Contains(string(page), want.text) {
			t.Errorf("%s: reports do not match exit %d: %v", srv, code, err)
		}
		if strings.Contains(out.String()+errs.String(), "\x1b") {
			t.Errorf("%s: colour codes in a log", srv)
		}
	}
	var out bytes.Buffer
	run([]string{"--json", "-", filepath.Join(dir, "fixed")}, strings.NewReader(""), &out, io.Discard)
	if !json.Valid(out.Bytes()) {
		t.Errorf("--json - printed more than JSON:\n%s", out.String())
	}
	out.Reset()
	t.Setenv("MCPFUZZ_TEST", "")
	if code := run([]string{"MCPFUZZ_TEST='a b' '" + filepath.Join(dir, "fixed") + "' -era modern"}, strings.NewReader(""), &out, &out); code != 0 || os.Getenv("MCPFUZZ_TEST") != "a b" {
		t.Errorf("the command as one text: exit %d\n%s", code, out.String())
	}
	for _, flag := range []string{"--html", "--json"} { // the result must not be lost with the file
		out.Reset()
		code := run([]string{flag, filepath.Join(dir, "missing", "r"), filepath.Join(dir, "fixed")}, strings.NewReader(""), &out, &out)
		if code != 3 || !strings.Contains(out.String(), "No problems found") || !strings.Contains(out.String(), "writing the report") {
			t.Errorf("%s into a missing folder: exit %d\n%s", flag, code, out.String())
		}
	}
}

// The Action and many people give the whole command as one text.
func TestSplitCommand(t *testing.T) {
	for in, want := range map[string][]string{
		`node dist/index.js`:                             {"node", "dist/index.js"},
		"  node\n  a.js\t--x ":                           {"node", "a.js", "--x"},
		`"my server/a.exe" --name "" 'x "y"'`:            {"my server/a.exe", "--name", "", `x "y"`},
		`C:\dir\node.exe "C:\Program Files\x\a.js" a\ b`: {`C:\dir\node.exe`, `C:\Program Files\x\a.js`, "a b"},
		`a --config '{"greeting":"say \"hi\""}'`:         {"a", "--config", `{"greeting":"say \"hi\""}`},
		`a "say \"hi\" \\ there" it\'s`:                  {"a", `say "hi" \ there`, "it's"},
		`a $HOME $(id) ; rm | x > y &`:                   {"a", "$HOME", "$(id)", ";", "rm", "|", "x", ">", "y", "&"},
	} {
		if got, err := splitCommand(in); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
		// People copy the command from the report, so it has to mean the same there.
		if got, err := splitCommand(joinCommand(want)); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s is shown as %s", in, joinCommand(want))
		}
	}
	for _, in := range []string{`a "b`, `a it's`} {
		if got, err := splitCommand(in); err == nil {
			t.Errorf("%s: got %q, want an error", in, got)
		}
	}
}

// A flag after the command belongs to the server, which is easy to get wrong.
func TestFlagsAfterTheCommand(t *testing.T) {
	for args, warned := range map[string]bool{
		"no-such-command! --html r.html":    true,
		"no-such-command! --json=r.json":    true,
		"-- no-such-command! --html r.html": false, // the user split them on purpose
		"no-such-command! --url x --port 1": false, // many servers have these
	} {
		var out bytes.Buffer
		run(strings.Fields(args), strings.NewReader(""), &out, &out)
		if got := strings.Contains(out.String(), "went to your server"); got != warned {
			t.Errorf("%q: warned %v\n%s", args, got, out.String())
		}
	}
}

// The suggested command is there to be pasted into a shell.
func TestSuggestedCommandHasOnlyPlainToolNames(t *testing.T) {
	rep := &scan.Report{Verdict: scan.VerdictPass, Mode: "passive", Transport: "stdio"}
	for _, name := range []string{"read_file", "x;touch PWNED", "$(id)"} {
		rep.Tools = append(rep.Tools, scan.ToolInfo{Name: name, RiskyParams: []string{"path"}})
	}
	if got := newView(rep).Attack; !strings.Contains(got, "--allow-tools read_file --allowed-root") {
		t.Errorf("got %q", got)
	}
}

// Everything in a report except the rules comes from an untrusted server.
func TestHTMLReportEscapesTheServer(t *testing.T) {
	const evil = `<script>alert(1)</script>"><img src=x onerror=alert(1)>`
	file := filepath.Join(t.TempDir(), "r.html")
	rep := &scan.Report{Verdict: scan.VerdictFindings, ExitCode: 1, Target: []string{evil}, ServerStderr: evil, ProtocolVersion: evil,
		Tools:  []scan.ToolInfo{{Name: evil, RiskyParams: []string{evil}}},
		Checks: []scan.Check{{ID: "tools.list", Status: scan.Finding, Tool: evil, Param: evil, Detail: evil, Evidence: evil}, {ID: "era", Status: scan.Pass, Tool: evil, Detail: evil}}}
	if err := writeHTML(file, newView(rep)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "<script") || strings.Contains(string(b), "<img") || !strings.Contains(string(b), "&lt;script&gt;") {
		t.Fatal("server text reached the page unescaped")
	}
}

func TestWrap(t *testing.T) {
	for text, want := range map[string]string{
		"one two three":              "one two|three",
		"abcdefghijklmnop end":       "abcdefghij|klmnop end",
		"see https://example.com/ab": "see|https://example.com/ab",
		"ééééé ééééé":                "ééééé|ééééé",
		"":                           "",
	} {
		if got := strings.Join(wrap(text, 10), "|"); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}
