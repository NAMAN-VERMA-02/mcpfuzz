package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
)

// detectors find the command that starts the MCP server of a project folder. Each one
// reads one kind of manifest. It returns no command when the folder is not its kind of
// project, and an error when it is but cannot be started yet.
//
// To support another language, add a function here and a case to TestDetect.
var detectors = []struct {
	manifest string
	command  func(dir string, manifest []byte) ([]string, error)
}{
	{"package.json", nodeServer},
	{"pyproject.toml", pythonServer},
	{"requirements.txt", pythonScript},
	{"go.mod", goServer},
}

// detect returns the command and the manifest it came from.
func detect(dir string) (argv []string, from string, err error) {
	if argv, from, err = detectIn(dir); from != "" {
		return argv, from, err
	}
	if below := serversBelow(dir); len(below) > 0 {
		return nil, "", fmt.Errorf("no MCP server in this folder itself, but there is one below it. Go there first, for example:\n\n  cd %s", strings.Join(below, "\n  cd "))
	}
	return nil, "", fmt.Errorf("no MCP server found in this folder. Give the command that starts yours, for example:\n\n  mcpfuzz node dist/index.js\n  mcpfuzz uv run my-server\n  mcpfuzz http://localhost:3000/mcp")
}

// detectIn looks at one folder. from is empty when no manifest there is about an MCP server.
func detectIn(dir string) (argv []string, from string, err error) {
	for _, d := range detectors {
		b, err := os.ReadFile(filepath.Join(dir, d.manifest))
		if err != nil {
			continue
		}
		b = bytes.TrimPrefix(b, []byte("\ufeff")) // Windows editors put it there, and npm ignores it
		if argv, err := d.command(dir, b); err != nil || argv != nil {
			return argv, d.manifest, err
		}
	}
	return nil, "", nil
}

// serversBelow finds the folders of a monorepo that hold an MCP server, at most five.
func serversBelow(dir string) []string {
	var found []string
	for _, pattern := range []string{"*", "*/*"} {
		folders, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, f := range folders {
			if strings.Contains(f, "node_modules") || strings.HasPrefix(filepath.Base(f), ".") || len(found) == 5 {
				continue
			}
			if _, from, _ := detectIn(f); from != "" {
				found = append(found, f)
			}
		}
	}
	return found
}

func exists(dir, file string) bool {
	_, err := os.Stat(filepath.Join(dir, file))
	return err == nil
}

func nodeServer(dir string, manifest []byte) ([]string, error) {
	var p struct {
		Bin     json.RawMessage            `json:"bin"`
		Main    string                     `json:"main"`
		Scripts map[string]string          `json:"scripts"`
		Deps    map[string]json.RawMessage `json:"dependencies"`
		DevDeps map[string]json.RawMessage `json:"devDependencies"`
	}
	if err := json.Unmarshal(manifest, &p); err != nil {
		return nil, fmt.Errorf("package.json is not valid JSON: %v", err)
	}
	isMCP := false
	for _, deps := range []map[string]json.RawMessage{p.Deps, p.DevDeps} {
		for name := range deps {
			other := strings.Contains(name, "client") || strings.Contains(name, "inspector") // these do not make a server
			isMCP = isMCP || !other && (strings.Contains(name, "modelcontextprotocol") || strings.Contains(name, "mcp"))
		}
	}
	if !isMCP {
		return nil, nil
	}
	file := p.Main
	var one string
	var many map[string]string
	if json.Unmarshal(p.Bin, &one) == nil && one != "" {
		file = one
	} else if json.Unmarshal(p.Bin, &many) == nil && len(many) > 0 {
		name, err := pick(keys(many), "package.json", func(n string) string { return "node " + many[n] })
		if err != nil {
			return nil, err
		}
		file = many[name]
	}
	if file != "" && exists(dir, file) {
		return []string{"node", filepath.FromSlash(file)}, nil
	}
	if start := p.Scripts["start"]; start != "" {
		missing := ""
		for _, w := range strings.Fields(start) {
			if scriptFile.MatchString(w) && !exists(dir, w) {
				missing = w
			}
		}
		if missing == "" {
			return []string{"npm", "--silent", "start"}, nil // without --silent npm writes to stdout
		}
		file = missing
	}
	if file == "" {
		return nil, fmt.Errorf("package.json names no bin, main or start script. Give the command that starts your server, for example: mcpfuzz node src/index.js")
	}
	hint := "Check the path in package.json."
	if p.Scripts["build"] != "" {
		hint = "Build it first: npm run build"
	}
	return nil, fmt.Errorf("package.json says your server is %s, but that file does not exist. %s", file, hint)
}

var (
	scriptFile    = regexp.MustCompile(`^[^-].*\.[cm]?[jt]s$`)
	pythonMCP     = regexp.MustCompile(`(?m)["'](mcp|fastmcp)\b|^(mcp|fastmcp)\s*=`)
	scriptLine    = regexp.MustCompile(`^["']?([A-Za-z0-9._-]+)["']?\s*=\s*["']`)
	inlineScripts = regexp.MustCompile(`^scripts\s*=\s*\{(.*)\}`)
	requiresMCP   = regexp.MustCompile(`(?m)^(mcp|fastmcp)\b`)
	importsMCP    = regexp.MustCompile(`(?m)^\s*(from|import)\s+(mcp|fastmcp)\b`)
)

// pythonServer reads only the script names, so it needs no TOML parser.
func pythonServer(dir string, manifest []byte) ([]string, error) {
	if !pythonMCP.Match(manifest) {
		return nil, nil
	}
	var scripts []string
	in, runner := false, "uv"
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == "[project.scripts]" || line == "[tool.poetry.scripts]"
			if line == "[tool.poetry.scripts]" {
				runner = "poetry"
			}
		} else if m := inlineScripts.FindStringSubmatch(line); m != nil {
			for _, s := range strings.Split(m[1], ",") {
				if m := scriptLine.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
					scripts = append(scripts, m[1])
				}
			}
		} else if m := scriptLine.FindStringSubmatch(line); in && m != nil {
			scripts = append(scripts, m[1])
		}
	}
	if len(scripts) == 0 {
		if files := pythonFiles(dir); len(files) > 0 {
			return pythonCommand(dir, files, "pyproject.toml")
		}
		return nil, fmt.Errorf("pyproject.toml has no [project.scripts]. Give the command that starts your server, for example: mcpfuzz uv run server.py")
	}
	name, err := pick(scripts, "pyproject.toml", func(n string) string { return runner + " run " + n })
	if err != nil {
		return nil, err
	}
	if bin := venv(dir, name); bin != "" {
		return []string{bin}, nil
	}
	if _, err := exec.LookPath(runner); err == nil {
		return []string{runner, "run", name}, nil
	}
	return nil, fmt.Errorf("found the server %q, but neither %s nor a .venv with it installed. Install the project into .venv, or give the command yourself", name, runner)
}

// pythonScript is for a project without pyproject.toml: a file that imports MCP and runs.
func pythonScript(dir string, manifest []byte) ([]string, error) {
	files := pythonFiles(dir)
	if !requiresMCP.Match(manifest) || len(files) == 0 {
		return nil, nil
	}
	return pythonCommand(dir, files, "this folder")
}

func pythonFiles(dir string) []string {
	var servers []string
	files, _ := filepath.Glob(filepath.Join(dir, "*.py"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if importsMCP.Match(b) && (strings.Contains(string(b), ".run(") || strings.Contains(string(b), "stdio_server")) {
			servers = append(servers, filepath.Base(f))
		}
	}
	return servers
}

func pythonCommand(dir string, files []string, where string) ([]string, error) {
	file, err := pick(files, where, func(n string) string { return "python " + n })
	if err != nil {
		return nil, err
	}
	if bin := venv(dir, "python"); bin != "" {
		return []string{bin, file}, nil
	}
	if _, err := exec.LookPath("uv"); err == nil && exists(dir, "pyproject.toml") {
		return []string{"uv", "run", file}, nil
	}
	if _, err := exec.LookPath("python"); err != nil {
		return []string{"python3", file}, nil
	}
	return []string{"python", file}, nil
}

// venv returns a program of the project's virtual environment, or "".
func venv(dir, name string) string {
	bin := filepath.Join(".venv", "bin", name)
	if runtime.GOOS == "windows" {
		bin = filepath.Join(".venv", "Scripts", name+".exe")
	}
	if !exists(dir, bin) {
		return ""
	}
	return filepath.Join(dir, bin)
}

func goServer(dir string, manifest []byte) ([]string, error) {
	if !strings.Contains(string(manifest), "modelcontextprotocol/go-sdk") && !strings.Contains(string(manifest), "mcp-go") {
		return nil, nil
	}
	if exists(dir, "main.go") {
		return []string{"go", "run", "."}, nil
	}
	mains, _ := filepath.Glob(filepath.Join(dir, "cmd", "*", "main.go"))
	var names []string
	for _, m := range mains {
		names = append(names, filepath.Base(filepath.Dir(m)))
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("go.mod uses an MCP SDK, but there is no main.go here or in cmd/. Give the command that starts your server, for example: mcpfuzz go run ./server")
	}
	name, err := pick(names, "the cmd folder", func(n string) string { return "go run ./cmd/" + n })
	if err != nil {
		return nil, err
	}
	return []string{"go", "run", "./cmd/" + name}, nil
}

// pick chooses the server among several programs: the only one, or the only one with
// "mcp" in its name. It never guesses between two.
func pick(names []string, where string, command func(string) string) (string, error) {
	sort.Strings(names)
	if len(names) == 1 {
		return names[0], nil
	}
	mcp := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !strings.Contains(n, "mcp") })
	if len(mcp) == 1 {
		return mcp[0], nil
	}
	msg := where + " has several programs. Say which one is the server:\n"
	for _, n := range names {
		msg += "\n  mcpfuzz " + command(n)
	}
	return "", fmt.Errorf("%s", msg)
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
