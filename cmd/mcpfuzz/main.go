// Command mcpfuzz checks an MCP server: does it start, will clients accept it, is it safe?
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/scan"
)

const usage = `mcpfuzz checks your MCP server: does it start, will Claude and OpenAI accept
its tools, does it follow the spec, is it safe?

  mcpfuzz                                  find the server in this folder and check it
  mcpfuzz node dist/index.js               check the server this command starts
  mcpfuzz http://localhost:3000/mcp        check a server that is already running

Put flags before the command:

  --html <file>            also write the report as a web page
  --json <file>            also write the report as JSON; - prints only the JSON
  --start-timeout <time>   how long the server may take to start, and to list its
                           tools the first time (default 30s, or --timeout if that
                           is longer). With an address: wait this long for the
                           server to come up
  --timeout <time>         how long every other answer may take (default 10s)
  --image <image>          run the command inside this local Docker image, isolated
  --run-on-host            do not ask before running a server mcpfuzz found itself
  --url <address>          the same as giving the address on its own
  --version                print the version

A scan reads the tool list and calls no tools. To also try real attacks on your own
server, isolated in Docker:

  --active                 send attack arguments to the tools you name
  --allow-tools <a,b>      the tools that may be called
  --allowed-root <dir>     the folder the server may use inside the container, e.g. /work
  --i-own-this-target      you own this server or may test it; also needed for an
                           address on another machine

Exit codes: 0 no problems, 1 problems found, 2 something could not be checked,
3 nothing could be checked.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "scan": // the only way to start a scan before 0.3
			args = args[1:]
		case "help":
			args = []string{"--help"}
		case "version":
			args = []string{"--version"}
		}
	}
	fs := flag.NewFlagSet("mcpfuzz", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the errors are printed below, without the whole usage text
	active := fs.Bool("active", false, "")
	allow := fs.String("allow-tools", "", "")
	root := fs.String("allowed-root", "", "")
	owner := fs.Bool("i-own-this-target", false, "")
	image := fs.String("image", "", "")
	onHost := fs.Bool("run-on-host", false, "")
	endpoint := fs.String("url", "", "")
	jsonOut := fs.String("json", "", "")
	htmlOut := fs.String("html", "", "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	startTimeout := fs.Duration("start-timeout", scan.DefaultStartTimeout, "")
	version := fs.Bool("version", false, "")
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "mcpfuzz:", msg)
		return 3
	}
	err := fs.Parse(args)
	argv := fs.Args()
	if err == nil && *endpoint == "" && len(argv) > 0 && isURL(argv[0]) {
		*endpoint = argv[0]
		err = fs.Parse(argv[1:]) // an address takes no arguments, so what follows is ours
		argv = fs.Args()
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, usage)
		return 0
	case err != nil:
		return fail(err.Error() + "\nRun mcpfuzz --help to see the flags.")
	case *version:
		fmt.Fprintln(stdout, "mcpfuzz", scan.Version)
		return 0
	}

	if *endpoint != "" {
		if err := checkURL(*endpoint, *owner); err != nil {
			return fail(err.Error())
		}
		if len(argv) > 0 || *image != "" || *onHost {
			return fail("an address means the server is already running: drop the command, --image and --run-on-host")
		}
		if *active {
			return fail("--active needs --image: attacks are never sent to a server mcpfuzz did not isolate itself")
		}
	}
	if *image != "" && *onHost {
		return fail("choose one: --image runs the server isolated in Docker, --run-on-host runs it on this machine")
	}
	var tools []string
	for _, t := range strings.Split(*allow, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tools = append(tools, t)
		}
	}
	if *active {
		switch {
		case len(tools) == 0:
			return fail("--active needs --allow-tools: name every tool the attacks may call")
		case *root == "":
			return fail("--active needs --allowed-root")
		case !*owner:
			return fail("--active needs --i-own-this-target: only attack servers you own or are authorised to test")
		case *image == "" && !*onHost:
			return fail("--active needs --image: attacks only run on a server isolated in Docker")
		case len(argv) == 0:
			return fail("--active needs the command that starts the server inside the image")
		}
	} else if len(tools) > 0 || *root != "" {
		return fail("--allow-tools and --allowed-root only apply with --active")
	}
	var wait time.Duration // zero unless the flag is there: only who asks waits for an address
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "start-timeout" {
			wait = *startTimeout
		}
	})
	if *timeout <= 0 || *startTimeout <= 0 {
		return fail("--timeout and --start-timeout must be positive")
	}

	if *endpoint == "" && len(argv) == 0 {
		if *image != "" {
			return fail("--image needs the command that starts the server inside the image")
		}
		found, from, err := detect(".")
		if err != nil {
			return fail(err.Error())
		}
		argv = found
		fmt.Fprintf(stderr, "Found your server in %s: %s\n", from, joinCommand(argv))
		if !*onHost && !confirm(stdin, stderr) {
			return fail("nothing was run. To skip the question, for example in CI, add --run-on-host or give the command yourself")
		}
	}
	if len(argv) == 1 && strings.ContainsFunc(argv[0], unicode.IsSpace) {
		words, err := splitCommand(argv[0])
		if _, missing := os.Stat(argv[0]); missing == nil { // a program with a space in its name
			words, err = argv, nil
		}
		if err != nil {
			return fail(err.Error())
		}
		for len(words) > 1 && envRE.MatchString(words[0]) {
			name, value, _ := strings.Cut(words[0], "=")
			os.Setenv(name, value)
			words = words[1:]
		}
		argv = words
	}
	if len(argv) > 0 {
		if hint := runner(argv[0]); hint != "" {
			return fail(fmt.Sprintf("%s is a file, not a command. Try: mcpfuzz %s %s", argv[0], hint, strings.Join(argv, " ")))
		}
	}

	if !slices.Contains(args, "--") {
		if name := misplaced(argv); name != "" {
			defer fmt.Fprintf(stderr, "\nNote: %s stands after the command, so it went to your server. Flags for mcpfuzz go first:\n  mcpfuzz %s ... %s ...\n", name, name, argv[0])
		}
	}

	target := scan.Target{Display: argv, Command: func() ([]string, func()) { return argv, nil }}
	if *endpoint != "" {
		target = scan.Target{Display: []string{*endpoint}, URL: *endpoint}
	}
	if *image != "" {
		r := *root
		if r == "" {
			r = "/work" // passive scans still mount a scratch work directory
		}
		t, cleanup, err := scan.Docker(*image, r, argv)
		if err != nil {
			return fail(err.Error())
		}
		defer cleanup()
		target = t
		onInterrupt(cleanup)
	} else {
		onInterrupt(func() {})
	}

	progress, done := progressLine(stderr)
	rep, err := scan.Run(target, scan.Options{Active: *active, AllowTools: tools, Timeout: *timeout,
		StartTimeout: wait, WaitForURL: wait, Progress: progress})
	done()
	if err != nil {
		return fail(err.Error())
	}
	v := newView(rep)
	var failed error
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		b = append(b, '\n')
		if *jsonOut == "-" {
			stdout.Write(b)
		} else {
			failed = os.WriteFile(*jsonOut, b, 0o644)
		}
	}
	if *htmlOut != "" {
		if err := writeHTML(*htmlOut, v); err != nil {
			failed, *htmlOut = err, ""
		}
	}
	if *jsonOut != "-" {
		writeText(stdout, v, colours(stdout), *htmlOut)
	}
	if failed != nil {
		return fail("writing the report: " + failed.Error())
	}
	return rep.ExitCode
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// checkURL accepts an http(s) address on this machine, or any other one the user vouches for.
func checkURL(raw string, owner bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("the address must start with http:// or https://, got %q", raw)
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) && !owner {
		return fmt.Errorf("%s is not on this machine: add --i-own-this-target if you own it or are authorised to test it", u.Hostname())
	}
	return nil
}

var envRE = regexp.MustCompile(`^[A-Za-z_]\w*=`)

// splitCommand splits a command that came as one text, the way a shell does, but runs
// nothing in it. A backslash stands for itself, so that Windows paths work, except before
// a quote, before a space, and before another one inside double quotes.
func splitCommand(s string) ([]string, error) {
	var words []string
	var word []rune
	var quote rune
	started := false
	in := []rune(s)
	for i := 0; i < len(in); i++ {
		r, next := in[i], rune(0)
		if i+1 < len(in) {
			next = in[i+1]
		}
		switch {
		case r == '\\' && (quote == '"' && (next == '"' || next == '\\') || quote == 0 && (next == '"' || next == '\'' || next == ' ')):
			word, started = append(word, next), true
			i++
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, started = r, true
		case quote == 0 && unicode.IsSpace(r):
			if started {
				words = append(words, string(word))
			}
			word, started = nil, false
		default:
			word, started = append(word, r), true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("the command has a quote (%c) that is never closed: %s", quote, s)
	}
	if started {
		words = append(words, string(word))
	}
	return words, nil
}

// misplaced returns a flag of mcpfuzz that stands behind the command. Flags that many
// servers have too, such as --url and --timeout, do not count.
func misplaced(argv []string) string {
	for i, a := range argv {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if i > 0 && strings.HasPrefix(a, "-") && slices.Contains([]string{"html", "json", "start-timeout", "run-on-host",
			"image", "active", "allow-tools", "allowed-root", "i-own-this-target"}, name) {
			return "--" + name
		}
	}
	return ""
}

// runner names the program that runs a script the user gave without one.
func runner(file string) string {
	if _, err := os.Stat(file); err != nil {
		return ""
	}
	return map[string]string{".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "npx tsx", ".py": "python"}[strings.ToLower(filepath.Ext(file))]
}

// confirm asks before running a command the user did not type. The folder may be a
// project they only just downloaded. No terminal, or no answer, means no.
func confirm(stdin io.Reader, stderr io.Writer) bool {
	if f, ok := stdin.(*os.File); ok && !isTerminal(f) {
		return false
	}
	fmt.Fprint(stderr, "It runs on this computer with your rights. Start it? [Y/n] ")
	answer, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "" || answer == "y" || answer == "yes"
}

// onInterrupt kills every server process and removes temporary files on Ctrl-C.
func onInterrupt(cleanup func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		rpc.CloseAll()
		cleanup()
		os.Exit(3)
	}()
}
