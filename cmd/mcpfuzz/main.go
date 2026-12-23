// Command mcpfuzz scans an MCP server for spec-conformance bugs and security problems.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/scan"
)

const usage = `mcpfuzz scans an MCP server for spec-conformance bugs and security problems.

Usage:
  mcpfuzz scan [flags] -- <server command...>      a server that speaks stdio
  mcpfuzz scan --url http://localhost:3000/mcp      a running Streamable HTTP server

The server is untrusted code. Give --image to run it isolated in Docker, or
--run-on-host to run it directly on this machine with your user's rights.
With --url you start the server yourself. Only passive checks run, and an address
that is not on this machine needs --i-own-this-target.

Passive (the default) detects the protocol era, checks conformance, lists every
tool and analyses schemas and descriptions. It calls no tools.

Active (--active) also sends attack payloads to allow-listed tools. It needs
--allow-tools, --allowed-root, --i-own-this-target and --image: the server must
run isolated in Docker, or the active part is INCONCLUSIVE.

Exit codes: 0 pass, 1 findings, 2 inconclusive, 3 could not run.
Only scan servers you own or are authorised to test.
`

func main() {
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		if len(os.Args) >= 2 && (os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help") {
			fmt.Print(usage)
			return
		}
		fmt.Fprint(os.Stderr, usage)
		os.Exit(3)
	}
	os.Exit(run(os.Args[2:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	active := fs.Bool("active", false, "send attack payloads to allow-listed tools (needs every flag below and --image)")
	allow := fs.String("allow-tools", "", "comma-separated tools that active probes may call")
	root := fs.String("allowed-root", "", "directory the server may touch, as the container sees it, e.g. /work")
	owner := fs.Bool("i-own-this-target", false, "confirm you own or are authorised to test this server")
	image := fs.String("image", "", "run the server command inside this local Docker image, isolated")
	onHost := fs.Bool("run-on-host", false, "run the server directly on this machine, unisolated (only for code you trust)")
	endpoint := fs.String("url", "", "scan a running Streamable HTTP server at this address instead of starting a command")
	jsonOut := fs.String("json", "", "write the JSON report to this file")
	timeout := fs.Duration("timeout", 10*time.Second, "deadline for each call")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	argv := fs.Args()
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "mcpfuzz:", msg)
		return 3
	}
	if *endpoint != "" {
		if err := checkURL(*endpoint, *owner); err != nil {
			return fail(err.Error())
		}
		if len(argv) > 0 || *image != "" || *onHost {
			return fail("--url scans a server that is already running; drop the command, --image and --run-on-host")
		}
		if *active {
			return fail("--active needs --image: attack payloads are never sent to a server mcpfuzz did not isolate itself")
		}
	} else if len(argv) == 0 {
		return fail("no server command; put it after --, or use --url")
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
			return fail("--active needs --allow-tools: name every tool the probes may call")
		case *root == "":
			return fail("--active needs --allowed-root")
		case !*owner:
			return fail("--active needs --i-own-this-target: only probe servers you own or are authorised to test")
		}
	} else if len(tools) > 0 || *root != "" {
		return fail("--allow-tools and --allowed-root only apply with --active")
	}
	if *endpoint == "" && (*image == "") != *onHost {
		return fail("choose where the server runs: --image <docker image> (isolated), or --run-on-host if you trust its code")
	}
	if *timeout <= 0 {
		return fail("--timeout must be positive")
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

	rep, err := scan.Run(target, scan.Options{Active: *active, AllowTools: tools, Timeout: *timeout})
	if err != nil {
		return fail(err.Error())
	}
	summary(stdout, rep)
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			return fail("writing the report: " + err.Error())
		}
	}
	return rep.ExitCode
}

// checkURL accepts an http(s) address on this machine, or any other one the user vouches for.
func checkURL(raw string, owner bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("--url must be an http or https address, got %q", raw)
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) && !owner {
		return fmt.Errorf("%s is not on this machine: add --i-own-this-target if you own it or are authorised to test it", u.Hostname())
	}
	return nil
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

func summary(w io.Writer, r *scan.Report) {
	fmt.Fprintf(w, "mcpfuzz: %s (exit %d)\n", r.Verdict, r.ExitCode)
	era := "unknown"
	if r.Era != "" {
		era = r.Era + " (" + r.ProtocolVersion + ")"
	}
	iso := "not isolated"
	if r.Isolated {
		iso = "isolated in Docker"
	}
	if r.Transport == "http" {
		iso = "Streamable HTTP"
	}
	fmt.Fprintf(w, "era: %s · %s scan · %s · %d tools\n\n", era, r.Mode, iso, len(r.Tools))
	passed := 0
	for _, c := range r.Checks {
		if c.Status == scan.Pass {
			passed++
			continue
		}
		where := c.Tool
		if c.Param != "" {
			where += "." + c.Param
		}
		if where != "" {
			where = " [" + where + "]"
		}
		fmt.Fprintf(w, "%-12s %s%s: %s\n", c.Status, c.ID, where, c.Detail)
		if c.Evidence != "" {
			fmt.Fprintf(w, "             evidence: %s\n", c.Evidence)
		}
	}
	fmt.Fprintf(w, "%-12s %d checks\n", "PASS", passed)
	for _, t := range r.Tools {
		if len(t.RiskyParams) > 0 {
			fmt.Fprintf(w, "hint         %s has %s\n", t.Name, strings.Join(t.RiskyParams, ", "))
		}
	}
	if r.Verdict == scan.VerdictInconclusive && r.ServerStderr != "" {
		fmt.Fprintf(w, "server stderr: %s\n", r.ServerStderr)
	}
}
