// Package scan checks an MCP server, over stdio or Streamable HTTP, for
// spec-conformance bugs and security problems. It trusts nothing the server says about itself: a check
// passes only when the server's observed behaviour shows it.
package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

// Version is reported to servers as clientInfo and written into reports.
const Version = "0.3.0"

// Status is the outcome of one check.
type Status string

const (
	Pass         Status = "PASS"         // the behaviour was observed and is correct
	Finding      Status = "FINDING"      // a problem was observed directly or confirmed by a canary
	Suspicious   Status = "SUSPICIOUS"   // worth a human look; never changes the verdict
	Advice       Status = "ADVICE"       // works, but a client or a directory asks for more; never changes the verdict
	Inconclusive Status = "INCONCLUSIVE" // the check could not run safely or reliably
)

// Verdicts and their exit codes.
const (
	VerdictPass         = "PASS"
	VerdictFindings     = "FINDINGS"
	VerdictInconclusive = "INCONCLUSIVE"
	VerdictCouldNotRun  = "COULD_NOT_RUN"
)

// Check is one observation.
type Check struct {
	ID       string `json:"id"`
	Status   Status `json:"status"`
	Area     string `json:"area,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Param    string `json:"param,omitempty"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
	Fix      string `json:"fix,omitempty"`
	Source   string `json:"source,omitempty"`
}

// ToolInfo is what the server claimed about a tool. None of it is trusted.
type ToolInfo struct {
	Name               string          `json:"name"`
	ClaimedAnnotations json.RawMessage `json:"claimed_annotations,omitempty"`
	RiskyParams        []string        `json:"risky_params,omitempty"`
}

// Report is the result of a scan.
type Report struct {
	Verdict         string     `json:"verdict"`
	ExitCode        int        `json:"exit_code"`
	Era             string     `json:"era,omitempty"`
	ProtocolVersion string     `json:"protocol_version,omitempty"`
	Mode            string     `json:"mode"`
	Transport       string     `json:"transport"`
	Isolated        bool       `json:"isolated"`
	Target          []string   `json:"target"`
	Tools           []ToolInfo `json:"tools"`
	Checks          []Check    `json:"checks"`
	ServerStderr    string     `json:"server_stderr,omitempty"`
	Scanner         string     `json:"scanner"`
	Started         time.Time  `json:"started"`
	StartupSeconds  float64    `json:"startup_seconds"` // from starting the process to its first answer; 0 when that is not known
	Seconds         float64    `json:"seconds"`
}

// Sandbox describes an isolated target. Paths are as the server sees them,
// except HostMarkerDir, which is the marker directory on this machine.
type Sandbox struct {
	AllowedRoot   string
	Canary        string // a file outside AllowedRoot
	CanaryValue   string // its random contents
	MarkerDir     string // injected commands try to create files here
	HostMarkerDir string
}

// Target is a server to scan.
type Target struct {
	Display []string
	// Command returns the argv for a fresh server process and a cleanup for it.
	// It is called again whenever the server has to be restarted.
	Command func() (argv []string, cleanup func())
	// URL is the MCP endpoint of a server that is already running. It replaces Command.
	URL string
	// Sandbox is nil when the server is not isolated; active probes then refuse to run.
	Sandbox *Sandbox
}

// Options select what to run.
type Options struct {
	Active     bool
	AllowTools []string
	Timeout    time.Duration // per call
	// StartTimeout is how long the server may take to give its first answer. npx, uvx
	// and go run may download or compile first. Zero means DefaultStartTimeout, or Timeout
	// if that is longer.
	StartTimeout time.Duration
	// WaitForURL is how long to wait for a server at an address to come up. Zero means it
	// must be there already.
	WaitForURL time.Duration
	// Progress, if not nil, is told what the scan is doing.
	Progress func(string)
}

// DefaultStartTimeout is what Claude Code allows a server by default.
const DefaultStartTimeout = 30 * time.Second

// ErrCouldNotRun means the server could not be started or reached at all.
var ErrCouldNotRun = errors.New("nothing was checked")

const (
	modernVersion = "2026-07-28"
	legacyVersion = "2025-11-25"
)

type session struct {
	t       Target
	opt     Options
	era     string // "legacy" or "modern" once detected
	method  string // modern: an ordinary request the server must know
	c       conn
	checks  []Check
	stderr  string
	junk    int
	junk1   string
	batched string // an answer that came inside an array

	started time.Time     // when the current process was started
	startup time.Duration // how long the first process took to answer
	loading bool          // the next call may take as long as a start
	waited  time.Duration // what the last call was given
	untimed bool          // startup is only an upper limit: the server ignored the first request
	fresh   bool          // the current process has not been asked anything yet

	hide func(string) string // takes secrets out of a text
}

// Run scans the target. The only error it returns is ErrCouldNotRun.
func Run(t Target, opt Options) (*Report, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	if opt.StartTimeout <= 0 {
		opt.StartTimeout = max(DefaultStartTimeout, opt.Timeout)
	}
	if opt.Progress == nil {
		opt.Progress = func(string) {}
	}
	start := time.Now()
	shown, secrets := redact(t.Display)
	s := &session{t: t, opt: opt, hide: hider(secrets)}
	opt.Progress("starting the server")
	if err := s.start(); err != nil {
		if t.URL != "" {
			return nil, fmt.Errorf("%w: no server answers at %s. Start it first, and check the port (%v)", ErrCouldNotRun, strings.Join(shown, " "), err)
		}
		return nil, fmt.Errorf("%w: could not start the server: %v", ErrCouldNotRun, err)
	}
	defer s.close()

	rep := &Report{Target: shown, Mode: "passive", Transport: "stdio", Isolated: t.Sandbox != nil,
		Scanner: "mcpfuzz " + Version, Started: start.UTC(), Tools: []ToolInfo{}}
	if opt.Active {
		rep.Mode = "active"
	}
	if t.URL != "" {
		rep.Transport = "http"
	}
	if info := s.detectEra(); info != nil {
		rep.Era, rep.ProtocolVersion = s.era, info.version
		if !s.untimed {
			rep.StartupSeconds = s.startup.Seconds()
		}
		if t.URL == "" {
			s.startTime()
		}
		opt.Progress("checking the protocol")
		s.conformance()
		var tools []tool
		if info.tools {
			opt.Progress("reading the tools")
			tools = s.listTools()
		} else {
			s.noTools("the server does not declare the tools capability")
		}
		rep.Tools = s.analyze(tools, info.instructions)
		s.clients(tools)
		if opt.Active {
			s.active(tools)
		}
		if s.era == "modern" {
			s.missingMeta()
		}
	}
	s.close()
	if s.junk > 0 {
		s.add(Check{ID: "stdio.output", Status: Finding,
			Detail:   fmt.Sprintf("server wrote %d non-JSON line(s) to stdout; stdio servers must write only MCP messages there", s.junk),
			Evidence: s.junk1})
	}
	if s.batched != "" && rep.ProtocolVersion >= "2025-06-18" { // versions are dates
		s.add(Check{ID: "protocol.batch", Status: Finding, Detail: "the answers come inside a JSON array", Evidence: s.batched})
	}
	rep.Checks = s.checks
	for _, l := range strings.SplitAfter(strings.TrimSpace(strings.ReplaceAll(s.hide(s.stderr), "\r\n", "\n")), "\n") {
		rep.ServerStderr += clean(strings.TrimSuffix(l, "\n"), 300) + "\n"
		if len(rep.ServerStderr) > 2000 {
			break
		}
	}
	rep.ServerStderr = strings.TrimSpace(rep.ServerStderr)
	rep.Verdict, rep.ExitCode = verdict(s.checks)
	if s.era == "" { // it never spoke MCP, so nothing was checked
		rep.Verdict, rep.ExitCode = VerdictCouldNotRun, 3
	}
	rep.Seconds = time.Since(start).Seconds()
	return rep, nil
}

// verdict: a confirmed finding outranks everything, because it stays true even
// when other probes could not run. Otherwise anything unrun keeps it from passing.
func verdict(cs []Check) (string, int) {
	inconclusive := len(cs) == 0
	for _, c := range cs {
		if c.Status == Finding {
			return VerdictFindings, 1
		}
		if c.Status == Inconclusive {
			inconclusive = true
		}
	}
	if inconclusive {
		return VerdictInconclusive, 2
	}
	return VerdictPass, 0
}

func (s *session) add(c Check) {
	c.Tool, c.Param = clean(s.hide(c.Tool), 80), clean(s.hide(c.Param), 80)
	c.Detail = clean(s.hide(c.Detail), 400)
	c.Evidence = clean(s.hide(c.Evidence), 200)
	if r, ok := Rules[c.ID]; ok {
		c.Area = r.Area
		if c.Status != Pass {
			c.Fix, c.Source = r.Fix, r.source(s.era)
		}
	}
	s.checks = append(s.checks, c)
}

func (s *session) start() error {
	s.started, s.fresh = time.Now(), true
	if s.t.URL != "" {
		c, err := rpc.DialHTTP(s.t.URL, s.opt.Timeout)
		for err != nil && time.Since(s.started) < s.opt.WaitForURL {
			time.Sleep(250 * time.Millisecond)
			c, err = rpc.DialHTTP(s.t.URL, s.opt.Timeout)
		}
		if err != nil {
			return err // a typed nil in s.c would not compare equal to nil
		}
		s.c = c
		return nil
	}
	argv, cleanup := s.t.Command()
	c, err := rpc.Start(argv, cleanup)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return err
	}
	s.c = c
	return nil
}

func (s *session) close() {
	if s.c == nil {
		return
	}
	s.c.Close()
	n, first := s.c.Junk()
	if s.junk == 0 {
		s.junk1 = first
	}
	s.junk += n
	if e := s.c.Stderr(); e != "" {
		s.stderr = e
	}
	s.c = nil
}

// ensure restarts the server if it died or was killed after a hang.
func (s *session) ensure() error {
	if s.c != nil && s.c.Alive() {
		return nil
	}
	s.close()
	if err := s.start(); err != nil {
		return err
	}
	if s.era == "legacy" {
		if _, err := s.initialize(s.deadline()); err != nil {
			return fmt.Errorf("re-initializing after restart: %v", err)
		}
	}
	return nil
}

// deadline is the time the next call gets. The first call to a new process also waits
// for that process to start, which a server showed it needs s.startup for.
func (s *session) deadline() time.Duration {
	d := s.opt.Timeout
	if s.fresh {
		d += 3 * s.startup
	}
	if s.loading {
		d = max(d, s.opt.StartTimeout)
	}
	s.fresh, s.waited = false, d
	return d
}

// meta is the per-request _meta every modern request must carry.
func meta(version string) map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    version,
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "mcpfuzz", "version": Version},
	}
}

// call sends a request in the detected era, adding _meta when modern.
func (s *session) call(method string, params map[string]any) (*rpc.Message, error) {
	if err := s.ensure(); err != nil {
		return nil, fmt.Errorf("%w: %v", errRestart, err)
	}
	return s.raw(method, s.withMeta(params))
}

var errRestart = errors.New("could not restart the server")

func (s *session) raw(method string, params any) (*rpc.Message, error) {
	return s.rawWith(method, params, nil)
}

// rawWith is raw with some HTTP headers replaced.
func (s *session) rawWith(method string, params any, headers map[string]string) (*rpc.Message, error) {
	var m *rpc.Message
	var err error
	if h, ok := s.c.(*rpc.HTTPClient); ok {
		m, err = h.CallWith(method, params, headers, s.deadline())
		// A server may end a session at any time, and the client then has to start a new one.
		if status(m, err) == 404 && h.HasSession() && (m == nil || len(m.ID) == 0 || string(m.ID) == "null") {
			s.close()
			if s.ensure() == nil {
				m, err = s.c.(*rpc.HTTPClient).CallWith(method, params, headers, s.deadline())
			}
		}
	} else {
		m, err = s.c.Call(method, params, s.deadline())
	}
	if m != nil && m.Batched {
		s.batched = string(m.Raw)
	}
	if err == rpc.ErrTimeout {
		s.close() // a hung server may answer late; start clean next time
	}
	return m, err
}

// transport turns a failed call into a check. It returns false when there is
// no usable response; the caller should then stop judging this call.
func (s *session) transport(c Check, what string, m *rpc.Message, err error) bool {
	if s.turnedAway(what, m, err) {
		return false
	}
	if err == nil {
		return true
	}
	c.Status = Finding
	var noRPC *rpc.NoRPCError
	switch {
	case errors.As(err, &noRPC):
		c.Detail, c.Evidence = what+": "+err.Error(), noRPC.Body
	case errors.Is(err, errRestart):
		c.Status, c.Detail = Inconclusive, what+": "+err.Error()
	case err == rpc.ErrTimeout:
		c.Detail = fmt.Sprintf("%s: no response within %s (hang)", what, s.waited.Round(time.Second/10))
	case err == rpc.ErrExited:
		gone := s.gone("server exited")
		s.close()
		c.Detail = fmt.Sprintf("%s: %s (crash)", what, gone)
		c.Evidence = crashLine(s.stderr)
	case err == rpc.ErrWrongID:
		c.Detail = fmt.Sprintf("%s: response id %s does not match the request", what, m.ID)
		c.Evidence = string(m.Raw)
	case err == rpc.ErrMalformed:
		c.Detail = what + `: response needs "jsonrpc":"2.0" and exactly one of result or error`
		c.Evidence = string(m.Raw)
	case err == rpc.ErrTooLarge:
		c.Status, c.Detail = Inconclusive, fmt.Sprintf("%s: message over the %d-byte limit, not judged", what, rpc.MaxMessage)
		s.close()
	default:
		c.Status, c.Detail = Inconclusive, what+": "+err.Error()
	}
	s.add(c)
	return false
}

// turnedAway records that the server asks for a login, refuses this client or limits how
// often it is asked. None of them says anything about how well it works.
func (s *session) turnedAway(what string, m *rpc.Message, err error) bool {
	code, reason := status(m, err), ""
	var noRPC *rpc.NoRPCError
	if errors.As(err, &noRPC) {
		reason = noRPC.Body
	} else if m != nil {
		reason = string(m.Raw)
	}
	detail := fmt.Sprintf("%s: HTTP %d", what, code)
	switch code {
	case 401:
		s.add(Check{ID: "start.login", Status: Inconclusive, Detail: detail, Evidence: reason})
	case 403:
		s.add(Check{ID: "http.refused", Status: Inconclusive, Detail: detail, Evidence: reason})
	case 429:
		s.add(Check{ID: "http.rate-limit", Status: Inconclusive, Detail: detail, Evidence: reason})
	default:
		return false
	}
	return true
}

// gone says how the server went away. Over HTTP there is no program, only a connection.
func (s *session) gone(program string) string {
	if h, ok := s.c.(*rpc.HTTPClient); ok {
		return fmt.Sprintf("the connection failed: %v", h.Broken())
	}
	return program
}

// errorLineRE matches the line that names the problem in Go, Node and Python crashes.
var errorLineRE = regexp.MustCompile(`^(panic:|fatal error:|(\w+\.)*\w*(Error|Exception)\b[^:]*:)`)

// failureRE is the second choice, for programs that print their own message and then a usage text.
var failureRE = regexp.MustCompile(`(?i)\b(error|not (found|defined|recognized)|cannot|can't|could not|failed|invalid|missing|required|unknown)\b`)

// crashLine picks the most telling line of a dead server's stderr.
func crashLine(stderr string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for _, re := range []*regexp.Regexp{errorLineRE, failureRE} {
		for _, l := range lines {
			if re.MatchString(l) {
				return strings.TrimSpace(l)
			}
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

// clean makes server-controlled text safe for a terminal and a report:
// control and invisible format characters become visible escapes. A Windows
// line ending counts as one line ending; a lone \r can overwrite text in a
// terminal, so it stays escaped.
func clean(s string, max int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteString("…")
			break
		}
		if r == '�' || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			if r == '\n' || r == '\t' {
				b.WriteByte(' ')
			} else {
				fmt.Fprintf(&b, `\u{%04X}`, r)
			}
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

// printable makes raw JSON from the server safe to print: every character outside
// printable ASCII becomes a \u escape, which JSON reads back as the same text.
func printable(raw json.RawMessage) json.RawMessage {
	if len(raw) > 2000 {
		return json.RawMessage(`"(over 2000 bytes, left out)"`)
	}
	var b []byte
	for _, r := range string(raw) {
		if r < 0x7f {
			b = append(b, byte(r)) // a raw control character below 0x20 is not valid JSON
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			b = fmt.Appendf(b, `\u%04x`, u)
		}
	}
	return b
}
