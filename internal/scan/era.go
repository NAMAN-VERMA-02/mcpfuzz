package scan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

// serverInfo is what era detection learned.
type serverInfo struct {
	version      string
	tools        bool // the tools capability is advertised
	instructions string
}

// listMethod is a request the server must know, for checks that need an ordinary one.
func listMethod(capabilities map[string]json.RawMessage) string {
	for _, c := range []string{"tools", "resources", "prompts"} {
		if capabilities[c] != nil {
			return c + "/list"
		}
	}
	return "server/discover"
}

var legacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// detectEra follows the stdio binding of 2026-07-28: probe with server/discover;
// a DiscoverResult or a recognised modern error means modern, anything else
// (another error, silence) means legacy, so fall back to initialize. It returns
// nil when the era is unknown or unusable, after recording why.
func (s *session) detectEra() *serverInfo {
	m, err := s.discover()
	if info, modern := s.modernInfo(m, err); modern {
		return info
	}

	// Legacy fallback. A server that died on the probe gets a fresh process.
	exited, silent := err == rpc.ErrExited, err == rpc.ErrTimeout
	if !s.c.Alive() {
		s.close()
		if err := s.start(); err != nil {
			return s.notStarted("could not start it a second time: " + err.Error())
		}
	}
	asked := time.Now()
	// A server at an address may have used up the time before it answered at all.
	r, ierr := s.initialize(max(s.opt.StartTimeout-time.Since(s.started), s.probeTime()))
	if late := s.c.Late(); silent && late != nil {
		// It was still starting when the probe ran out of time, and answered it after all.
		if info, modern := s.modernInfo(late, nil); modern {
			s.close() // initialize may have switched this process to the old protocol
			return info
		}
	}
	switch {
	case s.turnedAway("connecting", nil, ierr):
		s.close()
		return nil
	case ierr == rpc.ErrExited:
		return s.notStarted(s.gone("the program exited before it answered"))
	case ierr == rpc.ErrTimeout:
		return s.notStarted(fmt.Sprintf("the program runs, but sent no MCP answer within %.0f s", time.Since(s.started).Seconds()))
	case ierr != nil:
		return s.notStarted("it answered neither server/discover nor initialize correctly: " + ierr.Error())
	}
	s.era = "legacy"
	// It was up already and had ignored the probe, so the wait was ours.
	s.untimed = silent && s.c.Late() == nil && time.Since(asked) < time.Second
	if exited {
		s.add(Check{ID: "legacy.discover-probe", Status: Suspicious,
			Detail: "the server exited when it was sent server/discover before initialize"})
	}
	if !slices.Contains(legacyVersions, r.ProtocolVersion) {
		s.add(Check{ID: "era", Status: Inconclusive, Detail: fmt.Sprintf("initialize chose protocol version %q, which mcpfuzz does not speak", r.ProtocolVersion)})
		return nil
	}
	var bad []string
	if r.Capabilities == nil {
		bad = append(bad, "capabilities is missing")
	}
	if r.ServerInfo == nil || r.ServerInfo.Name == "" {
		bad = append(bad, "serverInfo.name is missing")
	}
	s.judge(Check{ID: "legacy.initialize"}, bad, "initialize returned version, capabilities and serverInfo", "")
	return &serverInfo{version: r.ProtocolVersion, tools: r.Capabilities["tools"] != nil, instructions: r.Instructions}
}

// probeTime is how long server/discover may take. At least half of the time to start is
// left for initialize, because a legacy server may ignore the probe.
func (s *session) probeTime() time.Duration { return min(s.opt.Timeout, s.opt.StartTimeout/2) }

func (s *session) discover() (*rpc.Message, error) {
	m, err := s.c.Call("server/discover", map[string]any{"_meta": meta(modernVersion)}, s.probeTime())
	s.fresh = false
	s.answered(err)
	return m, err
}

// answered notes how long the server took to give its first answer.
func (s *session) answered(err error) {
	if err == nil && s.startup == 0 {
		s.startup = time.Since(s.started)
	}
}

// modernInfo reads the answer to server/discover. modern is false when the answer does
// not show a modern server; info is nil when it is modern but cannot be scanned.
func (s *session) modernInfo(m *rpc.Message, err error) (info *serverInfo, modern bool) {
	if err != nil {
		return nil, false
	}
	if m.Error != nil {
		if m.Error.Code != -32022 {
			return nil, false
		}
		s.era = "modern"
		s.add(Check{ID: "era", Status: Inconclusive,
			Detail: "modern server rejected " + modernVersion + " with UnsupportedProtocolVersion; mcpfuzz speaks only that modern version", Evidence: string(m.Error.Data)})
		return nil, true
	}
	var d struct {
		ResultType        *string                    `json:"resultType"`
		SupportedVersions []string                   `json:"supportedVersions"`
		Capabilities      map[string]json.RawMessage `json:"capabilities"`
		Instructions      string                     `json:"instructions"`
	}
	if json.Unmarshal(m.Result, &d) != nil || d.SupportedVersions == nil {
		return nil, false
	}
	s.era = "modern"
	if !slices.Contains(d.SupportedVersions, modernVersion) {
		s.add(Check{ID: "era", Status: Inconclusive,
			Detail: fmt.Sprintf("modern server does not support %s (supports %s); mcpfuzz speaks only that modern version", modernVersion, strings.Join(d.SupportedVersions, ", "))})
		return nil, true
	}
	var bad []string
	if d.ResultType == nil || *d.ResultType != "complete" {
		bad = append(bad, `resultType must be "complete"`)
	}
	if d.Capabilities == nil {
		bad = append(bad, "capabilities is missing")
	}
	s.method = listMethod(d.Capabilities)
	s.judge(Check{ID: "modern.discover"}, bad, "server/discover returned a valid DiscoverResult", string(m.Raw))
	return &serverInfo{version: modernVersion, tools: d.Capabilities["tools"] != nil, instructions: d.Instructions}, true
}

// notStarted records that the program never spoke MCP. What it printed is the best clue
// to why, and is no proof of a bug in an MCP server.
func (s *session) notStarted(detail string) *serverInfo {
	running := s.c != nil && s.c.Alive()
	s.close()
	c := Check{ID: "start", Status: Inconclusive, Detail: detail, Evidence: crashLine(s.stderr)}
	if s.t.URL != "" {
		c = Check{ID: "start.url", Status: Inconclusive, Detail: detail}
	}
	if c.Evidence == "" && s.junk > 0 {
		c.Evidence = "it printed: " + s.junk1
	}
	if at := localAddress(s.junk1 + "\n" + s.stderr); running && at != "" && s.t.URL == "" {
		c = Check{ID: "start.http", Status: Inconclusive, Evidence: c.Evidence,
			Detail: detail + ". It seems to listen at " + at + " instead. Start it yourself, then run: mcpfuzz " + at}
	}
	s.junk = 0
	s.add(c)
	return nil
}

var (
	localURL  = regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(?::\d+)?((?:/[\w.~-]+)*)`)
	localPort = regexp.MustCompile(`(?i)\bport:?\s+(\d{2,5})\b`)
)

// localAddress finds the address an HTTP server says it listens at, or returns "".
func localAddress(text string) string {
	if u := localURL.FindStringSubmatch(text); u != nil {
		at := strings.NewReplacer("0.0.0.0", "localhost", "[::]", "localhost").Replace(strings.TrimRight(u[0], "."))
		if u[1] == "" {
			at += "/mcp"
		}
		return at
	}
	if p := localPort.FindStringSubmatch(text); p != nil {
		return "http://localhost:" + p[1] + "/mcp"
	}
	return ""
}

type initResult struct {
	ProtocolVersion string                     `json:"protocolVersion"`
	Capabilities    map[string]json.RawMessage `json:"capabilities"`
	ServerInfo      *struct {
		Name string `json:"name"`
	} `json:"serverInfo"`
	Instructions string `json:"instructions"`
}

// initialize runs the legacy handshake on the current process.
func (s *session) initialize(timeout time.Duration) (*initResult, error) {
	m, err := s.c.Call("initialize", map[string]any{
		"protocolVersion": legacyVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpfuzz", "version": Version},
	}, timeout)
	s.fresh = false
	s.answered(err)
	if err != nil {
		return nil, err
	}
	if code := m.HTTPStatus; code == 401 || code == 403 || code == 429 {
		return nil, &rpc.NoRPCError{Status: code, Body: string(m.Raw)}
	}
	if m.Error != nil {
		return nil, fmt.Errorf("error %d: %s", m.Error.Code, m.Error.Message)
	}
	var r initResult
	if err := json.Unmarshal(m.Result, &r); err != nil {
		return nil, fmt.Errorf("result is not an InitializeResult: %v", err)
	}
	return &r, s.c.Notify("notifications/initialized", map[string]any{})
}

// judge records a check as FINDING when bad is non-empty, PASS otherwise.
func (s *session) judge(c Check, bad []string, ok, evidence string) {
	if len(bad) > 0 {
		c.Status, c.Detail, c.Evidence = Finding, strings.Join(bad, "; "), evidence
	} else {
		c.Status, c.Detail = Pass, ok
	}
	s.add(c)
}

// conformance runs the checks specific to the detected era, apart from missingMeta.
func (s *session) conformance() {
	if s.era == "modern" {
		s.unsupportedVersion()
	} else {
		m, err := s.call("ping", nil)
		c := Check{ID: "legacy.ping"}
		if s.transport(c, "ping", m, err) {
			var obj map[string]any
			var bad []string
			if m.Error != nil || json.Unmarshal(m.Result, &obj) != nil {
				bad = []string{"ping must return an empty result object"}
			}
			s.judge(c, bad, "ping answered", string(m.Raw))
		}
	}
	s.wantError(Check{ID: "unknown-method"}, "an unknown method", "mcpfuzz/no-such-method", s.withMeta(nil), -32601)
	s.httpChecks()
}

// withMeta adds the era's per-request fields to params.
func (s *session) withMeta(params map[string]any) map[string]any {
	if params == nil {
		params = map[string]any{}
	}
	if s.era == "modern" {
		params["_meta"] = meta(modernVersion)
	}
	return params
}

// missingMeta: a modern request without a required _meta field is malformed and must be
// rejected with -32602. It runs after every other check: a server that also supports
// older clients may take such a request for one of theirs, which is right, and may serve
// the whole connection as an old one from then on.
func (s *session) missingMeta() {
	noCaps := meta(modernVersion)
	delete(noCaps, "io.modelcontextprotocol/clientCapabilities")
	noVersion := meta(modernVersion)
	delete(noVersion, "io.modelcontextprotocol/protocolVersion")
	for _, p := range []struct {
		what   string
		params map[string]any
	}{
		{s.method + " without clientCapabilities", map[string]any{"_meta": noCaps}},
		{s.method + " without protocolVersion", map[string]any{"_meta": noVersion}},
		{s.method + " with no _meta", map[string]any{}},
	} {
		c := Check{ID: "modern.missing-meta"}
		before := len(s.checks)
		if s.wantError(c, p.what, s.method, p.params, -32602) != nil || s.checks[before].Status != Finding {
			continue
		}
		if s.alsoLegacy() {
			s.checks = s.checks[:before]
			s.judge(c, nil, p.what+": answered as a request from an older client, which the server also supports", "")
			return
		}
	}
}

// alsoLegacy reports whether the server completes a legacy initialize, in the current
// process or else in a new one.
func (s *session) alsoLegacy() bool {
	defer s.close()
	for range 2 {
		if s.ensure() != nil {
			return false
		}
		if _, err := s.initialize(s.deadline()); err == nil {
			return true
		}
		s.close()
	}
	return false
}

// unsupportedVersion: an unknown version must get UnsupportedProtocolVersionError
// (-32022) listing the supported versions.
func (s *session) unsupportedVersion() {
	old := meta("1900-01-01")
	m := s.wantError(Check{ID: "modern.unsupported-version"}, s.method+" with protocol version 1900-01-01", s.method, map[string]any{"_meta": old}, -32022)
	if m == nil {
		return
	}
	var d struct {
		Supported []string `json:"supported"`
	}
	last := &s.checks[len(s.checks)-1]
	if json.Unmarshal(m.Error.Data, &d) != nil || d.Supported == nil {
		last.Status, last.Detail, last.Evidence = Finding, "UnsupportedProtocolVersionError must list supported versions in data.supported", clean(string(m.Raw), 200)
	}
}

// wantError sends a request that must be refused with code. It records a check
// and returns the response when it was refused that way. A refusal with another code is
// SUSPICIOUS: the request was not served, and the code is often the choice of an SDK.
func (s *session) wantError(c Check, what, method string, params map[string]any, code int) *rpc.Message {
	return s.wantErrorWith(c, what, method, params, code, nil)
}

// wantErrorWith is wantError with some HTTP headers replaced.
func (s *session) wantErrorWith(c Check, what, method string, params map[string]any, code int, headers map[string]string) *rpc.Message {
	if err := s.ensure(); err != nil {
		s.add(Check{ID: c.ID, Status: Inconclusive, Detail: what + ": could not restart the server: " + err.Error()})
		return nil
	}
	m, err := s.rawWith(method, params, headers)
	if !s.transport(c, what, m, err) {
		return nil
	}
	// Over HTTP a missing _meta field also contradicts the version header, so a server
	// may report either problem.
	if s.t.URL != "" && code == -32602 && m.Error != nil && m.Error.Code == -32020 {
		code = -32020
	}
	status := 0
	if s.t.URL != "" && s.era == "modern" {
		status = httpStatus[code]
	}
	switch {
	case m.Error == nil:
		s.judge(c, []string{fmt.Sprintf("%s: accepted, want error %d", what, code)}, "", string(m.Raw))
	case m.Error.Code != code:
		s.judge(c, []string{fmt.Sprintf("%s: refused, but with error %d instead of %d", what, m.Error.Code, code)}, "", string(m.Raw))
		if c.ID != "modern.unsupported-version" { // clients act on that one
			last := &s.checks[len(s.checks)-1]
			last.Status = Suspicious
			last.Detail += ". If your SDK answers this for you, there is nothing to change"
		}
	case status != 0 && m.HTTPStatus != status:
		s.judge(c, []string{fmt.Sprintf("%s: error %d came with HTTP %d, want %d", what, code, m.HTTPStatus, status)}, "", string(m.Raw))
		return m
	default:
		s.judge(c, nil, fmt.Sprintf("%s: rejected with %d", what, code), "")
		return m
	}
	return nil
}
