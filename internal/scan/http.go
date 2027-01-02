package scan

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"time"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

// conn is a server the scanner can talk to: a child process or an HTTP endpoint.
type conn interface {
	Call(method string, params any, timeout time.Duration) (*rpc.Message, error)
	Notify(method string, params any) error
	SendRaw(line []byte, timeout time.Duration) (*rpc.Message, error)
	Ignore(rawID string)
	Late() *rpc.Message
	Alive() bool
	Junk() (int, string)
	Stderr() string
	Close()
}

// foreignHost is a site no local MCP server has a reason to trust.
const foreignHost = "mcpfuzz-foreign-site.example"

// httpStatus is the status 2026-07-28 requires next to an error code.
var httpStatus = map[int]int{-32601: 404, -32022: 400, -32020: 400}

// httpChecks covers what Streamable HTTP adds to the protocol: Origin validation in
// both eras, and headers that must agree with the body in the modern one.
func (s *session) httpChecks() {
	if s.t.URL == "" {
		return
	}
	s.origin()
	if s.era != "modern" {
		return
	}
	for _, p := range []struct {
		id, what string
		headers  map[string]string
	}{
		{"http.header-mismatch", s.method + " sent with the header Mcp-Method: tools/call", map[string]string{"Mcp-Method": "tools/call"}},
		{"http.header-mismatch", "a 2026-07-28 body sent with the header MCP-Protocol-Version: 2025-11-25", map[string]string{"MCP-Protocol-Version": "2025-11-25"}},
		{"http.missing-header", s.method + " without the Mcp-Method header", map[string]string{"Mcp-Method": ""}},
	} {
		s.wantErrorWith(Check{ID: p.id}, p.what, s.method, s.withMeta(nil), -32020, p.headers)
	}
}

// origin sends the request a web page would send after rebinding its DNS name to this
// address. A server that answers it can be driven by any site the user has open.
func (s *session) origin() {
	c := Check{ID: "http.origin"}
	const what = "a request from a foreign web page"
	page := map[string]string{"Origin": "http://" + foreignHost, "Host": foreignHost}
	status, ok := s.originStatus(c, what, page)
	if !ok {
		return
	}
	if status < 400 && !private(s.t.URL) {
		c.Status, c.Detail = Suspicious, fmt.Sprintf("%s: answered with HTTP %d. That is fine for a public server meant for every site; otherwise the spec asks for 403", what, status)
		s.add(c)
		return
	}
	if status < 400 {
		s.judge(c, []string{fmt.Sprintf("%s: answered with HTTP %d, want 403. The page can reach this server through DNS rebinding", what, status)}, "", "Host: "+foreignHost+", Origin: http://"+foreignHost)
		return
	}
	// Something refused it. Was that the Origin check the spec asks for?
	delete(page, "Host")
	if status, ok = s.originStatus(c, what, page); !ok {
		return
	}
	switch {
	case status == 403:
		s.judge(c, nil, what+": refused with HTTP 403", "")
	case status >= 400:
		c.Status, c.Detail = Suspicious, fmt.Sprintf("%s: refused with HTTP %d, the spec asks for 403", what, status)
		s.add(c)
	default:
		c.Status, c.Detail = Suspicious, "the server checks the Host header, which stops DNS rebinding, but not the Origin header, which the spec asks for"
		s.add(c)
	}
}

// private reports whether the server can be reached only from this machine or network.
func private(target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	ips, _ := net.LookupIP(u.Hostname())
	return slices.ContainsFunc(ips, func(ip net.IP) bool {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	})
}

// originStatus returns the HTTP status of an ordinary request with these headers. It
// records why when there is none.
func (s *session) originStatus(c Check, what string, headers map[string]string) (int, bool) {
	if err := s.ensure(); err != nil {
		c.Status, c.Detail = Inconclusive, what+": "+err.Error()
		s.add(c)
		return 0, false
	}
	method := "ping"
	if s.era == "modern" {
		method = "server/discover"
	}
	m, err := s.c.(*rpc.HTTPClient).CallWith(method, s.withMeta(nil), headers, s.opt.Timeout)
	if code := status(m, err); code != 0 {
		return code, true
	}
	s.transport(c, what, m, err)
	return 0, false
}

// status is the HTTP status of an answer, or 0 when there was none.
func status(m *rpc.Message, err error) int {
	var noRPC *rpc.NoRPCError
	if errors.As(err, &noRPC) {
		return noRPC.Status
	}
	if m == nil {
		return 0
	}
	return m.HTTPStatus
}
