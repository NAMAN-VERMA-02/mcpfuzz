package scan

import (
	"errors"
	"fmt"
	"time"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/rpc"
)

// conn is a server the scanner can talk to: a child process or an HTTP endpoint.
type conn interface {
	Call(method string, params any, timeout time.Duration) (*rpc.Message, error)
	Notify(method string, params any) error
	SendRaw(line []byte, timeout time.Duration) (*rpc.Message, error)
	Ignore(rawID string)
	Alive() bool
	Junk() (int, string)
	Stderr() string
	Close()
}

// foreignOrigin is a site no local MCP server has a reason to trust.
const foreignOrigin = "http://mcpfuzz-foreign-site.example"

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
		{"http.header-mismatch", "tools/list sent with the header Mcp-Method: tools/call", map[string]string{"Mcp-Method": "tools/call"}},
		{"http.header-mismatch", "a 2026-07-28 body sent with the header MCP-Protocol-Version: 2025-11-25", map[string]string{"MCP-Protocol-Version": "2025-11-25"}},
		{"http.missing-header", "tools/list without the Mcp-Method header", map[string]string{"Mcp-Method": ""}},
	} {
		s.wantErrorWith(Check{ID: p.id}, p.what, "tools/list", s.withMeta(nil), -32020, p.headers)
	}
}

// origin sends the request a web page would send after rebinding its DNS name to this
// address. A server that answers it can be driven by any site the user has open.
func (s *session) origin() {
	c := Check{ID: "http.origin"}
	const what = "a request with a foreign Origin header"
	if err := s.ensure(); err != nil {
		c.Status, c.Detail = Inconclusive, what+": "+err.Error()
		s.add(c)
		return
	}
	method := "ping"
	if s.era == "modern" {
		method = "server/discover"
	}
	m, err := s.c.(*rpc.HTTPClient).CallWith(method, s.withMeta(nil), map[string]string{"Origin": foreignOrigin}, s.opt.Timeout)
	var status int
	var noRPC *rpc.NoRPCError
	switch {
	case errors.As(err, &noRPC):
		status = noRPC.Status
	case err != nil && m == nil:
		s.transport(c, what, m, err)
		return
	default:
		status = m.HTTPStatus
	}
	switch {
	case status == 403:
		s.judge(c, nil, what+": refused with HTTP 403", "")
	case status >= 400:
		c.Status, c.Detail = Suspicious, fmt.Sprintf("%s: refused with HTTP %d, the spec asks for 403", what, status)
		s.add(c)
	default:
		s.judge(c, []string{fmt.Sprintf("%s: answered with HTTP %d, want 403. A web page can reach this server through DNS rebinding", what, status)}, "", "Origin: "+foreignOrigin)
	}
}
