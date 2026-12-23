package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NoRPCError means the server answered over HTTP without a JSON-RPC response.
type NoRPCError struct{ Status int }

func (e *NoRPCError) Error() string {
	return fmt.Sprintf("HTTP %d without a JSON-RPC response", e.Status)
}

var errNoRPC = errors.New("no JSON-RPC response in the body")

// HTTPClient speaks MCP over Streamable HTTP to a server that is already running.
// It never follows redirects, so it only ever talks to the address it was given.
type HTTPClient struct {
	url     string
	http    *http.Client
	nextID  int
	session string // Mcp-Session-Id, which only legacy servers assign
	version string // the negotiated legacy version, sent once initialize has answered
}

// DialHTTP checks that something listens at rawURL.
func DialHTTP(rawURL string, timeout time.Duration) (*HTTPClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(u.Hostname(), port), timeout)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return &HTTPClient{url: rawURL, http: &http.Client{
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Call sends a request with the headers its body calls for.
func (c *HTTPClient) Call(method string, params any, timeout time.Duration) (*Message, error) {
	return c.CallWith(method, params, nil, timeout)
}

// CallWith is Call with some headers replaced, or left out when the value is empty.
func (c *HTTPClient) CallWith(method string, params any, headers map[string]string, timeout time.Duration) (*Message, error) {
	c.nextID++
	id := c.nextID
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	h := c.headers(method, params)
	for k, v := range headers {
		h[k] = v
	}
	m, resp, err := c.post(body, h, strconv.Itoa(id), timeout)
	if err != nil {
		return m, err
	}
	if method == "initialize" && m.Error == nil {
		c.session = resp.Header.Get("Mcp-Session-Id")
		var r struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Result, &r)
		c.version = r.ProtocolVersion
	}
	return m, nil
}

// headers mirrors the body into the headers that 2026-07-28 requires. A legacy
// request carries the session and the negotiated version instead.
func (c *HTTPClient) headers(method string, params any) map[string]string {
	h := map[string]string{}
	p, _ := params.(map[string]any)
	meta, modern := p["_meta"].(map[string]any)
	if c.version != "" && !modern {
		h["MCP-Protocol-Version"] = c.version
		h["Mcp-Session-Id"] = c.session
		return h
	}
	if method == "initialize" {
		return h
	}
	h["Mcp-Method"] = method
	h["MCP-Protocol-Version"] = "2026-07-28"
	if v, ok := meta["io.modelcontextprotocol/protocolVersion"].(string); ok {
		h["MCP-Protocol-Version"] = v
	}
	return h
}

// Notify sends a notification. Any 2xx status accepts it.
func (c *HTTPClient) Notify(method string, params any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		return err
	}
	resp, cancel, err := c.send(body, c.headers(method, params), 5*time.Second)
	if err != nil {
		return err
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s was refused with HTTP %d", method, resp.StatusCode)
	}
	return nil
}

func (c *HTTPClient) send(body []byte, headers map[string]string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	if len(body) > MaxPayload {
		return nil, nil, ErrTooLarge
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		timedOut := ctx.Err() == context.DeadlineExceeded
		cancel()
		if timedOut {
			return nil, nil, ErrTimeout
		}
		return nil, nil, ErrExited // refused or reset: the server is gone or its handler crashed
	}
	return resp, cancel, nil
}

func (c *HTTPClient) post(body []byte, headers map[string]string, want string, timeout time.Duration) (*Message, *http.Response, error) {
	resp, cancel, err := c.send(body, headers, timeout)
	if err != nil {
		return nil, nil, err
	}
	defer cancel()
	defer resp.Body.Close()
	var m *Message
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		m, err = readEvents(resp.Body)
	} else {
		m, err = readBody(resp.Body)
	}
	if err != nil {
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			err = ErrTimeout
		}
		if err == errNoRPC {
			err = &NoRPCError{resp.StatusCode}
		}
		return nil, resp, err
	}
	m.HTTPStatus = resp.StatusCode
	// A server that refuses a request before reading it may leave the id out.
	unread := m.Error != nil && resp.StatusCode >= 400 && (len(m.ID) == 0 || string(m.ID) == "null")
	if string(m.ID) != want && !unread {
		return m, resp, ErrWrongID
	}
	if m.JSONRPC != "2.0" || (m.Result == nil) == (m.Error == nil) {
		return m, resp, ErrMalformed
	}
	return m, resp, nil
}

func readBody(r io.Reader) (*Message, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxMessage+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxMessage {
		return nil, ErrTooLarge
	}
	m := &Message{Raw: raw}
	if json.Unmarshal(raw, m) != nil || (m.Result == nil && m.Error == nil) {
		return nil, errNoRPC
	}
	return m, nil
}

// readEvents returns the first response on an SSE stream; notifications may precede it.
func readEvents(r io.Reader) (*Message, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, MaxMessage+1), 64<<10)
	var data []byte
	total := 0
	for {
		line, err := readLine(br, MaxMessage)
		total += len(line)
		if total > MaxMessage {
			return nil, ErrTooLarge
		}
		if rest, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			data = append(append(data, trimSpace(rest)...), '\n')
		}
		if (err != nil || len(trimSpace(line)) == 0) && len(data) > 0 {
			m := &Message{Raw: trimSpace(data)}
			if json.Unmarshal(data, m) == nil && (m.Result != nil || m.Error != nil) {
				return m, nil
			}
			data = nil
		}
		if err == io.EOF {
			return nil, errNoRPC
		}
		if err != nil {
			return nil, err
		}
	}
}

// SendRaw posts a body as is and returns the response, if there is one.
func (c *HTTPClient) SendRaw(line []byte, timeout time.Duration) (*Message, error) {
	m, _, err := c.post(line, map[string]string{"MCP-Protocol-Version": c.version, "Mcp-Session-Id": c.session}, "null", timeout)
	return m, err
}

// The rest of the client interface is about a child process, which HTTP does not have.

func (c *HTTPClient) Ignore(string)       {}
func (c *HTTPClient) Alive() bool         { return true }
func (c *HTTPClient) Junk() (int, string) { return 0, "" }
func (c *HTTPClient) Stderr() string      { return "" }
func (c *HTTPClient) Close()              { c.http.CloseIdleConnections() }
