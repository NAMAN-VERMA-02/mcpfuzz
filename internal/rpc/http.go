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
type NoRPCError struct {
	Status int
	Body   string // the start of what it answered instead
}

func (e *NoRPCError) Error() string {
	return fmt.Sprintf("HTTP %d without a JSON-RPC response", e.Status)
}

const maxBody = 300 // bytes of an answer that is not MCP

// HTTPClient speaks MCP over Streamable HTTP to a server that is already running.
// It never follows redirects, so it only ever talks to the address it was given.
type HTTPClient struct {
	url     string
	http    *http.Client
	nextID  int
	session string // Mcp-Session-Id, which only legacy servers assign
	version string // the negotiated legacy version, sent once initialize has answered
	broken  error  // why the last connection failed
	limited bool   // the server still answered 429 after waiting, so waiting again is no use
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
	resp, cancel, err := c.sendPatiently(body, c.headers(method, params), 5*time.Second)
	if err != nil {
		return err
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		text, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		return fmt.Errorf("%s was refused: %w", method, &NoRPCError{resp.StatusCode, string(text)})
	}
	return nil
}

// send posts the body, or gets when there is none.
func (c *HTTPClient) send(body []byte, headers map[string]string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	if len(body) > MaxPayload {
		return nil, nil, ErrTooLarge
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	method := http.MethodPost
	if body == nil {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		if k == "Host" {
			req.Host = v // net/http ignores a Host header
		} else if v != "" {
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
		c.broken = err
		var inner *url.Error
		if errors.As(err, &inner) {
			c.broken = inner.Err // without the address
		}
		return nil, nil, ErrExited // refused or reset: the server is gone or its handler crashed
	}
	return resp, cancel, nil
}

// sendPatiently is send for a server that may answer 429 for a while.
func (c *HTTPClient) sendPatiently(body []byte, headers map[string]string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	resp, cancel, err := c.send(body, headers, timeout)
	for try := 0; err == nil && resp.StatusCode == http.StatusTooManyRequests && !c.limited; try++ {
		if c.limited = try == 3; c.limited {
			break
		}
		wait, perr := strconv.Atoi(resp.Header.Get("Retry-After"))
		if perr != nil {
			wait = 1
		}
		resp.Body.Close()
		cancel()
		time.Sleep(time.Duration(min(max(wait, 0), 5))*time.Second + 100*time.Millisecond)
		resp, cancel, err = c.send(body, headers, timeout)
	}
	return resp, cancel, err
}

func (c *HTTPClient) post(body []byte, headers map[string]string, want string, timeout time.Duration) (*Message, *http.Response, error) {
	resp, cancel, err := c.sendPatiently(body, headers, timeout)
	if err != nil {
		return nil, nil, err
	}
	defer cancel()
	defer resp.Body.Close()
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		c.session = id // the server may ask for something before it ends this answer
	}
	var m *Message
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		m, err = c.readStream(resp.Body, time.Now().Add(timeout))
	} else {
		m, err = readBody(resp.Body)
	}
	if err != nil {
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			err = ErrTimeout
		}
		var none *NoRPCError
		if errors.As(err, &none) {
			none.Status = resp.StatusCode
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
	if m := response(raw, nil); m != nil {
		return m, nil
	}
	return nil, &NoRPCError{Body: string(raw[:min(len(raw), maxBody)])}
}

// response returns the response in a body or event, or nil. Requests go to onRequest.
func response(raw []byte, onRequest func(*Message)) *Message {
	for _, one := range split(raw) {
		m := &Message{Raw: one, Batched: len(one) != len(raw)}
		switch {
		case json.Unmarshal(one, m) != nil:
		case m.Result != nil || m.Error != nil:
			return m
		case m.Method != "" && len(m.ID) > 0 && onRequest != nil:
			onRequest(m)
		}
	}
	return nil
}

// answerServer posts the answer to a request the server put on an event stream.
func (c *HTTPClient) answerServer(m *Message, timeout time.Duration) {
	if resp, cancel, err := c.send(serverAnswer(m), c.sessionHeaders(), timeout); err == nil {
		resp.Body.Close()
		cancel()
	}
}

// sessionHeaders identify the client of a legacy server. Empty ones are not sent.
func (c *HTTPClient) sessionHeaders() map[string]string {
	return map[string]string{"MCP-Protocol-Version": c.version, "Mcp-Session-Id": c.session}
}

// readStream returns the response on an SSE stream. A 2025-11-25 server may close the
// stream after an event id; the client then asks for the rest, until the time is up.
func (c *HTTPClient) readStream(body io.Reader, until time.Time) (*Message, error) {
	at := position{retry: time.Second}
	onRequest := func(q *Message) { c.answerServer(q, time.Until(until)) }
	m, err := readEvents(body, &at, onRequest)
	for {
		var none *NoRPCError
		if !errors.As(err, &none) || at.lastID == "" {
			return m, err
		}
		if time.Until(until) < at.retry {
			return nil, ErrTimeout
		}
		time.Sleep(max(at.retry, 100*time.Millisecond))
		headers := c.sessionHeaders()
		headers["Last-Event-ID"] = at.lastID
		resp, cancel, serr := c.send(nil, headers, time.Until(until))
		if serr != nil {
			return nil, serr
		}
		if resp.StatusCode == http.StatusOK {
			m, err = readEvents(resp.Body, &at, onRequest)
		} else {
			at.lastID = "" // it cannot be resumed, so the stream just ended too early
		}
		resp.Body.Close()
		cancel()
	}
}

// position is how far an SSE stream was read, and how long to wait before asking again.
type position struct {
	lastID string
	retry  time.Duration
}

// readEvents returns the first response on an SSE stream; notifications and requests
// from the server may precede it.
func readEvents(r io.Reader, at *position, onRequest func(*Message)) (*Message, error) {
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
		if rest, ok := bytes.CutPrefix(line, []byte("id:")); ok {
			at.lastID = string(trimSpace(rest))
		}
		if rest, ok := bytes.CutPrefix(line, []byte("retry:")); ok {
			if ms, err := strconv.Atoi(string(trimSpace(rest))); err == nil && ms >= 0 {
				at.retry = time.Duration(min(ms, 3_600_000)) * time.Millisecond
			}
		}
		if (err != nil || len(trimSpace(line)) == 0) && len(data) > 0 {
			if m := response(trimSpace(data), onRequest); m != nil {
				return m, nil
			}
			data = nil
		}
		if err == io.EOF {
			return nil, &NoRPCError{}
		}
		if err != nil {
			return nil, err
		}
	}
}

// SendRaw posts a body as is and returns the response, if there is one.
func (c *HTTPClient) SendRaw(line []byte, timeout time.Duration) (*Message, error) {
	m, _, err := c.post(line, c.sessionHeaders(), "null", timeout)
	return m, err
}

// HasSession reports whether the server gave this client a session, which it may end.
func (c *HTTPClient) HasSession() bool { return c.session != "" }

// Broken says why the last connection failed.
func (c *HTTPClient) Broken() error { return c.broken }

// The rest of the client interface is about a child process, which HTTP does not have.

func (c *HTTPClient) Ignore(string)       {}
func (c *HTTPClient) Late() *Message      { return nil }
func (c *HTTPClient) Alive() bool         { return true }
func (c *HTTPClient) Junk() (int, string) { return 0, "" }
func (c *HTTPClient) Stderr() string      { return "" }
func (c *HTTPClient) Close()              { c.http.CloseIdleConnections() }
