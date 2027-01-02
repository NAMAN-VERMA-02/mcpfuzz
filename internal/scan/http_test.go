package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func httpServer(t *testing.T, name, era string) Target {
	t.Helper()
	cmd := exec.Command(filepath.Join(bins, name), "-http", "0", "-era", era)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	url := strings.TrimSpace(line)
	return Target{Display: []string{url}, URL: url}
}

// The calibration over HTTP: same two servers, same eras, no false finding on the
// fixed one and every planted transport bug found on the vulnerable one.
func TestHTTPTellsControlsApart(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		fixed := run(t, httpServer(t, "fixed", era), Options{})
		if fixed.Verdict != VerdictPass || fixed.Era != era || fixed.Transport != "http" || len(fixed.Tools) != 4 {
			t.Errorf("fixed/%s: %s, era %s, %d tools\n%s", era, fixed.Verdict, fixed.Era, len(fixed.Tools), dump(fixed))
		}
		if has(fixed, "http.origin", Suspicious) || !has(fixed, "http.origin", Pass) {
			t.Errorf("fixed/%s: Origin check did not pass\n%s", era, dump(fixed))
		}
		bad := run(t, httpServer(t, "vulnerable", era), Options{})
		want := []string{"http.origin"}
		if era == "modern" {
			want = append(want, "http.header-mismatch", "http.missing-header", "modern.missing-meta", "modern.unsupported-version")
		}
		for _, id := range want {
			if !has(bad, id, Finding) {
				t.Errorf("vulnerable/%s: %s not found\n%s", era, id, dump(bad))
			}
		}
	}
}

// httpFake answers every POST with the same status and body.
func httpFake(t *testing.T, status int, body string) Target {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return Target{URL: srv.URL}
}

func TestLoginIsNamedAsTheReason(t *testing.T) {
	for _, body := range []string{`{"error":"invalid_token"}`, "", `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized"}}`} {
		rep := run(t, httpFake(t, 401, body), Options{})
		if !has(rep, "start.login", Inconclusive) || rep.Verdict != VerdictCouldNotRun {
			t.Errorf("HTTP 401 with %q\n%s", body, dump(rep))
		}
	}
}

// Each of these is correct by the spec, and each once got a FINDING.
func TestCorrectHTTPServers(t *testing.T) {
	for mode, want := range map[string]struct{ verdict, check string }{
		"ping":        {VerdictPass, ""}, // asks the client for a ping before it answers
		"initping":    {VerdictPass, ""}, // also before it answers initialize, and insists on the session
		"batch":       {VerdictPass, ""}, // puts a JSON-RPC batch on the event stream, as 2025-03-26 allows
		"poll":        {VerdictPass, ""}, // closes the stream, and the client has to ask for the rest
		"expire":      {VerdictPass, ""}, // ends a session after three requests
		"rate":        {VerdictPass, ""}, // answers 429 when asked too fast
		"rate-notify": {VerdictPass, ""}, // also to a notification
		"busy":        {VerdictCouldNotRun, "http.rate-limit"},
		"login":       {VerdictInconclusive, "start.login"}, // lets everyone connect, and wants a login for the tools
		"host":        {VerdictCouldNotRun, "http.refused"}, // knows itself under another name
		"host-tools":  {VerdictInconclusive, "http.refused"},
	} {
		t.Run(mode, func(t *testing.T) {
			pong := make(chan bool, 1)
			var last time.Time
			var rest string
			refused, sessions, asked := false, 0, 0
			const sessionID = "Mcp-Session-Id"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Result json.RawMessage `json:"result"`
				}
				_ = json.NewDecoder(r.Body).Decode(&q)
				if q.Method == "" && string(q.ID) == `"from-server"` && string(q.Result) == "{}" &&
					(mode != "initping" || r.Header.Get(sessionID) == "1" && r.Header.Get("MCP-Protocol-Version") != "2026-07-28") {
					pong <- true
				}
				if mode == "initping" || mode == "expire" {
					if q.Method == "initialize" {
						sessions++
						asked = 0
						w.Header().Set(sessionID, strconv.Itoa(sessions))
					} else if asked++; r.Header.Get(sessionID) != strconv.Itoa(sessions) || mode == "expire" && asked > 3 {
						w.WriteHeader(http.StatusNotFound)
						fmt.Fprint(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Session not found"}}`)
						return
					}
				}
				switch {
				case r.Method == http.MethodGet && r.Header.Get("Last-Event-ID") == "e1":
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "id: e2\ndata: %s\n\n", rest)
					return
				case mode == "host", mode == "host-tools" && q.Method == "tools/list":
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Invalid Host: 127.0.0.1"}}`)
					return
				case mode == "rate-notify" && q.ID == nil && !refused:
					refused = true
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				case r.Header.Get("Origin") != "":
					w.WriteHeader(http.StatusForbidden)
					return
				case q.Method == "" || q.ID == nil:
					w.WriteHeader(http.StatusAccepted)
					return
				case mode == "busy" || mode == "rate" && time.Since(last) < 50*time.Millisecond:
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				case mode == "login" && q.Method == "tools/list":
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				last = time.Now()
				answer := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,%s}`, q.ID, map[string]string{
					"initialize": `"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"s"}}`,
					"ping":       `"result":{}`,
					"tools/list": `"result":{"tools":[{"name":"t","inputSchema":{"type":"object"}}]}`,
					"":           "",
				}[q.Method])
				if strings.HasSuffix(answer, ",}") {
					answer = fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"no"}}`, q.ID)
				}
				if mode != "initping" && (q.Method == "initialize" || mode != "ping" && mode != "batch" && mode != "poll") {
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, answer)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if mode == "poll" {
					rest = answer
					fmt.Fprint(w, "id: e1\nretry: 10\ndata: \n\n")
					return
				}
				if mode == "batch" {
					fmt.Fprintf(w, "data: [{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"},%s]\n\n", answer)
					return
				}
				fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":\"from-server\",\"method\":\"ping\"}\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-pong:
					fmt.Fprintf(w, "data: %s\n\n", answer)
				case <-r.Context().Done():
				}
			}))
			defer srv.Close()
			rep := run(t, Target{URL: srv.URL}, Options{Timeout: time.Second})
			if rep.Verdict != want.verdict || want.check != "" && !has(rep, want.check, Inconclusive) {
				t.Errorf("got %s, want %v\n%s", rep.Verdict, want, dump(rep))
			}
			if strings.HasPrefix(mode, "host") && !strings.Contains(dump(rep), "Invalid Host: 127.0.0.1") {
				t.Errorf("the server's own reason is missing\n%s", dump(rep))
			}
		})
	}
}

func TestConnectionErrorIsNamed(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	rep := run(t, Target{URL: strings.Replace(srv.URL, "http:", "https:", 1)}, Options{})
	if s := dump(rep); !strings.Contains(s, "server gave HTTP response to HTTPS client") || strings.Contains(s, "program") {
		t.Errorf("there is no program that could exit\n%s", s)
	}
}

func TestNothingListens(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	_, err := Run(Target{Display: []string{srv.URL}, URL: srv.URL}, Options{})
	if err == nil || !strings.Contains(err.Error(), "no server answers at "+srv.URL) {
		t.Errorf("got %v", err)
	}
}

// The Python SDK 2.x refuses contradicting headers with HTTP 400 and its own code.
func TestRefusalWithAnotherCodeIsNoFinding(t *testing.T) {
	s := &session{t: httpFake(t, 400, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Missing session ID"}}`), era: "modern", method: "tools/list",
		opt: Options{Timeout: time.Second}, hide: hider(nil)}
	s.httpChecks()
	for _, c := range s.checks {
		if c.Status == Finding {
			t.Errorf("refused, so not accepted: %+v", c)
		}
	}
	if len(s.checks) < 4 {
		t.Errorf("only %d checks ran", len(s.checks))
	}
}

// The official JavaScript SDK (createMcpExpressApp) stops DNS rebinding with the Host
// header and ignores Origin. No web page can reach such a server, so it gets no finding.
func TestHostCheckAlsoStopsRebinding(t *testing.T) {
	for _, checksHost := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if checksHost && !strings.HasPrefix(r.Host, "127.0.0.1") {
				http.Error(w, "Invalid Host", http.StatusForbidden)
				return
			}
			var q struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			result := map[string]string{
				"initialize": `"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"s"}}`,
				"ping":       `"result":{}`,
				"tools/list": `"result":{"tools":[{"name":"t","inputSchema":{"type":"object"}}]}`,
			}[q.Method]
			if result == "" {
				result = `"error":{"code":-32601,"message":"no"}`
			}
			if q.ID == nil {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,%s}`, q.ID, result)
		}))
		defer srv.Close()
		want, verdict := Finding, VerdictFindings
		if checksHost {
			want, verdict = Suspicious, VerdictPass
		}
		rep := run(t, Target{URL: srv.URL}, Options{})
		if !has(rep, "http.origin", want) || rep.Verdict != verdict {
			t.Errorf("checks Host %v: want %s\n%s", checksHost, want, dump(rep))
		}
	}
}

// Rebinding gives a web page what only this machine or network can reach. A public
// server is open to everyone anyway, and may accept every site on purpose.
func TestOnlyPrivateServersCanBeRebound(t *testing.T) {
	for url, want := range map[string]bool{
		"http://127.0.0.1:3000/mcp": true, "http://localhost:3000/mcp": true, "http://[::1]:3000/mcp": true,
		"http://192.168.1.5/mcp": true, "http://0.0.0.0:3000/mcp": true, "https://8.8.8.8/mcp": false,
	} {
		if got := private(url); got != want {
			t.Errorf("private(%s) = %v", url, got)
		}
	}
}

func TestHTTPActiveIsNeverRun(t *testing.T) {
	rep := run(t, httpServer(t, "fixed", "modern"), Options{Active: true, AllowTools: allTools})
	if rep.Verdict != VerdictInconclusive || !has(rep, "active", Inconclusive) {
		t.Fatalf("active mode over HTTP gave %s\n%s", rep.Verdict, dump(rep))
	}
}

func TestHTTPNeverFollowsARedirect(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	rep := run(t, Target{URL: srv.URL}, Options{Timeout: 2 * time.Second})
	if reached || rep.Verdict != VerdictCouldNotRun {
		t.Fatalf("redirect followed: %v, verdict %s", reached, rep.Verdict)
	}
}

func TestHTTPServerThatHangsOrIsGone(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "server/discover") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{}}}`)
			return
		}
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(stop)
	rep := run(t, Target{URL: srv.URL}, Options{Timeout: 300 * time.Millisecond})
	if !has(rep, "modern.missing-meta", Finding) || !strings.Contains(dump(rep), "hang") {
		t.Fatalf("a hang was not reported\n%s", dump(rep))
	}
	if _, err := Run(Target{URL: "http://127.0.0.1:1/mcp"}, Options{Timeout: time.Second}); err == nil {
		t.Fatal("a server that is not there was scanned")
	}
}
