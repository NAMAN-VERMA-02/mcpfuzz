package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
)

// serveHTTP serves /mcp on 127.0.0.1 and prints the address it picked.
func serveHTTP(c config, port string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		return err
	}
	fmt.Printf("http://%s/mcp\n", ln.Addr())
	return http.Serve(ln, &httpServer{config: c, sessions: map[string]*state{}})
}

type httpServer struct {
	config
	mu       sync.Mutex
	sessions map[string]*state // legacy sessions by Mcp-Session-Id
}

func (h *httpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !h.vulnerable { // BUG when vulnerable: any web page may call the server
		if u, err := url.Parse(o); err != nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
	}
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	var req request
	if json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" || req.Method == "" {
		reply(w, http.StatusBadRequest, fail(nil, -32600, "invalid request"))
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var p struct {
		Meta map[string]any `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &p)
	s := h.sessions[r.Header.Get("Mcp-Session-Id")]
	switch {
	case req.Method == "initialize":
		s = &state{config: h.config}
	case s == nil && h.era == "legacy":
		http.Error(w, "no session: send initialize first", http.StatusBadRequest)
		return
	case s == nil:
		s = &state{config: h.config}
		if !h.vulnerable { // BUG when vulnerable: headers are never compared with the body
			version, _ := p.Meta["io.modelcontextprotocol/protocolVersion"].(string)
			if r.Header.Get("Mcp-Method") != req.Method || (version != "" && r.Header.Get("MCP-Protocol-Version") != version) {
				reply(w, http.StatusBadRequest, fail(req.ID, -32020, "headers do not match the request body"))
				return
			}
		}
	}
	res := s.handle(req)
	if s.initialized && req.Method == "initialize" {
		id := "session-" + strconv.Itoa(len(h.sessions)+1)
		h.sessions[id] = s
		w.Header().Set("Mcp-Session-Id", id)
	}
	status := http.StatusOK
	if res.Error != nil && !s.initialized && !h.vulnerable { // BUG when vulnerable: errors come with 200
		status = http.StatusBadRequest
		if res.Error.Code == -32601 {
			status = http.StatusNotFound
		}
	}
	if req.Method == "tools/list" && res.Error == nil { // answer some requests as a stream
		b, _ := json.Marshal(res)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, ": keep-alive\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\nevent: message\ndata: %s\n\n", b)
		return
	}
	reply(w, status, res)
}

func reply(w http.ResponseWriter, status int, r response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(r)
}
