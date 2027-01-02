package rpc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	switch os.Getenv("RPC_FAKE") {
	case "huge": // answers with a line over MaxMessage
		bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Println(`{"jsonrpc":"2.0","id":1,"result":{"x":"` + strings.Repeat("A", MaxMessage) + `"}}`)
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "exit":
		os.Exit(7)
	case "noread": // never reads stdin, so a big write blocks
		time.Sleep(time.Minute)
		os.Exit(0)
	case "helper": // starts a helper, then exits as soon as stdin closes
		h := exec.Command(os.Args[0])
		h.Env = append(os.Environ(), "RPC_FAKE=helper-child")
		if err := h.Start(); err != nil {
			panic(err)
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "helper-child": // holds a connection open for as long as it lives
		conn, err := net.Dial("tcp", os.Getenv("RPC_HELPER_ADDR"))
		if err != nil {
			panic(err)
		}
		time.Sleep(20 * time.Second)
		conn.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fake(t *testing.T, mode string) *Client {
	t.Setenv("RPC_FAKE", mode)
	c, err := Start([]string{os.Args[0]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestOversizedResponseIsRefused(t *testing.T) {
	c := fake(t, "huge")
	if _, err := c.Call("x", nil, 5*time.Second); err != ErrTooLarge {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestExitIsReported(t *testing.T) {
	c := fake(t, "exit")
	if _, err := c.Call("x", nil, 5*time.Second); err != ErrExited {
		t.Fatalf("got %v, want ErrExited", err)
	}
}

func TestOversizedRequestIsNotSent(t *testing.T) {
	c := fake(t, "noread")
	if _, err := c.Call("x", map[string]string{"a": strings.Repeat("A", MaxPayload)}, time.Second); err != ErrTooLarge {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestBlockedWriteTimesOut(t *testing.T) {
	c := fake(t, "noread")
	start := time.Now()
	_, err := c.Call("x", map[string]string{"a": strings.Repeat("A", MaxPayload/2)}, 500*time.Millisecond)
	if err != ErrTimeout || time.Since(start) > 5*time.Second {
		t.Fatalf("got %v after %s, want ErrTimeout promptly", err, time.Since(start))
	}
}

// A server often starts helpers: npx starts node, uv starts python. They must not
// outlive the scan, even when the server itself has already exited.
func TestCloseKillsWhatTheServerStarted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("RPC_HELPER_ADDR", ln.Addr().String())
	c := fake(t, "helper")
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.Accept() // the helper is running
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	c.Close()
	t.Logf("Close took %s", time.Since(start))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the helper process survived Close")
	}
}

// A server that never stops refusing must not make every later call wait as well.
func TestRateLimitIsWaitedForOnce(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c, err := DialHTTP(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		var none *NoRPCError
		if _, err := c.Call("ping", nil, time.Second); !errors.As(err, &none) || none.Status != 429 {
			t.Fatalf("got %v", err)
		}
	}
	if asked != 4+1+1 {
		t.Errorf("asked %d times, want 4 for the first call and 1 for each later one", asked)
	}
}
