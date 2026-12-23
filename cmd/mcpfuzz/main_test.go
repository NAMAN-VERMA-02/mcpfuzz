package main

import (
	"io"
	"strings"
	"testing"
)

// Active mode must refuse to start unless every authorisation flag is given.
func TestActiveNeedsEveryFlag(t *testing.T) {
	for _, args := range []string{
		"--active -- srv",
		"--active --allow-tools a --allowed-root /work -- srv",
		"--active --allow-tools a --i-own-this-target -- srv",
		"--active --allowed-root /work --i-own-this-target -- srv",
		"--allow-tools a -- srv",
		"--active --allow-tools a --allowed-root /work --i-own-this-target",
		"-- srv", // no --image and no --run-on-host: never run a server on the host silently
		"--run-on-host --image img -- srv",
		"--url http://127.0.0.1:1/mcp -- srv",
		"--url http://127.0.0.1:1/mcp --run-on-host",
		"--url http://127.0.0.1:1/mcp --active --allow-tools a --allowed-root /work --i-own-this-target",
	} {
		if code := run(strings.Fields(args), io.Discard, io.Discard); code != 3 {
			t.Errorf("%q: exit %d, want 3", args, code)
		}
	}
}

// A server on another machine is only scanned when the user vouches for it.
func TestRemoteURLNeedsTheOwnerFlag(t *testing.T) {
	for raw, ok := range map[string]bool{
		"http://localhost:3000/mcp":         true,
		"http://127.0.0.1:3000/mcp":         true,
		"http://[::1]:3000/mcp":             true,
		"https://mcp.example.com/mcp":       false,
		"http://192.168.1.5/mcp":            false,
		"http://localhost.example.com/mcp":  false,
		"http://127.0.0.1@evil.example/mcp": false,
		"file:///etc/passwd":                false,
		"localhost:3000":                    false,
	} {
		if err := checkURL(raw, false); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if err := checkURL("https://mcp.example.com/mcp", true); err != nil {
		t.Error(err)
	}
}
