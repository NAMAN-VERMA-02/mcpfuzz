package scan

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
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
	if reached || rep.Verdict != VerdictInconclusive {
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
