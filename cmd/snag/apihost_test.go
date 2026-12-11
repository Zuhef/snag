package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// hostRecorder is a fake API that records the Host header of the last
// request and answers with no proxies.
func hostRecorder(t *testing.T) (url string, last func() string) {
	t.Helper()
	var mu sync.Mutex
	host := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		host = r.Host
		mu.Unlock()
		if r.URL.Path == "/v1/proxies" {
			_, _ = io.WriteString(w, `[]`)
			return
		}
		_, _ = io.WriteString(w, `{"proxies":[]}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() string {
		mu.Lock()
		defer mu.Unlock()
		h := host
		host = ""
		return h
	}
}

func TestAPIHostReachesClient(t *testing.T) {
	isolateHome(t)
	t.Setenv(client.EnvToken, strings.Repeat("h", 43))
	url, last := hostRecorder(t)
	direct := strings.TrimPrefix(url, "http://")

	for _, c := range []struct {
		name, env string
		args      []string
		want      string
	}{
		{"none", "", []string{"health", "--api", url}, direct},
		{"flag", "", []string{"health", "--api", url, "--api-host", "localhost:8475"}, "localhost:8475"},
		{"env", "[::1]:8475", []string{"health", "--api", url}, "[::1]:8475"},
		{"flag beats env", "[::1]:8475", []string{"health", "--api", url, "--api-host", "127.0.0.1:8475"}, "127.0.0.1:8475"},
		{"flag beats invalid env", "evil.example:1", []string{"health", "--api", url, "--api-host", "127.0.0.1:8475"}, "127.0.0.1:8475"},
		{"group command", "", []string{"proxy", "ls", "--api", url, "--api-host", "localhost:8475"}, "localhost:8475"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(client.EnvAPIHost, c.env)
			r := runCLI(t, c.args...)
			if r.code != 0 {
				t.Fatalf("exit %d stderr %q", r.code, r.stderr)
			}
			if got := last(); got != c.want {
				t.Fatalf("Host %q, want %q", got, c.want)
			}
		})
	}

	// Without --api the base URL comes from SNAG_API and the Host from
	// the flag or SNAG_API_HOST all the same.
	t.Setenv(client.EnvAPI, url)
	t.Setenv(client.EnvAPIHost, "localhost:8475")
	if r := runCLI(t, "health"); r.code != 0 || last() != "localhost:8475" {
		t.Fatalf("env only: exit %d stderr %q", r.code, r.stderr)
	}
	t.Setenv(client.EnvAPIHost, "evil.example:1")
	if r := runCLI(t, "health", "--api-host", "127.0.0.1:8475"); r.code != 0 || last() != "127.0.0.1:8475" {
		t.Fatalf("flag over invalid env: exit %d stderr %q", r.code, r.stderr)
	}
}

func TestAPIHostInvalid(t *testing.T) {
	isolateHome(t)
	url, last := hostRecorder(t)
	const rule = ": must be 127.0.0.1:PORT, localhost:PORT or [::1]:PORT\n"
	// Checked before the token is looked for: no token is set here.
	for _, v := range []string{"example.com:8475", "127.0.0.1", "127.0.0.1:0", "[127.0.0.1]:8475", "127.0.0.1:8475\r\nX: y"} {
		r := runCLI(t, "health", "--api", url, "--api-host", v)
		if r.code != codeUsage || r.stderr != "snag: --api-host"+rule {
			t.Errorf("--api-host %q: exit %d stderr %q", v, r.code, r.stderr)
		}
		t.Setenv(client.EnvAPIHost, v)
		r = runCLI(t, "health", "--api", url)
		if r.code != codeFailure || r.stderr != "snag: $SNAG_API_HOST"+rule {
			t.Errorf("SNAG_API_HOST %q: exit %d stderr %q", v, r.code, r.stderr)
		}
		t.Setenv(client.EnvAPIHost, "")
	}
	if h := last(); h != "" {
		t.Fatalf("a request was sent with Host %q", h)
	}
}

// snag tui builds its client like every client command, so --api-host
// reaches the TUI's client.
func TestTUIAPIHost(t *testing.T) {
	isolateHome(t)
	t.Setenv(client.EnvToken, strings.Repeat("h", 43))
	url, last := hostRecorder(t)
	prev := runTUI
	t.Cleanup(func() { runTUI = prev })
	runTUI = func(ctx context.Context, c *client.Client) error {
		_, err := c.State(ctx)
		return err
	}
	if r := runCLI(t, "tui", "--api", url, "--api-host", "localhost:8475"); r.code != 0 || last() != "localhost:8475" {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
}
