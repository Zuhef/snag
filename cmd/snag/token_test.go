package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// TestClientCommandsNeverPrintToken runs every client command, successful
// and failing, at debug log level and checks that the API token never
// appears in its output (only snag up's dashboard line may print it).
func TestClientCommandsNeverPrintToken(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	tok := os.Getenv(client.EnvToken)
	if tok == "" {
		t.Fatal("startInstance set no token")
	}
	ruleFile := filepath.Join(home, "rule.yaml")
	if err := os.WriteFile(ruleFile, []byte("name: fromfile\nproxy: web\nactions: [drop]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exported := filepath.Join(home, "export.yaml")
	mockFile := filepath.Join(home, "mock.yaml")
	routeFile := filepath.Join(home, "route.yaml")
	if err := os.WriteFile(routeFile, []byte("responses: [{body: y}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := [][]string{
		{"proxy", "ls"}, {"proxy", "ls", "--json"},
		{"proxy", "add", "--name", "x", "--protocol", "tcp", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1"},
		{"proxy", "disable", "x"}, {"proxy", "enable", "x"}, {"proxy", "rm", "x"}, {"proxy", "rm", "missing"},
		{"rule", "ls"}, {"rule", "ls", "--json"}, {"rule", "get", "slow"}, {"rule", "get", "slow", "--json"},
		{"rule", "get", "missing"}, {"rule", "set", "slow", "actions[0].delay.ms=5"},
		{"rule", "set", "slow", "actions[0].abort.status=999"},
		{"rule", "add", "-f", ruleFile}, {"rule", "add", "--preset", "3g", "--proxy", "raw", "--name", "mobile"},
		{"rule", "add", "--name", "bad", "--proxy", "web", "--action", "abort.status=999"},
		{"rule", "off", "slow"}, {"rule", "on", "slow"}, {"rule", "rm", "fromfile"},
		{"preset", "ls"}, {"preset", "ls", "--json"}, {"preset", "apply", "nope", "--proxy", "web"},
		{"panic"}, {"panic", "on"}, {"panic", "off"},
		{"log"}, {"log", "--json"}, {"export"}, {"export", "-o", exported}, {"import", "-f", exported},
		{"reset"}, {"tui"},
		{"mock", "add", "--proxy", "web", "--name", "m", "--body", "x"}, {"mock", "ls", "--proxy", "web"},
		{"mock", "ls", "--proxy", "web", "--json"}, {"mock", "get", "--proxy", "web", "m"},
		{"mock", "set", "--proxy", "web", "m", "responses[0].status=201"}, {"mock", "off", "--proxy", "web", "m"},
		{"mock", "on", "--proxy", "web", "m"}, {"mock", "block", "--proxy", "web", "on"}, {"mock", "export", "--proxy", "web"},
		{"mock", "replace", "--proxy", "web", "m", "-f", routeFile}, {"mock", "export", "--proxy", "web", "-o", mockFile},
		{"mock", "import", "--proxy", "web", "-f", mockFile}, {"mock", "import", "--proxy", "web", "-f", routeFile},
		{"mock", "reset", "--proxy", "web"}, {"mock", "reload", "--proxy", "web"}, {"mock", "rm", "--proxy", "web", "m"},
		{"mock", "drop", "--proxy", "web"}, {"mock", "ls", "--proxy", "web"},
		{"proxy", "ls", "--api", strings.TrimPrefix(in.baseURL(), "http://")},
	}
	for _, args := range cmds {
		r := runCLI(t, append([]string{"--log-level", "debug"}, args...)...)
		if strings.Contains(r.stdout, tok) || strings.Contains(r.stderr, tok) {
			t.Errorf("snag %s printed the token:\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.stdout, r.stderr)
		}
	}
	// With a wrong token too.
	t.Setenv(client.EnvToken, tok+"x")
	r := runCLI(t, "proxy", "ls")
	if r.code == 0 || strings.Contains(r.stdout+r.stderr, tok) {
		t.Errorf("wrong token: exit %d, output %q %q", r.code, r.stdout, r.stderr)
	}
}

// TestUpPrintsTokenOnce checks that snag up prints the token exactly once,
// in the dashboard line, and never logs it, even at debug level and after
// the dashboard URL has been used.
func TestUpPrintsTokenOnce(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "--api", "127.0.0.1:0", "--log-level", "debug"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	tok, err := client.ReadToken(filepath.Join(home, "snag", "token"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.EnvToken, "")
	var dash string
	for _, l := range strings.Split(out.String(), "\n") {
		if s, ok := strings.CutPrefix(l, "Dashboard: "); ok {
			dash = s
			t.Setenv(client.EnvAPI, strings.SplitN(s, "/auth", 2)[0])
		}
	}
	// Log in with the dashboard URL, as a browser would.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(dash)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	hc.CloseIdleConnections()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET dashboard URL: %s", resp.Status)
	}
	// A client command reading the token file, then the log stream.
	mustCLI(t, "proxy", "ls")
	mustCLI(t, "log")
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop")
	}
	if n := strings.Count(out.String(), tok); n != 1 {
		t.Fatalf("token printed %d times on stdout:\n%s", n, out.String())
	}
	if line := strings.SplitN(out.String(), "\n", 2)[0]; !strings.HasPrefix(line, "Dashboard: ") || !strings.Contains(line, tok) {
		t.Fatalf("first line %q is not the dashboard line with the token", line)
	}
	if strings.Contains(errb.String(), tok) {
		t.Fatalf("token logged:\n%s", errb.String())
	}
}
