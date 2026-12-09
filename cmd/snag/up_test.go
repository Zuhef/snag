package main

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// fakeSignals replaces notifySignals for one test and returns a function
// that delivers a signal to the command under test.
func fakeSignals(t *testing.T) func(os.Signal) {
	t.Helper()
	got := make(chan chan<- os.Signal, 1)
	prev := notifySignals
	notifySignals = func(ch chan<- os.Signal) func() {
		got <- ch
		return func() {}
	}
	t.Cleanup(func() { notifySignals = prev })
	var ch chan<- os.Signal
	return func(s os.Signal) {
		if ch == nil {
			select {
			case ch = <-got:
			case <-time.After(10 * time.Second):
				t.Fatal("command never subscribed to signals")
			}
		}
		ch <- s
	}
}

// waitFor polls out until it contains want.
func waitFor(t *testing.T, out *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("output never contained %q:\n%s", want, out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUpInProcess(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	echo := startEcho(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\nproxies:\n  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: \""+echo+"\"}\n  - {name: off, protocol: tcp, listen: 127.0.0.1:0, upstream: \""+echo+"\", enabled: false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("t", 43)
	t.Setenv(client.EnvToken, tok)

	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", cfg, "--api", ":0", "--no-ui", "--seed", "5", "--log-level", "debug"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: 5")
	text := out.String()
	if strings.Contains(text, "Dashboard") || !strings.Contains(text, "API: http://127.0.0.1:") {
		t.Fatalf("output:\n%s", text)
	}
	if !strings.Contains(text, "disabled") || !strings.Contains(text, "listening") {
		t.Fatalf("proxy table:\n%s", text)
	}
	// A token from SNAG_TOKEN is used as is and never written.
	line := strings.SplitN(text, "\n", 2)[0]
	t.Setenv(client.EnvAPI, strings.TrimPrefix(line, "API: "))
	if out := mustCLI(t, "proxy", "ls"); !strings.Contains(out, "echo") {
		t.Fatalf("proxy ls: %q", out)
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "token")); !os.IsNotExist(err) {
		t.Fatalf("token file written for a SNAG_TOKEN token: %v", err)
	}
	if strings.Contains(errb.String(), tok) {
		t.Fatal("token logged")
	}

	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop within 5s")
	}
	if !strings.Contains(errb.String(), "shutting down") {
		t.Fatalf("logs:\n%s", errb.String())
	}
}

func TestUpForcedExit(t *testing.T) {
	isolateHome(t)
	send := fakeSignals(t)
	var forced []int
	prev := forceExit
	forceExit = func(code int) { forced = append(forced, code) }
	t.Cleanup(func() { forceExit = prev })

	// A connection in flight keeps the engine's shutdown grace busy, so
	// the second signal arrives while snag is still stopping.
	echo := startEcho(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\nproxies:\n  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: \""+echo+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", cfg, "--api", "127.0.0.1:0"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	var addr string
	for _, l := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "echo" {
			addr = f[2]
		}
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}

	send(syscall.SIGINT)
	time.Sleep(100 * time.Millisecond)
	send(syscall.SIGINT)
	select {
	case code := <-done:
		if code != 128+int(syscall.SIGINT) || len(forced) != 1 || forced[0] != code {
			t.Fatalf("exit %d, forced %v", code, forced)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no forced exit")
	}
	if !strings.Contains(errb.String(), "again, exiting now") {
		t.Fatalf("stderr:\n%s", errb.String())
	}
	// Let the abandoned shutdown finish before the test's cleanups run.
	conn.Close()
	time.Sleep(2500 * time.Millisecond)
}

func TestUpFailures(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "up", "-c", bad); r.code != 1 || !strings.Contains(r.stderr, "version") {
		t.Fatalf("bad config: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "up", "-c", filepath.Join(dir, "missing.yaml")); r.code != 1 {
		t.Fatalf("missing config: exit %d", r.code)
	}
	// The API port is taken.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if r := runCLI(t, "up", "--api", ln.Addr().String(), "--no-ui"); r.code != 1 || !strings.Contains(r.stderr, "listen") {
		t.Fatalf("port in use: exit %d %q", r.code, r.stderr)
	}
	// A non-loopback API needs --allow-remote-api.
	if r := runCLI(t, "up", "--api", "0.0.0.0:0", "--no-ui"); r.code != 1 {
		t.Fatalf("remote API: exit %d %q", r.code, r.stderr)
	}
}

// A snag up that fails to start (API or proxy port taken, as when snag
// already runs) must not replace the token file of the running instance.
func TestUpFailureKeepsTokenFile(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	tokFile := filepath.Join(home, "snag", "token")
	if err := os.MkdirAll(filepath.Dir(tokFile), 0o700); err != nil {
		t.Fatal(err)
	}
	const running = "running-instance-token-0123456789abcdef0123456"
	if err := os.WriteFile(tokFile, []byte(running+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if r := runCLI(t, "up", "--api", ln.Addr().String(), "--no-ui"); r.code != 1 {
		t.Fatalf("API port in use: exit %d %q", r.code, r.stderr)
	}
	if tok, err := client.ReadToken(tokFile); err != nil || tok != running {
		t.Fatalf("token file replaced by a snag up whose API port was taken (err %v)", err)
	}
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\nproxies:\n  - {name: p, protocol: tcp, listen: \""+ln.Addr().String()+"\", upstream: \"127.0.0.1:1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui"); r.code != 1 {
		t.Fatalf("proxy port in use: exit %d %q", r.code, r.stderr)
	}
	if tok, err := client.ReadToken(tokFile); err != nil || tok != running {
		t.Fatalf("token file replaced by a snag up whose proxy port was taken (err %v)", err)
	}
}

func TestUpDashboardURLEscapesToken(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	tok := "abc+def&ghi%41#jkl=mno"
	t.Setenv(client.EnvToken, tok)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "--api", "127.0.0.1:0"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	var dash string
	for _, l := range strings.Split(out.String(), "\n") {
		if s, ok := strings.CutPrefix(l, "Dashboard: "); ok {
			dash = s
		}
	}
	u, err := url.Parse(dash)
	if err != nil || u.Query().Get("t") != tok || u.Fragment != "" {
		t.Fatalf("dashboard URL %q: %v (token %q)", dash, err, u.Query().Get("t"))
	}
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
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop")
	}
}

// TestUpAPIFlagInConfig checks that --api overrides api.listen in the
// running config, so export reports the address snag was told to use.
func TestUpAPIFlagInConfig(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\napi: {listen: \"127.0.0.1:1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", cfg, "--api", ":0", "--no-ui"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	line := strings.SplitN(out.String(), "\n", 2)[0]
	t.Setenv(client.EnvAPI, strings.TrimPrefix(line, "API: "))
	exported := runCLI(t, "export")
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop within 5s")
	}
	if exported.code != 0 || !strings.Contains(exported.stdout, "listen: 127.0.0.1:0\n") {
		t.Fatalf("export: exit %d %q\n%s", exported.code, exported.stderr, exported.stdout)
	}
}

// TestUpKeepsExpectInert: snag up does not evaluate an expect block; it
// says so once and keeps the block through GET and PUT of the config.
func TestUpKeepsExpectInert(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	doc := "version: 1\nexpect:\n  fail_unfired: true\n  rules: [{name: later, min_fired: 0}]\n  proxies: [{name: api, max_error_rate: 0.5, max_latency: [{quantile: 0.99, max_ms: 250}]}]\n"
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", cfg, "--api", ":0", "--no-ui"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed:")
	line := strings.SplitN(out.String(), "\n", 2)[0]
	t.Setenv(client.EnvAPI, strings.TrimPrefix(line, "API: "))
	if n := strings.Count(errb.String(), "expect block is only evaluated by snag run"); n != 1 {
		t.Fatalf("info logged %d times:\n%s", n, errb.String())
	}
	exported := mustCLI(t, "export")
	if !strings.Contains(exported, "max_error_rate: 0.5") || !strings.Contains(exported, "min_fired: 0") {
		t.Fatalf("export lost the expect block:\n%s", exported)
	}
	p := filepath.Join(t.TempDir(), "back.yaml")
	if err := os.WriteFile(p, []byte(exported), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "import", "-f", p)
	if again := mustCLI(t, "export"); again != exported {
		t.Fatalf("export after import differs:\n%s\nwas\n%s", again, exported)
	}
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop within 5s")
	}
}
