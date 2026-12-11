package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// stateStub serves GET /v1/state with st to requests carrying the Bearer
// token tok, the way the control API answers, and counts the requests.
func stateStub(t *testing.T, tok string, st client.State) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/state" {
			http.Error(w, `{"error":"unexpected request"}`, http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// stubProxy is a proxy view for stateStub.
func stubProxy(name string, enabled, listening bool, errText string) client.ProxyView {
	return client.ProxyView{
		ProxySpec: rules.ProxySpec{Name: name, Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:1", Upstream: "127.0.0.1:2", Enabled: enabled},
		Status:    client.ProxyStatus{Listening: listening, Error: errText},
	}
}

// bindError returns the error a second bind of a taken port gives.
func bindError(t *testing.T) (addr, msg string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr = ln.Addr().String()
	ln2, err := net.Listen("tcp", addr)
	if err == nil {
		ln2.Close()
		t.Fatal("second bind of a taken port succeeded")
	}
	return addr, err.Error()
}

// snag health against a real in-process API: every enabled proxy listens.
func TestHealthOK(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	echo := startEcho(t)
	startInstance(t, "version: 1\nproxies:\n"+
		"  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: \""+echo+"\"}\n"+
		"  - {name: off, protocol: tcp, listen: 127.0.0.1:0, upstream: \""+echo+"\", enabled: false}\n")
	r := runCLI(t, "health")
	if r.code != 0 || r.stdout != "ok: 1 proxies listening\n" || r.stderr != "" {
		t.Fatalf("health: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	// --api names the API like for every client command.
	api := os.Getenv(client.EnvAPI)
	t.Setenv(client.EnvAPI, "http://127.0.0.1:1")
	if r := runCLI(t, "health", "--api", api); r.code != 0 || r.stdout != "ok: 1 proxies listening\n" {
		t.Fatalf("health --api: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// No proxies at all is healthy.
func TestHealthNoProxies(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, "version: 1\n")
	if r := runCLI(t, "health"); r.code != 0 || r.stdout != "ok: 0 proxies listening\n" || r.stderr != "" {
		t.Fatalf("health: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// API errors are reported like every client command reports them, and the
// token is never printed.
func TestHealthAPIErrors(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, "version: 1\n")
	good := os.Getenv(client.EnvToken)
	wrong := "wrong-token-0123456789-abcdefghijklmnop"
	t.Setenv(client.EnvToken, wrong)
	r := runCLI(t, "health")
	if r.code != 1 || r.stdout != "" || !strings.HasPrefix(r.stderr, "snag: ") || !strings.Contains(r.stderr, "unauthorized") {
		t.Fatalf("wrong token: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	for _, s := range []string{r.stdout, r.stderr} {
		if strings.Contains(s, wrong) || strings.Contains(s, good) {
			t.Fatalf("token printed: %q", s)
		}
	}
	// Nothing listens: the connection error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String()
	ln.Close()
	r = runCLI(t, "health", "--api", dead)
	if r.code != 1 || r.stdout != "" || !strings.HasPrefix(r.stderr, "snag: ") || strings.Contains(r.stderr, wrong) {
		t.Fatalf("dead API: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	// No token at all: the usual hint.
	t.Setenv(client.EnvToken, "")
	r = runCLI(t, "health")
	if r.code != 1 || !strings.Contains(r.stderr, "no API token") {
		t.Fatalf("no token: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "health", "extra"); r.code != codeUsage {
		t.Fatalf("health extra: exit %d", r.code)
	}
}

// An enabled proxy that is not listening fails the check with its error;
// disabled proxies are not checked; the first failing proxy is reported;
// server-provided strings are cleaned.
func TestHealthProxyNotListening(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	tok := strings.Repeat("h", 43)
	t.Setenv(client.EnvToken, tok)
	_, bindErr := bindError(t)
	for _, c := range []struct {
		name    string
		proxies []client.ProxyView
		code    int
		stdout  string
		stderr  string
	}{
		{"port taken", []client.ProxyView{
			stubProxy("echo", true, true, ""),
			stubProxy("pg", true, false, "proxy pg: listen 127.0.0.1:15432: "+bindErr),
		}, 1, "", "snag: proxy pg: listen 127.0.0.1:15432: " + bindErr + "\n"},
		{"first failure reported", []client.ProxyView{
			stubProxy("a", true, false, "first"),
			stubProxy("b", true, false, "second"),
		}, 1, "", "snag: proxy a: first\n"},
		{"no error text", []client.ProxyView{
			stubProxy("a", true, false, ""),
		}, 1, "", "snag: proxy a: not listening\n"},
		{"disabled ignored", []client.ProxyView{
			stubProxy("a", false, false, ""),
			stubProxy("b", false, false, "stale error"),
			stubProxy("c", true, true, ""),
			stubProxy("d", true, true, ""),
		}, 0, "ok: 2 proxies listening\n", ""},
		{"cleaned", []client.ProxyView{
			stubProxy("a\x1b[2Jb", true, false, "bad\x07\r\nthing‮"),
		}, 1, "", "snag: proxy a?[2Jb: bad???thing?\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, hits := stateStub(t, tok, client.State{Proxies: c.proxies})
			r := runCLI(t, "health", "--api", srv.URL)
			if r.code != c.code || r.stdout != c.stdout || r.stderr != c.stderr {
				t.Fatalf("exit %d stdout %q stderr %q\nwant exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr, c.code, c.stdout, c.stderr)
			}
			if hits.Load() != 1 {
				t.Fatalf("%d requests, want one GET /v1/state", hits.Load())
			}
			if strings.Contains(r.stdout+r.stderr, tok) {
				t.Fatal("token printed")
			}
		})
	}
}

// TestE2EHealth runs the snag binary: snag up (as in the container image:
// SNAG_PRINT_TOKEN=0, generated token in the token file) with a listening
// proxy is healthy; an enabled proxy whose listen port is taken is not.
//
// A running snag never keeps an enabled proxy whose port is taken (snag
// up refuses to start, an Apply that cannot bind is refused with 409), so
// that case runs the binary's health against a stub API that reports
// such a proxy, with the error a taken port gives.
func TestE2EHealth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses SIGTERM")
	}
	bin := snagBinary(t)
	home := t.TempDir()
	echo := startEcho(t)
	cfgPath := filepath.Join(t.TempDir(), "snag.yaml")
	cfg := fmt.Sprintf("version: 1\nproxies:\n  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: %q}\n"+
		"  - {name: off, protocol: tcp, listen: 127.0.0.1:0, upstream: %q, enabled: false}\n", echo, echo)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	up := exec.Command(bin, "up", "-c", cfgPath, "--api", "127.0.0.1:0")
	up.Env = testEnv(home, envPrintToken+"=0")
	stdout, err := up.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr syncBuffer
	up.Stderr = &stderr
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		exited <- up.Wait()
	}()
	t.Cleanup(func() {
		if up.ProcessState == nil {
			_ = up.Process.Kill()
			<-exited
		}
	})
	var header []string
	var base string
	timeout := time.After(20 * time.Second)
	for done := false; !done; {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("snag up exited early; stderr:\n%s", stderr.String())
			}
			header = append(header, l)
			if s, ok := strings.CutPrefix(l, "Dashboard: "); ok {
				base, _ = strings.CutSuffix(s, "/auth?t=<token>")
			}
			done = strings.HasPrefix(l, "Seed: ")
		case <-timeout:
			t.Fatalf("snag up printed no seed line; stdout %q stderr:\n%s", header, stderr.String())
		}
	}
	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatalf("dashboard line not in the SNAG_PRINT_TOKEN=0 form:\n%s", strings.Join(header, "\n"))
	}
	tok, err := client.ReadToken(filepath.Join(home, "snag", "token"))
	if err != nil {
		t.Fatal(err)
	}

	r := runBinary(t, bin, testEnv(home), "health", "--api", base)
	if r.code != 0 || r.stdout != "ok: 1 proxies listening\n" || r.stderr != "" {
		t.Fatalf("health: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	r2 := runBinary(t, bin, testEnv(home, client.EnvAPI+"="+base), "health")
	if r2.code != 0 || r2.stdout != "ok: 1 proxies listening\n" {
		t.Fatalf("health via SNAG_API: exit %d stdout %q stderr %q", r2.code, r2.stdout, r2.stderr)
	}

	if err := up.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for range lines {
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("snag up: %v\n%s", err, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("snag up did not stop")
	}
	for _, s := range []string{strings.Join(header, "\n"), stderr.String(), r.stdout, r.stderr, r2.stdout, r2.stderr} {
		if strings.Contains(s, tok) {
			t.Fatalf("token printed:\n%s", s)
		}
	}
	// snag is gone: the API error, exit 1.
	if r := runBinary(t, bin, testEnv(home), "health", "--api", base); r.code != 1 || !strings.HasPrefix(r.stderr, "snag: ") || r.stdout != "" {
		t.Fatalf("health after stop: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}

	// An enabled proxy whose listen port is taken.
	addr, bindErr := bindError(t)
	why := "proxy pg: listen " + addr + ": " + bindErr
	srv, _ := stateStub(t, tok, client.State{Proxies: []client.ProxyView{
		stubProxy("echo", true, true, ""),
		stubProxy("pg", true, false, why),
	}})
	r = runBinary(t, bin, testEnv(home), "health", "--api", srv.URL)
	if r.code != 1 || r.stdout != "" || r.stderr != "snag: "+why+"\n" {
		t.Fatalf("health with a taken port: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}
