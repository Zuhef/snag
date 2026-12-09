//go:build integration

package integration

import (
	"bufio"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDevProxyOrigin runs the Vite dev server of web/ ("npm run dev")
// against a real snag and checks that its proxy keeps the API's Origin
// check: only requests from the dev server's own origin are presented to
// the API as same-origin. A page on another loopback port is same-site, so
// the browser sends it the SameSite=Strict session cookie; through the dev
// proxy it must still be refused, as it is when it talks to the API
// directly. The test skips when node or web/node_modules is missing.
func TestDevProxyOrigin(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	webDir := filepath.Join(root, "web")
	viteJS := filepath.Join(webDir, "node_modules", "vite", "bin", "vite.js")
	if _, err := os.Stat(viteJS); err != nil {
		t.Skip("web/node_modules is not installed (run npm ci in web/)")
	}

	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(1, up.Addr(), "  []\n"))

	vitePort := freePort(t)
	viteAddr := "127.0.0.1:" + vitePort
	// --bypass-lock: a developer's own "npm run dev" in web/ must not make
	// this instance refuse to start.
	cmd := exec.Command(node, viteJS, "--port", vitePort, "--strictPort", "--clearScreen", "false", "--bypass-lock")
	cmd.Dir = webDir
	cmd.Env = append(baseEnv(t.TempDir()), "SNAG_DEV_API="+snag.API)
	out := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start vite: %v", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(stopTimeout):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", viteAddr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		select {
		case <-done:
			t.Fatalf("vite exited early:\n%s", out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("vite did not listen on %s:\n%s", viteAddr, out)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Log in through the dev server, as vite.config.js tells developers to.
	st, h, _ := viaVite(t, viteAddr, "GET", "/auth?t="+url.QueryEscape(snag.Token),
		map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}, "")
	if st != http.StatusSeeOther {
		t.Fatalf("/auth through vite: %d, want 303\n%s", st, out)
	}
	var cookie string
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if c.Name == "snag_session" {
			cookie = "snag_session=" + c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no snag_session cookie from /auth through vite")
	}
	key, ok := strings.CutPrefix(h.Get("Location"), "/#session_key=")
	if !ok || key == "" {
		t.Fatalf("/auth through vite: Location %q carries no session key", h.Get("Location"))
	}

	own := "http://" + viteAddr
	foreign := []string{
		"http://127.0.0.1:" + freePort(t), // a page on another loopback port
		"http://localhost:" + vitePort,
		"http://127.0.0.1:" + vitePort + "0",
		"http://127.0.0.1:" + vitePort + ".evil.test",
		"https://127.0.0.1:" + vitePort,
		"null",
	}

	if st := wsUpgradeVia(t, viteAddr, own, cookie, key); st != http.StatusSwitchingProtocols {
		t.Errorf("WS upgrade with the dev server's own Origin: %d, want 101", st)
	}
	if st := wsUpgradeVia(t, viteAddr, own, cookie, ""); st != http.StatusUnauthorized {
		t.Errorf("WS upgrade with the cookie but no session key: %d, want 401", st)
	}
	for _, o := range foreign {
		if st := wsUpgradeVia(t, viteAddr, o, cookie, key); st != http.StatusForbidden {
			t.Errorf("WS upgrade with Origin %q through vite: %d, want 403", o, st)
		}
	}

	// A page whose Origin matches its Host is still not the dev server
	// unless that Host is a loopback name on the dev server's port.
	if st := wsUpgradeHostVia(t, viteAddr, "evil.test:"+vitePort, "http://evil.test:"+vitePort, cookie, key); st != http.StatusForbidden {
		t.Errorf("WS upgrade with a non-loopback Host and matching Origin: %d, want 403", st)
	}

	post := func(origin string) int {
		t.Helper()
		st, _, _ := viaVite(t, viteAddr, "POST", "/v1/panic", map[string]string{
			"Cookie": cookie, "X-Snag-Session-Key": key, "X-Snag-CSRF": "1", "Content-Type": "application/json", "Origin": origin,
		}, `{"on":false}`)
		return st
	}
	if st := post(own); st != http.StatusOK {
		t.Errorf("POST with the dev server's own Origin: %d, want 200", st)
	}
	for _, o := range foreign {
		if st := post(o); st != http.StatusForbidden {
			t.Errorf("POST with Origin %q through vite: %d, want 403", o, st)
		}
	}
}

// freePort returns a loopback TCP port that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return portOf(ln.Addr().String())
}

// viaVite sends a request to the dev server at addr and returns status,
// headers and body. Redirects are not followed.
func viaVite(t *testing.T, addr, method, path string, hdr map[string]string, body string) (int, http.Header, string) {
	t.Helper()
	p := &snagProc{API: "http://" + addr}
	return apiRequest(t, p, method, path, hdr, body)
}

// wsUpgradeVia sends a WebSocket upgrade for /v1/events to addr with the
// given Origin, cookie and session key (in the query, as the dashboard
// sends it; none when empty) and returns the response status.
func wsUpgradeVia(t *testing.T, addr, origin, cookie, key string) int {
	t.Helper()
	return wsUpgradeHostVia(t, addr, addr, origin, cookie, key)
}

// wsUpgradeHostVia is wsUpgradeVia with an explicit Host header.
func wsUpgradeHostVia(t *testing.T, addr, host, origin, cookie, key string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	target := "/v1/events"
	if key != "" {
		target += "?session_key=" + key
	}
	req := strings.Join([]string{
		"GET " + target + " HTTP/1.1",
		"Host: " + host,
		"Connection: Upgrade",
		"Upgrade: websocket",
		"Sec-WebSocket-Version: 13",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"Origin: " + origin,
		"Cookie: " + cookie,
		"", "",
	}, "\r\n")
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("WS upgrade with Origin %q: %v", origin, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
