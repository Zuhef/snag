package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
)

// A web page can fire GET /auth?t=<guess> at the API (image tags need no
// CORS), so failed /auth attempts must not lock out Bearer clients or
// existing dashboard sessions.
func TestAuthLockoutDoesNotSpreadAcrossChannels(t *testing.T) {
	h := newHarness(t)
	cookie := h.cookieLogin()
	for range authFailBurst + 20 {
		r := h.do(http.MethodGet, "/auth?t=guess", nil, noAuth())
		if r.status != http.StatusUnauthorized && r.status != http.StatusTooManyRequests {
			t.Fatalf("/auth guess: status %d", r.status)
		}
	}
	// /auth itself is throttled now, even for the right token.
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), http.StatusTooManyRequests)
	// Bearer and existing sessions keep working.
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(cookie)), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("X-Snag-CSRF", "1")), http.StatusOK)
}

// Unknown session cookies (a stale cookie after a restart, or another
// snag instance on the same host: cookies are not port-scoped) are
// unguessable 256-bit ids, so they must not drain the limiter either.
func TestUnknownCookiesDoNotThrottle(t *testing.T) {
	h := newHarness(t)
	stale := &http.Cookie{Name: SessionCookie, Value: "stale-session-id-from-another-instance"}
	for range authFailBurst + 20 {
		expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(stale)), http.StatusUnauthorized)
	}
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), http.StatusSeeOther)
}

// Bearer guesses are still throttled, and only on the bearer channel.
func TestBearerGuessesThrottled(t *testing.T) {
	h := newHarness(t)
	got429 := false
	for range authFailBurst + 20 {
		r := h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer guess-guess-guess"))
		if r.status == http.StatusTooManyRequests {
			got429 = true
			break
		}
		expect(t, r, http.StatusUnauthorized)
	}
	if !got429 {
		t.Fatal("bearer guesses never throttled")
	}
	// The dashboard login is a separate channel.
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), http.StatusSeeOther)
}

func TestStrictJSONRejectsTrailingDelimiters(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{`{"on":true}}`, `{"on":true}]`, `{"on":true} x`} {
		expect(t, h.do(http.MethodPost, "/v1/panic", body), http.StatusBadRequest)
	}
	if h.eng.Panic() {
		t.Fatal("malformed body turned panic mode on")
	}
	if _, err := parseFilterMessage(1, []byte(`{"type":"filter"}}`)); err == nil {
		t.Error("filter message with trailing data accepted")
	}
}

func TestPanicOnClosedEngine(t *testing.T) {
	h := newHarness(t)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	r := h.do(http.MethodPost, "/v1/panic", `{"on":true}`)
	expect(t, r, http.StatusServiceUnavailable)
}

func TestBoundAddressMustBeLoopback(t *testing.T) {
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:1", true},
		{"[::1]:1", true},
		{"127.3.4.5:1", true},
		{"10.0.0.1:1", false},
		{"[::]:1", false},
		{"0.0.0.0:1", false},
	} {
		tcp, err := net.ResolveTCPAddr("tcp", c.addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := isLoopbackAddr(tcp); got != c.ok {
			t.Errorf("%s: loopback=%v want %v", c.addr, got, c.ok)
		}
	}
	// "localhost" is accepted before binding; what was bound is loopback.
	checkGoroutines(t)
	eng := newBareEngine(t)
	srv, err := New(eng, Options{Listen: "localhost:0", Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("bound %s", addr)
	}
}

// Every route except GET /auth refuses requests without valid
// credentials, whatever the method, and never reaches a handler.
func TestEveryRouteRequiresAuth(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 1, 10)
	paths := []string{
		"/", "/index.html", "/assets/app.js", "/assets/missing.js", "/some/spa/route", "/favicon.svg",
		"/v1", "/v1/", "/v1/state", "/v1/proxies", "/v1/proxies/db", "/v1/rules", "/v1/rules/slow",
		"/v1/rules/slow/enable", "/v1/rules/slow/disable", "/v1/panic", "/v1/reset", "/v1/config",
		"/v1/validate", "/v1/presets", "/v1/stats", "/v1/log", "/v1/events", "/v1/nope",
		"/v1/captures", "/v1/captures/api", "/v1/captures/api/enable", "/v1/captures/api/disable",
		"/v1/captures/api/clear", "/v1/captures/api/har",
		"/metrics", "/metrics/", "/auth/", "//auth", "/auth/x",
	}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}
	bad := &http.Cookie{Name: SessionCookie, Value: "forged-session"}
	before := h.eng.Version()
	for _, p := range paths {
		for _, m := range methods {
			var body any
			if m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions {
				body = `{"on":true}`
			}
			for _, o := range []reqOpt{noAuth(), withCookie(bad)} {
				r := h.do(m, p, body, o)
				if r.status != http.StatusUnauthorized {
					t.Errorf("%s %s: status %d, want 401", m, p, r.status)
				}
				if r.header.Get("Content-Security-Policy") != ContentSecurityPolicy {
					t.Errorf("%s %s: no CSP", m, p)
				}
			}
		}
	}
	if h.eng.Version() != before || h.eng.Panic() || captureStatus(t, h, "api").Entries != 1 {
		t.Fatal("unauthenticated request changed state")
	}
}

// The dashboard file server must not escape its file system or list
// directories, whatever the request target looks like on the wire.
func TestSPAPathTraversal(t *testing.T) {
	root := t.TempDir()
	ui := filepath.Join(root, "ui")
	if err := os.MkdirAll(filepath.Join(ui, "assets", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		filepath.Join(root, "secret.txt"):          "TOP-SECRET",
		filepath.Join(ui, "index.html"):            "<title>snag</title>",
		filepath.Join(ui, "assets", "app.js"):      "console.log(1)",
		filepath.Join(ui, "assets", "sub", "x.js"): "x",
	} {
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := newHarness(t, func(o *Options) { o.UI = os.DirFS(ui) })
	targets := []string{
		"/../secret.txt", "/assets/../../secret.txt", "/%2e%2e/secret.txt", "/assets/%2e%2e/%2e%2e/secret.txt",
		"/..%2fsecret.txt", "/assets/..%2f..%2fsecret.txt", "/%2E%2E%2Fsecret.txt", "/assets/sub/", "/assets/sub",
		"/assets/sub/..%5c..%5c..%5csecret.txt", "/./../secret.txt",
	}
	for _, target := range targets {
		conn, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", target, h.addr, testToken)
		raw, _ := io.ReadAll(conn)
		conn.Close()
		resp := string(raw)
		if strings.Contains(resp, "TOP-SECRET") {
			t.Errorf("%s: leaked a file outside the UI", target)
		}
		if strings.Contains(resp, "x.js") {
			t.Errorf("%s: listed a directory", target)
		}
		if !strings.HasPrefix(resp, "HTTP/1.1 ") {
			t.Errorf("%s: no response", target)
		}
	}
}
