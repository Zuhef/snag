package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// freezeLimiters stops every failed-auth bucket of srv from refilling, so
// a drained bucket stays drained for the rest of the test.
func freezeLimiters(srv *Server) {
	frozen := time.Now()
	for _, l := range []*failLimiter{srv.bearerLimiter, srv.loopbackBearerLimiter, srv.authLimiter} {
		l.mu.Lock()
		l.now = func() time.Time { return frozen }
		l.mu.Unlock()
	}
}

// bearerFrom sends GET /v1/state with a Bearer token straight to the
// handler, as if it came from the connection source remote.
func bearerFrom(t *testing.T, h *harness, remote, tok string, extra ...reqOpt) int {
	t.Helper()
	_, port, err := net.SplitHostPort(h.addr)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/state", nil)
	req.Host = "127.0.0.1:" + port
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+tok)
	for _, o := range extra {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	return rec.Code
}

// drainBearer sends wrong Bearer tokens from remote until one is refused
// with 429.
func drainBearer(t *testing.T, h *harness, remote string) {
	t.Helper()
	for range authFailBurst + 10 {
		switch c := bearerFrom(t, h, remote, "wrong-token-wrong-token-wrong-xx"); c {
		case http.StatusTooManyRequests:
			return
		case http.StatusUnauthorized:
		default:
			t.Fatalf("wrong token from %s: status %d", remote, c)
		}
	}
	t.Fatalf("wrong tokens from %s were never throttled", remote)
}

func remoteBind(o *Options) {
	o.Listen = "0.0.0.0:0"
	o.AllowRemote = true
}

// With the API bound to a non-loopback address, remote token guessing
// drains its own bucket and cannot lock out loopback Bearer clients
// (docker exec commands, the container HEALTHCHECK); loopback failures
// are still limited, in a bucket of their own.
func TestRemoteBindSplitsLoopbackBearerBucket(t *testing.T) {
	h := newHarness(t, remoteBind)
	freezeLimiters(h.srv)
	const remote = "203.0.113.7:1234"
	drainBearer(t, h, remote)

	// Every non-loopback source shares the drained bucket, and a
	// forwarding header naming loopback changes nothing.
	for _, src := range []string{remote, "198.51.100.9:40000", "[2001:db8::1]:443"} {
		if c := bearerFrom(t, h, src, testToken); c != http.StatusTooManyRequests {
			t.Errorf("right token from %s after remote guessing: %d, want 429", src, c)
		}
	}
	if c := bearerFrom(t, h, remote, testToken, withHeader("X-Forwarded-For", "127.0.0.1"), withHeader("X-Real-IP", "127.0.0.1"), withHeader("Forwarded", "for=127.0.0.1")); c != http.StatusTooManyRequests {
		t.Errorf("forwarding headers claiming loopback: %d, want 429", c)
	}

	// Loopback sources (IPv4, IPv4-mapped IPv6, IPv6) are not locked out.
	loopbacks := []string{"127.0.0.1:5555", "[::ffff:127.0.0.1]:5555", "[::1]:5555", "127.0.0.2:5555"}
	for _, src := range loopbacks {
		if c := bearerFrom(t, h, src, testToken); c != http.StatusOK {
			t.Errorf("right token from %s after remote guessing: %d, want 200", src, c)
		}
	}

	// A real loopback connection (as a container HEALTHCHECK makes) is
	// not locked out either.
	_, port, _ := net.SplitHostPort(h.addr)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHost("127.0.0.1:"+port)), http.StatusOK)

	// Loopback failures are limited too, in one bucket for every loopback
	// source.
	drainBearer(t, h, "127.0.0.1:5555")
	for _, src := range loopbacks {
		if c := bearerFrom(t, h, src, testToken); c != http.StatusTooManyRequests {
			t.Errorf("right token from %s after loopback guessing: %d, want 429", src, c)
		}
	}

	// The /auth?t= channel keeps its own single bucket.
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth(), withHost("127.0.0.1:"+port)), http.StatusSeeOther)
}

// With a loopback bind there is one Bearer bucket for every source, as
// before.
func TestLoopbackBindKeepsOneBearerBucket(t *testing.T) {
	h := newHarness(t)
	freezeLimiters(h.srv)
	drainBearer(t, h, "203.0.113.7:1234")
	for _, src := range []string{"127.0.0.1:5555", "[::ffff:127.0.0.1]:5555", "[::1]:5555"} {
		if c := bearerFrom(t, h, src, testToken); c != http.StatusTooManyRequests {
			t.Errorf("right token from %s with a loopback bind after guessing: %d, want 429 (one bucket)", src, c)
		}
	}
}

// With AllowRemote a provided token must be at least 32 characters;
// generated tokens (43 characters) and loopback-only servers are
// unaffected.
func TestAllowRemoteTokenMinimum(t *testing.T) {
	eng := newBareEngine(t)
	const want = "api: with --allow-remote-api the token must be at least 32 characters"
	for _, listen := range []string{"0.0.0.0:0", "127.0.0.1:0"} {
		for _, n := range []int{1, 5, 15, MinTokenLen, 20, 31} {
			_, err := New(eng, Options{Listen: listen, AllowRemote: true, Token: strings.Repeat("a", n)})
			if err == nil || err.Error() != want {
				t.Errorf("%s: %d-char token with AllowRemote: %v, want %q", listen, n, err, want)
			}
		}
		if _, err := New(eng, Options{Listen: listen, AllowRemote: true, Token: strings.Repeat("a", 32)}); err != nil {
			t.Errorf("%s: 32-char token with AllowRemote refused: %v", listen, err)
		}
		if _, err := New(eng, Options{Listen: listen, AllowRemote: true, TokenFile: t.TempDir() + "/token"}); err != nil {
			t.Errorf("%s: generated token with AllowRemote refused: %v", listen, err)
		}
	}
	for _, n := range []int{MinTokenLen, 20, 31} {
		if _, err := New(eng, Options{Listen: "127.0.0.1:0", Token: strings.Repeat("a", n)}); err != nil {
			t.Errorf("loopback: %d-char token refused: %v", n, err)
		}
	}
	if len(testToken) < 32 {
		t.Errorf("testToken is %d characters; TestListenRefusesRemote uses it with AllowRemote", len(testToken))
	}
}
