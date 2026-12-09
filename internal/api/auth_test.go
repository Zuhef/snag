package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthMatrix(t *testing.T) {
	h := newHarness(t)

	// No credentials.
	r := h.do(http.MethodGet, "/v1/state", nil, noAuth())
	expect(t, r, http.StatusUnauthorized)
	if r.header.Get("WWW-Authenticate") == "" {
		t.Error("401 without WWW-Authenticate")
	}
	if e := r.errBody(t); e.Error == "" {
		t.Error("401 without error message")
	}
	// Bad bearer, wrong scheme, empty bearer.
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer nope")), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Basic "+testToken)), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer ")), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer "+testToken+"x")), http.StatusUnauthorized)
	// Good bearer (scheme is case-insensitive).
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "bearer "+testToken)), http.StatusOK)
	// Bearer mutation needs no CSRF header.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)

	// /auth with a wrong or missing token: 401 and no cookie.
	for _, q := range []string{"/auth?t=wrong", "/auth", "/auth?t="} {
		r := h.do(http.MethodGet, q, nil, noAuth())
		expect(t, r, http.StatusUnauthorized)
		if r.header.Get("Set-Cookie") != "" {
			t.Errorf("%s set a cookie", q)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", q, r.header.Get("Cache-Control"))
		}
	}
	// /auth is GET only.
	expect(t, h.do(http.MethodPost, "/auth?t="+testToken, nil, noAuth()), http.StatusMethodNotAllowed)

	// Cookie flow.
	r = h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth())
	expect(t, r, http.StatusSeeOther)
	// The redirect carries the session key in the fragment, which the
	// browser never sends to a server.
	if loc := r.header.Get("Location"); !strings.HasPrefix(loc, "/#"+SessionKeyParam+"=") || len(sessionKeyFromLocation(loc)) != 43 {
		t.Errorf("Location %q", loc)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("/auth Cache-Control %q", r.header.Get("Cache-Control"))
	}
	sc := r.header.Get("Set-Cookie")
	for _, want := range []string{SessionCookie + "=", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q lacks %q", sc, want)
		}
	}
	for _, bad := range []string{"Max-Age", "Expires", testToken} {
		if strings.Contains(sc, bad) {
			t.Errorf("Set-Cookie %q contains %q", sc, bad)
		}
	}
	cookie := h.cookieLogin()
	if len(cookie.Value) < 40 {
		t.Errorf("session id too short: %d", len(cookie.Value))
	}
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(cookie)), http.StatusOK)
	// Cookie mutation without CSRF header: 403; with it: OK.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie)), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("X-Snag-CSRF", "0")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("X-Snag-CSRF", "1")), http.StatusOK)
	// Unknown session.
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(&http.Cookie{Name: SessionCookie, Value: "forged"})), http.StatusUnauthorized)

	// Host allowlist.
	_, port, _ := strings.Cut(h.addr, ":")
	for _, host := range []string{"localhost:" + port, "127.0.0.1:" + port, "[::1]:" + port, "LOCALHOST:" + port} {
		expect(t, h.do(http.MethodGet, "/v1/state", nil, withHost(host)), http.StatusOK)
	}
	for _, host := range []string{"evil.example:" + port, "127.0.0.1:1", "localhost", "127.0.0.1", "attacker.localhost:" + port, "10.0.0.1:" + port} {
		r := h.do(http.MethodGet, "/v1/state", nil, withHost(host))
		expect(t, r, http.StatusMisdirectedRequest)
		if r.header.Get("Content-Security-Policy") != ContentSecurityPolicy {
			t.Errorf("421 for %s lacks CSP", host)
		}
	}
	// Host is checked before /auth too.
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth(), withHost("evil.example:"+port)), http.StatusMisdirectedRequest)

	// Origin on mutations.
	origin := "http://" + h.addr
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withHeader("Origin", "null")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withHeader("Origin", "https://"+h.addr)), http.StatusForbidden)
	expect(t, h.do(http.MethodDelete, "/v1/rules/slow", nil, withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withHeader("Origin", origin)), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("X-Snag-CSRF", "1"), withHeader("Origin", origin)), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("X-Snag-CSRF", "1"), withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	// GET is not origin-checked (reads are protected by auth and CORS).
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Origin", "http://evil.example")), http.StatusOK)
}

func TestAuthRateLimit(t *testing.T) {
	h := newHarness(t)
	now := time.Unix(1000, 0)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	for _, l := range []*failLimiter{h.srv.bearerLimiter, h.srv.authLimiter} {
		l.mu.Lock()
		l.burst, l.tokens, l.rate = 3, 3, 1
		l.now = clock
		l.last = time.Time{}
		l.mu.Unlock()
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// Missing credentials and unknown cookies never count.
	for range 10 {
		expect(t, h.do(http.MethodGet, "/v1/state", nil, noAuth()), http.StatusUnauthorized)
		expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(&http.Cookie{Name: SessionCookie, Value: "unknown"})), http.StatusUnauthorized)
	}
	for range 3 {
		expect(t, h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer guess")), http.StatusUnauthorized)
	}
	r := h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Bearer guess"))
	expect(t, r, http.StatusTooManyRequests)
	if r.header.Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	// While the bearer bucket is empty no bearer token is checked, not
	// even the right one (so a 429 is no oracle). /auth is a separate
	// channel and still works.
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusTooManyRequests)
	cookie := h.cookieLogin()
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(cookie)), http.StatusOK)
	advance(1100 * time.Millisecond)
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)

	// /auth failures drain the /auth bucket only.
	for range 3 {
		expect(t, h.do(http.MethodGet, "/auth?t=bad", nil, noAuth()), http.StatusUnauthorized)
	}
	r = h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth())
	expect(t, r, http.StatusTooManyRequests)
	if r.header.Get("Set-Cookie") != "" {
		t.Error("429 set a cookie")
	}
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
	advance(5 * time.Second)
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), http.StatusSeeOther)
}

func TestSessionsBounded(t *testing.T) {
	s := newSessions(3)
	var ids, keys []string
	for range 5 {
		id, key, err := s.issue()
		if err != nil {
			t.Fatal(err)
		}
		if id == key {
			t.Fatal("session key equals the id")
		}
		ids, keys = append(ids, id), append(keys, key)
	}
	if s.len() != 3 {
		t.Fatalf("len %d", s.len())
	}
	for i, id := range ids {
		want := i >= 2
		if got := s.valid(id, "", false); got != want {
			t.Errorf("session %d valid=%v want %v", i, got, want)
		}
		if got := s.valid(id, keys[i], true); got != want {
			t.Errorf("session %d with its key valid=%v want %v", i, got, want)
		}
		if s.valid(id, "", true) || s.valid(id, keys[(i+1)%len(keys)], true) || s.valid(id, id, true) {
			t.Errorf("session %d accepted without its key", i)
		}
	}
	if s.valid("", "", false) || s.valid(strings.Repeat("a", 300), "", false) {
		t.Error("bogus session accepted")
	}
}

func TestSecurityHeadersEverywhere(t *testing.T) {
	h := newHarness(t)
	big := strings.Repeat("x", MaxBodyBytes+10)
	cases := []struct {
		name   string
		r      resp
		status int
		v1     bool
	}{
		{"ok", h.do(http.MethodGet, "/v1/state", nil), 200, true},
		{"401", h.do(http.MethodGet, "/v1/state", nil, noAuth()), 401, true},
		{"404", h.do(http.MethodGet, "/v1/nope", nil), 404, true},
		{"405", h.do(http.MethodDelete, "/v1/state", nil), 405, true},
		{"413", h.do(http.MethodPost, "/v1/rules", big), 413, true},
		{"421", h.do(http.MethodGet, "/v1/state", nil, withHost("evil.example")), 421, true},
		{"303", h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), 303, false},
		{"spa", h.do(http.MethodGet, "/", nil), 200, false},
		{"asset", h.do(http.MethodGet, "/assets/app.js", nil), 200, false},
		{"metrics", h.do(http.MethodGet, "/metrics", nil), 200, false},
	}
	want := map[string]string{
		"Content-Security-Policy":      ContentSecurityPolicy,
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for _, c := range cases {
		if c.r.status != c.status {
			t.Errorf("%s: status %d want %d (%s)", c.name, c.r.status, c.status, c.r.body)
		}
		for k, v := range want {
			if got := c.r.header.Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got, v)
			}
		}
		if c.v1 && c.r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", c.name, c.r.header.Get("Cache-Control"))
		}
		if ct := c.r.header.Get("Content-Type"); c.status >= 400 && !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s: error Content-Type %q", c.name, ct)
		}
	}
	if !strings.Contains(ContentSecurityPolicy, "frame-ancestors 'none'") {
		t.Fatal("CSP constant changed")
	}
}

func TestErrorsDoNotEchoRawInput(t *testing.T) {
	h := newHarness(t)
	payload := `{"name":"x","proxy":"db","<script>alert(1)</script>":1,"actions":[{"latency":{"ms":1}}]}`
	r := h.do(http.MethodPost, "/v1/rules", payload)
	expect(t, r, http.StatusBadRequest)
	if strings.Contains(string(r.body), "<script>") {
		t.Fatalf("raw input echoed: %s", r.body)
	}
	e := r.errBody(t)
	if e.Field != `["<script>alert(1)</script>"]` {
		t.Errorf("field %q", e.Field)
	}
}
