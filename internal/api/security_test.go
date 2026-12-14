package api

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/engine"
)

// rawRequest writes req (with "\n" line ends turned into CRLF) to the
// server on a fresh connection and returns the first response.
func (h *harness) rawRequest(req string) *http.Response {
	h.t.Helper()
	conn, err := net.Dial("tcp", h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, strings.ReplaceAll(req, "\n", "\r\n")); err != nil {
		h.t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		h.t.Fatalf("reading response to %q: %v", req, err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(body))
	return res
}

// DNS rebinding: only loopback names with the bound port pass, whatever
// the spelling, and the Host of an absolute-form request target counts.
func TestHostHeaderVariants(t *testing.T) {
	h := newHarness(t)
	_, port, _ := net.SplitHostPort(h.addr)
	for _, host := range []string{
		"localhost.:" + port, "127.0.0.1.:" + port, "[::1%25lo]:" + port, "[0:0:0:0:0:0:0:1]:" + port,
		"127.1:" + port, "0x7f.0.0.1:" + port, "2130706433:" + port, "[::ffff:127.0.0.1]:" + port,
		"localhost:0" + port, "localhost:" + port + ".", "localhost:+" + port, "",
		"evil.example:" + port + "@localhost:" + port, "localhost:" + port + "#",
	} {
		// Raw requests: the Go client would normalize some of these.
		res := h.rawRequest(fmt.Sprintf("GET /v1/state HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: close\n\n", host, testToken))
		if res.StatusCode != http.StatusMisdirectedRequest && res.StatusCode != http.StatusBadRequest {
			t.Errorf("Host %q: status %d", host, res.StatusCode)
		}
	}
	for _, host := range []string{"LocalHost:" + port, "[::1]:" + port} {
		expect(t, h.do(http.MethodGet, "/v1/state", nil, withHost(host)), http.StatusOK)
	}
	// Absolute-form target naming a foreign host, Host header loopback.
	res := h.rawRequest(fmt.Sprintf("GET http://evil.example:%s/v1/state HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: close\n\n", port, h.addr, testToken))
	if res.StatusCode != http.StatusMisdirectedRequest && res.StatusCode != http.StatusBadRequest {
		t.Errorf("absolute-form foreign host: %d", res.StatusCode)
	}
	// Two Host headers.
	res = h.rawRequest(fmt.Sprintf("GET /v1/state HTTP/1.1\nHost: %s\nHost: evil.example\nAuthorization: Bearer %s\nConnection: close\n\n", h.addr, testToken))
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("duplicate Host: %d", res.StatusCode)
	}
}

// Origin edge cases on mutations and on the WebSocket upgrade.
func TestOriginEdgeCases(t *testing.T) {
	h := newHarness(t)
	_, port, _ := net.SplitHostPort(h.addr)
	same := "http://" + h.addr
	for _, o := range []string{
		"null", "http://localhost:" + port, same + "/", same + ":80", "http://127.0.0.1", "ws://" + h.addr,
		"http://" + h.addr + ".evil.example", "http://evil.example#" + h.addr, "",
		"http://" + strings.Replace(h.addr, "127.0.0.1", "127.0.0.2", 1),
	} {
		if r := h.do(http.MethodPost, "/v1/panic", `{"on":true}`, withHeader("Origin", o)); r.status != http.StatusForbidden {
			t.Errorf("Origin %q: status %d", o, r.status)
		}
	}
	// Two Origin headers, one of them right.
	res := h.rawRequest(fmt.Sprintf("POST /v1/panic HTTP/1.1\nHost: %s\nOrigin: %s\nOrigin: http://evil.example\nAuthorization: Bearer %s\nContent-Type: application/json\nContent-Length: 11\nConnection: close\n\n{\"on\":true}", h.addr, same, testToken))
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("two Origin headers: %d", res.StatusCode)
	}
	if h.eng.Panic() {
		t.Fatal("cross-origin request turned panic mode on")
	}
	// The Origin is compared with the Host the request used.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withHost("localhost:"+port), withHeader("Origin", "http://LOCALHOST:"+port)), http.StatusOK)

	// WebSocket: foreign or opaque origins are refused for cookie and
	// bearer authentication alike.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cookie := h.cookieLogin()
	// Without Origin (non-browser clients; browsers always send it on
	// WebSocket upgrades) a cookie-authenticated upgrade with the session
	// key is accepted, as the API checks Origin only when present.
	c, _, err := h.dialWSURL(ctx, SessionKeyParam+"="+loginKey(cookie.Value), http.Header{"Cookie": {cookie.String()}})
	if err != nil {
		t.Fatalf("cookie upgrade without Origin: %v", err)
	}
	c.Close(websocket.StatusNormalClosure, "")
	for _, o := range []string{"null", "http://localhost:" + port, "http://evil.example"} {
		for _, hdr := range []http.Header{
			{"Origin": {o}},
			{"Origin": {o}, "Cookie": {cookie.String()}},
		} {
			_, res, err := h.dialWS(ctx, hdr)
			if err == nil || res == nil || res.StatusCode != http.StatusForbidden {
				t.Errorf("WebSocket with Origin %q: %v %v", o, res, err)
			}
		}
	}
}

// Cookie-authenticated requests that a cross-site page could forge
// (simple requests: forms, text/plain fetches, no custom headers) are
// refused, whatever the content type.
func TestCookieCSRFSimpleRequests(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 1, 10)
	cookie := h.cookieLogin()
	before := h.eng.Version()
	for _, c := range []struct{ method, path, ct, body string }{
		{http.MethodPost, "/v1/panic", "text/plain", `{"on":true}`},
		{http.MethodPost, "/v1/panic", "application/x-www-form-urlencoded", `on=true`},
		{http.MethodPost, "/v1/panic", "multipart/form-data; boundary=x", "--x--"},
		{http.MethodPost, "/v1/reset", "text/plain", ``},
		{http.MethodPost, "/v1/rules/slow/disable", "text/plain", ``},
		{http.MethodPut, "/v1/config", "text/plain", "version: 1\n"},
		{http.MethodDelete, "/v1/rules/slow", "", ``},
		{http.MethodPatch, "/v1/rules/slow", "text/plain", `{"enabled":false}`},
		{http.MethodPost, "/v1/proxies/db/mock/routes", "text/plain", `{"name":"r","responses":[{}]}`},
		{http.MethodPost, "/v1/proxies/db/mock/reset", "text/plain", ``},
		{http.MethodPost, "/v1/proxies/db/mock/reload", "text/plain", ``},
		{http.MethodPut, "/v1/proxies/db/mock", "text/plain", `{"routes":[]}`},
		{http.MethodDelete, "/v1/proxies/db/mock", "", ``},
		{http.MethodPut, "/v1/proxies/db/mock/routes/r", "text/plain", `{"name":"r","responses":[{}]}`},
		{http.MethodPatch, "/v1/proxies/db/mock/routes/r", "text/plain", `{"enabled":false}`},
		{http.MethodDelete, "/v1/proxies/db/mock/routes/r", "", ``},
		{http.MethodPost, "/v1/proxies/db/mock/routes/r/enable", "text/plain", ``},
		{http.MethodPost, "/v1/proxies/db/mock/routes/r/disable", "text/plain", ``},
		{http.MethodPost, "/v1/captures", "text/plain", `{"name":"c","proxy":"web"}`},
		{http.MethodPut, "/v1/captures/api", "text/plain", `{"proxy":"web"}`},
		{http.MethodPatch, "/v1/captures/api", "text/plain", `{"enabled":false}`},
		{http.MethodDelete, "/v1/captures/api", "", ``},
		{http.MethodPost, "/v1/captures/api/enable", "text/plain", ``},
		{http.MethodPost, "/v1/captures/api/disable", "text/plain", ``},
		{http.MethodPost, "/v1/captures/api/clear", "text/plain", ``},
		{http.MethodPost, "/v1/captures/api/clear", "application/x-www-form-urlencoded", `through=1`},
		{http.MethodPost, "/v1/otel/test", "text/plain", ``},
	} {
		r := h.do(c.method, c.path, c.body, withCookie(cookie), withHeader("Content-Type", c.ct))
		expect(t, r, http.StatusForbidden)
		// Even with a same-origin Origin header, the CSRF header is needed.
		r = h.do(c.method, c.path, c.body, withCookie(cookie), withHeader("Content-Type", c.ct), withHeader("Origin", "http://"+h.addr))
		expect(t, r, http.StatusForbidden)
	}
	if h.eng.Version() != before || h.eng.Panic() || captureStatus(t, h, "api").Entries != 1 {
		t.Fatal("forged request changed state")
	}
}

// /auth always issues a fresh session id: a cookie planted beforehand
// (session fixation) is neither reused nor valid.
func TestNoSessionFixation(t *testing.T) {
	h := newHarness(t)
	planted := &http.Cookie{Name: SessionCookie, Value: "attacker-chosen-session-id-0123456789abcdef"}
	r := h.do(http.MethodGet, "/auth?t="+testToken, nil, withCookie(planted))
	expect(t, r, http.StatusSeeOther)
	var issued *http.Cookie
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == SessionCookie {
			issued = c
		}
	}
	if issued == nil || issued.Value == planted.Value {
		t.Fatalf("issued %+v", issued)
	}
	loginKeys.Store(issued.Value, sessionKeyFromLocation(r.header.Get("Location")))
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(planted)), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/state", nil, withCookie(issued)), http.StatusOK)
	// The token never shows up in a response header or body.
	if strings.Contains(fmt.Sprint(r.header), testToken) || strings.Contains(string(r.body), testToken) {
		t.Fatal("token echoed by /auth")
	}
}

// Another page on the same host (cookies are not port-scoped) can plant
// extra snag_session cookies with a longer Path, which browsers send
// first. A valid session must still authenticate.
func TestCookieTossingDoesNotLockOut(t *testing.T) {
	h := newHarness(t)
	valid := h.cookieLogin()
	req, err := http.NewRequest(http.MethodGet, h.base+"/v1/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", SessionCookie+"=junk1; other=1; "+SessionCookie+"=junk2; "+valid.String())
	req.Header.Set(SessionKeyHeader, loginKey(valid.Value))
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("valid session behind planted cookies: %d", res.StatusCode)
	}
	// However many decoys fit in the headers.
	var b strings.Builder
	for i := range 200 {
		fmt.Fprintf(&b, "%s=junk%d; ", SessionCookie, i)
	}
	b.WriteString(valid.String())
	req.Header.Set("Cookie", b.String())
	res, err = h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("valid session behind 200 planted cookies: %d", res.StatusCode)
	}
}

// Authorization headers with other schemes (which a browser may attach on
// its own, for example cached Basic credentials) are not token guesses:
// they neither drain the Bearer limiter nor shadow a session cookie.
func TestNonBearerAuthorizationIgnored(t *testing.T) {
	h := newHarness(t)
	cookie := h.cookieLogin()
	for range authFailBurst + 10 {
		r := h.do(http.MethodGet, "/v1/state", nil, withCookie(cookie), withHeader("Authorization", "Basic dXNlcjpwYXNz"))
		expect(t, r, http.StatusOK)
		r = h.do(http.MethodGet, "/v1/state", nil, withHeader("Authorization", "Negotiate abc"))
		expect(t, r, http.StatusUnauthorized)
	}
	// The Bearer channel is untouched.
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
	// Cookie mutations still need the CSRF header.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, withCookie(cookie), withHeader("Authorization", "Basic dXNlcjpwYXNz")), http.StatusForbidden)
}

// Odd paths and methods never skip authentication, and responses for
// /v1 data are not cacheable whatever spelling reached them.
func TestPathAndMethodTricks(t *testing.T) {
	h := newHarness(t)
	targets := []string{
		"//v1/state", "/v1/../v1/state", "/v1/./state", "/%76%31/state", "/v1%2fstate", "/v1/state/",
		"/./v1/state", "/auth/../v1/state", "/assets/../v1/state", "/v1/state?x=1", "/v1/state;x",
		"/AUTH", "/auth%2f", "/%61uth/../v1/state", "/metrics/../v1/state", "//metrics",
	}
	for _, target := range targets {
		for _, m := range []string{"GET", "HEAD", "POST", "TRACE", "PROPFIND", "get"} {
			res := h.rawRequest(fmt.Sprintf("%s %s HTTP/1.1\nHost: %s\nConnection: close\nContent-Length: 0\n\n", m, target, h.addr))
			if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusBadRequest {
				t.Errorf("unauthenticated %s %s: %d", m, target, res.StatusCode)
			}
		}
		res := h.rawRequest(fmt.Sprintf("GET %s HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: close\n\n", target, h.addr, testToken))
		body, _ := io.ReadAll(res.Body)
		if strings.Contains(string(body), `"seed"`) && res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: state served with Cache-Control %q", target, res.Header.Get("Cache-Control"))
		}
		if loc := res.Header.Get("Location"); strings.Contains(loc, "\r") || strings.Contains(loc, "\n") || strings.HasPrefix(loc, "//") {
			t.Errorf("%s: Location %q", target, loc)
		}
	}
	// CONNECT in authority form.
	res := h.rawRequest(fmt.Sprintf("CONNECT %s HTTP/1.1\nHost: %s\nConnection: close\n\n", h.addr, h.addr))
	if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusBadRequest {
		t.Errorf("CONNECT: %d", res.StatusCode)
	}
}

// Body limits hold for chunked bodies; compressed bodies are not
// inflated; conflicting framing is rejected by net/http.
func TestBodyFramingAndEncoding(t *testing.T) {
	h := newHarness(t)
	// Chunked, no Content-Length, over the limit.
	pr, pw := io.Pipe()
	go func() {
		chunk := bytes.Repeat([]byte(" "), 64<<10)
		for range (MaxBodyBytes / len(chunk)) + 2 {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		pw.Close()
	}()
	req, err := http.NewRequest(http.MethodPut, h.base+"/v1/config", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/yaml")
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	pr.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized body: %d", res.StatusCode)
	}
	// A gzip bomb is not inflated: the compressed bytes are the body.
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	_, _ = zw.Write(bytes.Repeat([]byte("a"), 50<<20))
	zw.Close()
	r := h.do(http.MethodPut, "/v1/config", zb.Bytes(), withHeader("Content-Encoding", "gzip"))
	if r.status != http.StatusBadRequest {
		t.Fatalf("gzip body: %d %s", r.status, r.body)
	}
	// Conflicting Content-Length headers.
	res = h.rawRequest(fmt.Sprintf("POST /v1/panic HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nContent-Length: 11\nContent-Length: 12\nConnection: close\n\n{\"on\":true}", h.addr, testToken))
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("conflicting Content-Length: %d", res.StatusCode)
	}
	if h.eng.Panic() {
		t.Fatal("conflicting framing turned panic on")
	}
}

// YAML alias bombs, JSON nesting bombs and huge numbers are rejected
// quickly with 400, never with a panic or a 5xx.
func TestHostileDocuments(t *testing.T) {
	h := newHarness(t)
	laughs := `a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
`
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	deepObj := `{"name":"slow","proxy":"db","actions":[{"latency":{"ms":` + strings.Repeat(`{"a":`, 50000) + `1` + strings.Repeat(`}`, 50000) + `}}]}`
	start := time.Now()
	for _, c := range []struct {
		method, path, ct, body string
		want                   []int
	}{
		{http.MethodPut, "/v1/config", "application/yaml", laughs, []int{400}},
		{http.MethodPost, "/v1/validate", "application/yaml", laughs, []int{200}},
		{http.MethodPut, "/v1/config", "application/yaml", "version: 1\nproxies: " + deep, []int{400}},
		{http.MethodPost, "/v1/validate", "application/yaml", "x: " + deep, []int{200}},
		{http.MethodPut, "/v1/config", "application/json", deep, []int{400}},
		{http.MethodPost, "/v1/rules", "application/json", deepObj, []int{400}},
		{http.MethodPatch, "/v1/rules/slow", "application/merge-patch+json", `{"x":` + deep + `}`, []int{400}},
		{http.MethodPost, "/v1/rules", "application/json", `{"name":"n","proxy":"db","actions":[{"latency":{"ms":1e400}}]}`, []int{400}},
		{http.MethodPost, "/v1/rules", "application/json", `{"name":"n","proxy":"db","trigger":{"every_nth":184467440737095516150},"actions":[{"latency":{"ms":1}}]}`, []int{400}},
		{http.MethodPost, "/v1/rules", "application/json", `{"name":"n","proxy":"db","actions":[{"latency":{"ms":1e308}}]}`, []int{400, 422}},
		{http.MethodPost, "/v1/panic", "application/json", `{"on":` + deep + `}`, []int{400}},
		{http.MethodPut, "/v1/config", "application/yaml", "version: 1\n---\nversion: 1\n", []int{400}},
		{http.MethodPut, "/v1/config", "application/yaml", "\x00\xff\xfe", []int{400}},
		{http.MethodPost, "/v1/validate", "application/yaml", "\x00\xff\xfe: [", []int{200}},
		{http.MethodPost, "/v1/validate", "application/yaml", "? [a, b]\n: c\n", []int{200}},
		{http.MethodPost, "/v1/validate", "application/yaml", "&a [*a]", []int{200}},
	} {
		r := h.do(c.method, c.path, c.body, withHeader("Content-Type", c.ct))
		ok := false
		for _, s := range c.want {
			ok = ok || r.status == s
		}
		if !ok {
			b := r.body
			if len(b) > 200 {
				b = b[:200]
			}
			t.Errorf("%s %s %.40q: status %d, want %v; %s", c.method, c.path, c.body, r.status, c.want, b)
		}
		if c.path == "/v1/validate" && r.status == 200 && strings.Contains(string(r.body), `"ok":true`) {
			t.Errorf("validate accepted %.40q", c.body)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("hostile documents took %v", d)
	}
}

// Merge patches cannot rename a rule, point it at a missing proxy or
// smuggle in the wrong types; non-object patches are refused.
func TestMergePatchAbuse(t *testing.T) {
	h := newHarness(t)
	before := h.eng.Version()
	for _, c := range []struct {
		patch string
		want  int
	}{
		{`{"name":"other"}`, http.StatusUnprocessableEntity},
		{`{"name":null}`, http.StatusUnprocessableEntity},
		{`{"proxy":"missing"}`, http.StatusUnprocessableEntity},
		{`{"actions":"latency"}`, http.StatusBadRequest},
		{`{"actions":[]}`, http.StatusUnprocessableEntity},
		{`{"enabled":"yes"}`, http.StatusBadRequest},
		{`{"Enabled":false}`, http.StatusBadRequest},
		{`{"trigger":{"percent":500}}`, http.StatusUnprocessableEntity},
		{`{"trigger":{"percent":5,"every_nth":2}}`, http.StatusUnprocessableEntity},
		{`null`, http.StatusUnprocessableEntity},
		{`[]`, http.StatusBadRequest},
		{`"x"`, http.StatusBadRequest},
		{`1`, http.StatusBadRequest},
		{`{}{}`, http.StatusBadRequest},
		{`{"__proto__":{"enabled":false}}`, http.StatusBadRequest},
	} {
		r := h.do(http.MethodPatch, "/v1/rules/slow", c.patch, withHeader("Content-Type", "application/merge-patch+json"))
		if r.status != c.want {
			t.Errorf("patch %s: status %d, want %d (%s)", c.patch, r.status, c.want, r.body)
		}
	}
	if h.eng.Version() != before {
		t.Fatal("a refused patch changed the config")
	}
	if _, ok := h.srv.findRule("slow"); !ok {
		t.Fatal("rule gone")
	}
}

// Names from the request never reach a response header unvalidated, and
// error bodies escape what they echo.
func TestNoHeaderInjection(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{"a\r\nX-Evil: 1", "a\nb", "<script>", "a%0d%0ab"} {
		body := fmt.Sprintf(`{"name":%q,"proxy":"db","actions":[{"latency":{"ms":1}}]}`, name)
		r := h.do(http.MethodPost, "/v1/rules", body)
		if r.status == http.StatusCreated {
			t.Errorf("rule %q created", name)
		}
		if r.header.Get("X-Evil") != "" || r.header.Get("Location") != "" {
			t.Errorf("%q: headers %v", name, r.header)
		}
		if strings.Contains(string(r.body), "<script>") {
			t.Errorf("%q: body echoes markup unescaped: %s", name, r.body)
		}
	}
	r := h.do(http.MethodPost, "/v1/rules", `{"name":"x","proxy":"db","actions":[{"<img src=x>":{}}]}`)
	if strings.Contains(string(r.body), "<img") {
		t.Errorf("unknown action echoed unescaped: %s", r.body)
	}
}

// documented server limits (docs/API.md) are configured, and the header limit is
// enforced.
func TestServerLimits(t *testing.T) {
	h := newHarness(t)
	h.srv.mu.Lock()
	srv := h.srv.srv
	h.srv.mu.Unlock()
	if srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 30*time.Second ||
		srv.WriteTimeout != 30*time.Second || srv.IdleTimeout != 120*time.Second || srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("server limits %v %v %v %v %d", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
	}
	big := strings.Repeat("a", 200<<10)
	res := h.rawRequest(fmt.Sprintf("GET /v1/state HTTP/1.1\nHost: %s\nX-Big: %s\nConnection: close\n\n", h.addr, big))
	if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized headers: %d", res.StatusCode)
	}
}

// A WebSocket handshake that fails after authentication releases its slot
// (and its subscription and goroutines, checked by the harness), and the
// number of streams is capped.
func TestWebSocketAbortedHandshakeAndCap(t *testing.T) {
	h := newHarness(t)
	for _, req := range []string{
		// Missing Sec-WebSocket-Key.
		"GET /v1/events HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Version: 13\n\n",
		// Wrong version.
		"GET /v1/events HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Version: 8\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n\n",
		// Not a WebSocket upgrade.
		"GET /v1/events HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: Upgrade\nUpgrade: h2c\n\n",
	} {
		res := h.rawRequest(fmt.Sprintf(req, h.addr, testToken))
		if res.StatusCode < 400 {
			t.Errorf("bad handshake answered %d", res.StatusCode)
		}
	}
	// A client that completes the handshake and vanishes at once.
	for range 5 {
		conn, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET /v1/events HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", h.addr, testToken)
		conn.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var conns []*websocket.Conn
	defer func() {
		for _, c := range conns {
			c.CloseNow()
		}
	}()
	for len(conns) < MaxWebSockets {
		c, _, err := h.dialWS(ctx, nil)
		if err != nil {
			// Vanished clients may still hold slots for a moment.
			if time.Now().After(deadlineOf(ctx)) {
				t.Fatal(err)
			}
			continue
		}
		conns = append(conns, c)
	}
	_, res, err := h.dialWS(ctx, nil)
	if err == nil || res == nil || res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stream %d: %v %v", MaxWebSockets+1, res, err)
	}
	for _, c := range conns {
		c.Close(websocket.StatusNormalClosure, "")
	}
	conns = nil
}

func deadlineOf(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}
