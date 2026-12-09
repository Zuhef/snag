package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestSPA(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		path, ct, body string
		status         int
	}{
		{"/", "text/html; charset=utf-8", "<title>snag</title>", 200},
		{"/index.html", "text/html; charset=utf-8", "<title>snag</title>", 200},
		{"/rules/slow", "text/html; charset=utf-8", "<title>snag</title>", 200},
		{"/deep/nested/route", "text/html; charset=utf-8", "<title>snag</title>", 200},
		{"/assets/app.js", "text/javascript; charset=utf-8", "console.log", 200},
		{"/assets/app.css", "text/css; charset=utf-8", "body{}", 200},
		{"/assets/font.woff2", "font/woff2", "wOF2", 200},
		{"/favicon.svg", "image/svg+xml", "<svg", 200},
		{"/assets/missing.js", "application/json; charset=utf-8", "not found", 404},
		{"/assets/", "application/json; charset=utf-8", "not found", 404},
		{"/assets", "application/json; charset=utf-8", "not found", 404},
	}
	for _, c := range cases {
		r := h.do(http.MethodGet, c.path, nil)
		if r.status != c.status || r.header.Get("Content-Type") != c.ct || !strings.Contains(string(r.body), c.body) {
			t.Errorf("%s: %d %q %q", c.path, r.status, r.header.Get("Content-Type"), r.body)
		}
		if r.header.Get("Content-Security-Policy") != ContentSecurityPolicy {
			t.Errorf("%s: no CSP", c.path)
		}
	}
	if cc := h.do(http.MethodGet, "/", nil).header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("index Cache-Control %q", cc)
	}
	if cc := h.do(http.MethodGet, "/assets/app.js", nil).header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("asset Cache-Control %q", cc)
	}
	// The dashboard needs auth like everything else.
	expect(t, h.do(http.MethodGet, "/", nil, noAuth()), http.StatusUnauthorized)
	// Cookie auth after the /auth redirect.
	cookie := h.cookieLogin()
	expect(t, h.do(http.MethodGet, "/", nil, withCookie(cookie)), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/", "{}", withCookie(cookie), withHeader("X-Snag-CSRF", "1")), http.StatusMethodNotAllowed)
	expect(t, h.do(http.MethodHead, "/assets/app.js", nil), http.StatusOK)
}

func TestSPADisabled(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.ServeUI = false; o.UI = nil })
	for _, p := range []string{"/", "/index.html", "/assets/app.js", "/rules/x"} {
		r := h.do(http.MethodGet, p, nil)
		expect(t, r, http.StatusNotFound)
	}
	expect(t, h.do(http.MethodGet, "/v1/state", nil), http.StatusOK)
}

func TestUIContentType(t *testing.T) {
	for name, want := range map[string]string{
		"a.JS":         "text/javascript; charset=utf-8",
		"x.map":        "application/json",
		"x.ico":        "image/x-icon",
		"x.unknownext": "application/octet-stream",
		"noext":        "application/octet-stream",
	} {
		if got := uiContentType(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
