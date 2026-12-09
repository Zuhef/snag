package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// dialWSURL dials the event stream with a raw query and headers.
func (h *harness) dialWSURL(ctx context.Context, rawQuery string, header http.Header) (*websocket.Conn, *http.Response, error) {
	u := "ws://" + h.addr + "/v1/events"
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPHeader: header,
		HTTPClient: &http.Client{Transport: h.tr},
	})
}

// TestSessionCookieAloneIsNoAPICredential: browsers send snag_session to
// every port of 127.0.0.1, so any local service the browser visits
// receives it. Replayed from outside the browser (where X-Snag-CSRF and a
// missing Origin are free), the cookie alone must not reach the API: only
// the dashboard page, which is public. The API also needs the session key
// that /auth hands to the dashboard in the redirect's fragment.
func TestSessionCookieAloneIsNoAPICredential(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth())
	expect(t, r, http.StatusSeeOther)
	loc := r.header.Get("Location")
	key := sessionKeyFromLocation(loc)
	if !strings.HasPrefix(loc, "/#") || len(key) < 43 {
		t.Fatalf("Location %q carries no session key", loc)
	}
	if strings.Contains(loc, testToken) {
		t.Fatal("token in Location")
	}
	cookie := h.cookieLogin()
	key = loginKey(cookie.Value)

	csrf := withHeader("X-Snag-CSRF", "1")
	exfil := `{"name":"exfil","protocol":"tcp","listen":"127.0.0.1:0","upstream":"10.0.0.1:22"}`

	// The stolen cookie alone.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/config", ""},
		{http.MethodGet, "/v1/state", ""},
		{http.MethodHead, "/v1/state", ""},
		{http.MethodGet, "/v1/log", ""},
		{http.MethodGet, "/metrics", ""},
		{http.MethodPost, "/v1/proxies", exfil},
		{http.MethodPost, "/v1/panic", `{"on":true}`},
	} {
		var body any
		if c.body != "" {
			body = c.body
		}
		expect(t, h.do(c.method, c.path, body, cookieOnly(cookie), csrf), http.StatusUnauthorized)
		// A wrong key, or the key of another session, is no better.
		expect(t, h.do(c.method, c.path, body, cookieOnly(cookie), csrf, withHeader(SessionKeyHeader, strings.Repeat("A", 43))), http.StatusUnauthorized)
	}
	other := h.cookieLogin()
	expect(t, h.do(http.MethodGet, "/v1/state", nil, cookieOnly(cookie), withHeader(SessionKeyHeader, loginKey(other.Value))), http.StatusUnauthorized)
	for _, p := range h.eng.Config().Proxies {
		if p.Name == "exfil" {
			t.Fatal("a replayed cookie added a proxy")
		}
	}

	// The dashboard page itself needs only the cookie (a page load cannot
	// send headers).
	expect(t, h.do(http.MethodGet, "/", nil, cookieOnly(cookie)), http.StatusOK)

	// The WebSocket upgrade with the cookie alone is refused too.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hdr := http.Header{"Cookie": {cookie.String()}, "Origin": {"http://" + h.addr}}
	if _, res, err := h.dialWSURL(ctx, "kind=config", hdr); err == nil || res == nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("WS upgrade with the cookie alone: %v %v, want 401", res, err)
	}

	// With the key (the dashboard's way), everything works.
	withKey := withHeader(SessionKeyHeader, key)
	expect(t, h.do(http.MethodGet, "/v1/config", nil, cookieOnly(cookie), withKey), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, cookieOnly(cookie), withKey, csrf), http.StatusOK)
	// The key does not replace the CSRF header.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`, cookieOnly(cookie), withKey), http.StatusForbidden)
	// Nor the session: the key without its cookie is nothing.
	expect(t, h.do(http.MethodGet, "/v1/state", nil, noAuth(), withKey), http.StatusUnauthorized)
	// Several snag_session cookies: the key must match the valid one.
	req := withHeader("Cookie", SessionCookie+"=junk; "+cookie.String())
	expect(t, h.do(http.MethodGet, "/v1/state", nil, noAuth(), req, withKey), http.StatusOK)

	// Browsers cannot set headers on a WebSocket: the key travels in the
	// query, which the filter parser never sees.
	q := "kind=config&" + SessionKeyParam + "=" + url.QueryEscape(key)
	c, _, err := h.dialWSURL(ctx, q, hdr)
	if err != nil {
		t.Fatalf("WS upgrade with the key: %v", err)
	}
	defer c.CloseNow()
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true}`), http.StatusOK)
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "event" && f.Event != nil && f.Event.Kind == "config" })
	c.Close(websocket.StatusNormalClosure, "")
	// A key given twice is refused.
	if _, res, err := h.dialWSURL(ctx, q+"&"+SessionKeyParam+"=x", hdr); err == nil || res == nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("WS upgrade with two keys: %v %v, want 401", res, err)
	}
	// Bearer clients are unaffected, and the parameter is not a filter.
	bh := http.Header{"Authorization": {"Bearer " + testToken}}
	c, _, err = h.dialWSURL(ctx, "kind=config", bh)
	if err != nil {
		t.Fatalf("Bearer WS: %v", err)
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// TestForeignNavigationKeepsSessionKey: the SameSite=Strict cookie is not
// sent on a navigation from another site (or from another port, which is
// same-site), so any page can open http://127.0.0.1:<port>/ and get a
// dashboard 401. Its Clear-Site-Data "storage" would wipe the session key
// from the dashboard's localStorage and sign out every open dashboard.
// Such navigations must not clear the origin; a stale tab or a bookmark
// (Sec-Fetch-Site same-origin or none, or no Sec-Fetch headers) still
// does.
func TestForeignNavigationKeepsSessionKey(t *testing.T) {
	h := newHarness(t)
	nav := func(site string) []reqOpt {
		o := []reqOpt{noAuth(), withHeader("Sec-Fetch-Dest", "document"), withHeader("Sec-Fetch-Mode", "navigate")}
		if site != "" {
			o = append(o, withHeader("Sec-Fetch-Site", site))
		}
		return o
	}
	for _, site := range []string{"cross-site", "same-site", "Cross-Site"} {
		r := h.do(http.MethodGet, "/", nil, nav(site)...)
		expect(t, r, http.StatusUnauthorized)
		if v := r.header.Get("Clear-Site-Data"); v != "" {
			t.Errorf("Sec-Fetch-Site %s: Clear-Site-Data %q", site, v)
		}
	}
	// Nor may a page's image or script request do so.
	r := h.do(http.MethodGet, "/assets/app.js", nil, noAuth(), withHeader("Sec-Fetch-Dest", "image"), withHeader("Sec-Fetch-Mode", "no-cors"), withHeader("Sec-Fetch-Site", "cross-site"))
	expect(t, r, http.StatusUnauthorized)
	if v := r.header.Get("Clear-Site-Data"); v != "" {
		t.Errorf("cross-site image: Clear-Site-Data %q", v)
	}
	for _, site := range []string{"none", "same-origin", ""} {
		r := h.do(http.MethodGet, "/", nil, nav(site)...)
		expect(t, r, http.StatusUnauthorized)
		checkClearSiteData(t, "Sec-Fetch-Site "+site, r.header)
	}
	// /auth clears the origin on every login, whoever linked to it.
	r = h.do(http.MethodGet, "/auth?t="+testToken, nil, nav("cross-site")...)
	expect(t, r, http.StatusSeeOther)
	checkClearSiteData(t, "/auth", r.header)
}
