package api

import (
	"crypto/sha512"
	"encoding/base64"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/zuhef/snag/internal/webui"
)

// Whatever served the API port before snag (another local user's process
// while snag was down) can leave a service worker or long-lived cache
// entries in the dashboard origin. A dashboard login clears both before
// the browser follows the redirect.
func TestAuthClearsSiteData(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth(),
		withHeader("Sec-Fetch-Dest", "document"), withHeader("Sec-Fetch-Mode", "navigate"))
	expect(t, r, http.StatusSeeOther)
	checkClearSiteData(t, "/auth", r.header)
	// Never "cookies" or "*": that would drop the session cookie just set.
	if v := r.header.Get("Clear-Site-Data"); strings.Contains(v, "cookies") || strings.Contains(v, "*") {
		t.Errorf("/auth Clear-Site-Data %q clears cookies", v)
	}
	// A failed login or an API call does not clear anything.
	r = h.do(http.MethodGet, "/auth?t=wrong-token-wrong-token", nil, noAuth())
	if v := r.header.Get("Clear-Site-Data"); v != "" {
		t.Errorf("failed /auth Clear-Site-Data %q", v)
	}
	if v := h.do(http.MethodGet, "/v1/state", nil).header.Get("Clear-Site-Data"); v != "" {
		t.Errorf("/v1/state Clear-Site-Data %q", v)
	}
	if v := h.do(http.MethodGet, "/", nil).header.Get("Clear-Site-Data"); v != "" {
		t.Errorf("authenticated / Clear-Site-Data %q", v)
	}
}

// An unauthenticated dashboard page load (for example a stale tab after a
// restart) also clears the origin; API 401s do not.
func TestDashboard401ClearsSiteData(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/", "/index.html", "/rules/x", "/assets/app.js"} {
		r := h.do(http.MethodGet, p, nil, noAuth())
		expect(t, r, http.StatusUnauthorized)
		checkClearSiteData(t, p, r.header)
	}
	for _, p := range []string{"/v1/state", "/metrics"} {
		r := h.do(http.MethodGet, p, nil, noAuth())
		expect(t, r, http.StatusUnauthorized)
		if v := r.header.Get("Clear-Site-Data"); v != "" {
			t.Errorf("%s 401 Clear-Site-Data %q", p, v)
		}
	}
}

// snag never serves a service worker. A worker's script fetch (install
// or update check) gets a non-HTML 404 that also clears the origin, so a
// worker left by an earlier occupant of the port is dropped instead of
// being kept alive by the index.html fallback.
func TestServiceWorkerScriptRefused(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/sw.js", "/", "/assets/app.js", "/v1/state"} {
		for _, auth := range [][]reqOpt{nil, {noAuth()}} {
			opts := append([]reqOpt{withHeader("Service-Worker", "script")}, auth...)
			r := h.do(http.MethodGet, p, nil, opts...)
			expect(t, r, http.StatusNotFound)
			if ct := r.header.Get("Content-Type"); strings.Contains(ct, "html") || strings.Contains(ct, "javascript") {
				t.Errorf("%s: worker script served as %q", p, ct)
			}
			checkClearSiteData(t, p+" (worker)", r.header)
		}
	}
}

func checkClearSiteData(t *testing.T, what string, h http.Header) {
	t.Helper()
	v := h.Get("Clear-Site-Data")
	if !strings.Contains(v, `"cache"`) || !strings.Contains(v, `"storage"`) {
		t.Errorf("%s: Clear-Site-Data %q, want \"cache\" and \"storage\"", what, v)
	}
}

var uiAssetRefRE = regexp.MustCompile(`<(?:script|link)\b[^>]*?(?:src|href)=["']?(/assets/[^"'\s>]+)[^>]*>`)

// checkSRI asserts that every /assets/ script and link in body carries the
// sha384 integrity of the file ui serves for it.
func checkSRI(t *testing.T, ui fs.FS, body string) {
	t.Helper()
	refs := uiAssetRefRE.FindAllStringSubmatch(body, -1)
	if len(refs) == 0 {
		t.Fatalf("no asset references in index.html:\n%s", body)
	}
	for _, m := range refs {
		data, err := fs.ReadFile(ui, strings.TrimPrefix(m[1], "/"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha512.Sum384(data)
		want := `integrity="sha384-` + base64.StdEncoding.EncodeToString(sum[:]) + `"`
		if !strings.Contains(m[0], want) {
			t.Errorf("tag %s lacks %s", m[0], want)
		}
	}
}

// The dashboard's scripts and stylesheets carry Subresource Integrity, so
// a poisoned cache entry under a predictable asset name is not run.
func TestIndexSubresourceIntegrity(t *testing.T) {
	ui := testUI()
	ui["index.html"] = &fstest.MapFile{Data: []byte(`<!doctype html><title>snag</title>` +
		`<link rel="icon" href="/favicon.svg">` +
		`<script type=module src=/assets/app.js></script>` +
		`<link rel="stylesheet" crossorigin href="/assets/app.css">` +
		`<script src="/assets/missing.js"></script>`)}
	h := newHarness(t, func(o *Options) { o.UI = ui })
	for _, p := range []string{"/", "/index.html", "/rules/x"} {
		r := h.do(http.MethodGet, p, nil)
		expect(t, r, http.StatusOK)
		body := string(r.body)
		if !strings.Contains(body, `<link rel="icon" href="/favicon.svg">`) {
			t.Errorf("%s: non-asset tag changed:\n%s", p, body)
		}
		if !strings.Contains(body, `<script src="/assets/missing.js"></script>`) {
			t.Errorf("%s: tag of a missing asset changed:\n%s", p, body)
		}
		ui2 := fstest.MapFS{"assets/app.js": ui["assets/app.js"], "assets/app.css": ui["assets/app.css"]}
		checkSRI(t, ui2, strings.Replace(body, `<script src="/assets/missing.js"></script>`, "", 1))
	}
	// HEAD and conditional requests still work on the rewritten page.
	expect(t, h.do(http.MethodHead, "/", nil), http.StatusOK)
}

// The embedded production build gets integrity on every asset it loads.
func TestEmbeddedIndexSubresourceIntegrity(t *testing.T) {
	ui := webui.FS()
	h := newHarness(t, func(o *Options) { o.UI = ui })
	r := h.do(http.MethodGet, "/", nil)
	expect(t, r, http.StatusOK)
	checkSRI(t, ui, string(r.body))
	if n := strings.Count(string(r.body), "/assets/"); n != len(uiAssetRefRE.FindAllString(string(r.body), -1)) {
		t.Errorf("index.html references assets outside script/link tags:\n%s", r.body)
	}
}
