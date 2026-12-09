package api

import (
	"net/http"
	"strings"
	"testing"
)

// Edge cases of YAML rule/proxy bodies: document shapes, tags, multi-doc,
// media type parameters, and the auth/CSRF/Origin layers in front of them.
func TestRuleYAMLBodyEdges(t *testing.T) {
	h := newHarness(t)
	yml := withHeader("Content-Type", "application/yaml")
	before := h.eng.Version()
	for _, c := range []struct {
		name, method, path, body string
		want                     int
		field                    string
	}{
		{"two documents", http.MethodPost, "/v1/rules", "---\nname: a\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n---\nname: b\n", http.StatusBadRequest, ""},
		{"second doc empty", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n---\n", http.StatusBadRequest, ""},
		{"doc end then garbage", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n...\nfoo: [\n", http.StatusBadRequest, ""},
		{"scalar document", http.MethodPost, "/v1/rules", "hello\n", http.StatusBadRequest, ""},
		{"sequence document", http.MethodPost, "/v1/rules", "- name: a\n", http.StatusBadRequest, ""},
		{"wrong type list for name", http.MethodPost, "/v1/rules", "name: [a]\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "name"},
		{"wrong type for ms", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nactions: [ { latency: { ms: fast } } ]\n", http.StatusBadRequest, "actions[0].latency.ms"},
		{"unknown nested field", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nmatch: { statement: x, nope: 1 }\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "match.nope"},
		{"duplicate key", http.MethodPost, "/v1/rules", "name: a\nname: b\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "name"},
		{"merge key nested", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nbase: &b { ms: 1 }\nactions: [ { latency: { <<: *b } } ]\n", http.StatusBadRequest, ""},
		{"python tag", http.MethodPost, "/v1/rules", "name: !!python/object/apply:os.system [\"id\"]\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "name"},
		{"python tag scalar", http.MethodPost, "/v1/rules", "name: !!python/name:os.system ''\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "name"},
		{"binary tag", http.MethodPost, "/v1/rules", "name: !!binary aGk=\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusBadRequest, "name"},
		{"local tag on map", http.MethodPost, "/v1/rules", "!evil\nname: a\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\nfoo: 1\n", http.StatusBadRequest, ""},
		{"null document", http.MethodPost, "/v1/rules", "~\n", http.StatusUnprocessableEntity, ""},
		{"comment only", http.MethodPost, "/v1/rules", "# nothing\n", http.StatusUnprocessableEntity, ""},
		{"huge scalar", http.MethodPost, "/v1/rules", "name: a\nproxy: db\nactions: [ { abort: { status: 503, body: \"" + strings.Repeat("x", 900<<10) + "\" } } ]\n", http.StatusUnprocessableEntity, "actions[0].abort"},
		{"put rename", http.MethodPut, "/v1/rules/slow", "name: renamed\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", http.StatusUnprocessableEntity, "name"},
		{"put empty", http.MethodPut, "/v1/rules/slow", "", http.StatusBadRequest, ""},
		{"proxy put rename", http.MethodPut, "/v1/proxies/db", "name: other\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\n", http.StatusUnprocessableEntity, "name"},
		{"proxy unknown", http.MethodPost, "/v1/proxies", "name: q\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\npg: { client_tls: deny, x: 1 }\n", http.StatusBadRequest, "pg.x"},
	} {
		r := h.do(c.method, c.path, c.body, yml)
		if r.status != c.want {
			b := r.body
			if len(b) > 300 {
				b = b[:300]
			}
			t.Errorf("%s: status %d, want %d: %s", c.name, r.status, c.want, b)
			continue
		}
		if c.field != "" {
			e := r.errBody(t)
			if e.Field != c.field && !strings.HasPrefix(e.Field, c.field) {
				t.Errorf("%s: field %q, want %q (%s)", c.name, e.Field, c.field, r.body)
			}
		}
	}
	if v := h.eng.Version(); v != before {
		t.Errorf("version moved from %d to %d", before, v)
	}

	// A tag on the document's mapping is refused at the root, before any
	// field is looked at.
	if e := h.do(http.MethodPost, "/v1/rules", "!evil\nname: a\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\nfoo: 1\n", yml).errBody(t); e.Field != "" || !strings.Contains(e.Error, "!evil") {
		t.Errorf("local tag on map: %+v", e)
	}

	// Media type parameters and case are accepted.
	for i, ct := range []string{"application/yaml; charset=utf-8", "TEXT/YAML ; charset=\"utf-8\"", "application/x-yaml;foo=bar"} {
		name := []string{"m0", "m1", "m2"}[i]
		expect(t, h.do(http.MethodPost, "/v1/rules", "name: "+name+"\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", ct)), http.StatusCreated)
	}

	// YAML on JSON-only endpoints is 415.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPatch, "/v1/rules/slow", "enabled: false\n"},
		{http.MethodPost, "/v1/panic", "on: true\n"},
	} {
		expect(t, h.do(c.method, c.path, c.body, yml), http.StatusUnsupportedMediaType)
	}
	if h.eng.Panic() {
		t.Fatal("YAML POST /v1/panic turned panic on")
	}

	// Content types a cross-site form or no-cors fetch can send are refused
	// even with valid credentials.
	for _, ct := range []string{"text/plain", "text/plain; charset=utf-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		expect(t, h.do(http.MethodPost, "/v1/rules", "name: cs\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", ct)), http.StatusUnsupportedMediaType)
	}
	if _, ok := h.srv.findRule("cs"); ok {
		t.Fatal("rule created from a simple-request content type")
	}

	// Cookie auth: YAML POST without X-Snag-CSRF is 403; a cross-site Origin
	// is 403; with neither credential it is 401. Nothing is created.
	cookie := h.cookieLogin()
	doc := "name: ck\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n"
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, yml, withCookie(cookie)), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, withHeader("Content-Type", "text/plain"), withCookie(cookie)), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, yml, withCookie(cookie), withHeader("X-Snag-CSRF", "1"), withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, withHeader("Content-Type", "text/plain"), noAuth(), withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, yml, noAuth()), http.StatusUnauthorized)
	expect(t, h.do(http.MethodPut, "/v1/proxies/db", "protocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\n", yml, withCookie(cookie)), http.StatusForbidden)
	if _, ok := h.srv.findRule("ck"); ok {
		t.Fatal("rule created without CSRF header")
	}
	expect(t, h.do(http.MethodPost, "/v1/rules", doc, yml, withCookie(cookie), withHeader("X-Snag-CSRF", "1")), http.StatusCreated)
}
