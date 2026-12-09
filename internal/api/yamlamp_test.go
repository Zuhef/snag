package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A small YAML body can expand to a huge value through aliases without
// tripping the node limit: one long scalar anchored once and aliased a
// few thousand times. Every YAML body (rule, proxy, config, validate) is
// refused once its expanded scalars exceed the body limit, before the
// document is decoded, so nothing large is stored, compiled or served.
func TestYAMLAliasByteAmplification(t *testing.T) {
	h := newHarness(t)
	yml := withHeader("Content-Type", "application/yaml")
	before := h.eng.Version()

	big := strings.Repeat("x", 100<<10)
	aliases := "[" + strings.TrimSuffix(strings.Repeat("*a,", 2000), ",") + "]"
	ruleDoc := func(name string) string {
		return "name: " + name + "\nproxy: \"*\"\nactions: [ { json_mutate: { set: { x: &a \"" + big + "\", y: " + aliases + " } } } ]\n"
	}
	cfgDoc := "version: 1\nproxies:\n  - name: db\n    protocol: tcp\n    listen: 127.0.0.1:0\n    upstream: a:1\nrules:\n  - " +
		strings.ReplaceAll(strings.TrimSuffix(ruleDoc("amp"), "\n"), "\n", "\n    ") + "\n"
	proxyDoc := "name: pa\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\ntls: { server_name: &a \"" + big + "\", ca_file: " + aliases + " }\n"
	if n := len(ruleDoc("amp")); n >= MaxBodyBytes/4 {
		t.Fatalf("test body is %d bytes; it must be far below the body limit", n)
	}

	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/rules", ruleDoc("amp")},
		{http.MethodPut, "/v1/rules/slow", ruleDoc("slow")},
		{http.MethodPost, "/v1/proxies", proxyDoc},
		{http.MethodPut, "/v1/config", cfgDoc},
	} {
		t0 := time.Now()
		r := h.do(c.method, c.path, c.body, yml)
		if r.status != http.StatusBadRequest {
			b := r.body
			if len(b) > 200 {
				b = b[:200]
			}
			t.Errorf("%s %s: status %d, want 400; %s", c.method, c.path, r.status, b)
			continue
		}
		if e := r.errBody(t); !strings.Contains(e.Error, "too large") || !strings.Contains(e.Error, "alias") {
			t.Errorf("%s %s: error %q, want an alias expansion size error", c.method, c.path, e.Error)
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Errorf("%s %s took %v", c.method, c.path, d)
		}
	}

	// POST /v1/validate answers 200 with ok false and the same error.
	var v ValidateView
	r := h.do(http.MethodPost, "/v1/validate", ruleDoc("amp"), yml)
	expect(t, r, http.StatusOK)
	r.json(t, &v)
	if v.OK || len(v.Errors) == 0 || !strings.Contains(v.Errors[0].Message, "too large") {
		t.Errorf("validate: %+v", v)
	}

	if got := h.eng.Version(); got != before {
		t.Errorf("version moved from %d to %d", before, got)
	}
	if _, ok := h.srv.findRule("amp"); ok {
		t.Fatal("amplified rule was stored")
	}

	// Aliases that stay small, and one long scalar used once, still work.
	expect(t, h.do(http.MethodPost, "/v1/rules",
		"name: ok-alias\nproxy: \"*\"\nactions: [ { json_mutate: { set: { a: &v { n: 1, s: \"hi\" }, b: [*v, *v, *v] } } } ]\n", yml), http.StatusCreated)
	expect(t, h.do(http.MethodPost, "/v1/rules",
		"name: ok-long\nproxy: \"*\"\nactions: [ { json_mutate: { set: { a: \""+strings.Repeat("y", 900<<10)+"\" } } } ]\n", yml), http.StatusCreated)
}
