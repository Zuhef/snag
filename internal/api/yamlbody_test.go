package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// yamlTypes are the Content-Types that select YAML on the rule and proxy
// endpoints, as on PUT /v1/config and POST /v1/validate.
var yamlTypes = []string{"application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml", "Application/YAML; charset=utf-8"}

func TestRulesYAMLBody(t *testing.T) {
	h := newHarness(t)
	for i, ct := range yamlTypes {
		name := fmt.Sprintf("y%d", i)
		doc := "name: " + name + "\nproxy: db\ntrigger: { every_nth: 3 }\nactions:\n  - latency: { ms: 25 }\n"
		r := h.do(http.MethodPost, "/v1/rules", doc, withHeader("Content-Type", ct))
		expect(t, r, http.StatusCreated)
		if loc := r.header.Get("Location"); loc != "/v1/rules/"+name {
			t.Errorf("%s: Location %q", ct, loc)
		}
		var got map[string]any
		r.json(t, &got)
		if got["name"] != name || got["enabled"] != true || got["trigger"].(map[string]any)["every_nth"] != float64(3) {
			t.Errorf("%s: created %s", ct, r.body)
		}
		// PUT replaces it; the name may be omitted.
		doc = "proxy: db\nenabled: false\nactions: [ { latency: { ms: 40 } } ]\n"
		r = h.do(http.MethodPut, "/v1/rules/"+name, doc, withHeader("Content-Type", ct))
		expect(t, r, http.StatusOK)
		ru, ok := h.srv.findRule(name)
		if !ok || ru.Enabled || len(ru.Actions) != 1 || ru.Actions[0].Latency == nil || ru.Actions[0].Latency.MS != 40 || ru.Trigger.EveryNth != nil {
			t.Errorf("%s: after PUT %+v", ct, ru)
		}
	}

	// Unknown field -> 400 with the path relative to the rule.
	r := h.do(http.MethodPost, "/v1/rules", "name: u\nproxy: db\nactions:\n  - latency: { ms: 1, bogus: 2 }\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "actions[0].latency.bogus" || !strings.Contains(e.Error, "unknown field") {
		t.Errorf("400 body %s", r.body)
	}
	r = h.do(http.MethodPut, "/v1/rules/slow", "proxy: db\nfoo: 1\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "text/yaml"))
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "foo" {
		t.Errorf("PUT 400 body %s", r.body)
	}
	// Type mismatch -> 400 with the path.
	r = h.do(http.MethodPost, "/v1/rules", "name: t\nproxy: db\ntrigger: { every_nth: lots }\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "trigger.every_nth" {
		t.Errorf("type 400 body %s", r.body)
	}
	// Malformed YAML -> 400.
	expect(t, h.do(http.MethodPost, "/v1/rules", "name: [unclosed\n", withHeader("Content-Type", "application/yaml")), http.StatusBadRequest)
	// Several documents -> 400.
	expect(t, h.do(http.MethodPost, "/v1/rules", "name: a\n---\nname: b\n", withHeader("Content-Type", "application/yaml")), http.StatusBadRequest)
	// Empty -> 400.
	expect(t, h.do(http.MethodPost, "/v1/rules", " \n", withHeader("Content-Type", "application/yaml")), http.StatusBadRequest)

	// Validation -> 422 with relative paths.
	r = h.do(http.MethodPost, "/v1/rules", "name: v\nproxy: db\nactions:\n  - latency: { ms: -5 }\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Error != "validation failed" || len(e.Errors) == 0 || e.Errors[0].Field != "actions[0].latency.ms" {
		t.Errorf("422 body %s", r.body)
	}
	r = h.do(http.MethodPut, "/v1/rules/slow", "proxy: nowhere\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); len(e.Errors) == 0 || e.Errors[0].Field != "proxy" {
		t.Errorf("PUT 422 body %s", r.body)
	}
	// Name mismatch -> 422; duplicate -> 409; unknown rule -> 404.
	r = h.do(http.MethodPut, "/v1/rules/slow", "name: other\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "name" {
		t.Errorf("mismatch body %s", r.body)
	}
	expect(t, h.do(http.MethodPost, "/v1/rules", "name: slow\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "application/yaml")), http.StatusConflict)
	expect(t, h.do(http.MethodPut, "/v1/rules/nope", "proxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", "application/yaml")), http.StatusNotFound)

	// JSON stays the default: no Content-Type means JSON, so a YAML body
	// is rejected as invalid JSON.
	r = h.do(http.MethodPost, "/v1/rules", "name: nj\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n", withHeader("Content-Type", ""))
	expect(t, r, http.StatusBadRequest)
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"nj","proxy":"db","actions":[{"latency":{"ms":1}}]}`, withHeader("Content-Type", "")), http.StatusCreated)
	// Other types are still refused.
	expect(t, h.do(http.MethodPost, "/v1/rules", "name: tp\n", withHeader("Content-Type", "text/plain")), http.StatusUnsupportedMediaType)

	// PATCH stays JSON merge patch only.
	for _, ct := range yamlTypes {
		expect(t, h.do(http.MethodPatch, "/v1/rules/slow", "enabled: false\n", withHeader("Content-Type", ct)), http.StatusUnsupportedMediaType)
	}
	if ru, _ := h.srv.findRule("slow"); !ru.Enabled {
		t.Error("YAML PATCH changed the rule")
	}
}

func TestProxiesYAMLBody(t *testing.T) {
	h := newHarness(t)
	for i, ct := range yamlTypes {
		name := fmt.Sprintf("p%d", i)
		doc := "name: " + name + "\nprotocol: tcp\nlisten: \":0\"\nupstream: " + h.upstream + "\n"
		r := h.do(http.MethodPost, "/v1/proxies", doc, withHeader("Content-Type", ct))
		expect(t, r, http.StatusCreated)
		var pv ProxyView
		r.json(t, &pv)
		if pv.Name != name || !pv.Enabled || pv.Listen != "127.0.0.1:0" || !pv.Status.Listening {
			t.Errorf("%s: created %s", ct, r.body)
		}
		doc = "protocol: tcp\nlisten: 127.0.0.1:0\nupstream: " + h.upstream + "\nmax_conns: 3\n"
		r = h.do(http.MethodPut, "/v1/proxies/"+name, doc, withHeader("Content-Type", ct))
		expect(t, r, http.StatusOK)
		r.json(t, &pv)
		if pv.Name != name || pv.MaxConns != 3 {
			t.Errorf("%s: after PUT %s", ct, r.body)
		}
	}
	// Unknown field -> 400 with the path.
	r := h.do(http.MethodPost, "/v1/proxies", "name: x\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\ntls: { bogus: true }\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "tls.bogus" {
		t.Errorf("400 field %q (%s)", e.Field, r.body)
	}
	// Validation -> 422 relative to the proxy.
	r = h.do(http.MethodPost, "/v1/proxies", "name: bad\nprotocol: tcp\nlisten: 0.0.0.0:0\nupstream: "+h.upstream+"\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); len(e.Errors) == 0 || e.Errors[0].Field != "listen" {
		t.Errorf("422 body %s", r.body)
	}
	r = h.do(http.MethodPut, "/v1/proxies/db", "name: other\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "name" {
		t.Errorf("mismatch body %s", r.body)
	}
	expect(t, h.do(http.MethodPost, "/v1/proxies", "name: db\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\n", withHeader("Content-Type", "application/yaml")), http.StatusConflict)
}

// YAML bodies on the rule and proxy endpoints keep the loader's limits:
// alias bombs and deep nesting are refused quickly with 400, oversized
// bodies with 413, and nothing is applied.
func TestRuleProxyYAMLHostile(t *testing.T) {
	h := newHarness(t)
	before := h.eng.Version()
	// The bomb sits under json_mutate.set, a free-form value, so only the
	// node limit can refuse it.
	laughs := `name: bomb
proxy: db
actions:
  - json_mutate:
      set:
        a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
        b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
        c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
        d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
        e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
        f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
        g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
        h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
        i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
`
	proxyLaughs := "name: pb\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\ntls:\n" + strings.SplitN(laughs, "set:\n", 2)[1]
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	big := "name: big\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n#" + strings.Repeat("x", MaxBodyBytes) + "\n"
	start := time.Now()
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/v1/rules", laughs, http.StatusBadRequest},
		{http.MethodPut, "/v1/rules/slow", laughs, http.StatusBadRequest},
		{http.MethodPost, "/v1/proxies", proxyLaughs, http.StatusBadRequest},
		{http.MethodPut, "/v1/proxies/db", proxyLaughs, http.StatusBadRequest},
		{http.MethodPost, "/v1/rules", "name: d\nproxy: db\nactions: " + deep, http.StatusBadRequest},
		{http.MethodPost, "/v1/proxies", "name: d\ntls: " + deep, http.StatusBadRequest},
		{http.MethodPost, "/v1/rules", "&a [*a]", http.StatusBadRequest},
		{http.MethodPost, "/v1/rules", "<<: {name: m}\nproxy: db\n", http.StatusBadRequest},
		{http.MethodPost, "/v1/rules", "\x00\xff\xfe", http.StatusBadRequest},
		{http.MethodPost, "/v1/rules", big, http.StatusRequestEntityTooLarge},
		{http.MethodPut, "/v1/proxies/db", big, http.StatusRequestEntityTooLarge},
	} {
		t0 := time.Now()
		r := h.do(c.method, c.path, c.body, withHeader("Content-Type", "application/yaml"))
		if r.status != c.want {
			b := r.body
			if len(b) > 200 {
				b = b[:200]
			}
			t.Errorf("%s %s %.40q: status %d, want %d; %s", c.method, c.path, c.body, r.status, c.want, b)
		}
		if strings.Contains(c.body, "&i [*h") && !strings.Contains(string(r.body), "too large") {
			t.Errorf("%s %s: alias bomb not stopped by the node limit: %s", c.method, c.path, r.body)
		}
		if d := time.Since(t0); d > 3*time.Second {
			t.Errorf("%s %s %.40q took %v", c.method, c.path, c.body, d)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("hostile YAML bodies took %v", d)
	}
	if v := h.eng.Version(); v != before {
		t.Errorf("version moved from %d to %d", before, v)
	}
}
