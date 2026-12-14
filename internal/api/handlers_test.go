package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/rules"
)

func TestState(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/v1/state", nil)
	expect(t, r, http.StatusOK)
	var st map[string]any
	r.json(t, &st)
	for _, k := range []string{"version", "seed", "panic", "proxies", "rules"} {
		if _, ok := st[k]; !ok {
			t.Errorf("state lacks %q: %s", k, r.body)
		}
	}
	if st["seed"].(float64) != 7 {
		t.Errorf("seed %v", st["seed"])
	}
	proxies := st["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatalf("proxies %v", proxies)
	}
	p := proxies[0].(map[string]any)
	if p["name"] != "db" || p["protocol"] != "tcp" || p["upstream"] != h.upstream {
		t.Errorf("proxy %v", p)
	}
	status := p["status"].(map[string]any)
	for _, k := range []string{"listening", "addr", "active_conns", "error"} {
		if _, ok := status[k]; !ok {
			t.Errorf("status lacks %q", k)
		}
	}
	if status["listening"] != true || status["addr"] == "" {
		t.Errorf("status %v", status)
	}
	rl := st["rules"].([]any)
	if len(rl) != 1 || rl[0].(map[string]any)["name"] != "slow" {
		t.Errorf("rules %v", rl)
	}
	// The typed view decodes too.
	var sv struct {
		Version uint64       `json:"version"`
		Rules   []rules.Rule `json:"rules"`
	}
	r.json(t, &sv)
	if sv.Version != h.eng.Version() || len(sv.Rules) != 1 {
		t.Errorf("typed state %+v", sv)
	}
	// StateView (and ProxyView) decode the response, status included.
	var full StateView
	r.json(t, &full)
	if len(full.Proxies) != 1 || !full.Proxies[0].Status.Listening || full.Proxies[0].Upstream != h.upstream {
		t.Errorf("decoded state %+v", full)
	}
	var bad ProxyView
	if err := json.Unmarshal([]byte(`{"name":"x","bogus":1,"status":{}}`), &bad); err == nil {
		t.Error("ProxyView accepted an unknown field")
	}
	expect(t, h.do(http.MethodPost, "/v1/state", nil), http.StatusMethodNotAllowed)
}

func proxyBody(name, listen, upstream string) string {
	return fmt.Sprintf(`{"name":%q,"protocol":"tcp","listen":%q,"upstream":%q}`, name, listen, upstream)
}

func TestProxiesCRUD(t *testing.T) {
	h := newHarness(t)

	r := h.do(http.MethodGet, "/v1/proxies", nil)
	expect(t, r, http.StatusOK)
	var list []map[string]any
	r.json(t, &list)
	if len(list) != 1 || list[0]["name"] != "db" {
		t.Fatalf("list %s", r.body)
	}

	// Create.
	r = h.do(http.MethodPost, "/v1/proxies", proxyBody("cache", "127.0.0.1:0", h.upstream))
	expect(t, r, http.StatusCreated)
	if loc := r.header.Get("Location"); loc != "/v1/proxies/cache" {
		t.Errorf("Location %q", loc)
	}
	var pv map[string]any
	r.json(t, &pv)
	if pv["name"] != "cache" || pv["enabled"] != true {
		t.Errorf("created %v", pv)
	}
	st := pv["status"].(map[string]any)
	if st["listening"] != true {
		t.Fatalf("new proxy not listening: %v", st)
	}
	// The new proxy relays.
	c, err := net.DialTimeout("tcp", st["addr"].(string), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("relay: %q %v", buf, err)
	}
	c.Close()

	// Duplicate.
	r = h.do(http.MethodPost, "/v1/proxies", proxyBody("cache", "127.0.0.1:0", h.upstream))
	expect(t, r, http.StatusConflict)
	if e := r.errBody(t); e.Field != "name" {
		t.Errorf("409 field %q", e.Field)
	}
	// Invalid -> 422 with paths relative to the proxy.
	r = h.do(http.MethodPost, "/v1/proxies", `{"name":"bad","protocol":"tcp","listen":"0.0.0.0:0","upstream":"`+h.upstream+`"}`)
	expect(t, r, http.StatusUnprocessableEntity)
	e := r.errBody(t)
	if e.Error != "validation failed" || len(e.Errors) == 0 || e.Errors[0].Field != "listen" {
		t.Errorf("422 body %s", r.body)
	}
	// Unknown field -> 400 with the field path.
	r = h.do(http.MethodPost, "/v1/proxies", `{"name":"x","protocol":"tcp","listen":"127.0.0.1:0","upstream":"a:1","tls":{"bogus":true}}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "tls.bogus" {
		t.Errorf("400 field %q (%s)", e.Field, r.body)
	}
	// Wrong content type.
	expect(t, h.do(http.MethodPost, "/v1/proxies", proxyBody("y", "127.0.0.1:0", h.upstream), withHeader("Content-Type", "text/plain")), http.StatusUnsupportedMediaType)
	// Empty body.
	expect(t, h.do(http.MethodPost, "/v1/proxies", ""), http.StatusBadRequest)

	// Bind conflict -> 409 and nothing changes.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	before := h.eng.Version()
	r = h.do(http.MethodPost, "/v1/proxies", proxyBody("clash", hold.Addr().String(), h.upstream))
	expect(t, r, http.StatusConflict)
	if e := r.errBody(t); !strings.Contains(e.Error, "in use") {
		t.Errorf("bind conflict message %q", e.Error)
	}
	if h.eng.Version() != before {
		t.Error("failed apply changed the version")
	}

	// Get one.
	r = h.do(http.MethodGet, "/v1/proxies/cache", nil)
	expect(t, r, http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/proxies/missing", nil), http.StatusNotFound)
	expect(t, h.do(http.MethodGet, "/v1/proxies/Bad%20Name", nil), http.StatusNotFound)

	// Replace.
	r = h.do(http.MethodPut, "/v1/proxies/cache", `{"protocol":"tcp","listen":"127.0.0.1:0","upstream":"`+h.upstream+`","max_conns":3}`)
	expect(t, r, http.StatusOK)
	r.json(t, &pv)
	if pv["max_conns"].(float64) != 3 || pv["name"] != "cache" {
		t.Errorf("replaced %v", pv)
	}
	r = h.do(http.MethodPut, "/v1/proxies/cache", proxyBody("other", "127.0.0.1:0", h.upstream))
	expect(t, r, http.StatusUnprocessableEntity)
	expect(t, h.do(http.MethodPut, "/v1/proxies/missing", proxyBody("missing", "127.0.0.1:0", h.upstream)), http.StatusNotFound)

	// Delete a proxy a rule refers to -> 422.
	r = h.do(http.MethodDelete, "/v1/proxies/db", nil)
	expect(t, r, http.StatusUnprocessableEntity)
	// Delete.
	expect(t, h.do(http.MethodDelete, "/v1/proxies/cache", nil), http.StatusNoContent)
	expect(t, h.do(http.MethodDelete, "/v1/proxies/cache", nil), http.StatusNotFound)
	expect(t, h.do(http.MethodPatch, "/v1/proxies/db", `{}`), http.StatusMethodNotAllowed)
}

func TestRulesCRUD(t *testing.T) {
	h := newHarness(t)

	r := h.do(http.MethodGet, "/v1/rules", nil)
	expect(t, r, http.StatusOK)
	var list []rules.Rule
	r.json(t, &list)
	if len(list) != 1 || list[0].Name != "slow" {
		t.Fatalf("rules %s", r.body)
	}

	body := `{"name":"drop","proxy":"db","trigger":{"every_nth":2},"actions":[{"reset_peer":{"after_ms":5}}]}`
	r = h.do(http.MethodPost, "/v1/rules", body)
	expect(t, r, http.StatusCreated)
	if loc := r.header.Get("Location"); loc != "/v1/rules/drop" {
		t.Errorf("Location %q", loc)
	}
	var ru rules.Rule
	r.json(t, &ru)
	if ru.Name != "drop" || !ru.Enabled || ru.Scope != rules.ScopeRule {
		t.Errorf("created %+v", ru)
	}
	expect(t, h.do(http.MethodPost, "/v1/rules", body), http.StatusConflict)

	// Validation failure -> 422 relative to the rule.
	r = h.do(http.MethodPost, "/v1/rules", `{"name":"bad","proxy":"nope","actions":[{"latency":{"ms":1}}]}`)
	expect(t, r, http.StatusUnprocessableEntity)
	e := r.errBody(t)
	if e.Error != "validation failed" || len(e.Errors) == 0 || e.Errors[0].Field != "proxy" {
		t.Errorf("422 %s", r.body)
	}
	// Unknown nested field -> 400 with path.
	r = h.do(http.MethodPost, "/v1/rules", `{"name":"bad","proxy":"db","actions":[{"latency":{"ms":1,"bogus":2}}]}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "actions[0].latency.bogus" {
		t.Errorf("400 field %q (%s)", e.Field, r.body)
	}
	// Malformed JSON.
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":`), http.StatusBadRequest)

	// Get.
	r = h.do(http.MethodGet, "/v1/rules/drop", nil)
	expect(t, r, http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/rules/missing", nil), http.StatusNotFound)

	// Replace (name may be omitted).
	r = h.do(http.MethodPut, "/v1/rules/drop", `{"proxy":"db","actions":[{"slow_close":{"ms":5}}]}`)
	expect(t, r, http.StatusOK)
	r.json(t, &ru)
	if ru.Name != "drop" || ru.Actions[0].SlowClose == nil || ru.Trigger.EveryNth != nil {
		t.Errorf("replaced %+v", ru)
	}
	expect(t, h.do(http.MethodPut, "/v1/rules/drop", `{"name":"other","proxy":"db","actions":[{"refuse":{}}]}`), http.StatusUnprocessableEntity)
	expect(t, h.do(http.MethodPut, "/v1/rules/missing", `{"proxy":"db","actions":[{"refuse":{}}]}`), http.StatusNotFound)

	// Disable / enable.
	r = h.do(http.MethodPost, "/v1/rules/drop/disable", nil)
	expect(t, r, http.StatusOK)
	r.json(t, &ru)
	if ru.Enabled {
		t.Error("still enabled")
	}
	if h.eng.RuleSet().Rule("drop") == nil {
		t.Fatal("rule missing from rule set")
	}
	r = h.do(http.MethodPost, "/v1/rules/drop/enable", nil)
	expect(t, r, http.StatusOK)
	r.json(t, &ru)
	if !ru.Enabled {
		t.Error("not enabled")
	}
	expect(t, h.do(http.MethodPost, "/v1/rules/missing/enable", nil), http.StatusNotFound)
	expect(t, h.do(http.MethodGet, "/v1/rules/drop/enable", nil), http.StatusMethodNotAllowed)

	// Delete.
	expect(t, h.do(http.MethodDelete, "/v1/rules/drop", nil), http.StatusNoContent)
	expect(t, h.do(http.MethodDelete, "/v1/rules/drop", nil), http.StatusNotFound)
	expect(t, h.do(http.MethodPost, "/v1/rules/slow", nil), http.StatusMethodNotAllowed)
}

func TestRulePatch(t *testing.T) {
	h := newHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"lat","proxy":"db","enabled":false,"trigger":{"every_nth":4},"match":{"direction":"up"},"actions":[{"latency":{"ms":100,"jitter_ms":5}}]}`), http.StatusCreated)

	// Slider: replace the actions array with a new latency.ms.
	r := h.do(http.MethodPatch, "/v1/rules/lat", `{"actions":[{"latency":{"ms":250,"jitter_ms":5}}]}`, withHeader("Content-Type", "application/merge-patch+json"))
	expect(t, r, http.StatusOK)
	var ru rules.Rule
	r.json(t, &ru)
	if ru.Actions[0].Latency.MS != 250 || ru.Enabled || *ru.Trigger.EveryNth != 4 || ru.Match.Direction != rules.DirectionUp {
		t.Errorf("after slider patch %+v", ru)
	}
	if got := h.eng.RuleSet().Rule("lat"); got == nil {
		t.Fatal("rule missing")
	}
	if cfg := h.eng.Config(); cfg.Rules[1].Actions[0].Latency.MS != 250 {
		t.Errorf("engine config not updated: %+v", cfg.Rules[1])
	}

	// Merge an object, delete a member with null.
	r = h.do(http.MethodPatch, "/v1/rules/lat", `{"enabled":true,"match":{"direction":null},"trigger":{"every_nth":null,"percent":50}}`)
	expect(t, r, http.StatusOK)
	r.json(t, &ru)
	if !ru.Enabled || ru.Match.Direction != "" || ru.Trigger.EveryNth != nil || *ru.Trigger.Percent != 50 {
		t.Errorf("after merge %+v", ru)
	}
	// Two trigger kinds (merge keeps the old one) -> 422.
	r = h.do(http.MethodPatch, "/v1/rules/lat", `{"trigger":{"first_n":3}}`)
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); !strings.HasPrefix(e.Field, "trigger") {
		t.Errorf("422 field %q", e.Field)
	}
	// Name cannot change.
	r = h.do(http.MethodPatch, "/v1/rules/lat", `{"name":"other"}`)
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "name" {
		t.Errorf("field %q", e.Field)
	}
	// Unknown field after merge -> 400 with path.
	r = h.do(http.MethodPatch, "/v1/rules/lat", `{"match":{"bogus":1}}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "match.bogus" {
		t.Errorf("field %q", e.Field)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/lat", `{"actions":`), http.StatusBadRequest)
	expect(t, h.do(http.MethodPatch, "/v1/rules/lat", strings.Repeat("{\"a\":", 100)+"1"+strings.Repeat("}", 100)), http.StatusBadRequest)
	expect(t, h.do(http.MethodPatch, "/v1/rules/missing", `{}`), http.StatusNotFound)
	// A non-object patch replaces the whole rule and fails decoding.
	expect(t, h.do(http.MethodPatch, "/v1/rules/lat", `[1]`), http.StatusBadRequest)
}

func TestTriggerStateSurvivesSlider(t *testing.T) {
	h := newHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"nth","proxy":"db","trigger":{"every_nth":3},"actions":[{"latency":{"ms":1}}]}`), http.StatusCreated)
	eval := func() bool {
		rs := h.eng.RuleSet()
		f, ok := rs.EvaluateRule("nth", &rules.Facts{Proxy: "db", Protocol: rules.ProtocolTCP, Phase: rules.PhaseConn, ConnID: 1})
		return ok && f.Rule != nil
	}
	if eval() || eval() {
		t.Fatal("fired early")
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/nth", `{"actions":[{"latency":{"ms":500}}]}`), http.StatusOK)
	if !eval() {
		t.Fatal("counter did not carry over the slider patch")
	}
}

func TestPanicAndReset(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodPost, "/v1/panic", `{"on":true}`)
	expect(t, r, http.StatusOK)
	var pv PanicView
	r.json(t, &pv)
	if !pv.Panic || !h.eng.Panic() {
		t.Fatal("panic not on")
	}
	var st StateView
	h.do(http.MethodGet, "/v1/state", nil).json(t, &st)
	if !st.Panic {
		t.Error("state panic false")
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)
	if h.eng.Panic() {
		t.Fatal("panic still on")
	}
	r = h.do(http.MethodPost, "/v1/panic", `{}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "on" {
		t.Errorf("field %q", e.Field)
	}
	r = h.do(http.MethodPost, "/v1/panic", `{"on":true,"extra":1}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "extra" {
		t.Errorf("field %q", e.Field)
	}
	r = h.do(http.MethodPost, "/v1/panic", `{"on":"yes"}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "on" {
		t.Errorf("field %q", e.Field)
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true} {}`), http.StatusBadRequest)
	expect(t, h.do(http.MethodGet, "/v1/panic", nil), http.StatusMethodNotAllowed)

	before := h.eng.Version()
	r = h.do(http.MethodPost, "/v1/reset", nil)
	expect(t, r, http.StatusOK)
	var vv VersionView
	r.json(t, &vv)
	if vv.Version != before+1 {
		t.Errorf("version %d, before %d", vv.Version, before)
	}
	for _, ru := range h.eng.Config().Rules {
		if ru.Enabled {
			t.Errorf("rule %s still enabled", ru.Name)
		}
	}
	if len(h.eng.Config().Proxies) != 1 {
		t.Error("reset removed proxies")
	}
}

func TestConfigEventPerMutation(t *testing.T) {
	h := newHarness(t)
	count := func() int { return len(configEvents(h)) }
	steps := []struct {
		method, path, body string
		status             int
		events             int
	}{
		{http.MethodPost, "/v1/rules", `{"name":"a","proxy":"db","actions":[{"latency":{"ms":1}}]}`, 201, 1},
		{http.MethodPatch, "/v1/rules/a", `{"enabled":false}`, 200, 1},
		{http.MethodPut, "/v1/rules/a", `{"proxy":"db","actions":[{"latency":{"ms":2}}]}`, 200, 1},
		{http.MethodPost, "/v1/rules/a/disable", "", 200, 1},
		{http.MethodPost, "/v1/rules/a/enable", "", 200, 1},
		{http.MethodDelete, "/v1/rules/a", "", 204, 1},
		{http.MethodPost, "/v1/proxies", `{"name":"p2","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1"}`, 201, 1},
		{http.MethodDelete, "/v1/proxies/p2", "", 204, 1},
		{http.MethodPost, "/v1/panic", `{"on":true}`, 200, 1},
		{http.MethodPost, "/v1/panic", `{"on":false}`, 200, 1},
		{http.MethodPost, "/v1/reset", "", 200, 1},
		{http.MethodPost, "/v1/proxies", webProxy, 201, 1},
		{http.MethodPost, "/v1/captures", `{"name":"c","proxy":"web"}`, 201, 1},
		{http.MethodPut, "/v1/captures/c", `{"proxy":"*"}`, 200, 1},
		{http.MethodPatch, "/v1/captures/c", `{"bodies":true}`, 200, 1},
		{http.MethodPost, "/v1/captures/c/disable", "", 200, 1},
		{http.MethodPost, "/v1/captures/c/enable", "", 200, 1},
		{http.MethodPost, "/v1/captures/c/clear", "", 200, 1},
		{http.MethodGet, "/v1/captures/c/har", "", 200, 0},
		{http.MethodDelete, "/v1/captures/c", "", 204, 1},
		// Failures and reads record nothing.
		{http.MethodPost, "/v1/rules", `{"name":"b","proxy":"nope","actions":[{"latency":{"ms":1}}]}`, 422, 0},
		{http.MethodPost, "/v1/validate", `{"name":"c","proxy":"db","actions":[{"latency":{"ms":1}}]}`, 200, 0},
		{http.MethodGet, "/v1/state", "", 200, 0},
		{http.MethodGet, "/v1/config", "", 200, 0},
	}
	for _, s := range steps {
		before := count()
		var body any
		if s.body != "" {
			body = s.body
		}
		r := h.do(s.method, s.path, body)
		expect(t, r, s.status)
		if got := count() - before; got != s.events {
			t.Errorf("%s %s: %d config events, want %d", s.method, s.path, got, s.events)
		}
	}
	// A whole-config PUT is one event too.
	cfgJSON := h.do(http.MethodGet, "/v1/config", nil).body
	before := count()
	expect(t, h.do(http.MethodPut, "/v1/config", cfgJSON), http.StatusOK)
	if got := count() - before; got != 1 {
		t.Errorf("PUT /v1/config: %d config events", got)
	}
}

func TestConfigYAMLRoundTrip(t *testing.T) {
	h := newHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"abort","proxy":"*","trigger":{"window":{"on":"30s","off":"1m30s"}},"actions":[{"latency":{"ms":3,"jitter_ms":1,"dist":"normal"}}]}`), http.StatusCreated)

	r := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml"))
	expect(t, r, http.StatusOK)
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Fatalf("Content-Type %q", ct)
	}
	yamlDoc := r.body
	if !strings.Contains(string(yamlDoc), "name: abort") {
		t.Fatalf("yaml %s", yamlDoc)
	}
	jsonBefore := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/json")).body

	// Clear the rules, then import the YAML export.
	expect(t, h.do(http.MethodDelete, "/v1/rules/abort", nil), http.StatusNoContent)
	expect(t, h.do(http.MethodDelete, "/v1/rules/slow", nil), http.StatusNoContent)
	r = h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusOK)
	var vv VersionView
	r.json(t, &vv)
	if vv.Version != h.eng.Version() {
		t.Errorf("version %d vs %d", vv.Version, h.eng.Version())
	}
	jsonAfter := h.do(http.MethodGet, "/v1/config", nil).body
	if string(jsonAfter) != string(jsonBefore) {
		t.Errorf("round trip changed config:\n%s\n%s", jsonBefore, jsonAfter)
	}
	// Accept negotiation.
	if ct := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/json;q=0.5, text/yaml")).header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("q-weighted yaml: %q", ct)
	}
	if ct := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml;q=0.1, */*")).header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("q-weighted json: %q", ct)
	}

	// x-yaml and text/yaml are accepted; JSON too.
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/x-yaml")), http.StatusOK)
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "text/yaml; charset=utf-8")), http.StatusOK)
	expect(t, h.do(http.MethodPut, "/v1/config", jsonBefore), http.StatusOK)
	// Unknown field -> 400 with the absolute path.
	r = h.do(http.MethodPut, "/v1/config", "version: 1\nproxies:\n  - name: x\n    protocol: tcp\n    listen: 127.0.0.1:0\n    upstream: a:1\n    bogus: 1\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "proxies[0].bogus" {
		t.Errorf("field %q", e.Field)
	}
	// Invalid -> 422 with absolute paths; nothing changes.
	before := h.eng.Version()
	r = h.do(http.MethodPut, "/v1/config", `{"version":1,"proxies":[],"rules":[{"name":"r","proxy":"none","actions":[{"latency":{"ms":1}}]}]}`)
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "rules[0].proxy" {
		t.Errorf("field %q (%s)", e.Field, r.body)
	}
	if h.eng.Version() != before {
		t.Error("failed PUT changed the version")
	}
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "text/plain")), http.StatusUnsupportedMediaType)
	expect(t, h.do(http.MethodPut, "/v1/config", ""), http.StatusBadRequest)
	expect(t, h.do(http.MethodPost, "/v1/config", "{}"), http.StatusMethodNotAllowed)
}

func TestValidate(t *testing.T) {
	h := newHarness(t)
	before := h.eng.Version()
	check := func(body, ct string, ok bool, kind, field string) {
		t.Helper()
		r := h.do(http.MethodPost, "/v1/validate", body, withHeader("Content-Type", ct))
		expect(t, r, http.StatusOK)
		var v ValidateView
		r.json(t, &v)
		if v.OK != ok || v.Kind != kind {
			t.Errorf("%s: %+v", body, v)
		}
		if v.Errors == nil {
			t.Errorf("%s: errors is null", body)
		}
		if field != "" && (len(v.Errors) == 0 || v.Errors[0].Field != field) {
			t.Errorf("%s: errors %+v, want field %q", body, v.Errors, field)
		}
	}
	check(`{"name":"new","proxy":"db","actions":[{"latency":{"ms":1}}]}`, "application/json", true, "rule", "")
	check(`{"name":"new","proxy":"db","actions":[{"abort":{"status":503}}]}`, "application/json", false, "rule", "")
	check(`{"name":"slow","proxy":"ghost","actions":[{"latency":{"ms":1}}]}`, "application/json", false, "rule", "proxy")
	check(`{"name":"new","proxy":"db","actions":[{"latency":{"bogus":1}}]}`, "application/json", false, "rule", "actions[0].latency.bogus")
	check("name: y\nproxy: db\nactions:\n  - refuse: {}\n", "application/yaml", true, "rule", "")
	check(`{"name":"p9","protocol":"tcp","listen":"127.0.0.1:0","upstream":"a:1"}`, "application/json", true, "proxy", "")
	check(`{"name":"p9","protocol":"tcp","listen":"0.0.0.0:1","upstream":"a:1"}`, "application/json", false, "proxy", "listen")
	check(`{"version":1,"proxies":[{"name":"x","protocol":"tcp","listen":"127.0.0.1:0","upstream":"a:1"}],"rules":[]}`, "application/json", true, "config", "")
	check("version: 1\nrules:\n  - name: r\n    proxy: none\n    actions: [refuse]\n", "application/yaml", false, "config", "rules[0].proxy")
	check(`[1,2]`, "application/json", false, "config", "")
	check(`{"version":1,"bogus":true}`, "application/json", false, "config", "bogus")
	if h.eng.Version() != before {
		t.Error("validate changed the version")
	}
	expect(t, h.do(http.MethodGet, "/v1/validate", nil), http.StatusMethodNotAllowed)
}

func TestBodyLimit(t *testing.T) {
	h := newHarness(t)
	big := `{"name":"x","proxy":"db","actions":[{"latency":{"ms":1}}],"pad":"` + strings.Repeat("a", MaxBodyBytes) + `"}`
	expect(t, h.do(http.MethodPost, "/v1/rules", big), http.StatusRequestEntityTooLarge)
	// Without Content-Length (chunked) the reader limit catches it.
	req, err := http.NewRequest(http.MethodPost, h.base+"/v1/rules", io.MultiReader(strings.NewReader(big)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked: %d", res.StatusCode)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", big), http.StatusRequestEntityTooLarge)
	expect(t, h.do(http.MethodPost, "/v1/validate", big), http.StatusRequestEntityTooLarge)
}

func TestReadOnlyEndpoints(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/v1/presets", nil)
	expect(t, r, http.StatusOK)
	var pc map[string]json.RawMessage
	r.json(t, &pc)
	for _, k := range []string{"network", "http", "pg", "redis", "mysql"} {
		if len(pc[k]) < 3 {
			t.Errorf("presets %q: %s", k, pc[k])
		}
	}
	var redis []presets.RedisPreset
	if err := json.Unmarshal(pc["redis"], &redis); err != nil || !reflect.DeepEqual(redis, presets.RedisPresets()) {
		t.Errorf("presets redis: %v %s", err, pc["redis"])
	}
	var mysql []presets.MySQLPreset
	if err := json.Unmarshal(pc["mysql"], &mysql); err != nil || !reflect.DeepEqual(mysql, presets.MySQLPresets()) {
		t.Errorf("presets mysql: %v %s", err, pc["mysql"])
	}

	// Traffic through the proxy produces conn events and stats.
	addr := h.eng.Status()[0].Addr
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("x"))
	b := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.ReadFull(c, b)
	c.Close()
	waitFor(t, func() bool {
		return len(h.eng.Bus().Recent(events.Query{Kind: events.KindConnClose})) > 0
	})

	r = h.do(http.MethodGet, "/v1/stats", nil)
	expect(t, r, http.StatusOK)
	var snap events.Snapshot
	r.json(t, &snap)
	if !strings.Contains(string(r.body), `"db"`) {
		t.Errorf("stats %s", r.body)
	}

	r = h.do(http.MethodGet, "/v1/log?proxy=db&kind=conn_open", nil)
	expect(t, r, http.StatusOK)
	var lv LogView
	r.json(t, &lv)
	if len(lv.Events) != 1 || lv.Events[0].Kind != "conn_open" {
		t.Fatalf("log %s", r.body)
	}
	seq := lv.Events[0].Seq
	r = h.do(http.MethodGet, fmt.Sprintf("/v1/log?since_seq=%d&limit=1", seq), nil)
	expect(t, r, http.StatusOK)
	lv = LogView{}
	r.json(t, &lv)
	if len(lv.Events) != 1 || lv.Events[0].Seq <= seq {
		t.Errorf("since_seq log %s", r.body)
	}
	r = h.do(http.MethodGet, "/v1/log?kind=nothing", nil)
	expect(t, r, http.StatusOK)
	if !strings.Contains(string(r.body), `"events":[]`) {
		t.Errorf("empty log %s", r.body)
	}
	expect(t, h.do(http.MethodGet, "/v1/log?limit=0", nil), http.StatusBadRequest)
	expect(t, h.do(http.MethodGet, "/v1/log?limit=abc", nil), http.StatusBadRequest)
	expect(t, h.do(http.MethodGet, "/v1/log?limit=99999999", nil), http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/log?since_seq=-1", nil), http.StatusBadRequest)
	expect(t, h.do(http.MethodGet, "/v1/log?rule="+strings.Repeat("a", 200), nil), http.StatusBadRequest)

	r = h.do(http.MethodGet, "/metrics", nil)
	expect(t, r, http.StatusOK)
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("metrics Content-Type %q", ct)
	}
	if !strings.Contains(string(r.body), "snag_") {
		t.Errorf("metrics %s", r.body)
	}
	expect(t, h.do(http.MethodGet, "/metrics", nil, noAuth()), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/metrics/x", nil), http.StatusNotFound)

	// Unknown API paths are JSON 404s, never the SPA.
	for _, p := range []string{"/v1", "/v1/", "/v1/nope", "/v1/rules/", "/v1/rules/a/b/c", "/auth/x"} {
		r := h.do(http.MethodGet, p, nil)
		if r.status != http.StatusNotFound || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
			t.Errorf("%s: %d %q", p, r.status, r.header.Get("Content-Type"))
		}
	}
	r = h.do(http.MethodPut, "/v1/stats", nil)
	expect(t, r, http.StatusMethodNotAllowed)
	if r.header.Get("Allow") == "" {
		t.Error("405 without Allow")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
