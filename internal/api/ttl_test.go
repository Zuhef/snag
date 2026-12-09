package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

var apiT0 = time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC)

func ttlHarness(t *testing.T) (*harness, *clock.Fake) {
	t.Helper()
	fc := clock.NewFake(apiT0)
	return newHarnessEngine(t, engine.Options{Clock: fc}), fc
}

const yamlCT = "application/yaml"

// ruleBody returns a JSON rule on proxy db with extra members.
func ruleBody(name, extra string) string {
	return `{"name":"` + name + `","proxy":"db","actions":[{"latency":{"ms":5}}]` + extra + `}`
}

func getRule(t *testing.T, h *harness, name string) map[string]any {
	t.Helper()
	r := h.do(http.MethodGet, "/v1/rules/"+name, nil)
	expect(t, r, http.StatusOK)
	var m map[string]any
	r.json(t, &m)
	return m
}

func expiresAt(t *testing.T, m map[string]any) string {
	t.Helper()
	if _, ok := m["ttl"]; ok {
		t.Fatalf("rule document carries ttl: %v", m)
	}
	s, _ := m["expires_at"].(string)
	return s
}

func stamp(d time.Duration) string { return rules.NewTimestamp(apiT0.Add(d)).String() }

func TestPostRuleWithTTL(t *testing.T) {
	h, _ := ttlHarness(t)
	r := h.do(http.MethodPost, "/v1/rules", ruleBody("t", `,"ttl":"10m"`))
	expect(t, r, http.StatusCreated)
	var m map[string]any
	r.json(t, &m)
	if got := expiresAt(t, m); got != stamp(10*time.Minute) {
		t.Fatalf("expires_at %q, want %q", got, stamp(10*time.Minute))
	}
	if got := expiresAt(t, getRule(t, h, "t")); got != stamp(10*time.Minute) {
		t.Fatalf("GET expires_at %q", got)
	}
	// ttl wins over expires_at; {"ttl": null} is a no-op.
	r = h.do(http.MethodPost, "/v1/rules", ruleBody("both", `,"ttl":"1m","expires_at":"`+stamp(time.Hour)+`"`))
	expect(t, r, http.StatusCreated)
	m = nil
	r.json(t, &m)
	if got := expiresAt(t, m); got != stamp(time.Minute) {
		t.Fatalf("ttl did not win: %q", got)
	}
	r = h.do(http.MethodPost, "/v1/rules", ruleBody("nullttl", `,"ttl":null`))
	expect(t, r, http.StatusCreated)
	m = nil
	r.json(t, &m)
	if got := expiresAt(t, m); got != "" {
		t.Fatalf("ttl null set a deadline: %q", got)
	}
	// YAML body.
	r = h.do(http.MethodPost, "/v1/rules", "name: y\nproxy: db\nttl: 30s\nactions: [{latency: {ms: 1}}]\n", withHeader("Content-Type", yamlCT))
	expect(t, r, http.StatusCreated)
	m = nil
	r.json(t, &m)
	if got := expiresAt(t, m); got != stamp(30*time.Second) {
		t.Fatalf("yaml ttl: %q", got)
	}
}

func TestWriteDeadlineChecks(t *testing.T) {
	h, _ := ttlHarness(t)
	check := func(r resp, msg string) {
		t.Helper()
		expect(t, r, http.StatusUnprocessableEntity)
		e := r.errBody(t)
		if e.Field != "expires_at" || e.Error != msg {
			t.Fatalf("error %+v, want expires_at: %s", e, msg)
		}
	}
	check(h.do(http.MethodPost, "/v1/rules", ruleBody("p", `,"expires_at":"`+stamp(0)+`"`)), "is in the past")
	check(h.do(http.MethodPost, "/v1/rules", ruleBody("p", `,"expires_at":"`+stamp(-time.Hour)+`"`)), "is in the past")
	check(h.do(http.MethodPost, "/v1/rules", ruleBody("p", `,"expires_at":"`+stamp(169*time.Hour)+`"`)), "more than 168h ahead")
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("p", `,"expires_at":"`+stamp(168*time.Hour)+`"`)), http.StatusCreated)

	check(h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"expires_at":"`+stamp(-time.Second)+`"`)), "is in the past")
	check(h.do(http.MethodPut, "/v1/rules/slow", "name: slow\nproxy: db\nexpires_at: "+stamp(-time.Second)+"\nactions: [{latency: {ms: 1}}]\n",
		withHeader("Content-Type", yamlCT)), "is in the past")
	check(h.do(http.MethodPatch, "/v1/rules/slow", `{"expires_at":"`+stamp(-time.Second)+`"}`), "is in the past")
	check(h.do(http.MethodPatch, "/v1/rules/slow", `{"expires_at":"`+stamp(200*time.Hour)+`"}`), "more than 168h ahead")
	// ttl out of range is a plain validation error on the field.
	r := h.do(http.MethodPost, "/v1/rules", ruleBody("q", `,"ttl":"1ms"`))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "ttl" {
		t.Fatalf("ttl range error %+v", e)
	}
	// Nothing was changed by the failures.
	if got := expiresAt(t, getRule(t, h, "slow")); got != "" {
		t.Fatalf("slow got a deadline %q", got)
	}
}

func TestPutKeepsOrClearsDeadline(t *testing.T) {
	h, _ := ttlHarness(t)
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"1h"}`), http.StatusOK)
	want := stamp(time.Hour)
	if got := expiresAt(t, getRule(t, h, "slow")); got != want {
		t.Fatalf("PATCH ttl: %q", got)
	}
	for _, tc := range []struct {
		name, body, ct string
	}{
		{"json", ruleBody("slow", ""), ""},
		{"json ttl null", ruleBody("slow", `,"ttl":null`), ""},
		{"yaml", "name: slow\nproxy: db\nactions: [{latency: {ms: 7}}]\n", yamlCT},
	} {
		var opts []reqOpt
		if tc.ct != "" {
			opts = append(opts, withHeader("Content-Type", tc.ct))
		}
		r := h.do(http.MethodPut, "/v1/rules/slow", tc.body, opts...)
		expect(t, r, http.StatusOK)
		var m map[string]any
		r.json(t, &m)
		if got := expiresAt(t, m); got != want {
			t.Fatalf("%s: PUT without a deadline key: %q, want %q kept", tc.name, got, want)
		}
	}
	// An explicit deadline replaces it.
	r := h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"expires_at":"`+stamp(2*time.Hour)+`"`))
	expect(t, r, http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(2*time.Hour) {
		t.Fatalf("PUT expires_at: %q", got)
	}
	// ttl replaces too.
	expect(t, h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"ttl":"5m"`)), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(5*time.Minute) {
		t.Fatalf("PUT ttl: %q", got)
	}
	// null clears, JSON and YAML.
	expect(t, h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"expires_at":null`)), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != "" {
		t.Fatalf("PUT null did not clear: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"5m"}`), http.StatusOK)
	expect(t, h.do(http.MethodPut, "/v1/rules/slow", "name: slow\nproxy: db\nexpires_at: null\nactions: [{latency: {ms: 7}}]\n",
		withHeader("Content-Type", yamlCT)), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != "" {
		t.Fatalf("PUT yaml null did not clear: %q", got)
	}
	// PUT on a missing rule stays 404.
	r = h.do(http.MethodPut, "/v1/rules/nope", ruleBody("nope", `,"ttl":"1m"`))
	expect(t, r, http.StatusNotFound)
	if e := r.errBody(t); e.Error != "rule not found" {
		t.Fatalf("missing rule: %+v", e)
	}
}

func TestPatchDeadline(t *testing.T) {
	h, fc := ttlHarness(t)
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"1h"}`), http.StatusOK)
	// An unrelated PATCH keeps it.
	r := h.do(http.MethodPatch, "/v1/rules/slow", `{"actions":[{"latency":{"ms":9}}]}`)
	expect(t, r, http.StatusOK)
	var m map[string]any
	r.json(t, &m)
	if got := expiresAt(t, m); got != stamp(time.Hour) {
		t.Fatalf("unrelated PATCH: %q", got)
	}
	// A new ttl replaces it, longer or shorter.
	fc.Advance(time.Minute)
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"10s"}`), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(time.Minute+10*time.Second) {
		t.Fatalf("PATCH shorter ttl: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"2h","expires_at":"`+stamp(-time.Hour)+`"}`), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(time.Minute+2*time.Hour) {
		t.Fatalf("PATCH ttl with expires_at: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":null}`), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(time.Minute+2*time.Hour) {
		t.Fatalf("PATCH ttl null changed it: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"expires_at":"`+stamp(3*time.Hour)+`"}`), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != stamp(3*time.Hour) {
		t.Fatalf("PATCH expires_at: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"expires_at":null}`), http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != "" {
		t.Fatalf("PATCH null: %q", got)
	}
}

// dueButUnpruned leaves rule "slow" due but not yet deleted: rule "first"
// expires by timer, which holds the next timer for at least 100ms, and
// "slow" is due 1ms after it.
func dueButUnpruned(t *testing.T, h *harness, fc *clock.Fake) {
	t.Helper()
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("first", `,"ttl":"1s"`)), http.StatusCreated)
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"1001ms"}`), http.StatusOK)
	fc.Advance(time.Second)
	fc.Advance(time.Millisecond)
	if _, ok := getRuleOK(h, "slow"); !ok {
		t.Fatal("slow pruned too early")
	}
}

func getRuleOK(h *harness, name string) (map[string]any, bool) {
	r := h.do(http.MethodGet, "/v1/rules/"+name, nil)
	if r.status != http.StatusOK {
		return nil, false
	}
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return m, true
}

func TestWritesToDueRuleAreRuleExpired(t *testing.T) {
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPatch, "/v1/rules/slow", `{"enabled":false}`},
		{http.MethodPut, "/v1/rules/slow", ruleBody("slow", "")},
		{http.MethodPost, "/v1/rules/slow/enable", ""},
		{http.MethodPost, "/v1/rules/slow/disable", ""},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			h, fc := ttlHarness(t)
			dueButUnpruned(t, h, fc)
			var body any
			if tc.body != "" {
				body = tc.body
			}
			r := h.do(tc.method, tc.path, body)
			expect(t, r, http.StatusNotFound)
			if e := r.errBody(t); e.Error != "rule expired" {
				t.Fatalf("error %+v", e)
			}
			if _, ok := getRuleOK(h, "slow"); ok {
				t.Fatal("rule still present")
			}
		})
	}
}

func TestResponsesNeverCarryTTL(t *testing.T) {
	h, _ := ttlHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("t", `,"ttl":"10m"`)), http.StatusCreated)
	for _, path := range []string{"/v1/state", "/v1/rules", "/v1/rules/t", "/v1/config"} {
		r := h.do(http.MethodGet, path, nil)
		expect(t, r, http.StatusOK)
		if strings.Contains(string(r.body), `"ttl"`) {
			t.Fatalf("%s carries ttl: %s", path, r.body)
		}
		if !strings.Contains(string(r.body), `"expires_at":"`+stamp(10*time.Minute)+`"`) {
			t.Fatalf("%s lacks expires_at: %s", path, r.body)
		}
	}
	r := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", yamlCT))
	expect(t, r, http.StatusOK)
	if strings.Contains(string(r.body), "ttl:") || !strings.Contains(string(r.body), `expires_at: "`+stamp(10*time.Minute)+`"`) {
		t.Fatalf("yaml export: %s", r.body)
	}
}

func TestConfigRoundTripKeepsDeadlinesAndReportsExpired(t *testing.T) {
	h, fc := ttlHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("t", `,"ttl":"10m"`)), http.StatusCreated)
	for _, accept := range []string{"application/json", yamlCT} {
		g := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", accept))
		expect(t, g, http.StatusOK)
		fc.Advance(time.Second)
		r := h.do(http.MethodPut, "/v1/config", g.body, withHeader("Content-Type", accept))
		expect(t, r, http.StatusOK)
		if strings.Contains(string(r.body), "expired") {
			t.Fatalf("PUT reported expired rules: %s", r.body)
		}
		if got := expiresAt(t, getRule(t, h, "t")); got != stamp(10*time.Minute) {
			t.Fatalf("%s round trip moved the deadline: %q", accept, got)
		}
	}
	// A file holding rules past their deadline: they are pruned and named.
	g := h.do(http.MethodGet, "/v1/config", nil)
	var cfg map[string]any
	g.json(t, &cfg)
	list := cfg["rules"].([]any)
	list = append(list,
		map[string]any{"name": "old", "proxy": "db", "expires_at": stamp(-time.Hour), "actions": []any{map[string]any{"latency": map[string]any{"ms": 1}}}},
		map[string]any{"name": "fresh", "proxy": "db", "ttl": "1m", "actions": []any{map[string]any{"latency": map[string]any{"ms": 1}}}},
	)
	cfg["rules"] = list
	r := h.do(http.MethodPut, "/v1/config", cfg)
	expect(t, r, http.StatusOK)
	var out struct {
		Version uint64   `json:"version"`
		Expired []string `json:"expired"`
	}
	r.json(t, &out)
	if out.Version != h.eng.Version() || len(out.Expired) != 1 || out.Expired[0] != "old" {
		t.Fatalf("PUT config response %s", r.body)
	}
	if _, ok := getRuleOK(h, "old"); ok {
		t.Fatal("expired rule imported")
	}
	if got := expiresAt(t, getRule(t, h, "fresh")); got == "" {
		t.Fatal("ttl rule imported without a deadline")
	}
}

func TestPanicTTLEndpoint(t *testing.T) {
	h, fc := ttlHarness(t)
	for body, want := range map[string]string{
		`{"on":false,"ttl":"30s"}`: "only with on: true",
		`{"on":true,"ttl":"soon"}`: "",
		`{"on":true,"ttl":30}`:     "",
	} {
		r := h.do(http.MethodPost, "/v1/panic", body)
		expect(t, r, http.StatusBadRequest)
		e := r.errBody(t)
		if e.Field != "ttl" || (want != "" && e.Error != want) {
			t.Fatalf("%s: %+v", body, e)
		}
	}
	if h.eng.Panic() {
		t.Fatal("a rejected request turned panic on")
	}
	r := h.do(http.MethodPost, "/v1/panic", `{"on":true,"ttl":"30s"}`)
	expect(t, r, http.StatusOK)
	var pv map[string]any
	r.json(t, &pv)
	if pv["panic"] != true || pv["expires_at"] != stamp(30*time.Second) {
		t.Fatalf("panic response %s", r.body)
	}
	st := h.do(http.MethodGet, "/v1/state", nil)
	var sv map[string]any
	st.json(t, &sv)
	if sv["now"] != stamp(0) || sv["panic_expires_at"] != stamp(30*time.Second) {
		t.Fatalf("state %s", st.body)
	}
	fc.Advance(30 * time.Second)
	if h.eng.Panic() {
		t.Fatal("timed panic did not end")
	}
	r = h.do(http.MethodPost, "/v1/panic", `{"on":true}`)
	expect(t, r, http.StatusOK)
	pv = nil
	r.json(t, &pv)
	if _, ok := pv["expires_at"]; ok {
		t.Fatalf("indefinite panic has expires_at: %s", r.body)
	}
	st = h.do(http.MethodGet, "/v1/state", nil)
	sv = nil
	st.json(t, &sv)
	if _, ok := sv["panic_expires_at"]; ok || sv["now"] != stamp(30*time.Second) {
		t.Fatalf("state %s", st.body)
	}
}

func TestWebSocketStateFrameOnTimedPanic(t *testing.T) {
	h, _ := ttlHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true}`), http.StatusOK)
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	first := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	if !first.Panic || first.PanicExpiresAt != "" {
		t.Fatalf("first state %+v", first)
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true,"ttl":"1m"}`), http.StatusOK)
	f := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	if !f.Panic || f.PanicExpiresAt != stamp(time.Minute) {
		t.Fatalf("state after timed panic %+v", f)
	}
}

func TestValidateDeadlines(t *testing.T) {
	h, _ := ttlHarness(t)
	r := h.do(http.MethodPost, "/v1/validate", ruleBody("v", `,"expires_at":"`+stamp(-time.Second)+`"`))
	expect(t, r, http.StatusOK)
	var vv ValidateView
	r.json(t, &vv)
	if vv.OK || vv.Kind != ValidateKindRule || len(vv.Errors) != 1 || vv.Errors[0].Field != "expires_at" || vv.Errors[0].Message != "is in the past" {
		t.Fatalf("rule validate %s", r.body)
	}
	r = h.do(http.MethodPost, "/v1/validate", ruleBody("v", `,"ttl":"1m"`))
	r.json(t, &vv)
	if !vv.OK {
		t.Fatalf("rule with ttl: %s", r.body)
	}
	r = h.do(http.MethodPost, "/v1/validate", `{"version":1,"rules":[`+ruleBody("v", `,"expires_at":"`+stamp(-time.Second)+`"`)+`],"proxies":[{"name":"db","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1"}]}`)
	r.json(t, &vv)
	if !vv.OK || vv.Kind != ValidateKindConfig {
		t.Fatalf("config with a past deadline: %s", r.body)
	}
	// Validation never changes the config.
	if _, ok := getRuleOK(h, "v"); ok {
		t.Fatal("validate added a rule")
	}
}

func TestExpiryConfigEventAndStateFrame(t *testing.T) {
	h, fc := ttlHarness(t)
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("t", `,"ttl":"1s"`)), http.StatusCreated)
	v := h.eng.Version()
	fc.Advance(time.Second)
	if h.eng.Version() != v+1 {
		t.Fatal("expiry did not bump the version")
	}
	evs := configEvents(h)
	last := evs[len(evs)-1]
	if last.Rule != "t" || last.Action != "expire" {
		t.Fatalf("expiry event %+v", last)
	}
	r := h.do(http.MethodGet, "/v1/log?rule=t&kind=config", nil)
	expect(t, r, http.StatusOK)
	if !strings.Contains(string(r.body), `"action":"expire"`) {
		t.Fatalf("log filtered by rule lacks the expiry: %s", r.body)
	}
}

// TestUnchangedDeadlineNotRechecked sets the clock back ten days, so the
// rule's deadline is now more than 168h ahead: sending it back unchanged
// (a whole-rule editor keeping it) still works, a new one that far ahead
// does not.
func TestUnchangedDeadlineNotRechecked(t *testing.T) {
	h, fc := ttlHarness(t)
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"ttl":"1h"}`), http.StatusOK)
	cur := stamp(time.Hour)
	fc.Set(apiT0.Add(-10 * 24 * time.Hour))
	r := h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"expires_at":"`+cur+`"`))
	expect(t, r, http.StatusOK)
	if got := expiresAt(t, getRule(t, h, "slow")); got != cur {
		t.Fatalf("PUT with the current deadline: %q", got)
	}
	expect(t, h.do(http.MethodPatch, "/v1/rules/slow", `{"expires_at":"`+cur+`","actions":[{"latency":{"ms":9}}]}`), http.StatusOK)
	r = h.do(http.MethodPut, "/v1/rules/slow", ruleBody("slow", `,"expires_at":"`+stamp(2*time.Hour)+`"`))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Error != "more than 168h ahead" || e.Field != "expires_at" {
		t.Fatalf("new deadline too far ahead: %+v", e)
	}
	if got := expiresAt(t, getRule(t, h, "slow")); got != cur {
		t.Fatalf("deadline after a refused PUT: %q", got)
	}
}

// TestValidateConfigDeadlineLimit checks that a config document is refused
// by /v1/validate for a deadline more than 168h ahead exactly when PUT
// /v1/config would refuse it: a deadline the running rule already has is
// carried over and not checked again.
func TestValidateConfigDeadlineLimit(t *testing.T) {
	h, fc := ttlHarness(t)
	far := stamp(169 * time.Hour)
	doc := `{"version":1,"rules":[` + ruleBody("ok", "") + `,` + ruleBody("far", `,"expires_at":"`+far+`"`) +
		`],"proxies":[{"name":"db","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1"}]}`
	r := h.do(http.MethodPost, "/v1/validate", doc)
	expect(t, r, http.StatusOK)
	var vv ValidateView
	r.json(t, &vv)
	if vv.OK || vv.Kind != ValidateKindConfig || len(vv.Errors) != 1 ||
		vv.Errors[0].Field != "rules[1].expires_at" || vv.Errors[0].Message != "more than 168h ahead" {
		t.Fatalf("config with a far deadline: %s", r.body)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", doc), http.StatusUnprocessableEntity)
	// A ttl out of range is reported once, on ttl.
	r = h.do(http.MethodPost, "/v1/validate", `{"version":1,"rules":[`+ruleBody("long", `,"ttl":"200h"`)+
		`],"proxies":[{"name":"db","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1"}]}`)
	r.json(t, &vv)
	if vv.OK || len(vv.Errors) != 1 || vv.Errors[0].Field != "rules[0].ttl" {
		t.Fatalf("config with a ttl out of range: %s", r.body)
	}
	if _, ok := getRuleOK(h, "far"); ok {
		t.Fatal("validate or a refused PUT added a rule")
	}

	// A running rule's deadline is carried over, also once the clock was
	// set back so that it lies more than 168h ahead.
	expect(t, h.do(http.MethodPost, "/v1/rules", ruleBody("carried", `,"ttl":"1h"`)), http.StatusCreated)
	fc.Set(apiT0.Add(-240 * time.Hour))
	cur := h.do(http.MethodGet, "/v1/config", nil)
	expect(t, cur, http.StatusOK)
	r = h.do(http.MethodPost, "/v1/validate", string(cur.body))
	r.json(t, &vv)
	if !vv.OK {
		t.Fatalf("running config with a carried deadline: %s", r.body)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", string(cur.body)), http.StatusOK)
}

func TestPanicTTLOutOfRangeIsValidationError(t *testing.T) {
	h, _ := ttlHarness(t)
	for _, body := range []string{`{"on":true,"ttl":"5ms"}`, `{"on":true,"ttl":"25h"}`} {
		r := h.do(http.MethodPost, "/v1/panic", body)
		expect(t, r, http.StatusUnprocessableEntity)
		e := r.errBody(t)
		if e.Field != "ttl" || e.Error != "validation failed" || len(e.Errors) != 1 ||
			e.Errors[0].Field != "ttl" || e.Errors[0].Message != "must be 10ms..24h" {
			t.Fatalf("%s: %s", body, r.body)
		}
	}
	if h.eng.Panic() {
		t.Fatal("a rejected request turned panic on")
	}
}
