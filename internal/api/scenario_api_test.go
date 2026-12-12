package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// scenarioConfigYAML has a disabled http proxy, so header actions are
// valid without a listener.
const scenarioConfigYAML = `version: 1
proxies:
  - {name: web, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:9', enabled: false}
rules:
  - {name: m, proxy: web, enabled: false, actions: [{delay: {ms: 1}}]}
  - {name: n, proxy: web, enabled: false, actions: [{delay: {ms: 2}}]}
`

func scenarioHarness(t *testing.T, doc string) *harness {
	t.Helper()
	h := newHarness(t)
	expect(t, h.do(http.MethodPut, "/v1/config", doc, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	return h
}

func scenarioView(t *testing.T, r resp) scenario.View {
	t.Helper()
	var v scenario.View
	r.json(t, &v)
	return v
}

// TestScenarioEndpoints: status codes and bodies of the scenario
// endpoints.
func TestScenarioEndpoints(t *testing.T) {
	h := scenarioHarness(t, scenarioConfigYAML)
	r := h.do(http.MethodGet, "/v1/scenarios", nil)
	expect(t, r, http.StatusOK)
	if strings.TrimSpace(string(r.body)) != "[]" {
		t.Fatalf("empty list %s", r.body)
	}

	r = h.do(http.MethodPost, "/v1/scenarios", `{"name":"s","phases":[{"name":"on","enable":["m"]}]}`)
	expect(t, r, http.StatusCreated)
	if v := scenarioView(t, r); r.header.Get("Location") != "/v1/scenarios/s" || v.Scenario.Name != "s" ||
		strings.Join(v.Managed, ",") != "m" || v.Status.State != scenario.StateIdle {
		t.Fatalf("created %s (Location %q)", r.body, r.header.Get("Location"))
	}
	// A scenario that uses no rule says "managed": [].
	if r := h.do(http.MethodPost, "/v1/scenarios", `{"name":"empty","phases":[{"name":"p"}]}`); !strings.Contains(string(r.body), `"managed":[]`) {
		t.Fatalf("no managed rules: %s", r.body)
	}
	expect(t, h.do(http.MethodDelete, "/v1/scenarios/empty", nil), http.StatusNoContent)
	if e := h.do(http.MethodPost, "/v1/scenarios", `{"name":"s","phases":[{"name":"on"}]}`).errBody(t); e.Field != "name" {
		t.Fatalf("duplicate %+v", e)
	}
	expect(t, h.do(http.MethodPost, "/v1/scenarios", `{"name":"s","phases":[{"name":"on"}]}`), http.StatusConflict)
	r = h.do(http.MethodPost, "/v1/scenarios", "name: y\nphases: [{name: a, duration: 1s, enable: [n]}, {name: b}]\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusCreated)
	r = h.do(http.MethodPost, "/v1/scenarios", `{"name":"z","phases":[{"name":"on","enable":["nope"]}]}`)
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "phases[0].enable[0]" {
		t.Fatalf("unknown rule %+v", e)
	}
	expect(t, h.do(http.MethodPost, "/v1/scenarios", `{"name":"z","bogus":1}`), http.StatusBadRequest)
	if e := h.do(http.MethodPost, "/v1/scenarios", `{"name":"z","description":"a\u202eb","phases":[{"name":"on"}]}`).errBody(t); e.Field != "description" {
		t.Fatalf("format character in description: %+v", e)
	}

	for path, status := range map[string]int{"/v1/scenarios/s": 200, "/v1/scenarios/nope": 404, "/v1/scenarios/BAD%21name": 404} {
		r := h.do(http.MethodGet, path, nil)
		expect(t, r, status)
		if strings.Contains(string(r.body), "BAD") {
			t.Fatalf("name echoed: %s", r.body)
		}
	}
	expect(t, h.do(http.MethodPost, "/v1/scenarios/s/start", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/scenarios/s/stop", nil), http.StatusOK)

	r = h.do(http.MethodPost, "/v1/scenarios/s/start", `{"ttl":"15m"}`)
	expect(t, r, http.StatusOK)
	if v := scenarioView(t, r); v.Status.State != scenario.StateRunning || v.Status.Run != 2 || v.Status.ExpiresAt == nil ||
		len(v.EffectiveRules) != 1 || !v.EffectiveRules[0].Enabled {
		t.Fatalf("started %s", r.body)
	}
	if v := scenarioView(t, h.do(http.MethodGet, "/v1/scenarios/s", nil)); len(v.EffectiveRules) != 1 {
		t.Fatalf("detail without effective rules: %+v", v)
	}
	var list []scenario.View
	h.do(http.MethodGet, "/v1/scenarios", nil).json(t, &list)
	if len(list) != 2 || list[0].Scenario.Name != "s" || list[1].Scenario.Name != "y" || list[0].EffectiveRules != nil {
		t.Fatalf("list %+v", list)
	}
	// A running scenario cannot change or go; it keeps running.
	expect(t, h.do(http.MethodPut, "/v1/scenarios/s", `{"phases":[{"name":"on"}]}`), http.StatusConflict)
	expect(t, h.do(http.MethodDelete, "/v1/scenarios/s", nil), http.StatusConflict)
	expect(t, h.do(http.MethodPost, "/v1/scenarios/s/start", nil), http.StatusConflict)
	// y manages n only, so it runs alongside; a third that wants m does not.
	expect(t, h.do(http.MethodPost, "/v1/scenarios/y/start", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/scenarios", `{"name":"x","phases":[{"name":"on","enable":["m"]}]}`), http.StatusCreated)
	r = h.do(http.MethodPost, "/v1/scenarios/x/start", nil)
	expect(t, r, http.StatusConflict)
	if e := r.errBody(t); e.Error != `scenario "x" manages rule "m", which running scenario "s" manages` {
		t.Fatalf("conflict %+v", e)
	}
	if !h.eng.ScenarioRunning("s") {
		t.Fatal("s stopped")
	}

	r = h.do(http.MethodPost, "/v1/scenarios/s/stop", nil)
	expect(t, r, http.StatusOK)
	if v := scenarioView(t, r); v.Status.State != scenario.StateEnded || v.Status.Result != scenario.ResultStopped || v.EffectiveRules != nil {
		t.Fatalf("stopped %s", r.body)
	}
	if e := h.do(http.MethodPost, "/v1/scenarios/s/stop", nil).errBody(t); e.Error != "scenario is not running" {
		t.Fatalf("stop again %+v", e)
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true}`), http.StatusOK)
	if e := h.do(http.MethodPost, "/v1/scenarios/s/start", nil).errBody(t); e.Error != "panic mode is on" {
		t.Fatalf("start under panic %+v", e)
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)

	// ttl: 422 when malformed or out of range, 400 for a wrong type or
	// field; an unknown field name is echoed truncated.
	for body, status := range map[string]int{`{"ttl":"soon"}`: 422, `{"ttl":"1ns"}`: 422, `{"ttl":"200h"}`: 422, `{"ttl":"0s"}`: 422, `{"ttl":"-0s"}`: 422, `{"ttl":5}`: 400, `{"ttl":"1m","x":1}`: 400} {
		r := h.do(http.MethodPost, "/v1/scenarios/s/start", body)
		expect(t, r, status)
		if e := r.errBody(t); status == 422 && e.Field != "ttl" {
			t.Fatalf("%s: %+v", body, e)
		}
	}
	long := strings.Repeat("k", 300)
	if e := h.do(http.MethodPost, "/v1/scenarios/s/start", `{"`+long+`":1}`).errBody(t); len(e.Field) > 70 {
		t.Fatalf("unknown field echoed in full (%d bytes)", len(e.Field))
	}

	// PUT keeps the position; the name may be omitted, not changed.
	expect(t, h.do(http.MethodPut, "/v1/scenarios/s", `{"name":"other","phases":[{"name":"on"}]}`), http.StatusUnprocessableEntity)
	expect(t, h.do(http.MethodPut, "/v1/scenarios/nope", `{"phases":[{"name":"on"}]}`), http.StatusNotFound)
	r = h.do(http.MethodPut, "/v1/scenarios/s", `{"description":"two","phases":[{"name":"on","enable":["m"]}]}`)
	expect(t, r, http.StatusOK)
	if v := scenarioView(t, r); v.Scenario.Description != "two" || v.Status.Run != 2 {
		t.Fatalf("replaced %s", r.body)
	}
	h.do(http.MethodGet, "/v1/scenarios", nil).json(t, &list)
	if list[0].Scenario.Name != "s" {
		t.Fatalf("position lost: %+v", list)
	}

	expect(t, h.do(http.MethodGet, "/v1/scenarios/s/start", nil), http.StatusMethodNotAllowed)
	expect(t, h.do(http.MethodPost, "/v1/scenarios/s/pause", nil), http.StatusNotFound)
	expect(t, h.do(http.MethodPatch, "/v1/scenarios/s", `{}`), http.StatusMethodNotAllowed)
	expect(t, h.do(http.MethodDelete, "/v1/scenarios/s", nil), http.StatusNoContent)
	expect(t, h.do(http.MethodDelete, "/v1/scenarios/s", nil), http.StatusNotFound)

	// /v1/validate: a document with phases is a scenario, checked in the
	// current config with paths relative to it.
	var vv ValidateView
	h.do(http.MethodPost, "/v1/validate", `{"name":"y","phases":[{"name":"a","enable":["gone"]}]}`).json(t, &vv)
	if vv.OK || vv.Kind != ValidateKindScenario || len(vv.Errors) != 1 || vv.Errors[0].Field != "phases[0].enable[0]" {
		t.Fatalf("validate %+v", vv)
	}
	h.do(http.MethodPost, "/v1/validate", "name: q\nphases: [{name: a, enable: [m]}]\n", withHeader("Content-Type", "application/yaml")).json(t, &vv)
	if !vv.OK || vv.Kind != ValidateKindScenario {
		t.Fatalf("validate %+v", vv)
	}
}

// TestScenarioErrorResponses maps each engine error to its status and
// body.
func TestScenarioErrorResponses(t *testing.T) {
	closed, err := engine.New(&rules.Config{Version: 1}, engine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	_, closedErr := closed.StartScenario("x", engine.StartScenarioOptions{})
	s := &Server{logger: slog.New(slog.DiscardHandler)}
	for _, c := range []struct {
		err    error
		status int
		body   string
	}{
		{engine.ErrScenarioNotFound, 404, `{"error":"scenario not found"}`},
		{engine.ErrScenarioRunning, 409, `{"error":"scenario is running"}`},
		{engine.ErrScenarioNotRunning, 409, `{"error":"scenario is not running"}`},
		{engine.ErrScenarioPanic, 409, `{"error":"panic mode is on"}`},
		{engine.ErrScenarioLimit, 409, `{"error":"16 scenarios are already running"}`},
		{&engine.ScenarioConflictError{Scenario: "a", Rule: "m", Other: "b"}, 409,
			`{"error":"scenario \"a\" manages rule \"m\", which running scenario \"b\" manages"}`},
		{rules.ValidationErrors{{Field: "ttl", Message: "must be 10ms..168h"}}, 422,
			`{"error":"validation failed","field":"ttl","errors":[{"field":"ttl","error":"must be 10ms..168h"}]}`},
		{closedErr, 503, `{"error":"engine is shutting down"}`},
		{errors.New("boom"), 500, `{"error":"internal error"}`},
	} {
		rec := httptest.NewRecorder()
		s.writeScenario(rec, httptest.NewRequest(http.MethodPost, "/v1/scenarios/x/start", nil), http.StatusOK, scenario.View{}, c.err)
		if rec.Code != c.status || strings.TrimSpace(rec.Body.String()) != c.body {
			t.Errorf("%v: %d %s, want %d %s", c.err, rec.Code, rec.Body, c.status, c.body)
		}
	}
}

// TestScenarioViewsKeepHeaderValuesOut: header values a phase sets (match
// headers, abort headers, set_headers) appear in no scenario view, state,
// stream frame, event or log line; GET /v1/config still has them.
func TestScenarioViewsKeepHeaderValuesOut(t *testing.T) {
	const canary = "CANARY-SECRET-123"
	h := scenarioHarness(t, scenarioConfigYAML+`scenarios:
  - name: leak
    phases:
      - name: on
        enable: [m, n]
        set:
          m: {match: {headers: {x-probe: `+canary+`}}, actions: [{abort: {status: 503, headers: {x-token: `+canary+`}}}]}
          n: {actions: [{set_headers: {request: {authorization: `+canary+`}, response: {x-r: `+canary+`}}}]}
`)
	ctx := t.Context()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	var seen strings.Builder
	check := func(what string, r resp) {
		t.Helper()
		seen.Write(r.body)
		if strings.Contains(string(r.body), canary) {
			t.Fatalf("%s carries the header value: %s", what, r.body)
		}
	}
	r := h.do(http.MethodPost, "/v1/scenarios/leak/start", nil)
	expect(t, r, http.StatusOK)
	check("start", r)
	if !strings.Contains(string(r.body), `"x-token":"REDACTED"`) || !strings.Contains(string(r.body), `"authorization":"REDACTED"`) {
		t.Fatalf("header names lost: %s", r.body)
	}
	check("detail", h.do(http.MethodGet, "/v1/scenarios/leak", nil))
	check("list", h.do(http.MethodGet, "/v1/scenarios", nil))
	check("state", h.do(http.MethodGet, "/v1/state", nil))
	if v, err := h.eng.Scenario("leak"); err != nil || v.EffectiveRules[0].Actions[0].Abort.Headers["x-token"] != canary {
		t.Fatalf("serving a view changed the rules in force: %+v %v", v.EffectiveRules, err)
	}
	check("stop", h.do(http.MethodPost, "/v1/scenarios/leak/stop", nil))
	if r := h.do(http.MethodGet, "/v1/config", nil); strings.Count(string(r.body), canary) != 4 {
		t.Fatalf("GET /v1/config lost a header value: %s", r.body)
	}
	put := h.do(http.MethodPut, "/v1/scenarios/leak", `{"phases":[{"name":"on","set":{"m":{"match":{"headers":{"x-probe":"`+canary+`"}}}}}]}`)
	expect(t, put, http.StatusOK)
	check("put", put)
	post := h.do(http.MethodPost, "/v1/scenarios", `{"name":"leak2","phases":[{"name":"on","set":{"m":{"match":{"headers":{"x-probe":"`+canary+`"}}}}}]}`)
	expect(t, post, http.StatusCreated)
	check("post", post)
	check("log", h.do(http.MethodGet, "/v1/log?limit=10000", nil))
	// Read the stream until the frame of the stop has arrived.
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), canary) {
			t.Fatalf("frame carries the header value: %s", data)
		}
		if strings.Contains(string(data), `"result":"stopped"`) {
			break
		}
	}
	if strings.Contains(h.logs.String(), canary) {
		t.Fatal("log line carries the header value")
	}
	if !strings.Contains(seen.String(), "scenario leak v") { // the log carried the run events
		t.Fatalf("no run events in the log")
	}
}

// TestScenarioConfigRoundTrip: GET then PUT /v1/config gives the same
// config back, byte for byte, and keeps an active run running.
func TestScenarioConfigRoundTrip(t *testing.T) {
	h := scenarioHarness(t, scenarioConfigYAML)
	expect(t, h.do(http.MethodPost, "/v1/scenarios", `{"name":"s","max_duration":"1h","phases":[{"name":"a","duration":"10m","enable":[],"set":{}},{"name":"b","enable":["m"],"set":{"n":{"actions":[{"delay":{"ms":5}}]}}}]}`), http.StatusCreated)
	for _, running := range []bool{false, true} {
		if running {
			expect(t, h.do(http.MethodPost, "/v1/scenarios/s/start", nil), http.StatusOK)
		}
		for _, accept := range []string{"application/json", "application/yaml"} {
			doc := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", accept)).body
			expect(t, h.do(http.MethodPut, "/v1/config", doc, withHeader("Content-Type", accept)), http.StatusOK)
			if again := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", accept)).body; string(again) != string(doc) {
				t.Fatalf("round trip changed the config:\n%s\n%s", doc, again)
			}
			if h.eng.ScenarioRunning("s") != running {
				t.Fatalf("running %v after PUT /v1/config", !running)
			}
		}
	}
	var st StateView
	h.do(http.MethodGet, "/v1/state", nil).json(t, &st)
	if len(st.Scenarios) != 1 || st.Scenarios[0].Run != 1 || st.Scenarios[0].Phase != "a" || st.ScenarioRules["m"].Enabled || !json.Valid(h.do(http.MethodGet, "/v1/state", nil).body) {
		t.Fatalf("state %+v", st)
	}
}

// TestScenarioStartStopAuth: start and stop take the API's usual
// protection: cookie callers need the session key and the CSRF header,
// and a foreign Origin is refused.
func TestScenarioStartStopAuth(t *testing.T) {
	h := scenarioHarness(t, scenarioConfigYAML+"scenarios:\n  - {name: s, phases: [{name: on, enable: [m]}]}\n")
	cookie := h.cookieLogin()
	csrf := withHeader("X-Snag-CSRF", "1")
	for _, verb := range []string{"start", "stop"} {
		path := "/v1/scenarios/s/" + verb
		expect(t, h.do(http.MethodPost, path, nil, withCookie(cookie)), http.StatusForbidden)
		expect(t, h.do(http.MethodPost, path, nil, cookieOnly(cookie), csrf), http.StatusUnauthorized)
		expect(t, h.do(http.MethodPost, path, nil, csrf, withHeader("Origin", "http://evil.example")), http.StatusForbidden)
		expect(t, h.do(http.MethodPost, path, nil, noAuth()), http.StatusUnauthorized)
		if h.eng.ScenarioRunning("s") != (verb == "stop") {
			t.Fatalf("a refused %s changed the run", verb)
		}
		expect(t, h.do(http.MethodPost, path, nil, withCookie(cookie), csrf), http.StatusOK)
	}
}
