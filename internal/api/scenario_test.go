package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// TestScenarioValidateBadPattern: /v1/validate reports an override pattern
// the rule compiler cannot compile as a field error instead of panicking.
func TestScenarioValidateBadPattern(t *testing.T) {
	h := newHarness(t)
	long := strings.Repeat("a", rules.MaxGlobLen+1)
	const rulesYAML = "version: 1\nrules:\n" +
		"  - {name: r, proxy: '*', actions: [{delay: {ms: 1}}]}\n" +
		"  - {name: p, proxy: '*', actions: [{pg_delay: {ms: 1}}]}\n" +
		"scenarios:\n"
	cases := map[string]string{
		"scenarios[0].phases[0].set.r.match.path":      "  - {name: s, phases: [{name: a, set: {r: {match: {path: " + long + "}}}}]}\n",
		"scenarios[0].phases[0].set.p.match.statement": "  - {name: s, phases: [{name: a, set: {p: {match: {statement: '[a'}}}}]}\n",
	}
	for field, scen := range cases {
		r := h.do(http.MethodPost, "/v1/validate", rulesYAML+scen, withHeader("Content-Type", "application/yaml"))
		expect(t, r, http.StatusOK)
		var v ValidateView
		r.json(t, &v)
		if v.OK || v.Kind != ValidateKindConfig || len(v.Errors) != 1 || v.Errors[0].Field != field {
			t.Fatalf("want one error at %s, got %+v", field, v)
		}
	}
}

// TestScenarioLogFilter: /v1/log and the event filters take a scenario
// (exact match on the event's scenario, at most events.MaxScenarioBytes),
// and /v1/log carries the scenario fields.
func TestScenarioLogFilter(t *testing.T) {
	h := newHarness(t)
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindFault, Proxy: "db", Rule: "r", Action: "abort", Scenario: "db-down", ScenarioPhase: "slow",
		Applied: []events.Applied{{Rule: "r", Action: "abort", Scenario: "db-down", ScenarioPhase: "slow"}}})
	bus.Publish(events.Event{Kind: events.KindFault, Proxy: "db", Rule: "r", Action: "abort", Scenario: "db"})
	r := h.do(http.MethodGet, "/v1/log?scenario=db-down", nil)
	expect(t, r, http.StatusOK)
	var v LogView
	r.json(t, &v)
	if len(v.Events) != 1 || v.Events[0].ScenarioPhase != "slow" || v.Events[0].Applied[0].Scenario != "db-down" {
		t.Fatalf("log %+v", v.Events)
	}
	long := strings.Repeat("s", events.MaxScenarioBytes+1)
	expect(t, h.do(http.MethodGet, "/v1/log?scenario="+long, nil), http.StatusBadRequest)

	if f, _, err := ParseFilterQuery("scenario=db-down&kind=fault"); err != nil || f.Scenario != "db-down" || f.Kind != "fault" {
		t.Fatalf("query: %+v %v", f, err)
	}
	if _, field, err := ParseFilterQuery("scenario=" + long); err == nil || field != FilterParamScenario {
		t.Fatalf("long query scenario: %q %v", field, err)
	}
	if f, err := parseFilterMessage(websocket.MessageText, []byte(`{"type":"filter","scenario":"db-down"}`)); err != nil || f.Scenario != "db-down" {
		t.Fatalf("message: %+v %v", f, err)
	}
	if _, err := parseFilterMessage(websocket.MessageText, []byte(`{"type":"filter","scenario":"`+long+`"}`)); err == nil {
		t.Fatal("long message scenario accepted")
	}
}

// TestScenarioRunningMetric: snag_scenario_running has one series per
// defined scenario, 1 while it runs, and loses a deleted scenario's series.
func TestScenarioRunningMetric(t *testing.T) {
	h := newHarness(t)
	running := func() map[string]float64 {
		t.Helper()
		r := h.do(http.MethodGet, "/metrics", nil)
		expect(t, r, http.StatusOK)
		f := parseProm(t, string(r.body))["snag_scenario_running"]
		if f == nil {
			return nil
		}
		if f.typ != "gauge" {
			t.Fatalf("type %q", f.typ)
		}
		return f.samples
	}
	if s := running(); s != nil {
		t.Fatalf("series without scenarios: %v", s)
	}
	phase := []rules.ScenarioPhase{{Name: "on", Enable: []string{"m"}}}
	if _, err := h.eng.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules, rules.Rule{Name: "m", Proxy: "db", Actions: []rules.Action{{Latency: &rules.LatencyAction{MS: 1}}}})
		c.Scenarios = []rules.Scenario{{Name: "a", Phases: phase}, {Name: "b", Phases: phase}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.StartScenario("a", engine.StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := running(); fmt.Sprint(s) != `map[snag_scenario_running{scenario="a"}:1 snag_scenario_running{scenario="b"}:0]` {
		t.Fatalf("series %v", s)
	}
	if _, err := h.eng.Apply(func(c *rules.Config) error { c.Scenarios = c.Scenarios[:1]; return nil }); err != nil {
		t.Fatal(err)
	}
	if s := running(); fmt.Sprint(s) != `map[snag_scenario_running{scenario="a"}:1]` {
		t.Fatalf("series after delete %v", s)
	}
}
