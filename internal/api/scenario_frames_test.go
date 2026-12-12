package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// frameSummary is the part of a scenario summary the frame test checks.
type frameSummary struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Run    uint64 `json:"run"`
	Result string `json:"result"`
	Phase  string `json:"phase"`
}

// TestScenarioFramesFollowRuns: every change to a run (start, stop, a
// transition, natural completion, expiry by ttl and by max_duration,
// panic on, reset, a replaced or removed definition, EndScenarios and
// Close) reaches the event stream as a scenarios frame, and /v1/state
// then reports the same summaries and the matching scenario_rules. Close
// publishes no event and bumps no version: a stream that outlives the
// engine (its bus is not the engine's) gets one scenarios frame showing
// the runs ended with result shutdown.
func TestScenarioFramesFollowRuns(t *testing.T) {
	fake := clock.NewFake(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	bus, err := events.NewBus(events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bus.Close() })
	h := newHarnessEngine(t, engine.Options{Clock: fake, Bus: bus})
	managed := map[string]string{"a": "m1", "b": "m2"}
	scens := []rules.Scenario{
		{Name: "a", Phases: []rules.ScenarioPhase{
			{Name: "p1", Duration: rules.Duration(time.Second), Enable: []string{"m1"}},
			{Name: "p2", Duration: rules.Duration(time.Second)},
		}},
		{Name: "b", MaxDuration: rules.Duration(time.Second), Phases: []rules.ScenarioPhase{{Name: "on", Enable: []string{"m2"}}}},
	}
	if _, err := h.eng.Apply(func(c *rules.Config) error {
		for _, n := range []string{"m1", "m2"} {
			c.Rules = append(c.Rules, rules.Rule{Name: n, Proxy: "db", Actions: []rules.Action{{Latency: &rules.LatencyAction{MS: 1}}}})
		}
		c.Scenarios = scens
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	read := func() (typ string, sums json.RawMessage) {
		t.Helper()
		rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
		defer rcancel()
		_, data, err := c.Read(rctx)
		if err != nil {
			t.Fatalf("no scenarios frame: %v", err)
		}
		var f struct {
			Type      string          `json:"type"`
			Scenarios json.RawMessage `json:"scenarios"`
		}
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		return f.Type, f.Scenarios
	}
	if typ, _ := read(); typ != "state" {
		t.Fatalf("first frame %q", typ)
	}
	if typ, sums := read(); typ != "scenarios" || !bytes.Contains(sums, []byte(`"name":"a","state":"idle"`)) {
		t.Fatalf("second frame %q %s", typ, sums)
	}

	run := uint64(0)
	// step does do, then waits for a scenarios frame in which name has
	// the given state, result and phase, if given (run is the latest one
	// started), and checks /v1/state against it.
	step := func(label, name, state string, result scenario.Result, do func(), phase ...string) {
		t.Helper()
		do()
		for {
			typ, raw := read()
			if typ != "scenarios" {
				continue
			}
			var sums []frameSummary
			if err := json.Unmarshal(raw, &sums); err != nil {
				t.Fatal(err)
			}
			var got *frameSummary
			for i := range sums {
				if sums[i].Name == name {
					got = &sums[i]
				}
			}
			switch {
			case state == "absent" && got != nil, state != "absent" && (got == nil || got.State != state || got.Result != string(result) || got.Run != run),
				len(phase) > 0 && got.Phase != phase[0]:
				continue
			}
			var st struct {
				Scenarios     json.RawMessage `json:"scenarios"`
				ScenarioRules map[string]struct {
					Scenario      string `json:"scenario"`
					ScenarioPhase string `json:"scenario_phase"`
				} `json:"scenario_rules"`
			}
			r := h.do(http.MethodGet, "/v1/state", nil)
			expect(t, r, http.StatusOK)
			r.json(t, &st)
			var a, b bytes.Buffer
			_ = json.Compact(&a, raw)
			_ = json.Compact(&b, st.Scenarios)
			if a.String() != b.String() {
				t.Fatalf("%s: /v1/state scenarios %s, frame %s", label, b.String(), a.String())
			}
			want := map[string]string{}
			for _, s := range sums {
				if s.State == "running" {
					want[managed[s.Name]] = s.Name + "/" + s.Phase
				}
			}
			if len(st.ScenarioRules) != len(want) {
				t.Fatalf("%s: scenario_rules %v, want %v", label, st.ScenarioRules, want)
			}
			for rule, rs := range st.ScenarioRules {
				if want[rule] != rs.Scenario+"/"+rs.ScenarioPhase {
					t.Fatalf("%s: scenario_rules %v, want %v", label, st.ScenarioRules, want)
				}
			}
			return
		}
	}
	start := func(name string, ttl time.Duration) func() {
		return func() {
			if _, err := h.eng.StartScenario(name, engine.StartScenarioOptions{TTL: ttl}); err != nil {
				t.Fatal(err)
			}
			run++
		}
	}
	apply := func(mut func(c *rules.Config)) func() {
		return func() {
			if _, err := h.eng.Apply(func(c *rules.Config) error { mut(c); return nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	advance := func(d time.Duration) func() { return func() { fake.Advance(d) } }

	step("start", "a", "running", "", start("a", 0), "p1")
	step("transition", "a", "running", "", advance(time.Second), "p2")
	step("completed", "a", "ended", scenario.ResultCompleted, advance(time.Second))
	step("ttl", "a", "running", "", start("a", 500*time.Millisecond))
	step("expired by ttl", "a", "ended", scenario.ResultExpired, advance(500*time.Millisecond))
	step("start b", "b", "running", "", start("b", 0))
	step("expired by max_duration", "b", "ended", scenario.ResultExpired, advance(time.Second))
	step("restart", "a", "running", "", start("a", 0))
	step("stopped", "a", "ended", scenario.ResultStopped, func() {
		if _, err := h.eng.StopScenario("a"); err != nil {
			t.Fatal(err)
		}
	})
	step("restart", "a", "running", "", start("a", 0))
	step("panic", "a", "ended", scenario.ResultPanic, func() { h.eng.SetPanic(true) })
	h.eng.SetPanic(false)
	step("restart", "a", "running", "", start("a", 0))
	step("reset", "a", "ended", scenario.ResultReset, func() {
		if _, err := h.eng.Reset(); err != nil {
			t.Fatal(err)
		}
	})
	step("restart", "a", "running", "", start("a", 0))
	step("replaced", "a", "ended", scenario.ResultReplaced, apply(func(c *rules.Config) { c.Scenarios[0].Description = "changed" }))
	step("restart", "b", "running", "", start("b", 0))
	step("removed", "b", "absent", "", apply(func(c *rules.Config) { c.Scenarios = c.Scenarios[:1] }))
	step("restart", "a", "running", "", start("a", 0))
	step("EndScenarios", "a", "ended", scenario.ResultCommandExited, func() { h.eng.EndScenarios(scenario.ResultCommandExited) })
	step("restart", "a", "running", "", start("a", 0))
	v := h.eng.Version()
	step("close", "a", "ended", scenario.ResultShutdown, func() { h.eng.Close() })
	if h.eng.Version() != v {
		t.Fatalf("Close changed the version: %d -> %d", v, h.eng.Version())
	}
	if evs := bus.Recent(events.Query{Scenario: "a", Limit: 1}); len(evs) == 0 || evs[0].Transition != "start" {
		t.Fatalf("Close published a scenario event: %+v", evs)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
}
