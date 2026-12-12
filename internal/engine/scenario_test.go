package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// TestScenarioBadPatternIsValidationError: an override pattern the rule
// compiler cannot compile is refused by New and Apply with a validation
// error at the override's path, and never panics.
func TestScenarioBadPatternIsValidationError(t *testing.T) {
	long := strings.Repeat("a", rules.MaxGlobLen+1)
	const doc = ttlBase + "  - {name: r, proxy: '*', actions: [{delay: {ms: 1}}]}\n" +
		"  - {name: p, proxy: '*', actions: [{pg_delay: {ms: 1}}]}\n"
	scenario := func(rule string, o rules.RuleOverride) []rules.Scenario {
		return []rules.Scenario{{Name: "s", Phases: []rules.ScenarioPhase{{Name: "a", Set: map[string]rules.RuleOverride{rule: o}}}}}
	}
	cases := map[string]struct {
		mut   func(c *rules.Config)
		field string
	}{
		"override glob": {func(c *rules.Config) {
			c.Scenarios = scenario("r", rules.RuleOverride{Match: &rules.Match{Path: long}})
		}, "scenarios[0].phases[0].set.r.match.path"},
		"override statement": {func(c *rules.Config) {
			c.Scenarios = scenario("p", rules.RuleOverride{Match: &rules.Match{Statement: "[a"}})
		}, "scenarios[0].phases[0].set.p.match.statement"},
		"base glob, match override": {func(c *rules.Config) {
			c.Rules = append(c.Rules, rules.Rule{Name: "b", Proxy: "*", Scope: rules.ScopeRule, Match: rules.Match{Host: long},
				Actions: []rules.Action{{Delay: &rules.DelayAction{MS: 1}}}})
			c.Scenarios = scenario("b", rules.RuleOverride{Match: &rules.Match{Path: "/ok"}})
		}, "rules[2].match.host"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := rules.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			tc.mut(cfg)
			if _, err := New(cfg, Options{}); !hasField(err, tc.field) {
				t.Fatalf("New: want an error at %s, got %v", tc.field, err)
			}

			e, _ := ttlEngine(t, doc, Options{})
			v := e.Version()
			_, err = e.Apply(func(c *rules.Config) error { tc.mut(c); return nil })
			if !hasField(err, tc.field) {
				t.Fatalf("Apply: want an error at %s, got %v", tc.field, err)
			}
			if e.Version() != v || e.Config().Scenarios != nil {
				t.Fatal("a refused Apply changed the engine")
			}
		})
	}
}

func hasField(err error, field string) bool {
	var ve rules.ValidationErrors
	if !errors.As(err, &ve) {
		return false
	}
	for _, e := range ve {
		if e.Field == field {
			return true
		}
	}
	return false
}

// TestCompileLockedValidate: a committed config compiles the same with and
// without validation; an invalid one is refused only when validating.
func TestCompileLockedValidate(t *testing.T) {
	e, _ := ttlEngine(t, ttlBase+ttlRuleYAML("r", ""), Options{})
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg, prev := e.cfg.Load(), e.rs.Load()
	for _, validate := range []bool{true, false} {
		rs, err := e.compileLocked(cfg, nil, prev.Version()+1, prev, validate)
		if err != nil || rs.Version() != prev.Version()+1 {
			t.Fatalf("validate=%v: version %v, err %v", validate, rs, err)
		}
	}
	bad := cfg.DeepCopy()
	bad.Rules[0].Actions[0].Delay.MS = -1
	if _, err := e.compileLocked(bad, nil, 2, prev, true); !hasField(err, "rules[0].actions[0].delay.ms") {
		t.Fatalf("validate=true: want a validation error, got %v", err)
	}
	if _, err := e.compileLocked(bad, nil, 2, prev, false); err != nil {
		t.Fatalf("validate=false: %v", err)
	}
}

// sitesDoc has a tcp proxy, a managed rule m (off in the base) and a
// scenario s that turns m on, off, then on with a larger latency.
const sitesScenario = `scenarios:
  - name: s
    phases:
      - {name: one, duration: 10s, enable: [m]}
      - {name: two, duration: 10s}
      - {name: three, enable: [m], set: {m: {actions: [{latency: {ms: 7}}]}}}
`

func sitesDoc(upstream string) string {
	return "version: 1\nseed: 7\nproxies:\n  - {name: raw, protocol: tcp, listen: '127.0.0.1:0', upstream: '" + upstream + "'}\n" +
		"rules:\n  - {name: m, proxy: raw, enabled: false, actions: [{latency: {ms: 5}}]}\n" + sitesScenario
}

// inForce checks the RuleSet in force: m fires on a tcp connection exactly
// when on, with latency ms, owned by scenario s in phase (no owner when
// phase is ""); no other rule has an owner.
func inForce(t *testing.T, e *Engine, phase string, on bool, ms float64) {
	t.Helper()
	rs := e.RuleSet()
	var got *rules.Fired
	for _, fd := range rs.Evaluate(&rules.Facts{Proxy: "raw", Protocol: rules.ProtocolTCP, Phase: rules.PhaseConn, ConnID: 1}) {
		if fd.Rule.Name == "m" {
			got = &fd
		}
	}
	if (got != nil) != on {
		t.Fatalf("v%d phase %q: m fired = %v, want %v", rs.Version(), phase, got != nil, on)
	}
	scen := ""
	if phase != "" {
		scen = "s"
	}
	if got != nil && (got.Scenario != scen || got.ScenarioPhase != phase || got.Actions[0].Latency.MS != ms) {
		t.Fatalf("v%d: m fired as %q/%q with %v ms; want %q/%q with %v ms", rs.Version(), got.Scenario, got.ScenarioPhase, got.Actions[0].Latency.MS, scen, phase, ms)
	}
	for _, r := range rs.Rules() {
		wantS, wantP := "", ""
		if r.Name == "m" {
			wantS, wantP = scen, phase
		}
		if s, p := rs.Owner(r.Name); s != wantS || p != wantP {
			t.Fatalf("v%d: owner of %s = %q/%q; want %q/%q", rs.Version(), r.Name, s, p, wantS, wantP)
		}
	}
}

// transitions returns the scenario config events with the given transition.
func transitions(e *Engine, kind string) []events.Event {
	var out []events.Event
	for _, ev := range configEvents(e) {
		if ev.Transition == kind {
			out = append(out, ev)
		}
	}
	return out
}

// endedOnce checks that every run started so far ended exactly once, the
// last one with result and its rule restored, and that no overlay is left.
func endedOnce(t *testing.T, e *Engine, result scenario.Result, baseOn bool) {
	t.Helper()
	starts, ends := transitions(e, "start"), transitions(e, "end")
	if len(ends) != len(starts) {
		t.Fatalf("%d runs started, %d ended", len(starts), len(ends))
	}
	if last := ends[len(ends)-1]; !strings.Contains(last.Detail, ": "+string(result)+" after ") || !strings.HasSuffix(last.Detail, "; 1 rule restored") || last.Scenario != "s" {
		t.Fatalf("last end event %+v; want result %s with 1 rule restored", last, result)
	}
	if sum := e.Scenarios()[0]; sum.State != scenario.StateEnded || sum.Result != result {
		t.Fatalf("summary %+v; want ended with %s", sum, result)
	}
	inForce(t, e, "", baseOn, 6)
}

// TestScenarioCommitSites drives every commit site while a run is active:
// after each the overlay is in force, or the run ended exactly once and
// left no overlay.
func TestScenarioCommitSites(t *testing.T) {
	checkGoroutines(t)
	fc := clock.NewFake(ttlT0)
	e := newEngine(t, sitesDoc(echoServer(t)), Options{Clock: fc})
	start := func() {
		t.Helper()
		if _, err := e.StartScenario("s", StartScenarioOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(what string, mut func(c *rules.Config)) {
		t.Helper()
		if _, err := e.Apply(func(c *rules.Config) error { mut(c); return nil }); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	setM := func(f func(r *rules.Rule)) func(c *rules.Config) {
		return func(c *rules.Config) { f(&c.Rules[0]) }
	}

	start()
	inForce(t, e, "one", true, 5)
	apply("rule create", func(c *rules.Config) { c.Rules = append(c.Rules, latencyRule("n", "raw", 1, false)) })
	inForce(t, e, "one", true, 5)
	apply("rule edit", setM(func(r *rules.Rule) { r.Actions[0].Latency.MS = 6 }))
	inForce(t, e, "one", true, 6)
	apply("rule enable", setM(func(r *rules.Rule) { r.Enabled = true }))
	inForce(t, e, "one", true, 6)
	fc.Advance(10 * time.Second) // transition to two
	inForce(t, e, "two", false, 0)
	apply("rule disable", setM(func(r *rules.Rule) { r.Enabled = false }))
	inForce(t, e, "two", false, 0)
	apply("rule delete", func(c *rules.Config) { c.Rules = c.Rules[:1] })
	inForce(t, e, "two", false, 0)
	other := echoServer(t)
	apply("proxy edit", func(c *rules.Config) { c.Proxies[0].Upstream = other })
	inForce(t, e, "two", false, 0)
	if st := status(t, e, "raw"); !st.Listening {
		t.Fatalf("proxy not restarted: %+v", st)
	}
	got := e.Config()
	apply("PUT config", func(c *rules.Config) { *c = *got })
	inForce(t, e, "two", false, 0)
	apply("PUT config with empty enable and set", func(c *rules.Config) {
		c.Scenarios[0].Phases[1].Enable = []string{}
		c.Scenarios[0].Phases[1].Set = map[string]rules.RuleOverride{}
	})
	inForce(t, e, "two", false, 0)
	if !e.ScenarioRunning("s") {
		t.Fatal("an unchanged definition ended the run")
	}
	imported, err := rules.Load([]byte(sitesDoc(other)))
	if err != nil {
		t.Fatal(err)
	}
	imported.Rules[0].Actions[0].Latency.MS = 6
	imported.Rules = append(imported.Rules, latencyRule("k", "raw", 1, true))
	apply("import", func(c *rules.Config) { *c = *imported })
	inForce(t, e, "two", false, 0)
	addRule(t, e, `{name: x, proxy: raw, ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	fc.Advance(time.Second) // expiry commit
	if _, ok := findRule(e, "x"); ok {
		t.Fatal("x did not expire")
	}
	inForce(t, e, "two", false, 0)
	fc.Advance(9 * time.Second) // transition to three
	inForce(t, e, "three", true, 7)
	if n := len(transitions(e, "phase")); n != 2 {
		t.Fatalf("%d phase events, want 2", n)
	}

	e.SetPanic(true)
	endedOnce(t, e, scenario.ResultPanic, false)
	e.SetPanic(false)
	inForce(t, e, "", false, 6)

	// The end commit fails and the fail-safe's base compile succeeds.
	start()
	setCompileFault(e, func(validate bool) error {
		if !validate {
			return errors.New("boom")
		}
		return nil
	})
	e.SetPanic(true)
	setCompileFault(e, nil)
	endedOnce(t, e, scenario.ResultPanic, false)
	e.SetPanic(false)
	inForce(t, e, "", false, 6)

	start()
	e.SetPanicTTL(time.Second)
	endedOnce(t, e, scenario.ResultPanic, false)
	fc.Advance(time.Second) // timed panic ends
	if e.Panic() {
		t.Fatal("timed panic still on")
	}
	inForce(t, e, "", false, 6)

	start()
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	endedOnce(t, e, scenario.ResultReset, false)

	start()
	apply("PUT config changing the definition", func(c *rules.Config) { c.Scenarios[0].Phases[0].Duration = rules.Duration(11 * time.Second) })
	endedOnce(t, e, scenario.ResultReplaced, false)

	start()
	if _, err := e.StopScenario("s"); err != nil {
		t.Fatal(err)
	}
	endedOnce(t, e, scenario.ResultStopped, false)

	start()
	if vs := e.EndScenarios(scenario.ResultCommandExited); len(vs) != 1 {
		t.Fatalf("EndScenarios ended %d runs", len(vs))
	}
	endedOnce(t, e, scenario.ResultCommandExited, false)

	start()
	fc.Advance(21 * time.Second) // phase one now lasts 11s
	inForce(t, e, "three", true, 7)
	apply("PUT config without the definition", func(c *rules.Config) {
		c.Scenarios = []rules.Scenario{{Name: "b", Phases: []rules.ScenarioPhase{{Name: "x", Duration: rules.Duration(time.Second), Enable: []string{"m"}}}}}
	})
	if ends := transitions(e, "end"); len(ends) != len(transitions(e, "start")) || !strings.Contains(ends[len(ends)-1].Detail, ": removed after ") || !strings.HasSuffix(ends[len(ends)-1].Detail, "; 1 rule restored") {
		t.Fatalf("removed run: end events %v", ends)
	}
	inForce(t, e, "", false, 6)
}

// runDoc is an unstarted engine's config: rules m and p off in the base,
// an unmanaged rule k, and scenarios.
func runDoc(scenarios string) string {
	return ttlBase + "  - {name: m, proxy: '*', enabled: false, actions: [{latency: {ms: 5}}]}\n" +
		"  - {name: p, proxy: '*', enabled: false, actions: [{pg_delay: {ms: 1}}]}\n" +
		"  - {name: k, proxy: '*', actions: [{latency: {ms: 1}}]}\nscenarios:\n" + scenarios
}

func mustStart(t *testing.T, e *Engine, name string, o StartScenarioOptions) scenario.View {
	t.Helper()
	v, err := e.StartScenario(name, o)
	if err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return v
}

func summary(t *testing.T, e *Engine, name string) scenario.Summary {
	t.Helper()
	for _, s := range e.Scenarios() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no scenario %s", name)
	return scenario.Summary{}
}

func TestScenarioTransitionsOnTime(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: s, phases: [{name: a, duration: 1s, enable: [m]}, {name: b, duration: 2s, enable: [p]}, {name: c, enable: [m, p]}]}\n"), Options{})
	gen := e.ScenarioGen()
	v := mustStart(t, e, "s", StartScenarioOptions{})
	if st := v.Status; st.State != scenario.StateRunning || st.Run != 1 || st.Phase.Name != "a" || !st.NextAt.Time().Equal(ttlT0.Add(time.Second)) || st.EndsAt != nil || st.ExpiresAt != nil {
		t.Fatalf("status at start: %+v", st)
	}
	if len(v.EffectiveRules) != 2 || !v.EffectiveRules[0].Enabled || v.EffectiveRules[1].Enabled {
		t.Fatalf("effective rules %+v", v.EffectiveRules)
	}
	ver := e.Version()
	for _, step := range []struct {
		d     time.Duration
		phase string
		on    []string
	}{
		{999 * time.Millisecond, "a", []string{"m", "k"}},
		{time.Millisecond, "b", []string{"p", "k"}},
		{1999 * time.Millisecond, "b", []string{"p", "k"}},
		{time.Millisecond, "c", []string{"m", "p", "k"}},
		{time.Hour, "c", []string{"m", "p", "k"}},
	} {
		fc.Advance(step.d)
		if got := summary(t, e, "s").Phase; got != step.phase {
			t.Fatalf("at %v: phase %s, want %s", fc.Now().Sub(ttlT0), got, step.phase)
		}
		if got := e.EffectiveEnabled(); strings.Join(got, ",") != strings.Join(step.on, ",") {
			t.Fatalf("at %v: enabled %v, want %v", fc.Now().Sub(ttlT0), got, step.on)
		}
	}
	if e.Version() != ver+2 || len(transitions(e, "phase")) != 2 {
		t.Fatalf("version %d (want %d), %d phase events", e.Version(), ver+2, len(transitions(e, "phase")))
	}
	if d := transitions(e, "phase")[0].Detail; d != fmt.Sprintf("scenario s v%d: phase b (2/3) for 2s: enable p", ver+1) {
		t.Fatalf("phase detail %q", d)
	}
	st, _ := e.Scenario("s")
	if ph := st.Status.Phases; len(ph) != 3 || !ph[1].StartedAt.Time().Equal(ttlT0.Add(time.Second)) || !ph[1].EndedAt.Time().Equal(ttlT0.Add(3*time.Second)) || st.Status.NextAt != nil || st.Status.LateMS != 0 {
		t.Fatalf("status %+v", st.Status)
	}
	if fc.Pending() != 0 {
		t.Fatal("a timer is armed in the unbounded last phase")
	}
	if g := e.ScenarioGen(); g != gen+3 {
		t.Fatalf("ScenarioGen moved by %d over a start and two transitions", g-gen)
	}
	if e.Apply(func(c *rules.Config) error { return nil }); e.ScenarioGen() != gen+3 {
		t.Fatal("an apply that changes no definition moved ScenarioGen")
	}
	if e.Apply(func(c *rules.Config) error { c.Scenarios[0].Description = "x"; return nil }); e.ScenarioGen() != gen+4 || summary(t, e, "s").Result != scenario.ResultReplaced {
		t.Fatal("a definition change did not move ScenarioGen once")
	}
}

func TestScenarioLateWakeUpSkipsPhases(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: s, phases: [{name: a, duration: 1s}, {name: b, duration: 1s, enable: [m]}, {name: c, duration: 1s}, {name: d, enable: [p]}]}\n"), Options{})
	mustStart(t, e, "s", StartScenarioOptions{})
	ver := e.Version()
	fc.Advance(5 * time.Second) // one wake-up, 4s after b began
	v, _ := e.Scenario("s")
	if v.Status.Phase.Name != "d" || v.Status.LateMS != 2000 || len(v.Status.Phases) != 2 || e.Version() != ver+1 {
		t.Fatalf("status %+v, version %d", v.Status, e.Version())
	}
	if ev := transitions(e, "phase"); len(ev) != 1 || !strings.HasSuffix(ev[0].Detail, "phase d (4/4): enable p; late 2000ms") || ev[0].ScenarioPhase != "d" {
		t.Fatalf("phase events %+v", ev)
	}
}

// TestScenarioWallClockSteps: a forward step makes phases early; a backward
// step (the Fake has no monotonic reading) never moves a run back.
func TestScenarioWallClockSteps(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: s, phases: [{name: a, duration: 1h, enable: [m]}, {name: b, duration: 1h}, {name: c, enable: [p]}]}\n"), Options{})
	mustStart(t, e, "s", StartScenarioOptions{})
	fc.Set(ttlT0.Add(90 * time.Minute))
	if p := summary(t, e, "s").Phase; p != "b" {
		t.Fatalf("phase %s after a forward step", p)
	}
	ver := e.Version()
	fc.Set(ttlT0.Add(-240 * time.Hour))
	if _, err := e.Apply(func(c *rules.Config) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if p := summary(t, e, "s").Phase; p != "b" || e.Version() != ver+1 || len(transitions(e, "phase")) != 1 {
		t.Fatalf("phase %s after a backward step", p)
	}
	fc.Set(ttlT0.Add(2 * time.Hour))
	if p := summary(t, e, "s").Phase; p != "c" {
		t.Fatalf("phase %s once the clock is back", p)
	}
}

func TestScenarioResults(t *testing.T) {
	doc := runDoc(`  - {name: done, phases: [{name: a, duration: 2s, enable: [m]}]}
  - {name: long, max_duration: 3s, phases: [{name: a, duration: 10s, enable: [p]}, {name: b}]}
  - {name: tie, max_duration: 2s, phases: [{name: a, duration: 2s}]}
`)
	for _, tc := range []struct {
		name    string
		ttl     time.Duration
		at      time.Duration
		result  scenario.Result
		expires time.Duration
	}{
		{"done", 0, 2 * time.Second, scenario.ResultCompleted, 0},
		{"done", 5 * time.Second, 2 * time.Second, scenario.ResultCompleted, 5 * time.Second},
		{"done", 1500 * time.Millisecond, 1500 * time.Millisecond, scenario.ResultExpired, 1500 * time.Millisecond},
		{"long", 0, 3 * time.Second, scenario.ResultExpired, 3 * time.Second},
		{"long", 2 * time.Second, 2 * time.Second, scenario.ResultExpired, 2 * time.Second},
		{"long", 5 * time.Second, 3 * time.Second, scenario.ResultExpired, 3 * time.Second},
		{"tie", 0, 2 * time.Second, scenario.ResultCompleted, 2 * time.Second},
	} {
		e, fc := ttlEngine(t, doc, Options{})
		v := mustStart(t, e, tc.name, StartScenarioOptions{TTL: tc.ttl})
		if exp := v.Status.ExpiresAt; (tc.expires == 0) != (exp == nil) || exp != nil && !exp.Time().Equal(ttlT0.Add(tc.expires)) {
			t.Fatalf("%+v: expires_at %v", tc, exp)
		}
		fc.Advance(tc.at - time.Millisecond)
		if !e.ScenarioRunning(tc.name) {
			t.Fatalf("%+v: ended early", tc)
		}
		fc.Advance(time.Millisecond)
		s := summary(t, e, tc.name)
		if s.State != scenario.StateEnded || s.Result != tc.result || e.ScenarioRunning(tc.name) {
			t.Fatalf("%+v: summary %+v", tc, s)
		}
		if len(e.ScenarioRules()) != 0 || strings.Join(e.EffectiveEnabled(), ",") != "k" {
			t.Fatalf("%+v: overlay left: %v %v", tc, e.ScenarioRules(), e.EffectiveEnabled())
		}
	}
	e, _ := ttlEngine(t, doc, Options{})
	for _, ttl := range []time.Duration{time.Millisecond, rules.MaxRuleTTL + 1} {
		if _, err := e.StartScenario("done", StartScenarioOptions{TTL: ttl}); !hasField(err, "ttl") {
			t.Fatalf("ttl %v: %v", ttl, err)
		}
	}
	mustStart(t, e, "long", StartScenarioOptions{})
	v, err := e.StopScenario("long")
	if err != nil || v.Status.Result != scenario.ResultStopped || v.Status.EndedAt == nil {
		t.Fatalf("stop: %+v, %v", v.Status, err)
	}
	if _, err := e.StopScenario("long"); !errors.Is(err, ErrScenarioNotRunning) {
		t.Fatalf("second stop: %v", err)
	}
	if _, err := e.StopScenario("nope"); !errors.Is(err, ErrScenarioNotFound) {
		t.Fatalf("stop unknown: %v", err)
	}
	if ev := transitions(e, "end"); len(ev) != 1 || !strings.Contains(ev[0].Detail, ": stopped after 0s; 1 rule restored") {
		t.Fatalf("end events %+v", ev)
	}
}

func TestScenarioStartConflicts(t *testing.T) {
	var b strings.Builder
	b.WriteString(ttlBase)
	for i := range maxRuns + 1 {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: '*', enabled: false, actions: [{latency: {ms: 1}}]}\n", i)
	}
	b.WriteString("scenarios:\n")
	for i := range maxRuns + 1 {
		fmt.Fprintf(&b, "  - {name: s%d, phases: [{name: a, enable: [r%d]}]}\n", i, i)
	}
	b.WriteString("  - {name: both, phases: [{name: a, duration: 1s, enable: [r0]}, {name: b, set: {r1: {trigger: {every_nth: 2}}}}]}\n")
	e, _ := ttlEngine(t, b.String(), Options{})
	if _, err := e.StartScenario("nope", StartScenarioOptions{}); !errors.Is(err, ErrScenarioNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	mustStart(t, e, "s1", StartScenarioOptions{})
	if _, err := e.StartScenario("s1", StartScenarioOptions{}); !errors.Is(err, ErrScenarioRunning) {
		t.Fatalf("running: %v", err)
	}
	var ce *ScenarioConflictError
	if _, err := e.StartScenario("both", StartScenarioOptions{}); !errors.As(err, &ce) || *ce != (ScenarioConflictError{"both", "r1", "s1"}) {
		t.Fatalf("overlap: %v", err)
	}
	for i := range maxRuns {
		if i != 1 {
			mustStart(t, e, fmt.Sprintf("s%d", i), StartScenarioOptions{})
		}
	}
	if _, err := e.StartScenario(fmt.Sprintf("s%d", maxRuns), StartScenarioOptions{}); !errors.Is(err, ErrScenarioLimit) {
		t.Fatalf("limit: %v", err)
	}
	if len(e.ScenarioRules()) != maxRuns {
		t.Fatalf("%d managed rules", len(e.ScenarioRules()))
	}
	e.SetPanic(true)
	e.SetPanic(false)
	e.SetPanic(true)
	if _, err := e.StartScenario("s1", StartScenarioOptions{}); !errors.Is(err, ErrScenarioPanic) {
		t.Fatalf("panic: %v", err)
	}
	if n := len(transitions(e, "end")); n != maxRuns {
		t.Fatalf("%d runs ended, want %d", n, maxRuns)
	}
}

// commitTimes records the clock and version at every commit.
type commitTimes struct {
	mu sync.Mutex
	e  *Engine
	fc *clock.Fake
	at map[uint64]time.Time
}

func (c *commitTimes) hook([]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.e != nil {
		c.at[c.e.Version()] = c.fc.Now()
	}
}

func TestScenarioCommitPacing(t *testing.T) {
	var b strings.Builder
	b.WriteString(ttlBase)
	for i := range maxRuns {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: '*', enabled: false, actions: [{latency: {ms: 1}}]}\n", i)
	}
	b.WriteString("scenarios:\n")
	for i := range maxRuns {
		fmt.Fprintf(&b, "  - {name: s%d, phases: [{name: a, duration: 1s, enable: [r%d]}, {name: b, duration: 1s}, {name: c, duration: 1s, enable: [r%d]}, {name: d, duration: 1s}, {name: e, enable: [r%d]}]}\n", i, i, i, i)
	}
	ct := &commitTimes{fc: clock.NewFake(ttlT0), at: map[uint64]time.Time{}}
	e, fc := ttlEngine(t, b.String(), Options{Clock: ct.fc, OnEffective: ct.hook})
	ct.mu.Lock()
	ct.e = e
	ct.mu.Unlock()
	for i := range maxRuns {
		mustStart(t, e, fmt.Sprintf("s%d", i), StartScenarioOptions{})
		fc.Advance(60 * time.Millisecond)
	}
	for range 700 {
		fc.Advance(10 * time.Millisecond)
	}
	var times []time.Time
	perCommit := map[string]int{}
	for _, ev := range transitions(e, "phase") {
		v := ev.Detail[strings.Index(ev.Detail, " v")+2 : strings.Index(ev.Detail, ":")]
		if perCommit[v]++; perCommit[v] == 1 {
			n, _ := strconv.ParseUint(v, 10, 64)
			times = append(times, ct.at[n])
		}
	}
	if len(transitions(e, "phase")) != 4*maxRuns {
		t.Fatalf("%d phase events, want %d", len(transitions(e, "phase")), 4*maxRuns)
	}
	for i := 1; i < len(times); i++ {
		if d := times[i].Sub(times[i-1]); d < minScenarioCommit {
			t.Fatalf("scenario commits %v apart", d)
		}
	}
	if len(times) > 4*5+1 {
		t.Fatalf("%d scenario commits in about 5s", len(times))
	}
	for _, s := range e.Scenarios() {
		v, _ := e.Scenario(s.Name)
		if s.Phase != "e" || v.Status.LateMS > 260 {
			t.Fatalf("%s: phase %s, late %dms", s.Name, s.Phase, v.Status.LateMS)
		}
	}
}

// TestScenarioOneCommitPerTick: runs due together advance in one commit, and
// a due expiry with them is one validating commit.
func TestScenarioOneCommitPerTick(t *testing.T) {
	doc := runDoc(`  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y}]}
  - {name: b, phases: [{name: x, duration: 1s, enable: [p]}, {name: y}]}
`)
	e, fc := ttlEngine(t, doc, Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	mustStart(t, e, "b", StartScenarioOptions{})
	addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	ver := e.Version()
	before := len(configEvents(e))
	fc.Advance(time.Second)
	evs := configEvents(e)[before:]
	if e.Version() != ver+1 || len(evs) != 3 {
		t.Fatalf("version %d (want %d), events %+v", e.Version(), ver+1, evs)
	}
	want := []string{fmt.Sprintf("expire v%d: deleted x (ttl reached)", ver+1),
		fmt.Sprintf("scenario a v%d: phase y (2/2)", ver+1), fmt.Sprintf("scenario b v%d: phase y (2/2)", ver+1)}
	for i, ev := range evs {
		if ev.Detail != want[i] {
			t.Fatalf("event %d: %q, want %q", i, ev.Detail, want[i])
		}
	}
}

func TestScenarioPanic(t *testing.T) {
	e, fc := ttlEngine(t, runDoc(`  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [m]}]}
  - {name: b, phases: [{name: x, enable: [p]}]}
`), Options{})
	ver := e.Version()
	e.SetPanic(true)
	e.SetPanic(false)
	if e.Version() != ver {
		t.Fatal("panic without runs changed the version")
	}
	mustStart(t, e, "a", StartScenarioOptions{})
	mustStart(t, e, "b", StartScenarioOptions{})
	ver = e.Version()
	e.SetPanic(true)
	if !e.Panic() || e.Version() != ver+1 {
		t.Fatalf("panic %v, version %d (want %d)", e.Panic(), e.Version(), ver+1)
	}
	var onAt, endAt []uint64
	for _, ev := range configEvents(e) {
		switch {
		case ev.Detail == "panic on":
			onAt = append(onAt, ev.Seq)
		case ev.Transition == "end":
			if !strings.Contains(ev.Detail, ": panic after ") {
				t.Fatalf("end event %q", ev.Detail)
			}
			endAt = append(endAt, ev.Seq)
		}
	}
	// The data path was bypassed by the panic swap before the rollback.
	if len(endAt) != 2 || onAt[len(onAt)-1] > endAt[0] {
		t.Fatalf("panic on at %v, ends at %v", onAt, endAt)
	}
	for _, name := range []string{"a", "b"} {
		if s := summary(t, e, name); s.Result != scenario.ResultPanic {
			t.Fatalf("%s: %+v", name, s)
		}
	}
	if _, err := e.StartScenario("a", StartScenarioOptions{}); !errors.Is(err, ErrScenarioPanic) {
		t.Fatalf("start under panic: %v", err)
	}
	e.SetPanic(false)
	fc.Advance(time.Hour)
	if e.ScenarioRunning("a") || len(e.ScenarioRules()) != 0 || strings.Join(e.EffectiveEnabled(), ",") != "k" || e.Version() != ver+1 {
		t.Fatalf("panic off resumed something: %v, version %d", e.EffectiveEnabled(), e.Version())
	}
}

// TestScenarioPanicPendingSkipsTimer: a timer callback that finds a SetPanic
// waiting does nothing and does not re-arm; SetPanic re-arms.
func TestScenarioPanicPendingSkipsTimer(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y}]}\n"), Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	ver := e.Version()
	e.panicPending.Add(1)
	fc.Advance(time.Second)
	if summary(t, e, "a").Phase != "x" || e.Version() != ver || fc.Pending() != 0 {
		t.Fatalf("the callback did not step aside: phase %s, version %d, %d timers", summary(t, e, "a").Phase, e.Version(), fc.Pending())
	}
	e.panicPending.Add(-1)
	e.SetPanicTTL(time.Second)
	if s := summary(t, e, "a"); s.Result != scenario.ResultPanic || fc.Pending() != 1 {
		t.Fatalf("summary %+v, %d timers", s, fc.Pending())
	}
	fc.Advance(time.Second)
	if e.Panic() || len(e.ScenarioRules()) != 0 || strings.Join(e.EffectiveEnabled(), ",") != "k" {
		t.Fatal("overlay back after the timed panic")
	}
}

// TestScenarioApplyErrors: a user Apply that fails while a run is active
// returns its error and changes nothing; the run keeps running and moving.
func TestScenarioApplyErrors(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [p]}, {name: y, enable: [m]}]}\n"), Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	ver, gen := e.Version(), e.ScenarioGen()
	unchanged := func(what string) {
		t.Helper()
		if e.Version() != ver || e.ScenarioGen() != gen || !e.ScenarioRunning("a") || len(transitions(e, "end")) != 0 || strings.Join(e.EffectiveEnabled(), ",") != "p,k" {
			t.Fatalf("%s changed the engine: version %d, enabled %v", what, e.Version(), e.EffectiveEnabled())
		}
	}
	// Invalid: a validation error, at the phase path when a phase breaks.
	_, err := e.Apply(func(c *rules.Config) error { c.Rules[2].Actions[0].Latency.MS = -1; return nil })
	if !hasField(err, "rules[2].actions[0].latency.ms") {
		t.Fatalf("invalid apply: %v", err)
	}
	unchanged("an invalid apply")
	_, err = e.Apply(func(c *rules.Config) error { c.Rules[1].TTL = ptr(rules.Duration(time.Minute)); return nil })
	if !hasField(err, "rules[1].ttl") {
		t.Fatalf("ttl on a managed rule: %v", err)
	}
	unchanged("a ttl on a managed rule")
	_, err = e.Apply(func(c *rules.Config) error {
		c.Scenarios[0].Phases[1].Set = map[string]rules.RuleOverride{"m": {Actions: []rules.Action{{PGDelay: &rules.PGDelayAction{MS: 1}}}}}
		return nil
	})
	if !hasField(err, "scenarios[0].phases[1].set.m.actions") {
		t.Fatalf("an override breaking the rule's phase: %v", err)
	}
	unchanged("a phase-breaking apply")
	// A compile that panicked: the plain error reaches the caller.
	panicked := errors.New("rules: compile failed: boom")
	e.mu.Lock()
	e.compileFault = func(validate bool) error {
		if validate {
			return panicked
		}
		return nil
	}
	e.mu.Unlock()
	if _, err = e.Apply(func(c *rules.Config) error { return nil }); err != panicked {
		t.Fatalf("recovered compile panic: %v", err)
	}
	unchanged("an apply whose compile panicked")
	fc.Advance(time.Second)
	if summary(t, e, "a").Phase != "y" || strings.Join(e.EffectiveEnabled(), ",") != "m,k" {
		t.Fatal("the run stopped moving")
	}
}

func ptr[T any](v T) *T { return &v }

// TestScenarioFailedBindKeepsRun: a config replacement that changes a running
// definition and fails to bind ends nothing.
func TestScenarioFailedBindKeepsRun(t *testing.T) {
	fc := clock.NewFake(ttlT0)
	e := newEngine(t, sitesDoc(echoServer(t)), Options{Clock: fc})
	mustStart(t, e, "s", StartScenarioOptions{})
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	ver := e.Version()
	_, err = e.Apply(func(c *rules.Config) error {
		c.Scenarios[0].Phases[0].Duration = rules.Duration(5 * time.Second)
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "two", Protocol: rules.ProtocolTCP, Listen: taken.Addr().String(), Upstream: "127.0.0.1:1", Enabled: true})
		return nil
	})
	if err == nil || e.Version() != ver || !e.ScenarioRunning("s") || len(transitions(e, "end")) != 0 {
		t.Fatalf("err %v, version %d, running %v", err, e.Version(), e.ScenarioRunning("s"))
	}
	fc.Advance(10 * time.Second)
	inForce(t, e, "two", false, 0)
}

func TestScenarioFailSafe(t *testing.T) {
	doc := runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [m, p]}]}\n")
	corrupt := func(e *Engine, base bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.runTab()["a"].tl.Scenario.Phases[1].Set = map[string]rules.RuleOverride{"p": {Match: &rules.Match{Statement: "[a"}}}
		if base {
			c := e.cfg.Load().DeepCopy()
			c.Rules[2].Actions[0].Latency.MS = -1
			e.cfg.Store(c)
		}
	}
	errorEvents := func(e *Engine) []string {
		var out []string
		for _, ev := range recent(e, events.KindError) {
			out = append(out, ev.Detail)
		}
		return out
	}

	e, fc := ttlEngine(t, doc, Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	ver := e.Version()
	corrupt(e, false)
	fc.Advance(time.Second)
	if s := summary(t, e, "a"); s.Result != scenario.ResultError || e.Version() != ver+1 || e.Panic() {
		t.Fatalf("summary %+v, version %d, panic %v", s, e.Version(), e.Panic())
	}
	inForceBase := strings.Join(e.EffectiveEnabled(), ",") == "k" && len(e.ScenarioRules()) == 0
	if errs := errorEvents(e); !inForceBase || len(errs) != 1 || !strings.HasPrefix(errs[0], "scenario recompile failed") {
		t.Fatalf("enabled %v, error events %q", e.EffectiveEnabled(), errs)
	}
	if ev := transitions(e, "end"); len(ev) != 1 || !strings.HasSuffix(ev[0].Detail, ": error after 1s; 2 rules restored") || ev[0].ScenarioPhase != "x" {
		t.Fatalf("end events %+v", ev)
	}
	e.SetPanic(true) // no recompile: the rollback compiled
	e.SetPanic(false)
	if e.Version() != ver+1 {
		t.Fatalf("version %d after a panic on and off, want %d", e.Version(), ver+1)
	}

	e, fc = ttlEngine(t, doc, Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	corrupt(e, true)
	fc.Advance(time.Second)
	if s := summary(t, e, "a"); s.Result != scenario.ResultError || !e.Panic() {
		t.Fatalf("summary %+v, panic %v", s, e.Panic())
	}
	if errs := errorEvents(e); len(errs) != 2 || !strings.HasPrefix(errs[1], "rollback failed; panic mode turned on") {
		t.Fatalf("error events %q", errs)
	}
	if len(e.RuleSet().Evaluate(&rules.Facts{Proxy: "x", Protocol: rules.ProtocolTCP, Phase: rules.PhaseConn})) != 0 {
		t.Fatal("rules fire after the rollback failed")
	}
}

// TestScenarioHooks: OnEffective follows the rule set in force after every
// commit, OnCommit still gets the base, and both may read the engine: the
// readers take no lock, while the hooks run under the mutation lock (so a
// hook must not call a mutating method).
func TestScenarioHooks(t *testing.T) {
	var (
		e       *Engine
		mu      sync.Mutex
		eff     []string
		baseOn  []bool
		running []bool
	)
	opts := Options{
		OnEffective: func(names []string) {
			mu.Lock()
			defer mu.Unlock()
			eff = append(eff, strings.Join(names, ","))
			if e != nil {
				running = append(running, len(e.Scenarios()) == 1 && e.ScenarioRunning("a") && slices.Equal(e.EffectiveEnabled(), names))
			}
		},
		OnCommit: func(c *rules.Config) {
			mu.Lock()
			defer mu.Unlock()
			baseOn = append(baseOn, c.Rules[0].Enabled)
		},
	}
	e2, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [p]}]}\n"), opts)
	mu.Lock()
	e = e2
	mu.Unlock()
	mustStart(t, e, "a", StartScenarioOptions{})
	fc.Advance(time.Second)
	if _, err := e.StopScenario("a"); err != nil {
		t.Fatal(err)
	}
	mustStart(t, e, "a", StartScenarioOptions{})
	e.SetPanic(true)
	mu.Lock()
	defer mu.Unlock()
	want := []string{"k", "m,k", "p,k", "k", "m,k", "k"}
	if strings.Join(eff, " ") != strings.Join(want, " ") {
		t.Fatalf("OnEffective saw %q, want %q", eff, want)
	}
	if fmt.Sprint(baseOn) != "[false false false false false false]" {
		t.Fatalf("OnCommit saw m enabled %v", baseOn)
	}
	if fmt.Sprint(running) != "[true true false true false]" {
		t.Fatalf("readers in the hook saw %v", running)
	}
}

func TestScenarioCloseEndsRunsInMemory(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y}]}\n"), Options{Bus: newBus(t)})
	mustStart(t, e, "a", StartScenarioOptions{})
	ver, rs, n, gen := e.Version(), e.RuleSet(), len(configEvents(e)), e.ScenarioGen()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	fc.Advance(time.Hour)
	if s := summary(t, e, "a"); s.Result != scenario.ResultShutdown || e.Version() != ver || e.RuleSet() != rs || len(configEvents(e)) != n || e.ScenarioGen() != gen+1 {
		t.Fatalf("summary %+v; version %d; %d events; gen %d -> %d", s, e.Version(), len(configEvents(e))-n, gen, e.ScenarioGen())
	}
	idle, _ := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, enable: [m]}]}\n"), Options{})
	if gen := idle.ScenarioGen(); idle.Close() != nil || idle.ScenarioGen() != gen {
		t.Fatalf("Close without a run: gen %d -> %d", gen, idle.ScenarioGen())
	}
	if _, err := e.StartScenario("a", StartScenarioOptions{}); err == nil {
		t.Fatal("start after Close")
	}
}

func newBus(t *testing.T) *events.Bus {
	t.Helper()
	b, err := events.NewBus(events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

// TestScenarioExactlyOnce races every way a run can end: its timer, Stop,
// SetPanic, SetPanicTTL and its timed end, Reset, an Apply that replaces
// the definition, and Close. Each run ends exactly once: one end event
// (none when Close ended it), versions only grow, and no overlay is left
// once it ended.
func TestScenarioExactlyOnce(t *testing.T) {
	checkGoroutines(t)
	cfg, err := rules.Parse([]byte(runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, duration: 1s, enable: [p]}]}\n")))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		fc := clock.NewFake(ttlT0)
		bus, err := events.NewBus(events.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var (
			mu       sync.Mutex
			e        *Engine
			versions []uint64
		)
		e, err = New(cfg, Options{Clock: fc, Bus: bus, OnEffective: func([]string) {
			mu.Lock()
			defer mu.Unlock()
			if e != nil {
				versions = append(versions, e.rs.Load().Version())
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		mustStart(t, e, "a", StartScenarioOptions{})
		var wg sync.WaitGroup
		for _, f := range []func(){
			func() { fc.Advance(2 * time.Second) },
			func() { e.StopScenario("a") },
			func() { e.SetPanic(true) },
			func() { e.SetPanicTTL(rules.MinPanicTTL); fc.Advance(rules.MinPanicTTL) },
			func() { e.Reset() },
			func() {
				e.Apply(func(c *rules.Config) error {
					c.Scenarios[0].Phases[0].Duration = rules.Duration(3 * time.Second)
					return nil
				})
			},
			func() { e.Close() },
		} {
			wg.Go(f)
		}
		wg.Wait()
		e.Close()

		s := summary(t, e, "a")
		var ends []events.Event
		for _, ev := range bus.Recent(events.Query{Kind: events.KindConfig, Limit: 1000}) {
			if ev.Transition == "end" {
				ends = append(ends, ev)
			}
		}
		switch {
		case s.State != scenario.StateEnded:
			t.Fatalf("iteration %d: still %s", i, s.State)
		case s.Result == scenario.ResultShutdown:
			if len(ends) != 0 {
				t.Fatalf("iteration %d: shutdown after end events %v", i, ends)
			}
		case len(ends) != 1 || !strings.Contains(ends[0].Detail, ": "+string(s.Result)+" after "):
			t.Fatalf("iteration %d: result %s, end events %v", i, s.Result, ends)
		default:
			rs := e.RuleSet()
			for _, r := range rs.Rules() {
				if sc, _ := rs.Owner(r.Name); sc != "" {
					t.Fatalf("iteration %d: %s still owned by %s after %s", i, r.Name, sc, s.Result)
				}
			}
			if !rs.Panic() && strings.Join(e.EffectiveEnabled(), ",") != "k" && strings.Join(e.EffectiveEnabled(), ",") != "" {
				t.Fatalf("iteration %d: enabled %v after %s", i, e.EffectiveEnabled(), s.Result)
			}
		}
		mu.Lock()
		for j := 1; j < len(versions); j++ {
			if versions[j] <= versions[j-1] {
				t.Fatalf("iteration %d: versions %v", i, versions)
			}
		}
		mu.Unlock()
		bus.Close()
	}
}

// TestScenarioExpiryCommitFailure: when the timer's commit of a due expiry
// and a due transition fails, the runs end through the fail-safe instead of
// waiting for the expiry retry; the expiry is retried later.
func TestScenarioExpiryCommitFailure(t *testing.T) {
	e, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [p]}]}\n"), Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	failed := 0
	e.mu.Lock()
	e.compileFault = func(bool) error {
		if failed++; failed == 1 {
			return errors.New("boom")
		}
		return nil
	}
	e.mu.Unlock()
	fc.Advance(time.Second)
	if s := summary(t, e, "a"); s.Result != scenario.ResultError || e.Panic() || len(e.ScenarioRules()) != 0 {
		t.Fatalf("summary %+v, panic %v", s, e.Panic())
	}
	if _, ok := findRule(e, "x"); !ok {
		t.Fatal("x deleted by the failed commit")
	}
	fc.Advance(expiryRetry)
	if _, ok := findRule(e, "x"); ok {
		t.Fatal("expiry not retried")
	}
}

// TestScenarioMonotonicDue: a run is due on the monotonic reading when the
// wall clock was set back (simulated by a wall start pushed ahead).
func TestScenarioMonotonicDue(t *testing.T) {
	cfg, err := rules.Parse([]byte(runDoc("  - {name: s, phases: [{name: a, duration: 1s}, {name: b}]}\n")))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now() // carries a monotonic reading
	r := &run{tl: scenario.Freeze(&cfg.Scenarios[0]), start: start, wall: start.Round(0).Add(240 * time.Hour)}
	r.phases = []scenario.PhaseStatus{r.phaseStatus(0, start)}
	if r.at(start.Add(999*time.Millisecond), "") != r {
		t.Fatal("moved early")
	}
	if nr := r.at(start.Add(time.Second), ""); nr.seg != 1 || nr.late != 0 {
		t.Fatalf("not moved on the monotonic clock: segment %d", nr.seg)
	}
}

// TestScenarioCompileFailures: a start whose compile fails changes nothing;
// a stop or a panic rollback whose compile fails still ends every run and
// leaves no overlay. The rollback compiles with the data path already
// bypassed.
func TestScenarioCompileFailures(t *testing.T) {
	doc := runDoc(`  - {name: a, phases: [{name: x, enable: [m]}]}
  - {name: b, phases: [{name: x, enable: [p]}]}
`)
	boom := errors.New("boom")
	failOnce := func(e *Engine, seen *[]bool) {
		n := 0
		e.mu.Lock()
		e.compileFault = func(validate bool) error {
			if seen != nil {
				*seen = append(*seen, e.rs.Load().Panic())
			}
			if n++; n == 1 {
				return boom
			}
			return nil
		}
		e.mu.Unlock()
	}
	noOwner := func(e *Engine) {
		t.Helper()
		rs := e.RuleSet()
		for _, r := range rs.Rules() {
			if s, _ := rs.Owner(r.Name); s != "" {
				t.Fatalf("%s still owned by %s", r.Name, s)
			}
		}
	}

	e, _ := ttlEngine(t, doc, Options{})
	ver := e.Version()
	failOnce(e, nil)
	if _, err := e.StartScenario("a", StartScenarioOptions{}); err != boom || e.ScenarioRunning("a") || e.Version() != ver || len(transitions(e, "start")) != 0 {
		t.Fatalf("failed start: %v", err)
	}
	if v := mustStart(t, e, "a", StartScenarioOptions{}); v.Status.Run != 1 {
		t.Fatalf("run %d after a failed start", v.Status.Run)
	}

	mustStart(t, e, "b", StartScenarioOptions{})
	failOnce(e, nil)
	if v, err := e.StopScenario("a"); err != nil || v.Status.Result != scenario.ResultStopped {
		t.Fatalf("stop: %+v %v", v.Status, err)
	}
	if s := summary(t, e, "b"); s.Result != scenario.ResultError || e.Panic() {
		t.Fatalf("other run %+v", s)
	}
	noOwner(e)

	e, _ = ttlEngine(t, doc, Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	mustStart(t, e, "b", StartScenarioOptions{})
	var panicAtCompile []bool
	failOnce(e, &panicAtCompile)
	e.SetPanic(true)
	if fmt.Sprint(panicAtCompile) != "[true true]" {
		t.Fatalf("panic mode during the rollback compiles: %v", panicAtCompile)
	}
	for _, name := range []string{"a", "b"} {
		if s := summary(t, e, name); s.Result != scenario.ResultPanic {
			t.Fatalf("%s: %+v", name, s)
		}
	}
	if !e.Panic() {
		t.Fatal("the rollback turned panic mode off")
	}
	e.SetPanic(false)
	noOwner(e)
}

// TestScenarioAttributionPG: statement and startup faults carry the owner
// from the rule set that decided them, even when the next rule set is
// already in place by the time the event is built.
func TestScenarioAttributionPG(t *testing.T) {
	cfg, err := rules.Load([]byte(`
seed: 1
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:1", upstream: "a:1"}
rules:
  - {name: d, proxy: db, actions: [{pg_delay: {ms: 10}}]}
  - {name: e, proxy: db, actions: [{pg_error: {sqlstate: "40P01"}}]}
  - {name: boot, proxy: db, actions: [{pg_error: {preset: cannot_connect_now}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	phase := func(p string) *rules.RuleSet {
		o := rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: p}
		rs, err := rules.CompileOverlay(cfg, rules.Overlay{"d": o, "boot": o}, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	a, b := phase("a"), phase("b")
	var cur atomic.Pointer[rules.RuleSet]
	var got []events.Event
	h, err := newPGHandler(&adapter.Env{
		Spec: cfg.Proxies[0],
		// The switch to b lands right after the deciding load.
		RuleSet:   func() *rules.RuleSet { return cur.Swap(b) },
		Emit:      func(e events.Event) { got = append(got, e) },
		Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
		NextReqID: func() uint64 { return 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ph := h.(*pgHandler)
	cur.Store(a)
	if f := ph.Startup(5, "u", "db"); f == nil {
		t.Fatal("no startup fault")
	}
	cur.Store(a)
	if f := ph.Statement(5, "select 1", false); f == nil {
		t.Fatal("no statement fault")
	}
	want := [][]events.Applied{
		{{Rule: "boot", Action: "pg_error", Scenario: "s", ScenarioPhase: "a"}},
		{{Rule: "d", Action: "pg_delay", Scenario: "s", ScenarioPhase: "a"}, {Rule: "e", Action: "pg_error"}},
	}
	if len(got) != 2 {
		t.Fatalf("events %+v", got)
	}
	for i, ev := range got {
		if fmt.Sprint(ev.Applied) != fmt.Sprint(want[i]) || ev.Rule != want[i][0].Rule || ev.Scenario != "s" || ev.ScenarioPhase != "a" {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func setCompileFault(e *Engine, f func(bool) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.compileFault = f
}

// TestScenarioRollbackFailedPanicOff: after a rollback that could not
// compile, turning panic mode off (by SetPanic or by its deadline) first
// recompiles the rules without the scenario; while that compile fails,
// panic mode stays on.
func TestScenarioRollbackFailedPanicOff(t *testing.T) {
	doc := runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [m, p]}]}\n")
	boom := func(bool) error { return errors.New("boom") }
	clean := func(t *testing.T, e *Engine, how string) {
		t.Helper()
		rs := e.RuleSet()
		for _, r := range rs.Rules() {
			if s, _ := rs.Owner(r.Name); s != "" {
				t.Fatalf("%s: %s still owned by %s", how, r.Name, s)
			}
		}
		if e.Panic() || len(e.ScenarioRules()) != 0 || strings.Join(e.EffectiveEnabled(), ",") != "k" {
			t.Fatalf("%s: panic %v, enabled %v", how, e.Panic(), e.EffectiveEnabled())
		}
	}

	// A transition whose rollback fails turns panic on; SetPanic(false)
	// leaves no scenario fault.
	t.Run("SetPanic", func(t *testing.T) {
		var eff atomic.Value
		e, fc := ttlEngine(t, doc, Options{OnEffective: func(en []string) { eff.Store(strings.Join(en, ",")) }})
		mustStart(t, e, "a", StartScenarioOptions{})
		setCompileFault(e, boom)
		fc.Advance(time.Second)
		if !e.Panic() || e.ScenarioRunning("a") {
			t.Fatalf("panic %v, running %v", e.Panic(), e.ScenarioRunning("a"))
		}
		if ev := transitions(e, "end"); len(ev) != 1 || !strings.HasSuffix(ev[0].Detail, ": error after 1s; rollback failed, panic mode on") {
			t.Fatalf("end events %+v", ev)
		}
		setCompileFault(e, nil)
		ver := e.Version()
		e.SetPanic(false)
		clean(t, e, "SetPanic(false)")
		if got := eff.Load(); got != "k" {
			t.Fatalf("OnEffective last saw %v", got)
		}
		if e.Version() != ver+1 {
			t.Fatalf("version %d, want %d", e.Version(), ver+1)
		}
		fc.Advance(time.Hour)
		clean(t, e, "an hour later")
		mustStart(t, e, "a", StartScenarioOptions{})
		if _, err := e.StopScenario("a"); err != nil {
			t.Fatal(err)
		}
		if ev := transitions(e, "end"); !strings.HasSuffix(ev[len(ev)-1].Detail, ": stopped after 0s; 2 rules restored") {
			t.Fatalf("end event after the recovery: %s", ev[len(ev)-1].Detail)
		}
		ver = e.Version()
		e.SetPanic(true) // no recompile: the recovery cleared the failed rollback
		e.SetPanic(false)
		if e.Version() != ver {
			t.Fatalf("version %d after a panic on and off, want %d", e.Version(), ver)
		}
	})

	// A timed panic whose rollback fails keeps its deadline and ends on
	// time, leaving no scenario fault.
	t.Run("timed", func(t *testing.T) {
		e, fc := ttlEngine(t, doc, Options{})
		mustStart(t, e, "a", StartScenarioOptions{})
		setCompileFault(e, boom)
		e.SetPanicTTL(time.Second)
		setCompileFault(e, nil)
		if at, ok := e.PanicExpiresAt(); !e.Panic() || !ok || !at.Equal(ttlT0.Add(time.Second)) {
			t.Fatalf("panic %v, deadline %v %v", e.Panic(), at, ok)
		}
		fc.Advance(time.Second)
		clean(t, e, "the timed panic's end")
	})

	// While the recompile still fails, panic mode stays on.
	t.Run("still failing", func(t *testing.T) {
		e, fc := ttlEngine(t, doc, Options{})
		mustStart(t, e, "a", StartScenarioOptions{})
		setCompileFault(e, boom)
		fc.Advance(time.Second)
		n := len(recent(e, events.KindError))
		e.SetPanic(false)
		errs := recent(e, events.KindError)
		if !e.Panic() || len(errs) != n+1 || !strings.Contains(errs[len(errs)-1].Detail, "panic mode stays on") {
			t.Fatalf("panic %v, error events %+v", e.Panic(), errs)
		}
		if ev := configEvents(e); ev[len(ev)-1].Detail == "panic off" {
			t.Fatal("panic off event while panic mode stays on")
		}
		setCompileFault(e, nil)
		e.SetPanic(false)
		clean(t, e, "SetPanic(false) once the compile works")
	})
}

// TestEndScenariosResult: an empty or unknown result ends nothing and
// commits nothing, not even a due phase change.
func TestEndScenariosResult(t *testing.T) {
	for _, tc := range []struct {
		result scenario.Result
		ended  bool
	}{
		{"", false},
		{"bogus", false},
		{scenario.ResultCompleted, true},
		{scenario.ResultStopped, true},
		{scenario.ResultExpired, true},
		{scenario.ResultPanic, true},
		{scenario.ResultReset, true},
		{scenario.ResultReplaced, true},
		{scenario.ResultRemoved, true},
		{scenario.ResultShutdown, true},
		{scenario.ResultCommandExited, true},
		{scenario.ResultError, true},
	} {
		e, fc := ttlEngine(t, runDoc("  - {name: s, phases: [{name: a, duration: 1s, enable: [m]}, {name: b, enable: [p]}]}\n"), Options{})
		mustStart(t, e, "s", StartScenarioOptions{})
		e.panicPending.Add(1) // the timer steps aside: the phase change stays due
		fc.Advance(2 * time.Second)
		e.panicPending.Add(-1)
		ver := e.Version()
		vs := e.EndScenarios(tc.result)
		s := summary(t, e, "s")
		if tc.ended {
			if len(vs) != 1 || s.Result != tc.result {
				t.Fatalf("%q: %d views, summary %+v", tc.result, len(vs), s)
			}
			continue
		}
		if vs != nil || e.Version() != ver || s.State != scenario.StateRunning || s.Phase != "a" {
			t.Fatalf("%q: %d views, version %d -> %d, summary %+v", tc.result, len(vs), ver, e.Version(), s)
		}
	}
}

// TestScenarioFailSafeKeepsDueResults: when a timer commit fails, a run
// whose end was due in it ends with that result; only the others end with
// error. Both the expiry and the transition commit are covered.
func TestScenarioFailSafeKeepsDueResults(t *testing.T) {
	doc := runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}]}\n" +
		"  - {name: b, phases: [{name: x, duration: 1s, enable: [p]}, {name: y}]}\n" +
		"  - {name: c, max_duration: 1s, phases: [{name: x}]}\n")
	for _, expiry := range []bool{false, true} {
		e, fc := ttlEngine(t, doc, Options{})
		for _, name := range []string{"a", "b", "c"} {
			mustStart(t, e, name, StartScenarioOptions{})
		}
		if expiry {
			addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
		}
		failed := 0
		setCompileFault(e, func(bool) error {
			if failed++; failed == 1 {
				return errors.New("boom")
			}
			return nil
		})
		fc.Advance(time.Second)
		var got []string
		for _, name := range []string{"a", "b", "c"} {
			got = append(got, string(summary(t, e, name).Result))
		}
		if strings.Join(got, " ") != "completed error expired" || failed != 2 || e.Panic() {
			t.Fatalf("expiry %v: results %v; %d compiles, panic %v", expiry, got, failed, e.Panic())
		}
	}
}

// TestScenarioPanicCallsArePending: SetPanic and SetPanicTTL announce
// themselves before they wait for the lock, so a timer callback steps
// aside.
func TestScenarioPanicCallsArePending(t *testing.T) {
	for name, f := range map[string]func(*Engine){
		"SetPanic":    func(e *Engine) { e.SetPanic(true) },
		"SetPanicTTL": func(e *Engine) { e.SetPanicTTL(time.Second) },
	} {
		e, _ := ttlEngine(t, ttlBase, Options{})
		e.mu.Lock()
		done := make(chan struct{})
		go func() { defer close(done); f(e) }()
		pending := false
		for deadline := time.Now().Add(2 * time.Second); !pending && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			pending = e.panicPending.Load() > 0
		}
		e.mu.Unlock() // before any Fatal: the cleanup's Close takes the lock
		<-done
		if !pending {
			t.Fatalf("%s did not count as pending while it waited for the lock", name)
		}
	}
}

// TestScenarioGenOnDefinitionChange: a commit that changes a definition
// changes ScenarioGen, also without a run; one that changes only rules
// does not.
func TestScenarioGenOnDefinitionChange(t *testing.T) {
	e, _ := ttlEngine(t, runDoc("  - {name: a, phases: [{name: x, enable: [m]}]}\n"), Options{})
	gen := e.ScenarioGen()
	if _, err := e.Apply(func(c *rules.Config) error { c.Rules[2].Enabled = false; return nil }); err != nil || e.ScenarioGen() != gen {
		t.Fatalf("a rule change: gen %d -> %d, %v", gen, e.ScenarioGen(), err)
	}
	if _, err := e.Apply(func(c *rules.Config) error { c.Scenarios[0].Description = "new"; return nil }); err != nil || e.ScenarioGen() != gen+1 {
		t.Fatalf("a definition change: gen %d -> %d, %v", gen, e.ScenarioGen(), err)
	}
}
