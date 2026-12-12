package engine

import (
	"reflect"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// statsDoc has two unstarted proxies, a rule m on raw and a rule w on
// every proxy, both off in the base: scenario s manages m, u manages w.
const statsDoc = "version: 1\nseed: 7\nproxies:\n" +
	"  - {name: raw, protocol: tcp, listen: '127.0.0.1:0', upstream: '127.0.0.1:1'}\n" +
	"  - {name: other, protocol: tcp, listen: '127.0.0.1:0', upstream: '127.0.0.1:1'}\n" +
	"rules:\n  - {name: m, proxy: raw, enabled: false, actions: [{latency: {ms: 5}}]}\n" +
	"  - {name: w, proxy: '*', enabled: false, actions: [{latency: {ms: 5}}]}\n" +
	"scenarios:\n  - {name: s, phases: [{name: a, duration: 1s, enable: [m]}, {name: b, duration: 1s}, {name: c, enable: [m]}]}\n" +
	"  - {name: u, phases: [{name: x, duration: 1s, enable: [w]}, {name: y}]}\n"

func pass(proxy string, id uint64, upErr bool) events.Event {
	return events.Event{Kind: events.KindPass, Proxy: proxy, ReqID: id, UpstreamError: upErr}
}

func fault(proxy string, id uint64, rule string) events.Event {
	return events.Event{Kind: events.KindFault, Proxy: proxy, ReqID: id, Rule: rule, Action: "latency"}
}

func phaseStats(t *testing.T, e *Engine, name string) []*scenario.PhaseStats {
	t.Helper()
	v, err := e.Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []*scenario.PhaseStats
	for _, p := range v.Status.Phases {
		out = append(out, p.Stats)
	}
	return out
}

// TestScenarioPhaseStats: each ended phase holds the change of the
// lifetime counters over it, for the proxies its managed rules name, and
// neither a stats reset nor an engine Reset distorts it.
func TestScenarioPhaseStats(t *testing.T) {
	e, fc := ttlEngine(t, statsDoc, Options{})
	bus := e.Bus()
	done := make(chan struct{})
	defer close(done)
	go func() { // a reader racing the commits
		for {
			select {
			case <-done:
				return
			default:
				e.Scenario("s")
			}
		}
	}()
	bus.Publish(pass("raw", 1, false)) // before the run: not counted
	mustStart(t, e, "s", StartScenarioOptions{})
	mustStart(t, e, "u", StartScenarioOptions{})
	bus.Publish(pass("raw", 2, false))
	bus.Publish(pass("raw", 3, false))
	bus.Publish(fault("raw", 4, "m"))
	bus.Publish(pass("other", 5, false))
	if st := phaseStats(t, e, "s"); len(st) != 1 || st[0] != nil {
		t.Fatalf("the running phase has stats: %+v", st)
	}

	fc.Advance(time.Second) // s: a -> b; u: x -> y
	want := &scenario.PhaseStats{Requests: 3, Passes: 2, Faults: 1, Rules: map[string]uint64{"m": 1}}
	if st := phaseStats(t, e, "s"); len(st) != 2 || !reflect.DeepEqual(st[0], want) || st[1] != nil {
		t.Fatalf("s after a: %+v", st)
	}
	want = &scenario.PhaseStats{Requests: 4, Passes: 3, Faults: 1, Rules: map[string]uint64{"w": 0}}
	if st := phaseStats(t, e, "u"); len(st) != 2 || !reflect.DeepEqual(st[0], want) {
		t.Fatalf("u after x (every proxy): %+v", st[0])
	}

	bus.Publish(pass("raw", 6, false))
	bus.ResetStats()
	bus.Publish(pass("raw", 7, true))
	fc.Advance(time.Second) // s: b -> c
	want = &scenario.PhaseStats{Requests: 2, Passes: 2, RequestsWithErrors: 1, Rules: map[string]uint64{"m": 0}}
	if st := phaseStats(t, e, "s"); len(st) != 3 || !reflect.DeepEqual(st[1], want) {
		t.Fatalf("s after b, across a stats reset: %+v", st[1])
	}

	bus.Publish(fault("raw", 0, "m")) // a connection fault
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	want = &scenario.PhaseStats{Faults: 1, ConnFaults: 1, Rules: map[string]uint64{"m": 1}}
	v, _ := e.Scenario("s")
	if st := v.Status.Phases; v.Status.Result != scenario.ResultReset || len(st) != 3 || !reflect.DeepEqual(st[2].Stats, want) {
		t.Fatalf("s ended by Reset: %+v", v.Status)
	}
	if st := phaseStats(t, e, "u"); len(st) != 2 || st[1] == nil || st[1].Requests != 2 {
		t.Fatalf("u ended by Reset: %+v", st)
	}
	if bus.Stats().Proxies["raw"].Requests != 0 {
		t.Fatal("Reset did not clear the statistics")
	}
}

// TestScenarioPhaseStatsTruncated: past the cap the oldest ended run's
// stats are dropped and flagged; a running run keeps them; a new run starts
// unflagged and a deleted definition's stats go.
func TestScenarioPhaseStatsTruncated(t *testing.T) {
	defer func(n int) { maxPhaseStatsBytes = n }(maxPhaseStatsBytes)
	maxPhaseStatsBytes = 60 // a phase is six counters of 8 bytes
	e, fc := ttlEngine(t, runDoc("  - {name: a, phases: [{name: one, duration: 1s, enable: [m]}, {name: two, duration: 1s}]}\n"+
		"  - {name: b, phases: [{name: one, duration: 1s, enable: [p]}]}\n"), Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	fc.Advance(time.Second)
	mustStart(t, e, "b", StartScenarioOptions{})
	fc.Advance(time.Second) // both end: 144 bytes
	a, _ := e.Scenario("a")
	b, _ := e.Scenario("b")
	if !a.Status.StatsTruncated || a.Status.Phases[0].Stats != nil || a.Status.Phases[1].Stats != nil {
		t.Fatalf("a, the oldest, over the cap: %+v", a.Status)
	}
	if b.Status.StatsTruncated || b.Status.Phases[0].Stats == nil {
		t.Fatalf("b lost its stats: %+v", b.Status)
	}

	maxPhaseStatsBytes = 0
	mustStart(t, e, "a", StartScenarioOptions{})
	fc.Advance(time.Second)
	a, _ = e.Scenario("a")
	if a.Status.State != scenario.StateRunning || a.Status.StatsTruncated || a.Status.Phases[0].Stats == nil {
		t.Fatalf("the running run lost its stats: %+v", a.Status)
	}
	if b, _ := e.Scenario("b"); !b.Status.StatsTruncated {
		t.Fatal("b kept its stats over a zero cap")
	}
	if _, err := e.Apply(func(c *rules.Config) error { c.Scenarios = c.Scenarios[:1]; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, ok := (*e.phaseStats.Load())["b"]; ok {
		t.Fatal("the stats of a deleted definition are kept")
	}
}
