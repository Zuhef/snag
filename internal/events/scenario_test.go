package events

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishCapsScenarioFields(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 10})
	long := strings.Repeat("s", 100)
	b.Publish(Event{Kind: KindConfig, Scenario: long, ScenarioPhase: "a\x00b" + long, Transition: "phase\nphase-phase-phase"})
	b.Publish(Event{Kind: KindConfig, Scenario: "db", ScenarioPhase: "slow", Transition: "phase"})
	got := b.Recent(Query{Limit: 10})
	if e := got[0]; len(e.Scenario) > MaxScenarioBytes || len(e.ScenarioPhase) > MaxScenarioBytes || len(e.Transition) > maxTransitionBytes ||
		strings.ContainsAny(e.ScenarioPhase+e.Transition, "\x00\n") {
		t.Fatalf("not capped or cleaned: %q %q %q", e.Scenario, e.ScenarioPhase, e.Transition)
	}
	if e := got[1]; e.Scenario != "db" || e.ScenarioPhase != "slow" || e.Transition != "phase" {
		t.Fatalf("short fields changed: %+v", e)
	}
}

// TestScenarioFilter: the scenario filter matches Event.Scenario or the
// scenario of any applied entry exactly, in Recent and in subscriptions.
func TestScenarioFilter(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 10})
	sub := b.Subscribe(Filter{Scenario: "db"})
	defer sub.Close()
	b.Publish(Event{Kind: KindConfig, Scenario: "db", Transition: "start"})                                        // 1
	b.Publish(Event{Kind: KindFault, Rule: "r", Applied: []Applied{{Rule: "r", Action: "abort", Scenario: "db"}}}) // 2: no top-level owner
	b.Publish(Event{Kind: KindFault, Rule: "r", Scenario: "db2"})                                                  // 3
	b.Publish(Event{Kind: KindFault, Rule: "r", Scenario: "db", ScenarioPhase: "slow"})                            // 4
	// 5: an unmanaged rule fired first, so the top level names no scenario.
	b.Publish(Event{Kind: KindFault, Rule: "u", Applied: []Applied{{Rule: "u", Action: "delay"}, {Rule: "r", Action: "delay", Scenario: "db"}}})
	b.Publish(Event{Kind: KindFault, Rule: "u", Applied: []Applied{{Rule: "u", Action: "delay"}, {Rule: "r", Action: "delay", Scenario: "db2"}}}) // 6
	if got := seqs(b.Recent(Query{Scenario: "db"})); fmt.Sprint(got) != "[1 2 4 5]" {
		t.Fatalf("Recent: %v", got)
	}
	if got := seqs(b.Recent(Query{Scenario: "db", Kind: KindFault})); fmt.Sprint(got) != "[2 4 5]" {
		t.Fatalf("Recent with kind: %v", got)
	}
	for _, want := range []uint64{1, 2, 4, 5} {
		if e := <-sub.C(); e.Seq != want {
			t.Fatalf("subscription got %d, want %d", e.Seq, want)
		}
	}
	select {
	case e := <-sub.C():
		t.Fatalf("subscription got %d", e.Seq)
	default:
	}
}

// TestScenarioFieldsInSink: the JSONL sink carries the scenario fields of
// events and of their applied entries.
func TestScenarioFieldsInSink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	b, err := NewBus(Options{File: path})
	if err != nil {
		t.Fatal(err)
	}
	want := []Event{
		{Kind: KindConfig, Scenario: "db", ScenarioPhase: "slow", Transition: "phase"},
		{Kind: KindFault, Rule: "r", Action: "abort", Scenario: "db", ScenarioPhase: "slow",
			Applied: []Applied{{Rule: "r", Action: "abort", Scenario: "db", ScenarioPhase: "slow"}}},
	}
	for _, e := range want {
		b.Publish(e)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	got := readJSONL(t, path)
	if len(got) != 2 {
		t.Fatalf("%d lines", len(got))
	}
	for i := range got {
		g := got[i]
		if g.Scenario != want[i].Scenario || g.ScenarioPhase != want[i].ScenarioPhase || g.Transition != want[i].Transition ||
			fmt.Sprint(g.Applied) != fmt.Sprint(want[i].Applied) {
			t.Fatalf("line %d: %+v", i, g)
		}
	}
}

// TestScenarioConfigEventsNeverFire: config events count as no fire, even
// with applied entries and scenario fields.
func TestScenarioConfigEventsNeverFire(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindConfig, Proxy: "p", Rule: "r", Scenario: "db", ScenarioPhase: "slow", Transition: "phase",
		Applied: []Applied{{Rule: "r", Action: "abort", Scenario: "db", ScenarioPhase: "slow"}}})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 1, Rule: "r", Action: "abort", Scenario: "db",
		Applied: []Applied{{Rule: "r", Action: "abort", Scenario: "db"}}})
	s := b.Stats()
	if r := s.Rules["r"]; r.Fired != 1 || len(s.Rules) != 1 {
		t.Fatalf("rules %+v", s.Rules)
	}
	if p := s.Proxies["p"]; p.Requests != 1 || p.Faults != 1 {
		t.Fatalf("proxy %+v", p)
	}
}
