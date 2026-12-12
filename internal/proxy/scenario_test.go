package proxy

import (
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// setPhase is setRules with every rule set by scenario s in phase.
func (e *env) setPhase(proxies []rules.ProxySpec, ruleYAML, phase string) {
	e.t.Helper()
	cfg, err := rules.Parse([]byte("seed: 7\nproxies: []\nrules:\n" + ruleYAML))
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.Proxies = proxies
	cfg.ApplyDefaults()
	ov := rules.Overlay{}
	for _, r := range cfg.Rules {
		ov[r.Name] = rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: phase}
	}
	e.version++
	rs, err := rules.CompileOverlay(cfg, ov, e.version, e.rs.Load())
	if err != nil {
		e.t.Fatal(err)
	}
	e.cfg = cfg
	e.rs.Store(rs)
}

func wantOwner(t *testing.T, f events.Event, phase string) {
	t.Helper()
	if f.Scenario != "s" || f.ScenarioPhase != phase || len(f.Applied) != 1 ||
		f.Applied[0].Scenario != "s" || f.Applied[0].ScenarioPhase != phase {
		t.Fatalf("want phase %s: %+v", phase, f)
	}
}

// TestScenarioAttributionAccept: the accept delay and the refusal decided
// at accept in phase a are attributed to a, though the refusal happens
// after the switch to phase b.
func TestScenarioAttributionAccept(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	const rulesYAML = "  - {name: slow, proxy: p, actions: [{accept_delay: {ms: 300}}]}\n" +
		"  - {name: nope, proxy: p, actions: [refuse]}\n"
	e.setPhase([]rules.ProxySpec{spec}, rulesYAML, "a")
	c := dial(t, e.start(spec))
	waitFor(t, "accept_delay", func() bool { return len(e.rec.kind(events.KindFault)) == 1 })
	e.setPhase([]rules.ProxySpec{spec}, rulesYAML, "b")
	expectClosed(t, c)
	waitFor(t, "refuse", func() bool { return len(e.rec.kind(events.KindFault)) == 2 })
	f := e.rec.kind(events.KindFault)
	if f[0].Rule != "slow" || f[1].Rule != "nope" {
		t.Fatalf("faults %+v", f)
	}
	wantOwner(t, f[0], "a")
	wantOwner(t, f[1], "a")
}

// TestScenarioAttributionConnFault: a connection fault is attributed to
// the owner at fault time, whose parameters produced it.
func TestScenarioAttributionConnFault(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	const rulesYAML = "  - {name: rp, proxy: p, actions: [{reset_peer: {after_ms: 600}}]}\n"
	e.setPhase([]rules.ProxySpec{spec}, rulesYAML, "a")
	c := dial(t, e.start(spec))
	rtt(t, c)
	e.setPhase([]rules.ProxySpec{spec}, rulesYAML, "b")
	waitFor(t, "reset_peer", func() bool { return len(e.rec.kind(events.KindFault)) == 1 })
	f := e.rec.kind(events.KindFault)[0]
	if f.Rule != "rp" || f.Action != "reset_peer" {
		t.Fatalf("fault %+v", f)
	}
	wantOwner(t, f, "b")
}
