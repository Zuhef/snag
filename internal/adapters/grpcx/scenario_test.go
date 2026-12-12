package grpcx

import (
	"fmt"
	"io"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// phaseRules compiles rules (YAML list items) for proxy "rpc" with the
// rules named in managed set by scenario s in phase.
func phaseRules(t testing.TB, upstream, rulesYAML, phase string, prev *rules.RuleSet, managed ...string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: rpc\n    protocol: grpc\n    listen: 127.0.0.1:18081\n    upstream: %s\nrules:\n%s", upstream, rulesYAML)
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	ov := rules.Overlay{}
	for _, m := range managed {
		ov[m] = rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: phase}
	}
	rs, err := rules.CompileOverlay(cfg, ov, 1, prev)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// TestScenarioAttributionGRPC: a call decided in phase a that completes
// after the switch to phase b is attributed to a; an unmanaged rule has
// no scenario.
func TestScenarioAttributionGRPC(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	const rulesYAML = "  - {name: m, proxy: rpc, actions: [{delay: {ms: 1}}]}\n" +
		"  - {name: u, proxy: rpc, actions: [{delay: {ms: 1}}]}\n"
	hs.rs.Store(phaseRules(t, up.addr, rulesYAML, "a", nil, "m"))

	s := openChat(t, testCtx(t), hs.dial(t))
	chatRoundTrip(t, s, "x")
	hs.rs.Store(phaseRules(t, up.addr, rulesYAML, "b", hs.rs.Load(), "m"))
	chatRoundTrip(t, s, "y")
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var out []byte
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("RecvMsg = %v", err)
	}

	ev := hs.rec.waitTerminals(t, 1)[0]
	want := []events.Applied{{Rule: "m", Action: "delay", Scenario: "s", ScenarioPhase: "a"}, {Rule: "u", Action: "delay"}}
	if fmt.Sprint(ev.Applied) != fmt.Sprint(want) {
		t.Fatalf("applied %+v, want %+v", ev.Applied, want)
	}
	if ev.Rule != "m" || ev.Scenario != "s" || ev.ScenarioPhase != "a" {
		t.Fatalf("event %+v", ev)
	}
}
