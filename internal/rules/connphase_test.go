package rules

import (
	"testing"
)

func connFacts(id uint64) *Facts {
	return &Facts{Proxy: "raw", Protocol: ProtocolTCP, Phase: PhaseConn, ConnID: id}
}

func TestEvaluateRuleMatchesEvaluate(t *testing.T) {
	const doc = `
  - {name: a, proxy: raw, trigger: {every_nth: 3}, actions: [{latency: {ms: 10}}]}
  - {name: b, proxy: raw, trigger: {percent: 40}, actions: [{bandwidth: {kbps: 64}}]}
  - {name: c, proxy: "*", trigger: {first_n: 2}, actions: [refuse]}
`
	all := mustRuleSet(t, doc)
	one := mustRuleSet(t, doc)
	for i := uint64(1); i <= 60; i++ {
		var want []string
		for _, fd := range all.Evaluate(connFacts(i)) {
			want = append(want, fd.Rule.Name)
		}
		var got []string
		for _, name := range []string{"a", "b", "c"} {
			if fd, ok := one.EvaluateRule(name, connFacts(i)); ok {
				got = append(got, fd.Rule.Name)
				if len(fd.Actions) != 1 {
					t.Fatalf("rule %s: %d actions", name, len(fd.Actions))
				}
			}
		}
		if len(got) != len(want) {
			t.Fatalf("conn %d: EvaluateRule fired %v, Evaluate fired %v", i, got, want)
		}
		for j := range got {
			if got[j] != want[j] {
				t.Fatalf("conn %d: EvaluateRule fired %v, Evaluate fired %v", i, got, want)
			}
		}
	}
}

func TestEvaluateRuleEdgeCases(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: on, proxy: raw, actions: [{latency: {ms: 10}}]}
  - {name: off, proxy: raw, enabled: false, actions: [{latency: {ms: 10}}]}
  - {name: web, proxy: web, actions: [{delay: {ms: 10}}]}
`)
	if _, ok := rs.EvaluateRule("on", connFacts(1)); !ok {
		t.Fatal("enabled rule did not fire")
	}
	if _, ok := rs.EvaluateRule("off", connFacts(1)); ok {
		t.Fatal("disabled rule fired")
	}
	if _, ok := rs.EvaluateRule("missing", connFacts(1)); ok {
		t.Fatal("unknown rule fired")
	}
	if _, ok := rs.EvaluateRule("web", connFacts(1)); ok {
		t.Fatal("rule of another proxy fired")
	}
	if _, ok := rs.EvaluateRule("on", nil); ok {
		t.Fatal("nil facts fired")
	}
	if _, ok := rs.WithPanic(true).EvaluateRule("on", connFacts(1)); ok {
		t.Fatal("rule fired in panic mode")
	}
	var nilRS *RuleSet
	if _, ok := nilRS.EvaluateRule("on", connFacts(1)); ok {
		t.Fatal("nil rule set fired")
	}
	if _, ok := nilRS.DecisionKey("on"); ok {
		t.Fatal("nil rule set has a key")
	}
	if nilRS.ConnRules("raw", ProtocolTCP) != nil {
		t.Fatal("nil rule set has conn rules")
	}
}

func TestDecisionKey(t *testing.T) {
	key := func(rule string) uint64 {
		t.Helper()
		rs := mustRuleSet(t, "  - "+rule+"\n")
		k, ok := rs.DecisionKey("r")
		if !ok {
			t.Fatal("no key")
		}
		k2, _ := rs.DecisionKey("r")
		if k != k2 {
			t.Fatal("key not stable")
		}
		return k
	}
	base := key(`{name: r, proxy: raw, trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`)
	same := []string{
		`{name: r, proxy: raw, trigger: {percent: 50}, actions: [{latency: {ms: 300, jitter_ms: 5}}]}`,
		`{name: r, proxy: raw, enabled: false, trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`,
		`{name: r, proxy: raw, trigger: {percent: 50}, actions: [{bandwidth: {kbps: 10}}]}`,
		`{name: r, proxy: raw, match: {direction: down}, trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`,
		`{name: r, proxy: raw, scope: rule, trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`,
	}
	for _, r := range same {
		if key(r) != base {
			t.Errorf("key changed for %s", r)
		}
	}
	diff := []string{
		`{name: r, proxy: raw, trigger: {percent: 60}, actions: [{latency: {ms: 10}}]}`,
		`{name: r, proxy: "*", trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`,
		`{name: r, proxy: raw, scope: connection, trigger: {percent: 50}, actions: [{latency: {ms: 10}}]}`,
		`{name: r, proxy: raw, actions: [{latency: {ms: 10}}]}`,
	}
	for _, r := range diff {
		if key(r) == base {
			t.Errorf("key unchanged for %s", r)
		}
	}
}

func TestConnRules(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: prof, proxy: raw, match: {direction: up}, actions: [{profile: {name: 3g}}]}
  - {name: off, proxy: "*", enabled: false, actions: [{limit_data: {bytes: 10}}]}
  - {name: web, proxy: web, actions: [{latency: {ms: 1}}]}
  - {name: req, proxy: web, actions: [{delay: {ms: 1}}]}
  - {name: dir, proxy: raw, match: {direction: down}, actions: [{latency: {ms: 1}}]}
`)
	got := rs.WithPanic(true).ConnRules("raw", ProtocolTCP)
	if len(got) != 3 || got[0].Rule.Name != "prof" || got[1].Rule.Name != "off" || got[2].Rule.Name != "dir" {
		t.Fatalf("ConnRules = %+v", got)
	}
	if !got[0].Enabled || got[1].Enabled {
		t.Fatal("enabled flags wrong")
	}
	if len(got[0].Actions) != 3 || got[0].Actions[0].Latency == nil || got[0].Actions[1].Bandwidth == nil {
		t.Fatalf("profile not expanded: %+v", got[0].Actions)
	}
	if got[2].Actions[0].Latency.Direction != DirectionDown || got[2].Actions[0].Latency.Dist != DistUniform {
		t.Fatalf("defaults not filled: %+v", got[2].Actions[0].Latency)
	}
	if k, _ := rs.DecisionKey("prof"); k != got[0].Key {
		t.Fatal("ConnRule.Key differs from DecisionKey")
	}
	// ConnRules never counts triggers.
	rs2 := mustRuleSet(t, `
  - {name: n, proxy: raw, trigger: {first_n: 1}, actions: [{latency: {ms: 1}}]}
`)
	for range 5 {
		rs2.ConnRules("raw", ProtocolTCP)
	}
	if _, ok := rs2.EvaluateRule("n", connFacts(1)); !ok {
		t.Fatal("first_n counter advanced by ConnRules")
	}
	if _, ok := rs2.EvaluateRule("n", connFacts(2)); ok {
		t.Fatal("first_n fired twice")
	}
}
