package rules

import (
	"fmt"
	"strings"
	"testing"
)

// keyedRules returns n rules on proxy web with the given scope that count
// every request and never fire.
func keyedRules(prefix, scope string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "  - {name: %s%d, proxy: web, scope: %s, trigger: {every_nth: 1000000}, actions: [{delay: {ms: 0}}]}\n", prefix, i, scope)
	}
	return b.String()
}

// keyedEntries sums the route and connection entries held by the rules of
// the given RuleSets, counting shared state once.
func keyedEntries(sets ...*RuleSet) (routes, conns int) {
	seen := map[*ruleState]bool{}
	for _, rs := range sets {
		for _, cr := range rs.rules {
			if seen[cr.st] {
				continue
			}
			seen[cr.st] = true
			cr.st.pool.mu.Lock()
			routes += cr.st.routes.len()
			conns += cr.st.conns.len()
			cr.st.pool.mu.Unlock()
		}
	}
	return routes, conns
}

// TestKeyedStateBoundedPerConfig checks that route and connection state is
// bounded for the whole config, not only per rule: many keyed rules must
// not multiply the per-rule caps.
func TestKeyedStateBoundedPerConfig(t *testing.T) {
	const nRoute = 64
	rs := mustRuleSet(t, keyedRules("r", "route", nRoute))
	for i := range MaxRouteStates {
		rs.Evaluate(webReq("GET", fmt.Sprintf("/p/%d", i), nil))
	}
	if r, _ := keyedEntries(rs); r > MaxRouteStatesTotal {
		t.Fatalf("route entries = %d over %d rules, want at most %d per config", r, nRoute, MaxRouteStatesTotal)
	}

	const nConn = 8
	cs := mustRuleSet(t, keyedRules("c", "connection", nConn))
	for i := range MaxConnStates {
		f := webReq("GET", "/", nil)
		f.ConnID = uint64(i)
		cs.Evaluate(f)
	}
	if _, c := keyedEntries(cs); c > MaxConnStatesTotal {
		t.Fatalf("connection entries = %d over %d rules, want at most %d per config", c, nConn, MaxConnStatesTotal)
	}
	for i := range MaxConnStates {
		cs.ForgetConn(uint64(i))
	}
	if _, c := keyedEntries(cs); c != 0 {
		t.Fatalf("connection entries after ForgetConn = %d", c)
	}
}

// TestKeyedStateBudgetSurvivesRecompile checks that the config-wide budget
// covers state carried over a recompile and the state of rules added by
// it, together with what the replaced rules still hold.
func TestKeyedStateBudgetSurvivesRecompile(t *testing.T) {
	rs1 := mustRuleSet(t, keyedRules("a", "route", 16))
	for i := range MaxRouteStates {
		rs1.Evaluate(webReq("GET", fmt.Sprintf("/a/%d", i), nil))
	}
	// Keep the a* rules (their state carries over) and add b* rules.
	rs2 := mustRuleSet(t, keyedRules("a", "route", 16)+keyedRules("b", "route", 16), rs1)
	if rs2.byName["a0"].st != rs1.byName["a0"].st {
		t.Fatal("state of a0 did not carry over")
	}
	for i := range MaxRouteStates {
		rs2.Evaluate(webReq("GET", fmt.Sprintf("/b/%d", i), nil))
	}
	// Replace every rule: the new states share the budget with the old.
	rs3 := mustRuleSet(t, keyedRules("c", "route", 16), rs2.WithPanic(false))
	for i := range MaxRouteStates {
		rs3.Evaluate(webReq("GET", fmt.Sprintf("/c/%d", i), nil))
	}
	if r, _ := keyedEntries(rs1, rs2, rs3); r > MaxRouteStatesTotal {
		t.Fatalf("route entries = %d across recompiles, want at most %d", r, MaxRouteStatesTotal)
	}
	if r, _ := keyedEntries(rs3); r != MaxRouteStatesTotal {
		t.Fatalf("route entries of the newest rules = %d, want the whole budget %d", r, MaxRouteStatesTotal)
	}
}

// routeCount returns the counter of route key k in rule name, or 0 when
// the rule holds no entry for it.
func routeCount(rs *RuleSet, name, k string) uint64 {
	st := rs.byName[name].st
	st.pool.mu.Lock()
	defer st.pool.mu.Unlock()
	if e, ok := st.routes.m[k]; ok {
		return e.Value.(*lruEntry[string]).st.count
	}
	return 0
}

// TestKeyedStateBudgetEvictsLRU checks that the config-wide budget evicts
// the least recently used key of any rule: a key that stays in use keeps
// its counter while other rules churn through new keys, and a key left
// alone is dropped.
func TestKeyedStateBudgetEvictsLRU(t *testing.T) {
	churners := MaxRouteStatesTotal / MaxRouteStates
	var b strings.Builder
	for i := range churners {
		fmt.Fprintf(&b, "  - {name: x%d, proxy: web, match: {path: /x/*}, scope: route, trigger: {every_nth: 1000000}, actions: [{delay: {ms: 0}}]}\n", i)
	}
	b.WriteString("  - {name: hot, proxy: web, match: {path: /hot}, scope: route, trigger: {every_nth: 1000000}, actions: [{delay: {ms: 0}}]}\n")
	b.WriteString("  - {name: cold, proxy: web, match: {path: /cold}, scope: route, trigger: {every_nth: 1000000}, actions: [{delay: {ms: 0}}]}\n")
	rs := mustRuleSet(t, b.String())
	rs.Evaluate(webReq("GET", "/cold", nil))
	hits := uint64(0)
	for i := range 2 * MaxRouteStates {
		if i%256 == 0 {
			rs.Evaluate(webReq("GET", "/hot", nil))
			hits++
		}
		rs.Evaluate(webReq("GET", fmt.Sprintf("/x/%d", i), nil))
	}
	if got := routeCount(rs, "hot", "GET /hot"); got != hits {
		t.Fatalf("hot route count = %d, want %d (a key in use must not be evicted)", got, hits)
	}
	if got := routeCount(rs, "cold", "GET /cold"); got != 0 {
		t.Fatalf("cold route count = %d, want it evicted", got)
	}
	if r, _ := keyedEntries(rs); r > MaxRouteStatesTotal {
		t.Fatalf("route entries = %d, want at most %d", r, MaxRouteStatesTotal)
	}
	for _, cr := range rs.rules {
		cr.st.pool.mu.Lock()
		l := cr.st.routes.len()
		cr.st.pool.mu.Unlock()
		if l > MaxRouteStates {
			t.Fatalf("%s holds %d routes, want at most its own cap %d", cr.rule.Name, l, MaxRouteStates)
		}
	}
}

// TestRedisRoutesBounded: client-chosen command names share the one
// "unknown" route, so they cannot grow keyed state.
func TestRedisRoutesBounded(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: r, proxy: cache, scope: route, trigger: {every_nth: 1000000}, actions: [redis_drop]}\n")
	for i := range 2 * MaxRouteStates {
		rs.Evaluate(redisFacts(t, fmt.Sprintf("cmd%d", i), "k"))
	}
	if r, _ := keyedEntries(rs); r != 1 {
		t.Fatalf("route entries = %d, want 1", r)
	}
}
