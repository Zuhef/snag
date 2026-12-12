package rules

import (
	"encoding/json"
	"hash/fnv"
)

// ConnRule describes one connection-phase rule of a RuleSet, for adapters
// that keep shaping open connections live (see EvaluateRule).
type ConnRule struct {
	// Rule is the compiled rule (shared; do not modify).
	Rule *Rule
	// Enabled reports whether the rule is enabled.
	Enabled bool
	// Key is the rule's decision key (see DecisionKey).
	Key uint64
	// Actions are the rule's concrete actions as Evaluate would return
	// them: profiles expanded and defaults (directions, distributions)
	// filled in. They are shared and must be treated as read-only.
	Actions []Action

	// Scenario and ScenarioPhase name the running scenario phase that
	// set the rule's state ("" if none).
	Scenario, ScenarioPhase string
}

// ConnRules returns, in rule order, every connection-phase rule that
// targets proxy (or "*") and supports protocol, enabled or not. It does not
// count triggers and ignores panic mode; callers check Panic themselves.
// Together with EvaluateRule it lets a long-lived connection decide once
// whether a rule applies to it and then re-read the rule's parameters from
// each new RuleSet.
func (rs *RuleSet) ConnRules(proxy string, protocol Protocol) []ConnRule {
	if rs == nil {
		return nil
	}
	var out []ConnRule
	for _, cr := range rs.rules {
		if cr.phase != PhaseConn || (cr.proxy != "*" && cr.proxy != proxy) || !cr.protos.has(protocol) {
			continue
		}
		out = append(out, ConnRule{Rule: cr.rule, Enabled: cr.enabled, Key: cr.dkey, Actions: cr.actions,
			Scenario: cr.owner.scenario, ScenarioPhase: cr.owner.phase})
	}
	return out
}

// EvaluateRule evaluates only the named rule for f, with exactly the
// semantics of Evaluate restricted to that rule: it returns false in panic
// mode, for an unknown or disabled rule, a rule that does not target f, or
// one whose match or trigger does not pass. A counting trigger counts the
// event only when the rule's match passes, as in Evaluate.
func (rs *RuleSet) EvaluateRule(name string, f *Facts) (Fired, bool) {
	if rs == nil || f == nil || rs.panic {
		return Fired{}, false
	}
	cr, ok := rs.byName[name]
	if !ok {
		return Fired{}, false
	}
	return rs.evaluateRule(cr, f, &evalCtx{})
}

// DecisionKey returns a stable key over the parts of the named rule that
// decide whether it applies to a connection: proxy, match, trigger and
// scope. It does not cover enabled, the actions or match.direction, so
// disabling a rule or moving a parameter slider keeps the key, while
// editing the match, trigger, scope or proxy changes it. Adapters that remember per-connection decisions
// re-decide when the key changes. ok is false for an unknown rule.
func (rs *RuleSet) DecisionKey(name string) (key uint64, ok bool) {
	if rs == nil {
		return 0, false
	}
	cr, ok := rs.byName[name]
	if !ok {
		return 0, false
	}
	return cr.dkey, true
}

// decisionKey is fnv64a over the canonical JSON of proxy, match, trigger
// and effective scope. Struct fields marshal in declaration order and map
// keys sorted, so the encoding is deterministic. Match.Direction is left
// out: it never filters evaluation, it only defaults action directions.
func decisionKey(r *Rule) uint64 {
	m := r.Match
	m.Direction = ""
	b, err := json.Marshal(struct {
		Proxy   string  `json:"proxy"`
		Match   Match   `json:"match"`
		Trigger Trigger `json:"trigger"`
		Scope   Scope   `json:"scope"`
	}{r.Proxy, m, r.Trigger, effectiveScope(r.Scope)})
	h := fnv.New64a()
	if err != nil {
		// Unreachable for a validated rule (no channels or funcs); fall
		// back to the name so the key is still stable.
		h.Write([]byte(r.Name))
		return h.Sum64()
	}
	h.Write(b)
	return h.Sum64()
}
