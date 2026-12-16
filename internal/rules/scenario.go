package rules

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Scenario limits.
const (
	MaxScenarios           = 64
	MaxScenarioPhases      = 64
	MaxScenarioRules       = 256  // rules one scenario manages (enable and set over all phases)
	MaxScenarioOverrides   = 1024 // set entries of a whole config
	MaxPhaseEnable         = 256
	MaxPhaseOverrides      = 64
	MaxScenarioDescription = 512 // bytes
	MinPhaseDuration       = time.Second
	MaxPhaseDuration       = 24 * time.Hour
	MaxScenarioDuration    = 168 * time.Hour
)

// Scenario is a named timeline of phases that switch rules on and off.
type Scenario struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// MaxDuration bounds every run of this scenario (0 = no bound beyond the
	// phases). Stored and returned, unlike a rule's input-only ttl.
	MaxDuration Duration        `yaml:"max_duration,omitempty" json:"max_duration,omitempty"`
	Phases      []ScenarioPhase `yaml:"phases" json:"phases"`
}

// ScenarioPhase is one step of a scenario. While it is active, the rules
// it names in Enable are on, every other rule the scenario manages is off,
// and Set replaces fields of the rules it names.
type ScenarioPhase struct {
	Name string `yaml:"name" json:"name"`
	// Duration is how long the phase lasts; 0 (last phase only) means
	// until the run is stopped or reaches its max_duration.
	Duration Duration                `yaml:"duration,omitempty" json:"duration,omitempty"`
	Enable   []string                `yaml:"enable,omitempty" json:"enable,omitempty"`
	Set      map[string]RuleOverride `yaml:"set,omitempty" json:"set,omitempty"`
}

// RuleOverride replaces whole fields of a rule while its phase is active.
// Unset fields keep the base value. name, proxy, enabled, ttl and
// expires_at cannot be overridden (enabled is decided by Enable).
type RuleOverride struct {
	Match   *Match   `yaml:"match,omitempty" json:"match,omitempty"`
	Trigger *Trigger `yaml:"trigger,omitempty" json:"trigger,omitempty"`
	Scope   *Scope   `yaml:"scope,omitempty" json:"scope,omitempty"`
	Actions []Action `yaml:"actions,omitempty" json:"actions,omitempty"`
}

// applyOverride returns r with the fields o sets replaced. The result
// shares memory with r and o.
func applyOverride(r Rule, o *RuleOverride) Rule {
	if o.Match != nil {
		r.Match = *o.Match
	}
	if o.Trigger != nil {
		r.Trigger = *o.Trigger
	}
	if o.Scope != nil {
		r.Scope = *o.Scope
	}
	if len(o.Actions) > 0 {
		r.Actions = o.Actions
	}
	return r
}

// validateScenarios checks c.Scenarios against c.Rules: names, limits,
// references, and every override's effective rule.
func validateScenarios(c *Config, proxies map[string]*ProxySpec, errs *ValidationErrors) {
	checkScenarios(c, errs, overrideChecker(c, proxies))
}

// overrideCheck checks override o of c.Rules[k], reporting under opath.
type overrideCheck func(opath string, k int, o *RuleOverride, errs *ValidationErrors)

// checkScenarios is validateScenarios with the per-override check given.
func checkScenarios(c *Config, errs *ValidationErrors, check overrideCheck) {
	if len(c.Scenarios) == 0 {
		return
	}
	if len(c.Scenarios) > MaxScenarios {
		errs.addf("scenarios", "at most %d scenarios are allowed", MaxScenarios)
	}
	ruleIdx := make(map[string]int, len(c.Rules))
	for i := len(c.Rules) - 1; i >= 0; i-- {
		ruleIdx[c.Rules[i].Name] = i // the first of duplicates wins
	}
	expiryReported := map[int]bool{}
	names := map[string]bool{}
	overrides := 0
	for i := range c.Scenarios {
		s := &c.Scenarios[i]
		path := joinIndex("scenarios", i)
		if !ValidName(s.Name) {
			errs.add(path+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
		} else if names[s.Name] {
			errs.addf(path+".name", "duplicate scenario name %q", s.Name)
		}
		names[s.Name] = true
		if len(s.Description) > MaxScenarioDescription {
			errs.addf(path+".description", "longer than %d bytes", MaxScenarioDescription)
		} else if !plainText(s.Description) {
			errs.add(path+".description", "must be valid UTF-8 without control or format characters")
		}
		if d := s.MaxDuration.D(); d != 0 && (d < MinPhaseDuration || d > MaxScenarioDuration) {
			errs.add(path+".max_duration", "must be 1s..168h")
		}
		if n := len(s.Phases); n == 0 || n > MaxScenarioPhases {
			errs.addf(path+".phases", "must have 1..%d phases", MaxScenarioPhases)
		}
		managed := map[string]bool{}
		// ref resolves a rule reference and returns its index, or -1.
		ref := func(rpath, name string) int {
			managed[name] = true
			k, ok := ruleIdx[name]
			if !ok {
				errs.addf(rpath, "unknown rule %q", truncateQuoted(name))
				return -1
			}
			r := &c.Rules[k]
			if r.TTL == nil && r.ExpiresAt == nil {
				return k
			}
			errs.addf(rpath, "rule %q has an expiry", truncateQuoted(name))
			if !expiryReported[k] {
				expiryReported[k] = true
				msg := fmt.Sprintf("rule is used by scenario %q; bound the run with max_duration or the start ttl instead", truncateQuoted(s.Name))
				if r.TTL != nil {
					errs.add(joinIndex("rules", k)+".ttl", msg)
				}
				if r.ExpiresAt != nil {
					errs.add(joinIndex("rules", k)+".expires_at", msg)
				}
			}
			return k
		}
		phaseNames := map[string]bool{}
		var total time.Duration
		for j := range s.Phases {
			p := &s.Phases[j]
			ppath := joinIndex(path+".phases", j)
			if !ValidName(p.Name) {
				errs.add(ppath+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
			} else if phaseNames[p.Name] {
				errs.addf(ppath+".name", "duplicate phase name %q", p.Name)
			}
			phaseNames[p.Name] = true
			switch d := p.Duration.D(); {
			case d == 0 && j < len(s.Phases)-1:
				errs.add(ppath+".duration", "required on every phase but the last")
			case d != 0 && (d < MinPhaseDuration || d > MaxPhaseDuration):
				errs.add(ppath+".duration", "must be 1s..24h")
			default:
				total += d
			}
			if len(p.Enable) > MaxPhaseEnable {
				errs.addf(ppath+".enable", "at most %d rules per phase", MaxPhaseEnable)
			}
			enabled := map[string]bool{}
			for k, name := range p.Enable {
				epath := joinIndex(ppath+".enable", k)
				if enabled[name] {
					errs.addf(epath, "duplicate rule %q", truncateQuoted(name))
					continue
				}
				enabled[name] = true
				ref(epath, name)
			}
			if len(p.Set) > MaxPhaseOverrides {
				errs.addf(ppath+".set", "at most %d overrides per phase", MaxPhaseOverrides)
			}
			for _, name := range sortedKeys(p.Set) {
				o := p.Set[name]
				opath := joinKey(ppath+".set", name)
				k := ref(opath, name)
				if o.Match == nil && o.Trigger == nil && o.Scope == nil && len(o.Actions) == 0 {
					errs.add(opath, "must set at least one of match, trigger, scope or actions")
					continue
				}
				if overrides++; overrides == MaxScenarioOverrides+1 {
					errs.addf(ppath+".set", "at most %d overrides per config", MaxScenarioOverrides)
				}
				if k >= 0 && overrides <= MaxScenarioOverrides {
					check(opath, k, &o, errs)
				}
			}
		}
		if total > MaxScenarioDuration {
			errs.addf(path+".phases", "phase durations total %s; at most 168h", total)
		}
		if len(managed) > MaxScenarioRules {
			errs.addf(path, "manages %d rules; at most %d", len(managed), MaxScenarioRules)
		}
	}
}

// overrideChecker returns the check validateRule and compileRule make on
// an override's effective rule, re-running only the parts the override
// sets. A base rule's parts are worked out once, on its first override.
func overrideChecker(c *Config, proxies map[string]*ProxySpec) overrideCheck {
	protoOf := make(map[string]Protocol, len(c.Proxies))
	for _, px := range c.Proxies {
		protoOf[px.Name] = px.Protocol
	}
	bases := map[int]*ruleParts{} // nil for a rule with errors of its own
	return func(opath string, k int, o *RuleOverride, errs *ValidationErrors) {
		r := &c.Rules[k]
		var target *ProxySpec
		wildcard := r.Proxy == "*"
		if !wildcard {
			target = proxies[r.Proxy]
		}
		b, done := bases[k]
		if !done {
			var tmp ValidationErrors
			validateRule("", r, proxies, &tmp)
			if len(tmp) == 0 {
				b = &ruleParts{scope: r.Scope, redisCommand: r.Match.RedisCommand}
				b.match = validateMatch(".match", &r.Match, &tmp)
				b.trigger = validateTrigger(".trigger", &r.Trigger, &tmp)
				b.setActions("", r.Actions, target, wildcard, &tmp)
			}
			bases[k] = b
		}
		if b == nil {
			return // already reported, and the shape needs a clean base
		}
		p := *b
		var tmp ValidationErrors
		if o.Scope != nil {
			switch p.scope = *o.Scope; p.scope {
			case "", ScopeRule, ScopeRoute, ScopeConnection:
			default:
				// Untruncated on purpose: the base rule's scope message echoes it the same way.
				tmp.addf(".scope", "must be rule, route or connection (got %q)", p.scope)
			}
		}
		if o.Match != nil {
			// Known limit: re-compiles the globs of every override match (about 0.3s at the limits); cache per glob once validateMatch may change.
			p.match = validateMatch(".match", o.Match, &tmp)
			p.redisCommand = o.Match.RedisCommand
		}
		if o.Trigger != nil {
			p.trigger = validateTrigger(".trigger", o.Trigger, &tmp)
		}
		if len(o.Actions) > 0 {
			p.setActions(opath, o.Actions, target, wildcard, &tmp)
		}
		p.check(target, wildcard, &tmp)
		for _, e := range tmp {
			e.Field = opath + e.Field
			*errs = append(*errs, e)
		}
		if len(tmp) > 0 {
			return
		}
		mask := allProtocols // as compileRule starts
		if pr, ok := protoOf[r.Proxy]; ok {
			mask = protoBit(pr)
		}
		if p.phase != b.phase {
			errs.addf(opath+".actions", "must keep the rule's phase (%s)", b.phase)
		} else if bpr := b.protos(mask); p.protos(mask) != bpr {
			errs.addf(opath+".actions", "must keep the rule's protocols (%s)", bpr)
		}
	}
}

// ruleParts is what validateRule's cross-field checks read from a rule,
// with paths relative to the rule, so an override replaces only the parts
// it sets.
// Known limit: setActions and check copy validateRule's action loop and
// cross-field checks, so a check added there must be added here too (a
// source hash test fails on any edit of validateRule); share one function
// with validateRule when validate.go is free to change.
type ruleParts struct {
	scope                   Scope
	match, trigger, actions []phaseNeed
	phase                   Phase  // the actions' phase
	phaseFrom               string // the action that set phase
	// The rule's match.redis_command and actions, for the checks that
	// pair them.
	redisCommand string
	raw          []Action
}

// setActions is validateRule's action loop. root prefixes the path the
// phase mismatch message names.
func (p *ruleParts) setActions(root string, actions []Action, target *ProxySpec, wildcard bool, errs *ValidationErrors) {
	if len(actions) == 0 || len(actions) > MaxActionsPerRule {
		errs.addf(".actions", "must have 1..%d actions", MaxActionsPerRule)
	}
	var targetProto Protocol
	if target != nil {
		targetProto = target.Protocol
	}
	p.actions, p.phase, p.phaseFrom, p.raw = nil, "", "", actions
	rateLimits := 0
	for j := range actions {
		a := &actions[j]
		apath := joinIndex(".actions", j)
		if n := a.setCount(); n != 1 {
			errs.addf(apath, "must have exactly one action key (got %d)", n)
			continue
		}
		kind := a.Kind()
		kpath := apath + "." + string(kind)
		validateActionParams(kpath, a, targetProto, wildcard, errs)
		if kind == KindRateLimit {
			if rateLimits++; rateLimits > 1 {
				errs.add(kpath, "at most one rate_limit action per rule")
			}
		}
		ph := a.Phase()
		if ph == "" {
			continue // pg_error with an invalid phase; already reported
		}
		if p.phase == "" {
			p.phase, p.phaseFrom = ph, root+apath
		} else if ph != p.phase {
			errs.addf(kpath, "runs in phase %s but %s runs in phase %s; all actions of a rule must share one phase (split it into separate rules)",
				ph, p.phaseFrom, p.phase)
		}
		p.actions = append(p.actions, phaseNeed{path: kpath, protos: kind.protoSet(a)})
	}
}

// check is validateRule's checks across scope, match, trigger and actions.
func (p *ruleParts) check(target *ProxySpec, wildcard bool, errs *ValidationErrors) {
	needs := slices.Concat(p.match, p.trigger, p.actions)
	if p.phase != "" {
		for _, n := range needs {
			if n.phase != "" && n.phase != p.phase {
				errs.addf(n.path, "needs phase %s, but the rule's actions run in phase %s", n.phase, p.phase)
			}
		}
		if p.scope == ScopeRoute && p.phase != PhaseRequest && p.phase != PhaseStatement && p.phase != PhaseCommand {
			errs.addf(".scope", "route scope needs request, statement or command phase actions (rule runs in phase %s)", p.phase)
		}
	}
	validateRedisCommandActions("", &Rule{Match: Match{RedisCommand: p.redisCommand}, Actions: p.raw}, errs)
	if target != nil && protoBit(target.Protocol) != 0 {
		for _, n := range needs {
			if n.protos != 0 && !n.protos.has(target.Protocol) {
				errs.addf(n.path, "not supported for protocol %s (proxy %q); supported: %s", target.Protocol, target.Name, n.protos)
			}
		}
		if target.Protocol == ProtocolPG && target.PG != nil && target.PG.ClientTLS == ClientTLSPassthrough &&
			p.phase != "" && p.phase != PhaseConn {
			errs.addf(".actions", "proxy %q uses pg.client_tls: passthrough; only connection-phase actions are allowed", target.Name)
		}
		if target.Protocol == ProtocolMySQL && target.MySQL != nil && target.MySQL.ClientTLS == ClientTLSPassthrough &&
			p.phase != "" && p.phase != PhaseConn {
			errs.addf(".actions", "proxy %q uses mysql.client_tls: passthrough; only connection-phase actions are allowed", target.Name)
		}
	} else if wildcard && p.protos(allProtocols) == 0 {
		errs.add("", "no protocol supports this combination of match, trigger and actions")
	}
}

// protos narrows mask by every non-empty part; compileRule also ANDs in
// empty sets. Only an abort with neither status nor code has an empty set,
// in a valid config validateRule allows it only on tcp and pg proxies, where every
// other part that needs the request phase is rejected: an override of
// such a rule keeps only such aborts as actions or fails another check,
// so the override comparison agrees with compileRule's.
func (p *ruleParts) protos(mask protoSet) protoSet {
	for _, n := range slices.Concat(p.match, p.trigger, p.actions) {
		if n.protos != 0 {
			mask &= n.protos
		}
	}
	return mask
}

// validateBudgets runs the config-wide pattern budgets over the rules plus
// the match of every override that sets one, so no scenario phase compiles
// a pattern the budgets did not count.
func validateBudgets(c *Config, errs *ValidationErrors) {
	all := c.Rules[:len(c.Rules):len(c.Rules)] // the first append copies: never write into c.Rules
	var paths []string
	for i := range c.Scenarios {
		for j := range c.Scenarios[i].Phases {
			p := &c.Scenarios[i].Phases[j]
			for _, name := range sortedKeys(p.Set) {
				if m := p.Set[name].Match; m != nil {
					all = append(all, Rule{Match: *m})
					paths = append(paths, joinKey(joinIndex(joinIndex("scenarios", i)+".phases", j)+".set", name))
				}
			}
		}
	}
	all, paths = appendMockMatches(c, all, paths)
	var tmp ValidationErrors
	validateStatements(all, &tmp)
	validateGlobs(all, &tmp)
	for _, e := range tmp {
		if k, rest, ok := ruleIndex(e.Field); ok && k >= len(c.Rules) {
			e.Field = paths[k-len(c.Rules)] + rest
		}
		*errs = append(*errs, e)
	}
}

// ruleIndex splits "rules[k]rest" into k and rest.
func ruleIndex(field string) (int, string, bool) {
	s, ok := strings.CutPrefix(field, "rules[")
	i := strings.IndexByte(s, ']')
	if !ok || i < 0 {
		return 0, "", false
	}
	k, err := strconv.Atoi(s[:i])
	return k, s[i+1:], err == nil
}

// plainText reports whether s is valid UTF-8 without C0/C1 controls, DEL
// or Unicode format characters, so it prints as the text it shows.
func plainText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// canonicalScenarios makes empty scenarios, enable and set nil, so an
// explicit empty value and an absent one compare and encode the same, and
// gives an override's empty scope the rule default.
func canonicalScenarios(c *Config) {
	if len(c.Scenarios) == 0 {
		c.Scenarios = nil
	}
	for i := range c.Scenarios {
		for j := range c.Scenarios[i].Phases {
			p := &c.Scenarios[i].Phases[j]
			if len(p.Enable) == 0 {
				p.Enable = nil
			}
			if len(p.Set) == 0 {
				p.Set = nil
			}
			for k, o := range p.Set {
				// As Rule.ApplyDefaults, so a no-op override keeps the rule as is.
				if o.Scope != nil && *o.Scope == "" {
					o.Scope = new(ScopeRule)
					p.Set[k] = o
				}
			}
		}
	}
}

func deepCopyScenarios(in []Scenario) []Scenario {
	if in == nil {
		return nil
	}
	out := make([]Scenario, len(in))
	for i, s := range in {
		if s.Phases != nil {
			phases := make([]ScenarioPhase, len(s.Phases))
			for j, p := range s.Phases {
				p.Enable = slices.Clone(p.Enable)
				if p.Set != nil {
					set := make(map[string]RuleOverride, len(p.Set))
					for k, o := range p.Set {
						set[k] = o.deepCopy()
					}
					p.Set = set
				}
				phases[j] = p
			}
			s.Phases = phases
		}
		out[i] = s
	}
	return out
}

func (o RuleOverride) deepCopy() RuleOverride {
	out := RuleOverride{Scope: clonePtr(o.Scope)}
	if o.Match != nil {
		m := *o.Match
		m.Headers = maps.Clone(m.Headers)
		out.Match = &m
	}
	if o.Trigger != nil {
		t := o.Trigger.DeepCopy()
		out.Trigger = &t
	}
	if o.Actions != nil {
		out.Actions = make([]Action, len(o.Actions))
		for i := range o.Actions {
			out.Actions[i] = o.Actions[i].DeepCopy()
		}
	}
	return out
}

// OverlayRule is how a running scenario phase changes one rule.
type OverlayRule struct {
	// Enabled replaces the rule's enabled flag.
	Enabled bool
	// Override replaces fields of the rule; nil keeps the base content.
	Override *RuleOverride
	// Scenario and ScenarioPhase name the owner, as Owner, Fired and
	// ConnRule report it.
	Scenario, ScenarioPhase string
}

// Overlay maps rule names to the changes running scenarios make to them.
// A nil Overlay changes nothing; names that are not rules are ignored.
type Overlay map[string]OverlayRule

// owner is the scenario phase that set a compiled rule's overlay.
type owner struct{ scenario, phase string }

// apply changes r as ov says. The override is copied, so the compiled
// rule shares no memory with ov.
func (ov Overlay) apply(r *Rule) {
	o, ok := ov[r.Name]
	if !ok {
		return
	}
	if o.Override != nil {
		cp := o.Override.deepCopy()
		*r = applyOverride(*r, &cp)
	}
	r.Enabled = o.Enabled
}

func (ov Overlay) owner(name string) owner {
	o := ov[name]
	return owner{o.Scenario, o.ScenarioPhase}
}

// CompileOverlay validates cfg as Compile does and compiles it with ov
// applied: every rule ov names takes its enabled flag and override, and
// reports its scenario and phase as the owner. cfg is not modified. prev
// works as in Compile, on the effective rules: a rule keeps its state and
// generation across a toggle or an override exactly as across an edit.
// ov should come from scenarios of cfg, which Validate checked phase by
// phase; an override that still fails to compile is returned as an error.
func CompileOverlay(cfg *Config, ov Overlay, version uint64, prev *RuleSet) (*RuleSet, error) {
	if cfg == nil {
		return nil, fieldErr("", "config is nil")
	}
	c := cfg.DeepCopy()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return compileRecover(c, ov, version, prev)
}

// RecompileOverlay is CompileOverlay without validating cfg, for the
// recompiles of a running scenario. Precondition: cfg passed Validate (it
// is a config the caller committed) and ov comes from scenarios it
// contains, so Validate checked every override. It never panics: anything
// that fails to compile is returned as an error. cfg is not modified.
func RecompileOverlay(cfg *Config, ov Overlay, version uint64, prev *RuleSet) (*RuleSet, error) {
	if cfg == nil {
		return nil, fieldErr("", "config is nil")
	}
	return compileRecover(cfg.DeepCopy(), ov, version, prev)
}

// compileRecover is compileValidated returning a panic as an error, since
// an overlay is compiled outside the checks that make compileRule safe.
func compileRecover(c *Config, ov Overlay, version uint64, prev *RuleSet) (rs *RuleSet, err error) {
	defer func() {
		if v := recover(); v != nil {
			rs, err = nil, fmt.Errorf("rules: compile failed: %v", v)
		}
	}()
	return compileValidated(c, ov, version, prev), nil
}

// prevStmts maps the statement patterns of prev to placeholders holding
// their compiled regexps (stmtIdx -1), so a compile reuses them instead of
// compiling the pattern again. prev is not modified.
func prevStmts(prev *RuleSet) map[string]*compiledRule {
	stmts := map[string]*compiledRule{}
	if prev == nil {
		return stmts
	}
	for _, cr := range prev.rules {
		if pat := cr.rule.Match.Statement; cr.stmt != nil && stmts[pat] == nil {
			stmts[pat] = &compiledRule{stmt: cr.stmt, stmtIdx: -1}
		}
	}
	return stmts
}

// Owner returns the scenario and scenario phase whose overlay set the
// named rule in rs. Both are empty for a rule no running scenario manages
// and for an unknown rule.
func (rs *RuleSet) Owner(name string) (scenario, phase string) {
	if rs == nil {
		return "", ""
	}
	if cr, ok := rs.byName[name]; ok {
		return cr.owner.scenario, cr.owner.phase
	}
	return "", ""
}
