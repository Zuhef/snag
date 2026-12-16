package rules

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// ruleShape returns the phase and protocol set compileRule gives r. r must
// pass validateRule: compileRule panics on a glob validateRule rejects.
func ruleShape(r *Rule, protoOf map[string]Protocol) (Phase, protoSet) {
	// The pre-seeded entry skips the statement compile, which validateRule
	// does not check (validateStatements does).
	cr := compileRule(r, protoOf, map[string]*compiledRule{r.Match.Statement: {}}, newGlobTab())
	return cr.phase, cr.protos
}

// oracleChecker is the plain form of overrideChecker: validateRule on the
// whole effective rule, then compileRule on both rules. It is slow on
// large rules, and overrideChecker must agree with it.
func oracleChecker(c *Config, proxies map[string]*ProxySpec) overrideCheck {
	protoOf := make(map[string]Protocol, len(c.Proxies))
	for _, px := range c.Proxies {
		protoOf[px.Name] = px.Protocol
	}
	clean := map[int]bool{}
	baseClean := func(k int) bool {
		ok, done := clean[k]
		if !done {
			var tmp ValidationErrors
			validateRule("", &c.Rules[k], proxies, &tmp)
			ok = len(tmp) == 0
			clean[k] = ok
		}
		return ok
	}
	return func(opath string, k int, o *RuleOverride, errs *ValidationErrors) {
		// A dirty base rule is already reported, and ruleShape needs both
		// rules clean.
		if !baseClean(k) {
			return
		}
		eff := applyOverride(c.Rules[k], o)
		n := len(*errs)
		validateRule(opath, &eff, proxies, errs)
		if len(*errs) > n {
			return
		}
		bph, bpr := ruleShape(&c.Rules[k], protoOf)
		eph, epr := ruleShape(&eff, protoOf)
		if eph != bph {
			errs.addf(opath+".actions", "must keep the rule's phase (%s)", bph)
		} else if epr != bpr {
			errs.addf(opath+".actions", "must keep the rule's protocols (%s)", bpr)
		}
	}
}

// proxiesOf is the proxy map Validate builds: the first of duplicates wins.
func proxiesOf(c *Config) map[string]*ProxySpec {
	m := map[string]*ProxySpec{}
	for i := range c.Proxies {
		if p := &c.Proxies[i]; p.Name != "" && m[p.Name] == nil {
			m[p.Name] = p
		}
	}
	return m
}

// crossBred returns a copy of c plus a scenario whose phase j overrides
// every rule with the parts of rule j that mask picks: 1 match, 2 trigger,
// 4 scope (from a fixed list) and 8 actions.
func crossBred(c *Config, mask byte) *Config {
	cc := c.DeepCopy()
	scopes := []Scope{"", ScopeRule, ScopeRoute, ScopeConnection, "nope"}
	s := Scenario{Name: "cross"}
	for j := range min(len(cc.Rules), MaxScenarioPhases) {
		d := &cc.Rules[j]
		set := map[string]RuleOverride{}
		for i := range min(len(cc.Rules), MaxPhaseOverrides) {
			var o RuleOverride
			if mask&1 != 0 {
				o.Match = &d.Match
			}
			if mask&2 != 0 {
				o.Trigger = &d.Trigger
			}
			if mask&4 != 0 {
				o.Scope = &scopes[(i+j)%len(scopes)]
			}
			if mask&8 != 0 {
				o.Actions = d.Actions
			}
			set[cc.Rules[i].Name] = o
		}
		s.Phases = append(s.Phases, ScenarioPhase{Name: fmt.Sprintf("p%d", j), Duration: Duration(time.Second), Set: set})
	}
	cc.Scenarios = append(cc.Scenarios, s)
	return cc
}

// diffScenarioChecks parses data without validating it and checks that
// overrideChecker and oracleChecker report the same errors, in order, for
// its own scenarios and for every cross-bred override set. It returns the
// errors found over all of them.
func diffScenarioChecks(t *testing.T, data []byte) ValidationErrors {
	t.Helper()
	c, err := Parse(data)
	if err != nil {
		if c, err = ParseJSON(data); err != nil {
			return nil
		}
	}
	var all ValidationErrors
	for mask := range byte(16) {
		cc := c
		if mask != 0 {
			// Known limit: no cross-breeding past 16 rules (the largest fixture has 16), as each set runs the oracle on rules² overrides; raise it if a check needs more rules to show.
			if len(c.Rules) == 0 || len(c.Rules) > 16 {
				break
			}
			cc = crossBred(c, mask)
		}
		proxies := proxiesOf(cc)
		var fast, slow ValidationErrors
		checkScenarios(cc, &fast, overrideChecker(cc, proxies))
		checkScenarios(cc, &slow, oracleChecker(cc, proxies))
		if !slices.Equal(fast, slow) {
			t.Fatalf("mask %d: override checks differ (%s)\nfast: %v\noracle: %v\nconfig:\n%s", mask, overrideMirrorHint, fast, slow, data)
		}
		all = append(all, fast...)
	}
	return all
}

// scnLoopDocs reach what cross-bred sets do not: the counts and the
// passthrough guard of the override action loop, and override matches.
var scnLoopDocs = []string{
	evalProxies + "  - {name: rl, proxy: web, actions: [{rate_limit: {requests: 1, per: 1s}}]}\n" +
		"scenarios: [{name: s, phases: [{name: a, set: {rl: {actions: [{rate_limit: {requests: 1, per: 1s}}, {rate_limit: {requests: 2, per: 1s}}]}}}]}]\n",
	evalProxies + "  - {name: r, proxy: web, actions: [{abort: {status: 503}}]}\n" +
		"scenarios: [{name: s, phases: [{name: a, set: {r: {actions: [" + strings.Repeat("{abort: {status: 503}}, ", MaxActionsPerRule) + "{abort: {status: 503}}]}}}]}]\n",
	"proxies: [{name: tls, protocol: pg, listen: ':5', upstream: 'a:1', pg: {client_tls: passthrough}}]\n" +
		"rules: [{name: pt, proxy: tls, actions: [{latency: {ms: 1}}]}]\n" +
		"scenarios: [{name: s, phases: [{name: a, set: {pt: {actions: [{pg_error: {sqlstate: '40P01', phase: bogus}}]}}}]}]\n",
	evalProxies + "  - {name: r, proxy: web, actions: [{abort: {status: 503}}]}\n" +
		"scenarios: [{name: s, phases: [{name: a, set: {r: {actions: [" + strings.Repeat("{abort: {status: 503}}, ", MaxActionsPerRule-1) + "{abort: {status: 503}}]}}}]}]\n",
	// The same match behind two protocols, two matches that differ in
	// headers only, and two whose direction holds U+FFFD.
	evalProxies + "  - {name: a, proxy: web, actions: [{abort: {status: 503}}]}\n  - {name: g, proxy: rpc, actions: [{abort: {code: 14}}]}\n" +
		"scenarios: [{name: s, phases: [{name: a, duration: 1s, set: {a: {match: {path: /a}}, g: {match: {path: /a}}}},\n" +
		"  {name: b, duration: 1s, set: {a: {match: {path: /a, headers: {x-a: b}}}}}, {name: c, duration: 1s, set: {a: {match: {path: /a, headers: {'x a': b}}}}},\n" +
		"  {name: d, duration: 1s, set: {a: {match: {direction: '\ufffd'}}}}, {name: e, set: {a: {match: {direction: 'x\ufffd'}}}}]}]\n",
}

func FuzzScenarioChecks(f *testing.F) {
	for _, s := range append([]string{
		scnDoc("", scnGood),
		evalProxies + scnRules + scnCross,
		evalProxies + scnCrossRedisMySQL,
		`{"proxies": [{"name": "w", "protocol": "http", "listen": ":1", "upstream": "a:1"}], "rules": [{"name": "r", "proxy": "w", "actions": ["drop"]}]}`,
	}, scnLoopDocs...) {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		diffScenarioChecks(t, data)
	})
}

// scnCross has rules of every phase, protocol and scope, some broken, for
// cross-bred overrides to mix.
const scnCross = `  - {name: hdr, proxy: '*', trigger: {header: x-f}, actions: [{delay: {ms: 1}}]}
  - {name: route, proxy: web, scope: route, match: {path: /a/*, method: GET}, actions: [{abort: {status: 503}}, {set_headers: {request: {a: b}}}]}
  - {name: grpc, proxy: rpc, match: {grpc_service: 'pkg.*', headers: {x-t: 'a*'}}, actions: [{abort: {code: 14}}]}
  - {name: conn, proxy: raw, match: {direction: up}, scope: connection, actions: [{latency: {ms: 5}}, {bandwidth: {kbps: 64}}]}
  - {name: stmt, proxy: db, match: {statement: '^select'}, scope: route, actions: [{pg_error: {sqlstate: '40P01'}}]}
  - {name: start, proxy: db, actions: [{pg_error: {sqlstate: '53300', phase: startup}}]}
  - {name: rl, proxy: web, trigger: {every_nth: 2}, actions: [{rate_limit: {requests: 1, per: 1s}}, {json_mutate: {set: {a: 1}}}]}
  - {name: sse, proxy: web, actions: [{sse_truncate: {after_events: 1}}]}
  - {name: wild, proxy: '*', match: {headers: {x-a: b}}, actions: [{refuse: {}}]}
  - {name: bad, proxy: web, match: {path: '[a'}, actions: [{abort: {}}]}
  - {name: mixed, proxy: web, actions: [{delay: {ms: 1}}, {latency: {ms: 1}}]}
`

// scnCrossRedisMySQL has Redis and MySQL rules for cross-bred overrides to mix
// with each other and with rules of the other protocols; it is a separate
// document as cross-breeding stops past 16 rules.
const scnCrossRedisMySQL = `  - {name: rget, proxy: cache, match: {redis_command: get, redis_key: 'user:*'}, scope: route, actions: [{redis_miss: {}}]}
  - {name: rexec, proxy: cache, match: {redis_command: exec}, actions: [{redis_watch_abort: {}}]}
  - {name: rcat, proxy: cache, match: {redis_category: write}, trigger: {every_nth: 2}, actions: [{redis_error: {code: READONLY}}, {redis_delay: {ms: 1}}]}
  - {name: rany, proxy: '*', match: {redis_key: 'a*'}, actions: [{redis_delay: {ms: 1}}]}
  - {name: mstmt, proxy: sql, match: {statement: '^select'}, scope: route, actions: [{mysql_error: {errno: 1213, sqlstate: '40001'}}]}
  - {name: mstart, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, phase: startup}}]}
  - {name: mkill, proxy: sql, actions: [{mysql_delay: {ms: 1}}, mysql_terminate]}
  - {name: many, proxy: '*', match: {statement: '^update'}, actions: [{mysql_delay: {ms: 1}}]}
  - {name: stmt, proxy: db, match: {statement: '^select'}, scope: route, actions: [{pg_error: {sqlstate: '40P01'}}]}
  - {name: route, proxy: web, scope: route, match: {path: /a/*, method: GET}, actions: [{abort: {status: 503}}]}
  - {name: conn, proxy: raw, match: {direction: up}, scope: connection, actions: [{latency: {ms: 5}}]}
  - {name: mixed, proxy: sql, actions: [{mysql_delay: {ms: 1}}, {latency: {ms: 1}}]}
`

func TestScenarioChecksMatchOracle(t *testing.T) {
	want := []string{"must keep the rule's phase", "must keep the rule's protocols", "needs phase", "route scope needs",
		"not supported for protocol", "pg.client_tls: passthrough", "mysql.client_tls: passthrough", "is not a read-only command", "applies only to exec", "no protocol supports", "all actions of a rule must share one phase",
		"at most one rate_limit action per rule", fmt.Sprintf("must have 1..%d actions", MaxActionsPerRule)}
	seen := map[string]bool{}
	for _, d := range append([]string{
		evalProxies + scnRules + scnCross,
		evalProxies + scnCrossRedisMySQL,
		"proxies:\n  - {name: mtls, protocol: mysql, listen: ':7', upstream: 'a:1', mysql: {client_tls: passthrough}}\n" +
			"rules:\n  - {name: mpt, proxy: mtls, actions: [{latency: {ms: 1}}]}\n" +
			"scenarios: [{name: s, phases: [{name: a, set: {mpt: {actions: [{mysql_delay: {ms: 1}}]}}}]}]\n",
		"proxies:\n  - {name: tls, protocol: pg, listen: ':5', upstream: 'a:1', pg: {client_tls: passthrough}}\n" +
			"  - {name: db, protocol: pg, listen: ':6', upstream: 'a:1'}\n" +
			"rules:\n  - {name: pt, proxy: tls, actions: [{latency: {ms: 1}}]}\n  - {name: q, proxy: db, actions: [{pg_delay: {ms: 1}}]}\n",
	}, scnLoopDocs...) {
		for _, e := range diffScenarioChecks(t, []byte(d)) {
			for _, m := range want {
				if strings.Contains(e.Message, m) {
					seen[m] = true
				}
			}
		}
	}
	for _, m := range want {
		if !seen[m] {
			t.Errorf("no override produced %q; the comparison does not cover it (%s)", m, overrideMirrorHint)
		}
	}
}

// overrideMirrorHint says what to do when validateRule changes, as the
// override checker copies parts of it.
const overrideMirrorHint = "if validateRule changed: mirror the change into the scenario override checker (internal/rules/scenario.go), check the differential tests, then update this hash"

// ruleParts copies validateRule's action loop and cross-field checks, and
// the differential tests reach a new check only once a seed does, so any
// edit of validateRule fails here first.
func TestValidateRuleSourceHash(t *testing.T) {
	const want = "22962f5ad7ada11f83c5b84d51a664ce1e24d9b5dc6a0d00d776773f930e4cbf"
	src, err := os.ReadFile("validate.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "validate.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		if d, ok := d.(*ast.FuncDecl); ok && d.Recv == nil && d.Name.Name == "validateRule" {
			text := src[fset.Position(d.Pos()).Offset:fset.Position(d.End()).Offset]
			if got := fmt.Sprintf("%x", sha256.Sum256(text)); got != want {
				t.Fatalf("%s (new hash %s)", overrideMirrorHint, got)
			}
			return
		}
	}
	t.Fatal("validateRule not found in validate.go")
}
