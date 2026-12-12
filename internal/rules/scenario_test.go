package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const scnRules = `  - {name: slow, proxy: db, enabled: false, actions: [{pg_delay: {ms: 50}}]}
  - {name: lock, proxy: db, enabled: false, trigger: {percent: 10}, actions: [{pg_error: {sqlstate: '40P01'}}]}
  - {name: shed, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: lag, proxy: raw, enabled: false, actions: [{latency: {ms: 5}}]}
  - {name: any, proxy: '*', enabled: false, actions: [{delay: {ms: 1}}]}
`

const scnGood = `  - name: brownout
    description: Postgres slows down, then deadlocks while the web tier sheds load
    max_duration: 30m
    phases:
      - {name: baseline, duration: 30s}
      - {name: slow, duration: 2m, enable: [slow], set: {slow: {actions: [{pg_delay: {ms: 2000}}]}}}
      - name: storm
        duration: 1m
        enable: [lock, shed, any]
        set:
          shed: {trigger: {percent: 20}, match: {path: /api/*, headers: {X-Tenant: a*}}}
          lock: {match: {statement: '^select'}, scope: connection}
      - {name: recovery}
`

// scnLongGlob is one character over MaxGlobLen.
var scnLongGlob = strings.Repeat("a", MaxGlobLen+1)

func scnDoc(extraRules, scenarios string) string {
	return evalProxies + scnRules + extraRules + "scenarios:\n" + scenarios
}

func scnLoad(extraRules, scenarios string) (*Config, error) {
	return Load([]byte(scnDoc(extraRules, scenarios)))
}

// phasesOf returns n flow-style phases named p0.. with the given extra
// fields (each must set a duration, except maybe the last).
func phasesOf(n int, extra func(j int) string) string {
	var b strings.Builder
	b.WriteString("[")
	for j := range n {
		if j > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "{name: p%d%s}", j, extra(j))
	}
	b.WriteString("]")
	return b.String()
}

// namesOf returns "r<from>, ..., r<to-1>".
func namesOf(from, to int) string {
	var l []string
	for i := from; i < to; i++ {
		l = append(l, fmt.Sprintf("r%d", i))
	}
	return strings.Join(l, ", ")
}

func TestScenarioGood(t *testing.T) {
	c, err := scnLoad("", scnGood)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(c, 1); err != nil {
		t.Fatal(err)
	}
	s := c.Scenarios[0]
	if s.MaxDuration.D().Minutes() != 30 || len(s.Phases) != 4 || s.Phases[3].Duration != 0 ||
		*s.Phases[2].Set["shed"].Trigger.Percent != 20 || *s.Phases[2].Set["lock"].Scope != ScopeConnection {
		t.Fatalf("decoded %+v", s)
	}
}

func TestScenarioValidate(t *testing.T) {
	overRE2 := strings.Repeat(`[^z]{1000}`, 9) + "x"
	type fe struct{ field, msg string }
	rows := []struct {
		name, rules, scen string
		want              []fe
	}{
		{name: "unknown enable", scen: "  - {name: s, phases: [{name: a, enable: [nope]}]}\n",
			want: []fe{{"scenarios[0].phases[0].enable[0]", `unknown rule "nope"`}}},
		{name: "unknown set", scen: "  - {name: s, phases: [{name: a, set: {nope: {scope: rule}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.nope", `unknown rule "nope"`}}},
		{name: "duplicate enable", scen: "  - {name: s, phases: [{name: a, enable: [slow, slow]}]}\n",
			want: []fe{{"scenarios[0].phases[0].enable[1]", `duplicate rule "slow"`}}},
		{name: "duplicate scenario", scen: "  - {name: s, phases: [{name: a}]}\n  - {name: s, phases: [{name: a}]}\n",
			want: []fe{{"scenarios[1].name", `duplicate scenario name "s"`}}},
		{name: "duplicate phase", scen: "  - {name: s, phases: [{name: a, duration: 1s}, {name: a}]}\n",
			want: []fe{{"scenarios[0].phases[1].name", `duplicate phase name "a"`}}},
		{name: "scenario name", scen: "  - {name: Bad, phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].name", "must match"}}},
		{name: "phase name", scen: "  - {name: s, phases: [{name: ''}]}\n",
			want: []fe{{"scenarios[0].phases[0].name", "must match"}}},
		{name: "description long", scen: "  - {name: s, description: " + strings.Repeat("a", MaxScenarioDescription+1) + ", phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].description", "longer than 512 bytes"}}},
		{name: "description control", scen: "  - {name: s, description: \"a\\u0007\", phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].description", "control or format"}}},
		{name: "description c1", scen: "  - {name: s, description: \"a\\u0085b\", phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].description", "control or format"}}},
		{name: "description format", scen: "  - {name: s, description: \"a\\u202eb\", phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].description", "control or format"}}},
		{name: "max_duration short", scen: "  - {name: s, max_duration: 500ms, phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].max_duration", "1s..168h"}}},
		{name: "max_duration long", scen: "  - {name: s, max_duration: 169h, phases: [{name: a}]}\n",
			want: []fe{{"scenarios[0].max_duration", "1s..168h"}}},
		{name: "no phases", scen: "  - {name: s, phases: []}\n",
			want: []fe{{"scenarios[0].phases", "1..64 phases"}}},
		{name: "too many phases", scen: "  - {name: s, phases: " + phasesOf(MaxScenarioPhases+1, func(int) string { return ", duration: 1s" }) + "}\n",
			want: []fe{{"scenarios[0].phases", "1..64 phases"}}},
		{name: "middle phase unbounded", scen: "  - {name: s, phases: [{name: a}, {name: b}]}\n",
			want: []fe{{"scenarios[0].phases[0].duration", "required on every phase but the last"}}},
		{name: "phase too short", scen: "  - {name: s, phases: [{name: a, duration: 999ms}]}\n",
			want: []fe{{"scenarios[0].phases[0].duration", "1s..24h"}}},
		{name: "phase too long", scen: "  - {name: s, phases: [{name: a, duration: 25h}]}\n",
			want: []fe{{"scenarios[0].phases[0].duration", "1s..24h"}}},
		{name: "phases over 168h", scen: "  - {name: s, phases: " + phasesOf(8, func(int) string { return ", duration: 24h" }) + "}\n",
			want: []fe{{"scenarios[0].phases", "total 192h0m0s; at most 168h"}}},
		{name: "enable cap", scen: "  - {name: s, phases: [{name: a, enable: [" + namesOf(0, MaxPhaseEnable+1) + "]}]}\n",
			want: []fe{{"scenarios[0].phases[0].enable", "at most 256 rules per phase"}}},
		{name: "set cap", scen: "  - {name: s, phases: " + phasesOf(1, func(int) string {
			var l []string
			for i := range MaxPhaseOverrides + 1 {
				l = append(l, fmt.Sprintf("r%d: {scope: rule}", i))
			}
			return ", duration: 1s, set: {" + strings.Join(l, ", ") + "}"
		}) + "}\n",
			want: []fe{{"scenarios[0].phases[0].set", "at most 64 overrides per phase"}}},
		{name: "managed cap", scen: "  - {name: s, phases: [{name: a, duration: 1s, enable: [" + namesOf(0, 200) + "]}, {name: b, enable: [" + namesOf(100, 257) + "]}]}\n",
			want: []fe{{"scenarios[0]", "manages 257 rules; at most 256"}}},
		{name: "overrides per config", scen: "  - {name: s, phases: " + phasesOf(MaxScenarioOverrides/MaxPhaseOverrides+1, func(j int) string {
			var l []string
			for i := range MaxPhaseOverrides {
				l = append(l, fmt.Sprintf("r%d-%d: {scope: rule}", j, i))
			}
			return ", duration: 1s, set: {" + strings.Join(l, ", ") + "}"
		}) + "}\n",
			want: []fe{{"scenarios[0].phases[16].set", "at most 1024 overrides per config"}}},
		{name: "scenario cap", scen: func() string {
			var b strings.Builder
			for i := range MaxScenarios + 1 {
				fmt.Fprintf(&b, "  - {name: s%d, phases: [{name: a}]}\n", i)
			}
			return b.String()
		}(), want: []fe{{"scenarios", "at most 64 scenarios"}}},
		{name: "ttl on managed rule", rules: "  - {name: t, proxy: web, enabled: false, ttl: 10m, actions: [drop]}\n",
			scen: "  - {name: s, phases: [{name: a, enable: [t]}]}\n",
			want: []fe{{"rules[5].ttl", `used by scenario "s"; bound the run with max_duration or the start ttl instead`},
				{"scenarios[0].phases[0].enable[0]", `rule "t" has an expiry`}}},
		{name: "expires_at on managed rule", rules: "  - {name: t, proxy: web, enabled: false, expires_at: '2030-01-01T00:00:00Z', actions: [drop]}\n",
			scen: "  - {name: s, phases: [{name: a, set: {t: {scope: rule}}}]}\n",
			want: []fe{{"rules[5].expires_at", `used by scenario "s"`}, {"scenarios[0].phases[0].set.t", `rule "t" has an expiry`}}},
		{name: "override changes phase", scen: "  - {name: s, phases: [{name: a, set: {shed: {actions: [{latency: {ms: 5}}]}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.shed.actions", "must keep the rule's phase (request)"}}},
		{name: "override changes protocols", scen: "  - {name: s, phases: [{name: a, set: {any: {match: {path: /x}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.any.actions", "must keep the rule's protocols (http|grpc)"}}},
		{name: "override sets nothing", scen: "  - {name: s, phases: [{name: a, set: {slow: {}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.slow", "must set at least one of"}}},
		{name: "override invalid for proxy", scen: "  - {name: s, phases: [{name: a, set: {slow: {match: {path: /x}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.slow.match.path", "not supported for protocol pg"}}},
		{name: "override invalid trigger", scen: "  - {name: s, phases: [{name: a, set: {lock: {trigger: {percent: 101}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.lock.trigger.percent", ""}}},
		{name: "override statement over budget", scen: "  - {name: s, phases: [{name: a, set: {slow: {match: {statement: '" + overRE2 + "'}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.slow.match.statement", "instructions"}}},
		{name: "override statement syntax", scen: "  - {name: s, phases: [{name: a, set: {slow: {match: {statement: '('}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.slow.match.statement", "invalid RE2"}}},
		{name: "override glob too long", scen: "  - {name: s, phases: [{name: a, set: {shed: {match: {path: " + scnLongGlob + "}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.shed.match.path", "longer than"}}},
		{name: "override header glob too long", scen: "  - {name: s, phases: [{name: a, set: {any: {match: {headers: {X-A: " + scnLongGlob + "}}}}}]}\n",
			want: []fe{{"scenarios[0].phases[0].set.any.match.headers.X-A", "longer than"}}},
		{name: "bad base glob, actions override", rules: "  - {name: b, proxy: web, enabled: false, match: {host: " + scnLongGlob + "}, actions: [drop]}\n",
			scen: "  - {name: s, phases: [{name: a, set: {b: {actions: [{abort: {status: 500}}]}}}]}\n",
			want: []fe{{"rules[5].match.host", "longer than"}}},
		{name: "bad base statement, actions override", rules: "  - {name: b, proxy: db, enabled: false, match: {statement: '('}, actions: [{pg_delay: {ms: 1}}]}\n",
			scen: "  - {name: s, phases: [{name: a, set: {b: {actions: [{pg_delay: {ms: 2}}]}}}]}\n",
			want: []fe{{"rules[5].match.statement", "invalid RE2"}}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, err := scnLoad(row.rules, row.scen)
			if err == nil {
				t.Fatal("accepted")
			}
			ve := fieldErrs(t, err)
			for _, w := range row.want {
				if !hasFieldErr(ve, w.field, w.msg) {
					t.Fatalf("want %s: %s, got %v", w.field, w.msg, err)
				}
			}
			if strings.HasPrefix(row.name, "bad base") {
				for _, e := range ve {
					if strings.HasPrefix(e.Field, "scenarios") {
						t.Fatalf("a base error repeated under the scenario: %v", err)
					}
				}
			}
		})
	}
}

func TestScenarioSetErrorsInKeyOrder(t *testing.T) {
	_, err := scnLoad("", "  - {name: s, phases: [{name: a, set: {zeta: {scope: rule}, alpha: {scope: rule}, mid: {scope: rule}}}]}\n")
	ve := fieldErrs(t, err)
	var got []string
	for _, e := range ve {
		got = append(got, e.Field)
	}
	want := []string{"scenarios[0].phases[0].set.alpha", "scenarios[0].phases[0].set.mid", "scenarios[0].phases[0].set.zeta"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestScenarioOverrideBudgets(t *testing.T) {
	// Each pattern is about 3000 instructions: two distinct ones fit.
	p := func(c string) string { return strings.Repeat(`[^`+c+`]{1000}`, 3) + c }
	rules := "  - {name: s1, proxy: db, enabled: false, match: {statement: '" + p("x") + "'}, actions: [{pg_delay: {ms: 1}}]}\n" +
		"  - {name: s2, proxy: db, enabled: false, match: {statement: '" + p("y") + "'}, actions: [{pg_delay: {ms: 1}}]}\n"
	set := func(pat string) string {
		return "  - {name: s, phases: [{name: a, set: {slow: {match: {statement: '" + pat + "'}}}}]}\n"
	}
	if _, err := scnLoad(rules, set(p("x"))); err != nil {
		t.Fatalf("an override reusing a counted pattern rejected: %v", err)
	}
	_, err := scnLoad(rules, set(p("z")))
	if !hasFieldErr(fieldErrs(t, err), "scenarios[0].phases[0].set.slow.match.statement", "used by earlier rules") {
		t.Fatalf("a distinct override pattern over the budget: %v", err)
	}

	// Globs: base rules fill the word budget exactly; one more distinct
	// glob in an override goes over it.
	glob := func(i int) string { return fmt.Sprintf("*%s%d", strings.Repeat("a?", 400), i) }
	w := globNFAWords(glob(0), false)
	var b strings.Builder
	for i := range MaxGlobWords / w {
		fmt.Fprintf(&b, "  - {name: g%d, proxy: web, enabled: false, match: {path: '%s'}, actions: [drop]}\n", i, glob(i))
	}
	if _, err := scnLoad(b.String(), "  - {name: s, phases: [{name: a, set: {shed: {match: {path: '"+glob(0)+"'}}}}]}\n"); err != nil {
		t.Fatalf("an override reusing a counted glob rejected: %v", err)
	}
	_, err = scnLoad(b.String(), "  - {name: s, phases: [{name: a, set: {shed: {match: {path: '"+glob(-1)+"'}}}}]}\n")
	if !hasFieldErr(fieldErrs(t, err), "scenarios[0].phases[0].set.shed.match.path", "globs too costly") {
		t.Fatalf("an override glob over the budget: %v", err)
	}
}

func TestScenarioReferencedRuleDelete(t *testing.T) {
	c, err := scnLoad("", scnGood)
	if err != nil {
		t.Fatal(err)
	}
	c.Rules = c.Rules[1:] // drop "slow"
	if !hasFieldErr(fieldErrs(t, c.Validate()), "scenarios[0].phases[1].enable[0]", `unknown rule "slow"`) {
		t.Fatal("deleting a referenced rule accepted")
	}
}

// TestScenarioBadPatternsNeverPanic: a pattern compileRule cannot compile,
// in an override or in the base rule an override changes, is a
// validation error on every entry point, never a panic.
func TestScenarioBadPatternsNeverPanic(t *testing.T) {
	docs := map[string]string{
		"override glob":             scnDoc("", "  - {name: s, phases: [{name: a, set: {shed: {match: {host: "+scnLongGlob+"}}}}]}\n"),
		"override statement":        scnDoc("", "  - {name: s, phases: [{name: a, set: {slow: {match: {statement: '[a'}}}}]}\n"),
		"base glob":                 scnDoc("  - {name: b, proxy: web, enabled: false, match: {path: "+scnLongGlob+"}, actions: [drop]}\n", "  - {name: s, phases: [{name: a, set: {b: {scope: connection}}}]}\n"),
		"base glob, match override": scnDoc("  - {name: b, proxy: web, enabled: false, match: {path: "+scnLongGlob+"}, actions: [drop]}\n", "  - {name: s, phases: [{name: a, set: {b: {match: {path: /ok}}}}]}\n"),
		"base statement":            scnDoc("  - {name: b, proxy: db, enabled: false, match: {statement: '[a'}, actions: [{pg_delay: {ms: 1}}]}\n", "  - {name: s, phases: [{name: a, set: {b: {trigger: {every_nth: 2}}}}]}\n"),
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			if _, err := Load([]byte(doc)); err == nil {
				t.Fatal("Load accepted")
			}
			c, err := Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			fieldErrs(t, c.Validate())
			if _, err := Compile(c, 1); err == nil {
				t.Fatal("Compile accepted")
			}
			j, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := LoadJSON(j); err == nil {
				t.Fatal("LoadJSON accepted")
			}
		})
	}
}

func TestScenarioStrictDecode(t *testing.T) {
	rows := []struct{ doc, field, msg string }{
		{"scenarios: [{name: s, phases: [{name: a, ramp: [{rule: slow}]}]}]", "scenarios[0].phases[0].ramp", "unknown field"},
		{"scenarios: [{name: s, phases: [{name: a, set: {x: {name: y}}}]}]", "scenarios[0].phases[0].set.x.name", "unknown field"},
		{"scenarios: [{name: s, phases: [{name: a, set: {x: {enabled: true}}}]}]", "scenarios[0].phases[0].set.x.enabled", "unknown field"},
		{"scenarios: [{name: s, phases: [{name: a, set: {x: {ttl: 1m}}}]}]", "scenarios[0].phases[0].set.x.ttl", "unknown field"},
		{"scenarios: [{name: s, phases: [{name: a, set: {x: {actions: [{nope: {}}]}}}]}]", "scenarios[0].phases[0].set.x.actions[0].nope", "unknown action"},
		{"scenarios: [{name: s, nope: 1, phases: [{name: a}]}]", "scenarios[0].nope", "unknown field"},
		{"scenarios: [{name: s, phases: [{name: a, duration: 5}]}]", "scenarios[0].phases[0].duration", ""},
		{"scenarios: [{name: s, max_duration: 1x, phases: [{name: a}]}]", "scenarios[0].max_duration", ""},
		{"scenarios: [{name: s, phases: [{name: a, enable: slow}]}]", "scenarios[0].phases[0].enable", "must be a list"},
		{"scenarios: [{name: s, phases: [{name: a, set: [slow]}]}]", "scenarios[0].phases[0].set", "must be an object"},
		{"scenarios: [{name: s, phases: [{name: !!int 7}]}]", "scenarios[0].phases[0].name", ""},
		{"scenarios: {name: s}", "scenarios", "must be a list"},
	}
	for _, r := range rows {
		_, err := Load([]byte(r.doc))
		if !hasFieldErr(fieldErrs(t, err), r.field, r.msg) {
			t.Errorf("YAML %s: want %s: %s, got %v", r.doc, r.field, r.msg, err)
		}
	}
	jrows := []struct{ doc, field string }{
		{`{"scenarios": [{"name": "s", "phases": [{"name": "a", "ramp": []}]}]}`, "scenarios[0].phases[0].ramp"},
		{`{"scenarios": [{"name": "s", "phases": [{"name": "a", "set": {"x": {"proxy": "db"}}}]}]}`, "scenarios[0].phases[0].set.x.proxy"},
		{`{"scenarios": [{"name": "s", "phases": [{"name": "a", "duration": 1000}]}]}`, "scenarios[0].phases[0].duration"},
	}
	for _, r := range jrows {
		_, err := LoadJSON([]byte(r.doc))
		if !hasFieldErr(fieldErrs(t, err), r.field, "") {
			t.Errorf("JSON %s: want %s, got %v", r.doc, r.field, err)
		}
	}
}

func TestScenarioRoundTrip(t *testing.T) {
	c, err := scnLoad("", scnGood)
	if err != nil {
		t.Fatal(err)
	}
	y, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(y)
	if err != nil {
		t.Fatalf("%v\n%s", err, y)
	}
	y2, _ := c2.MarshalYAML()
	if !reflect.DeepEqual(c, c2) || string(y) != string(y2) {
		t.Fatalf("YAML round trip:\n%s\n%s", y, y2)
	}
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := LoadJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	j2, _ := json.Marshal(c3)
	if !reflect.DeepEqual(c, c3) || string(j) != string(j2) {
		t.Fatalf("JSON round trip:\n%s\n%s", j, j2)
	}
}

func TestScenarioCanonicalEmpty(t *testing.T) {
	a, err := scnLoad("", "  - {name: s, phases: [{name: a, enable: [], set: {}}]}\n")
	if err != nil {
		t.Fatal(err)
	}
	b, err := scnLoad("", "  - {name: s, phases: [{name: a}]}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("explicit empty enable/set differ from absent:\n%+v\n%+v", a.Scenarios, b.Scenarios)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("%s\n%s", ja, jb)
	}
	none, err := Load([]byte(evalProxies + "scenarios: []\n"))
	if err != nil || none.Scenarios != nil {
		t.Fatalf("scenarios: [] = %#v, %v", none.Scenarios, err)
	}

	// Plain json.Unmarshal and Go literals reach the same form through
	// ApplyDefaults, idempotently.
	var c Config
	if err := json.Unmarshal([]byte(`{"scenarios": [{"name": "s", "phases": [{"name": "a", "enable": [], "set": {}}]}]}`), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyDefaults()
	if p := c.Scenarios[0].Phases[0]; p.Enable != nil || p.Set != nil {
		t.Fatalf("phase %#v", p)
	}
	g := &Config{Scenarios: []Scenario{}}
	g.ApplyDefaults()
	g.ApplyDefaults()
	if g.Scenarios != nil {
		t.Fatalf("scenarios %#v", g.Scenarios)
	}
}

func TestScenarioDeepCopy(t *testing.T) {
	load := func() *Config {
		c, err := scnLoad("", scnGood)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1 := load()
	c2 := c1.DeepCopy()
	if !reflect.DeepEqual(c1, c2) {
		t.Fatal("DeepCopy differs")
	}
	c2.Scenarios[0].Name = "x"
	c2.Scenarios[0].Phases[1].Enable[0] = "x"
	c2.Scenarios[0].Phases[1].Set["slow"].Actions[0].PGDelay.MS = 9
	c2.Scenarios[0].Phases[2].Set["shed"].Match.Headers["X-Tenant"] = "x"
	*c2.Scenarios[0].Phases[2].Set["shed"].Trigger.Percent = 1
	*c2.Scenarios[0].Phases[2].Set["lock"].Scope = ScopeRule
	c2.Scenarios[0].Phases[2].Set["lock"].Match.Statement = "x"
	c2.Scenarios[0].Phases[2].Set["new"] = RuleOverride{}
	if !reflect.DeepEqual(c1, load()) {
		t.Fatal("mutating the copy changed the original")
	}
	if (&Config{}).DeepCopy().Scenarios != nil {
		t.Fatal("nil scenarios copied as non-nil")
	}
}

// ovLoad loads evalProxies plus rules and compiles it with Compile.
func ovLoad(t *testing.T, rules string) (*Config, *RuleSet) {
	t.Helper()
	c, err := Load([]byte(evalProxies + rules))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	return c, rs
}

func ovCompile(t *testing.T, c *Config, ov Overlay, version uint64, prev *RuleSet) *RuleSet {
	t.Helper()
	rs, err := RecompileOverlay(c, ov, version, prev)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestOverlayOwners(t *testing.T) {
	c, _ := ovLoad(t, `  - {name: shed, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: lag, proxy: raw, enabled: false, actions: [{latency: {ms: 5}}]}
  - {name: other, proxy: web, actions: [{delay: {ms: 1}}]}
`)
	ov := Overlay{
		"shed": {Enabled: true, Scenario: "s", ScenarioPhase: "p"},
		"lag":  {Enabled: true, Scenario: "s", ScenarioPhase: "p"},
	}
	for _, compile := range []func(*Config, Overlay, uint64, *RuleSet) (*RuleSet, error){CompileOverlay, RecompileOverlay} {
		rs, err := compile(c, ov, 2, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := rs.Evaluate(webReq("GET", "/", nil))
		if len(got) != 2 || got[0].Rule.Name != "shed" || got[0].Scenario != "s" || got[0].ScenarioPhase != "p" ||
			got[1].Scenario != "" || got[1].ScenarioPhase != "" {
			t.Fatalf("Fired = %+v", got)
		}
		cr := rs.ConnRules("raw", ProtocolTCP)
		if len(cr) != 1 || !cr[0].Enabled || cr[0].Scenario != "s" || cr[0].ScenarioPhase != "p" {
			t.Fatalf("ConnRules = %+v", cr)
		}
		if s, p := rs.Owner("shed"); s != "s" || p != "p" {
			t.Fatalf("Owner(shed) = %q, %q", s, p)
		}
		if s, p := rs.Owner("other"); s != "" || p != "" {
			t.Fatalf("Owner(other) = %q, %q", s, p)
		}
		if s, p := rs.WithPanic(true).Owner("lag"); s != "s" || p != "p" {
			t.Fatal("WithPanic dropped the owner")
		}
	}
	var nilRS *RuleSet
	if s, p := nilRS.Owner("x"); s != "" || p != "" {
		t.Fatal("nil RuleSet has an owner")
	}
}

func TestOverlayLeavesInputs(t *testing.T) {
	c, _ := ovLoad(t, "  - {name: shed, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}\n")
	want := c.DeepCopy()
	o := &RuleOverride{Actions: []Action{{Abort: &AbortAction{Status: 500}}}}
	ov := Overlay{"shed": {Enabled: true, Override: o}, "nope": {Enabled: true}}
	rs := ovCompile(t, c, ov, 2, nil)
	if _, err := CompileOverlay(c, ov, 2, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatal("an overlay compile changed the config")
	}
	r := rs.Rule("shed")
	if !r.Enabled || r.Actions[0].Abort.Status != 500 {
		t.Fatalf("effective rule = %+v", r)
	}
	o.Actions[0].Abort.Status = 501
	if r.Actions[0].Abort.Status != 500 {
		t.Fatal("the compiled rule shares memory with the overlay")
	}
}

func TestOverlayCarryOver(t *testing.T) {
	c, rs0 := ovLoad(t, `  - {name: a, proxy: web, trigger: {every_nth: 3}, actions: [{delay: {ms: 1}}]}
  - {name: b, proxy: web, enabled: false, actions: [{delay: {ms: 1}}]}
`)
	on := Overlay{"a": {Enabled: true}}
	off := Overlay{"a": {Enabled: false}}
	st, gen := func(rs *RuleSet) *ruleState { return rs.byName["a"].st }, func(rs *RuleSet) uint64 { return rs.RuleGen("a") }

	same := ovCompile(t, c, on, 2, rs0)
	if st(same) != st(rs0) || gen(same) != gen(rs0) {
		t.Fatal("an overlay equal to the base renewed state or generation")
	}
	disabled := ovCompile(t, c, off, 3, same)
	reenabled := ovCompile(t, c, on, 4, disabled)
	if st(disabled) != st(rs0) || st(reenabled) != st(rs0) {
		t.Fatal("state did not survive an enable toggle")
	}
	if gen(reenabled) == gen(same) {
		t.Fatal("off->on kept the generation")
	}
	acts := ovCompile(t, c, Overlay{"a": {Enabled: true, Override: &RuleOverride{Actions: []Action{{Delay: &DelayAction{MS: 2}}}}}}, 5, reenabled)
	if st(acts) != st(rs0) || gen(acts) == gen(reenabled) {
		t.Fatal("an actions override must keep state and renew the generation")
	}
	hdr := Overlay{"a": {Enabled: true, Override: &RuleOverride{Match: &Match{Headers: map[string]string{"X-A": "b*"}}, Actions: []Action{{Delay: &DelayAction{MS: 2}}}}}}
	h1 := ovCompile(t, c, hdr, 9, acts)
	h2 := ovCompile(t, c, hdr, 10, h1)
	again := ovCompile(t, c, Overlay{"a": {Enabled: true, Override: &RuleOverride{Actions: []Action{{Delay: &DelayAction{MS: 2}}}}}}, 11, acts)
	if st(h2) != st(h1) || gen(h2) != gen(h1) || st(again) != st(acts) || gen(again) != gen(acts) {
		t.Fatal("recompiling the same override renewed state or generation")
	}
	n := int64(7)
	trig := ovCompile(t, c, Overlay{"a": {Enabled: true, Override: &RuleOverride{Trigger: &Trigger{EveryNth: &n}}}}, 6, acts)
	scope := ScopeConnection
	scoped := ovCompile(t, c, Overlay{"a": {Enabled: true, Override: &RuleOverride{Scope: &scope}}}, 7, trig)
	if st(trig) == st(acts) || st(scoped) == st(trig) {
		t.Fatal("a trigger or scope override kept the state")
	}

	panicked := ovCompile(t, c, off, 8, scoped.WithPanic(true))
	if !panicked.Panic() || panicked.pool != rs0.pool {
		t.Fatal("panic flag or keyed pool not carried")
	}

	rc, rrs := ovLoad(t, "  - {name: a, proxy: web, actions: [{abort: {status: 503}}]}\nretry_after: {}\n")
	if r := ovCompile(t, rc, Overlay{"a": {Enabled: false}}, 2, rrs); r.retry == nil || r.retry.tab != rrs.retry.tab {
		t.Fatal("Retry-After tracker not carried")
	}
}

func TestOverlayStatementReuse(t *testing.T) {
	c, rs0 := ovLoad(t, `  - {name: a, proxy: db, match: {statement: '^select'}, actions: [{pg_delay: {ms: 1}}]}
  - {name: b, proxy: db, match: {statement: '^update'}, actions: [{pg_delay: {ms: 1}}]}
  - {name: c, proxy: db, match: {statement: '^select'}, actions: [{pg_delay: {ms: 1}}]}
`)
	re := func(rs *RuleSet, n string) *compiledRule { return rs.byName[n] }
	same, err := Compile(c, 2, rs0)
	if err != nil {
		t.Fatal(err)
	}
	if re(same, "a").stmt != re(rs0, "a").stmt || re(same, "b").stmt != re(rs0, "b").stmt {
		t.Fatal("Compile with prev recompiled an unchanged pattern")
	}
	ov := Overlay{"b": {Enabled: true, Override: &RuleOverride{Match: &Match{Statement: "^insert"}}}}
	rs := ovCompile(t, c, ov, 3, same)
	a, b, cc := re(rs, "a"), re(rs, "b"), re(rs, "c")
	if a.stmt != re(rs0, "a").stmt || cc.stmt != a.stmt {
		t.Fatal("an unchanged pattern was not reused")
	}
	if b.stmt == re(rs0, "b").stmt || b.stmt.String() != "(?i)^insert" {
		t.Fatalf("overridden pattern = %v", b.stmt)
	}
	if rs.nStmt != 2 || a.stmtIdx != 0 || b.stmtIdx != 1 || cc.stmtIdx != 0 {
		t.Fatalf("nStmt %d, indices %d %d %d", rs.nStmt, a.stmtIdx, b.stmtIdx, cc.stmtIdx)
	}
	got := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: "INSERT INTO t"})
	if len(got) != 1 || got[0].Rule.Name != "b" {
		t.Fatalf("Evaluate = %+v", got)
	}
	if got := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: "select 1"}); len(got) != 2 {
		t.Fatalf("Evaluate = %+v", got)
	}
}

func TestRecompileOverlayErrorsNotPanics(t *testing.T) {
	c, rs0 := ovLoad(t, `  - {name: a, proxy: web, actions: [{delay: {ms: 1}}]}
  - {name: s, proxy: db, actions: [{pg_delay: {ms: 1}}]}
`)
	bad := []Overlay{
		{"s": {Enabled: true, Override: &RuleOverride{Match: &Match{Statement: "(?P<"}}}},
		{"a": {Enabled: true, Override: &RuleOverride{Match: &Match{Path: scnLongGlob}}}},
	}
	for i, ov := range bad {
		for _, compile := range []func(*Config, Overlay, uint64, *RuleSet) (*RuleSet, error){CompileOverlay, RecompileOverlay} {
			if rs, err := compile(c, ov, 2, rs0); err == nil || rs != nil {
				t.Errorf("%d: got %v, %v; want an error", i, rs, err)
			}
		}
	}
	corrupt := c.DeepCopy()
	corrupt.Rules[1].Match.Statement = "("
	if rs, err := RecompileOverlay(corrupt, nil, 2, rs0); err == nil || rs != nil {
		t.Fatalf("corrupt config: got %v, %v; want an error", rs, err)
	}
	if _, err := RecompileOverlay(nil, nil, 1, nil); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestScenarioEmptyScopeKeepsGen(t *testing.T) {
	for _, sc := range []string{"''", "rule"} {
		c, err := scnLoad("  - {name: on, proxy: web, actions: [{abort: {status: 503}}]}\n",
			"  - {name: s, phases: [{name: a, set: {on: {scope: "+sc+"}}}]}\n")
		if err != nil {
			t.Fatal(err)
		}
		o := c.Scenarios[0].Phases[0].Set["on"]
		if *o.Scope != ScopeRule {
			t.Errorf("scope %s: override scope %q, want rule", sc, *o.Scope)
		}
		base := ovCompile(t, c, nil, 1, nil)
		ph := ovCompile(t, c, Overlay{"on": {Enabled: true, Override: &o}}, 2, base)
		if base.RuleGen("on") != ph.RuleGen("on") {
			t.Errorf("scope %s: generation %d -> %d; a no-op override must keep it", sc, base.RuleGen("on"), ph.RuleGen("on"))
		}
	}
}

func TestScenarioNullOverride(t *testing.T) {
	const field = "scenarios[0].phases[0].set.nosuch"
	for _, v := range []string{"null", "~"} {
		_, err := scnLoad("", "  - {name: s, phases: [{name: a, set: {nosuch: "+v+"}}]}\n")
		if !hasFieldErr(fieldErrs(t, err), field, "must not be null") {
			t.Errorf("YAML %s: want %s: must not be null, got %v", v, field, err)
		}
	}
	_, err := LoadJSON([]byte(`{"scenarios": [{"name": "s", "phases": [{"name": "a", "set": {"nosuch": null}}]}]}`))
	if !hasFieldErr(fieldErrs(t, err), field, "must not be null") {
		t.Errorf("JSON null: want %s: must not be null, got %v", field, err)
	}
	// Null values of other maps are still dropped.
	if _, err := scnLoad("  - {name: h, proxy: web, match: {headers: {x-a: null}}, actions: [{abort: {status: 503, headers: {x-b: ~}}}]}\n",
		"  - {name: s, phases: [{name: a, enable: [h]}]}\n"); err != nil {
		t.Errorf("null header values: %v", err)
	}
}

func TestScenarioLongNamesTruncated(t *testing.T) {
	long := strings.Repeat("x", 10000)
	_, err := scnLoad("  - {name: "+long+", proxy: web, ttl: 1m, actions: [drop]}\n",
		"  - {name: "+long+", phases: [{name: a, enable: ["+long+", "+long+", no"+long+"]}]}\n")
	ve := fieldErrs(t, err)
	for _, msg := range []string{"has an expiry", "duplicate rule", "unknown rule", "is used by scenario"} {
		found := false
		for _, e := range ve {
			if strings.Contains(e.Message, msg) {
				found = true
				if len(e.Message) > 300 {
					t.Errorf("%s: message is %d bytes", msg, len(e.Message))
				}
			}
		}
		if !found {
			t.Errorf("no %q error in %v", msg, ve)
		}
	}
}
