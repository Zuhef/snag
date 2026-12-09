package rules

import (
	"errors"
	"fmt"
	"math/rand"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

// stmtCfg is a config with one pg proxy and one statement rule per
// pattern.
func stmtCfg(pats ...string) string {
	var b strings.Builder
	b.WriteString(evalProxies)
	for i, p := range pats {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: {statement: '%s'}, actions: [{pg_delay: {ms: 1}}]}\n", i, p)
	}
	return b.String()
}

func fieldErrs(t *testing.T, err error) ValidationErrors {
	t.Helper()
	var ve ValidationErrors
	if !errors.As(err, &ve) {
		t.Fatalf("want ValidationErrors, got %v", err)
	}
	return ve
}

func hasFieldErr(ve ValidationErrors, field, msg string) bool {
	for _, e := range ve {
		if e.Field == field && strings.Contains(e.Message, msg) {
			return true
		}
	}
	return false
}

// actualProgSize is the size of the program regexp.Compile would build.
func actualProgSize(t testing.TB, p string) int {
	t.Helper()
	re, err := syntax.Parse("(?i)"+p, syntax.Perl)
	if err != nil {
		t.Fatalf("parse %q: %v", p, err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatalf("compile %q: %v", p, err)
	}
	return len(prog.Inst)
}

func TestStatementRegexpTooLarge(t *testing.T) {
	// 4091 bytes of pattern, about 409k instructions: rejected without
	// being compiled.
	huge := strings.Repeat(`[^z]{1000}`, 409) + "x"
	// Just over the budget on its own.
	over := strings.Repeat(`[^z]{1000}`, 9) + "x"
	for name, p := range map[string]string{"huge": huge, "over": over} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, err := Load([]byte(stmtCfg(`^\s*update\b`, p)))
			if err == nil {
				t.Fatal("oversized statement regexp accepted")
			}
			if !hasFieldErr(fieldErrs(t, err), "rules[1].match.statement", "instructions") {
				t.Fatalf("want a program size error on rules[1].match.statement, got %v", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("rejecting took %v", d)
			}
		})
	}
}

func TestStatementRegexpBudgetIsShared(t *testing.T) {
	// Each pattern is about 3000 instructions: two fit, the third does not.
	p := func(c string) string { return strings.Repeat(`[^`+c+`]{1000}`, 3) + c }
	_, err := Load([]byte(stmtCfg(p("x"), p("y"), p("z"))))
	if err == nil {
		t.Fatal("statement regexps over the shared budget accepted")
	}
	ve := fieldErrs(t, err)
	if !hasFieldErr(ve, "rules[2].match.statement", "instructions") {
		t.Fatalf("want a budget error on rules[2], got %v", err)
	}
	if hasFieldErr(ve, "rules[0].match.statement", "") || hasFieldErr(ve, "rules[1].match.statement", "") {
		t.Fatalf("rules within the budget reported: %v", err)
	}
	if _, err := Load([]byte(stmtCfg(p("x"), p("y")))); err != nil {
		t.Fatalf("two patterns within the budget rejected: %v", err)
	}
}

func TestStatementRegexpAliasesCountedAndCompiledOnce(t *testing.T) {
	// One anchored match reused by many rules, the shape of the YAML
	// alias amplification. Identical patterns count once against the
	// budget and share one compiled regexp.
	big := strings.Repeat(`[^z]{1000}`, 3) + "x"
	var b strings.Builder
	b.WriteString(evalProxies)
	fmt.Fprintf(&b, "  - {name: r0, proxy: db, match: &m {statement: '%s'}, actions: [{pg_delay: {ms: 1}}]}\n", big)
	for i := 1; i < 64; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: *m, actions: [{pg_delay: {ms: 1}}]}\n", i)
	}
	c, err := Load([]byte(b.String()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rs, err := Compile(c, 1)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for _, cr := range rs.rules[1:] {
		if cr.stmt != rs.rules[0].stmt {
			t.Fatal("identical statement patterns compiled more than once")
		}
	}

	// The hostile variant: an oversized pattern behind an alias is
	// rejected once, quickly, and never compiled.
	huge := strings.Repeat(`[^z]{1000}`, 409) + "x"
	b.Reset()
	b.WriteString(evalProxies)
	fmt.Fprintf(&b, "  - {name: r0, proxy: db, match: &m {statement: '%s'}, actions: [{pg_delay: {ms: 1}}]}\n", huge)
	for i := 1; i < 10; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: *m, actions: [{pg_delay: {ms: 1}}]}\n", i)
	}
	start := time.Now()
	if _, err := Load([]byte(b.String())); err == nil {
		t.Fatal("oversized aliased statement regexp accepted")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("rejecting took %v", d)
	}
}

func TestStatementRegexpOrdinaryPatternsFit(t *testing.T) {
	ordinary := []string{
		`^\s*update\b`,
		`^\s*(insert|update|delete)\b`,
		`select .{0,200} from users`,
		`insert into orders`,
		`\bfrom\s+(users|orders|accounts|payments)\b.*\bwhere\b`,
	}
	if _, err := Load([]byte(stmtCfg(ordinary...))); err != nil {
		t.Fatalf("ordinary statement patterns rejected: %v", err)
	}
	// Many distinct ordinary rules fit in the budget.
	var many []string
	for i := 0; i < 200; i++ {
		many = append(many, fmt.Sprintf(`^\s*update\s+table_%d\b`, i))
	}
	if _, err := Load([]byte(stmtCfg(many...))); err != nil {
		t.Fatalf("200 ordinary statement rules rejected: %v", err)
	}
}

// The size estimate must never be below the real program size, or the
// cap could be bypassed.
func TestStatementProgEstimateIsUpperBound(t *testing.T) {
	pats := []string{
		``, `a`, `abc`, `^`, `$`, `\b`, `.`, `(?s).`, `[a-z]`, `[^z]`, `a|b|c`, `(a|bc)*`,
		`a*`, `a+`, `a?`, `a*?`, `(a*)*`, `(a?)+`, `(?:)*`, `(a|)*`, `a{0}`, `a{1}`, `a{2}`,
		`a{0,}`, `a{1,}`, `a{3,}`, `a{0,1}`, `a{2,5}`, `(ab){3,7}`, `(a{2,3}){4,5}`, `((a|b){0,3}c){2,}`,
		`[^z]{1000}x`, `[^z]{0,1000}z`, `select .{0,200} from users`, `^\s*(insert|update|delete)\b`,
		`(?i)Ünïcödé`, `\pL+\d{3}`, `x(?:y(?:z)?)?`, `(a+)+b`, `(?U)a+b*`, `\Aa\z`, `(?m)^a$`,
	}
	r := rand.New(rand.NewSource(1))
	atoms := []string{"a", "b", ".", "[a-c]", "\\d", "(?:ab)", "^", "$", "\\b", "()"}
	ops := []string{"", "*", "+", "?", "{2}", "{0,3}", "{2,}", "{1,4}", "*?"}
	for i := 0; i < 2000; i++ {
		var p strings.Builder
		n := 1 + r.Intn(5)
		for j := 0; j < n; j++ {
			if r.Intn(4) == 0 {
				p.WriteString("(" + atoms[r.Intn(len(atoms))] + "|" + atoms[r.Intn(len(atoms))] + ")")
			} else {
				p.WriteString(atoms[r.Intn(len(atoms))])
			}
			p.WriteString(ops[r.Intn(len(ops))])
		}
		s := p.String()
		if r.Intn(3) == 0 {
			s = "(?:" + s + ")" + ops[r.Intn(len(ops))]
		}
		pats = append(pats, s)
	}
	for _, p := range pats {
		re, err := syntax.Parse("(?i)"+p, syntax.Perl)
		if err != nil {
			continue
		}
		est := progSizeEstimate(re)
		act := actualProgSize(t, p)
		if est < act {
			t.Fatalf("estimate %d below actual %d for %q", est, act, p)
		}
		if act > 20 && est > 3*act {
			t.Errorf("estimate %d far above actual %d for %q", est, act, p)
		}
	}
}

func TestStatementMatchesOnlyPrefix(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: tail, proxy: db, match: {statement: "needle"}, scope: route, actions: [{pg_delay: {ms: 1}}]}
`)
	pg := func(q string) bool {
		return len(rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: q})) > 0
	}
	pad := strings.Repeat("a", MaxStatementMatchBytes)
	if !pg("select 'needle'") {
		t.Fatal("match in a short statement did not fire")
	}
	if !pg(pad[:MaxStatementMatchBytes-len("needle")] + "needle" + pad) {
		t.Fatal("match ending exactly at the prefix limit did not fire")
	}
	if pg(pad[:MaxStatementMatchBytes-len("needle")+1] + "needle") {
		t.Fatal("match crossing the prefix limit fired")
	}
	if pg(pad + "needle") {
		t.Fatal("match beyond the prefix limit fired")
	}
}

func TestStatementPrefixCutsAtRuneBoundary(t *testing.T) {
	if got := statementMatchText("abc"); got != "abc" {
		t.Fatalf("short text changed: %q", got)
	}
	// A 2-byte rune straddling the limit is dropped whole.
	s := strings.Repeat("a", MaxStatementMatchBytes-1) + "é" + "tail"
	got := statementMatchText(s)
	if len(got) != MaxStatementMatchBytes-1 || strings.ContainsRune(got, 0xFFFD) {
		t.Fatalf("cut not at a rune boundary: len %d", len(got))
	}
	exact := strings.Repeat("a", MaxStatementMatchBytes-2) + "é" + "tail"
	if got := statementMatchText(exact); len(got) != MaxStatementMatchBytes {
		t.Fatalf("rune ending at the limit dropped: len %d", len(got))
	}
}

// The cost of matching a statement does not grow with its length past
// MaxStatementMatchBytes. (stmtregexp_norace_test.go checks the absolute
// cost at the limits, which the race detector slows down too much.)
func TestStatementEvaluateCostIndependentOfLength(t *testing.T) {
	rs := mustRuleSet(t, strings.TrimPrefix(stmtCfg(`[^z]{0,50}z`), evalProxies))
	cost := func(n int) time.Duration {
		stmt := strings.Repeat("a", n)
		best := time.Duration(1<<63 - 1)
		for i := 0; i < 3; i++ {
			start := time.Now()
			rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: stmt})
			best = min(best, time.Since(start))
		}
		return best
	}
	short, long := cost(MaxStatementMatchBytes), cost(64*MaxStatementMatchBytes)
	if long > 4*short+50*time.Millisecond {
		t.Fatalf("Evaluate on a %d-byte statement took %v, on a %d-byte one %v", 64*MaxStatementMatchBytes, long, MaxStatementMatchBytes, short)
	}
}

// Rules sharing a pattern (for example through a YAML alias) count once
// against the budget, so they must also match once per statement: many
// aliased rules cost about what one rule costs.
func TestStatementSharedPatternMatchedOnce(t *testing.T) {
	cfg := func(n int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "  - {name: r0, proxy: db, match: &m {statement: '[^z]{0,50}z'}, actions: [{pg_delay: {ms: 1}}]}\n")
		for i := 1; i < n; i++ {
			fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: *m, actions: [{pg_delay: {ms: 1}}]}\n", i)
		}
		return b.String()
	}
	stmt := strings.Repeat("a", MaxStatementMatchBytes)
	cost := func(rs *RuleSet) time.Duration {
		best := time.Duration(1<<63 - 1)
		for i := 0; i < 3; i++ {
			start := time.Now()
			rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: stmt})
			best = min(best, time.Since(start))
		}
		return best
	}
	one, many := cost(mustRuleSet(t, cfg(1))), cost(mustRuleSet(t, cfg(200)).WithPanic(true).WithPanic(false))
	if many > 4*one+50*time.Millisecond {
		t.Fatalf("200 rules sharing a pattern took %v, one rule %v", many, one)
	}
	// Sharing the match result does not change which rules fire.
	rs := mustRuleSet(t, cfg(3)+
		"  - {name: other, proxy: db, match: {statement: 'other'}, actions: [{pg_delay: {ms: 1}}]}\n"+
		"  - {name: again, proxy: db, match: {statement: '[^z]{0,50}z'}, trigger: {every_nth: 2}, actions: [{pg_delay: {ms: 1}}]}\n")
	names := func(q string) string {
		var s []string
		for _, fd := range rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: q}) {
			s = append(s, fd.Rule.Name)
		}
		return strings.Join(s, ",")
	}
	if got := names("select z"); got != "r0,r1,r2" {
		t.Fatalf("first statement fired %q", got)
	}
	if got := names("select z other"); got != "r0,r1,r2,other,again" {
		t.Fatalf("second statement fired %q", got)
	}
	if got := names("select 1"); got != "" {
		t.Fatalf("non-matching statement fired %q", got)
	}
}

// Parsing a statement pattern can cost far more than its program size
// suggests: case folding sweeps every code point of a character-class
// range. Identical patterns are parsed once per Validate.
func TestStatementAliasedPatternParsedOnce(t *testing.T) {
	pat := strings.Repeat(`\pL`, 1300) // about 1300 instructions, slow to fold
	var b strings.Builder
	b.WriteString(evalProxies)
	fmt.Fprintf(&b, "  - {name: r0, proxy: db, match: &m {statement: '%s'}, actions: [{pg_delay: {ms: 1}}]}\n", pat)
	for i := 1; i < 300; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: *m, actions: [{pg_delay: {ms: 1}}]}\n", i)
	}
	start := time.Now()
	if _, err := Load([]byte(b.String())); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Load of 300 rules sharing one pattern took %v", d)
	}
	// A bad pattern shared by several rules is reported on each.
	_, err := Load([]byte(stmtCfg("(a", "ok", "(a")))
	ve := fieldErrs(t, err)
	if !hasFieldErr(ve, "rules[0].match.statement", "RE2") || !hasFieldErr(ve, "rules[2].match.statement", "RE2") || hasFieldErr(ve, "rules[1].match.statement", "") {
		t.Fatalf("want RE2 errors on rules 0 and 2, got %v", err)
	}
}

func TestStatementWideRangesLimited(t *testing.T) {
	// Each range below is swept code point by code point when folded.
	for _, unit := range []string{`[B-𞥂]`, `[B-\x{1e942}]`, `[^B-\x{1e942}]`, `[\x{100}-\x{1e942}]`} {
		pat := strings.Repeat(unit, MaxStatementWideRanges+1)
		start := time.Now()
		_, err := Load([]byte(stmtCfg(pat)))
		if err == nil || !hasFieldErr(fieldErrs(t, err), "rules[0].match.statement", "ranges") {
			t.Fatalf("%d wide ranges %q accepted (err %v)", MaxStatementWideRanges+1, unit, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("rejecting %q took %v", unit, d)
		}
	}
	// The limit is shared by the distinct patterns of a config.
	half := strings.Repeat(`[B-ꮿ]`, MaxStatementWideRanges/2+1)
	_, err := Load([]byte(stmtCfg(half, `x`+half)))
	if err == nil || !hasFieldErr(fieldErrs(t, err), "rules[1].match.statement", "ranges") {
		t.Fatalf("wide ranges over the shared limit accepted (err %v)", err)
	}
	// Ordinary ranges, including a few non-ASCII ones, are fine.
	if _, err := Load([]byte(stmtCfg(`[a-z0-9_]+`, `[à-ÿ]+`, `[\x{400}-\x{4ff}]+`, `--\s*hint`))); err != nil {
		t.Fatalf("ordinary ranges rejected: %v", err)
	}
}

func TestStatementPatternBytesLimited(t *testing.T) {
	// Long patterns of cheap-to-compile but slow-to-parse classes: the
	// program budget alone would allow about 27 of them.
	var pats []string
	for i := 0; i < 20; i++ {
		pats = append(pats, fmt.Sprintf("%s%d", strings.Repeat(`[\pL\pN\pP\pS]`, 4000/14), i))
	}
	_, err := Load([]byte(stmtCfg(pats...)))
	if err == nil {
		t.Fatal("statement patterns over the byte limit accepted")
	}
	field := fmt.Sprintf("rules[%d].match.statement", MaxStatementPatternBytes/len(pats[0]))
	if !hasFieldErr(fieldErrs(t, err), field, "bytes") {
		t.Fatalf("want a byte limit error on %s, got %v", field, err)
	}
}
