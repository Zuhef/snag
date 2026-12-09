//go:build !race

package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// At the limits (statement regexps filling the whole budget with dense
// patterns, a statement far longer than the matched prefix) one Evaluate
// stays bounded: one to two seconds on a typical machine.
func TestStatementEvaluateCostBounded(t *testing.T) {
	var pats []string
	used := 0
	for _, c := range "zyxwvutsrq" {
		p := fmt.Sprintf(`[^%c]{0,1000}%c`, c, c)
		n := actualProgSize(t, p)
		if used+n > MaxStatementProgram {
			break
		}
		used += n
		pats = append(pats, p)
	}
	rs := mustRuleSet(t, strings.TrimPrefix(stmtCfg(pats...), evalProxies))
	stmt := "SELECT " + strings.Repeat("a", 2<<20)
	start := time.Now()
	rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: stmt})
	d := time.Since(start)
	t.Logf("Evaluate took %v with %d instructions of statement regexps", d, used)
	if d > 15*time.Second {
		t.Fatalf("Evaluate took %v with %d instructions of statement regexps", d, used)
	}
}

// Adversarial statement patterns, each pushed to the limits: every config
// is either rejected or loads and compiles within a bounded time, so a
// hostile config cannot stall Validate, Compile or the engine lock that
// panic mode needs.
func TestStatementHostilePatternsBounded(t *testing.T) {
	// fill repeats unit into distinct patterns of about 4000 bytes until
	// total bytes are spent.
	fill := func(unit string, total int) []string {
		var pats []string
		for i := 0; total > 0; i++ {
			n := min(total, 4000) / len(unit)
			if n == 0 {
				break
			}
			pats = append(pats, fmt.Sprintf("%s%d", strings.Repeat(unit, n), i))
			total -= n * len(unit)
		}
		return pats
	}
	aliased := func(pat string, n int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "  - {name: r0, proxy: db, match: &m {statement: '%s'}, actions: [{pg_delay: {ms: 1}}]}\n", pat)
		for i := 1; i < n; i++ {
			fmt.Fprintf(&b, "  - {name: r%d, proxy: db, match: *m, actions: [{pg_delay: {ms: 1}}]}\n", i)
		}
		return b.String()
	}
	wide := strings.Repeat(`[B-𞥂]`, MaxStatementWideRanges)
	budget := MaxStatementPatternBytes - 64 // room for the numeric suffixes
	var big []string
	for i := 0; i < budget/4000; i++ {
		big = append(big, fmt.Sprintf("[%s]%d", strings.Repeat(`\pL\pN\pP\pS\PL`, 3990/15), i))
	}
	cases := map[string]string{
		"wide ranges at the limit":       stmtCfg(wide),
		"wide ranges plus long patterns": stmtCfg(append([]string{wide}, fill(`[\pL\pN\pP\pS]`, budget-len(wide))...)...),
		"escaped wide ranges":            stmtCfg(strings.Repeat(`[B-\x{1e942}]`, MaxStatementWideRanges)),
		"negated wide ranges":            stmtCfg(strings.Repeat(`[^B-\x{1e942}]`, MaxStatementWideRanges)),
		"inline flags":                   stmtCfg(strings.Repeat(`(?-i:[B-𞥂])(?i)[B-\x{1e942}]`, MaxStatementWideRanges/2)),
		"octal and hex ends":             stmtCfg(strings.Repeat(`[B-\177][B-\x7f]`, MaxStatementWideRanges/2)),
		"ascii ranges":                   stmtCfg(fill(`[B-z]`, budget)...),
		"quoted text":                    stmtCfg(fill(`\Q[B-z]\E`, budget)...),
		"unicode classes":                stmtCfg(fill(`\pL`, budget)...),
		"negated unicode classes":        stmtCfg(fill(`\PL`, budget)...),
		"class unions":                   stmtCfg(fill(`[\pL\pN\pP\pS]`, budget)...),
		"one big class per pattern":      stmtCfg(big...),
		"perl and posix classes":         stmtCfg(fill(`[\W\D\S[:^alpha:]]`, budget)...),
		"counted repetition":             stmtCfg(fill(`[^z]{1000}`, budget)...),
		"aliased wide ranges":            evalProxies + aliased(wide, MaxRules),
		"aliased unicode classes":        evalProxies + aliased(strings.Repeat(`\pL`, 1300), MaxRules),
		"aliased over-budget program":    evalProxies + aliased(strings.Repeat(`[^z]{1000}`, 409), MaxRules),
		"aliased over-limit wide ranges": evalProxies + aliased(strings.Repeat(`[B-𞥂]`, 500), MaxRules),
	}
	for name, doc := range cases {
		start := time.Now()
		c, err := Load([]byte(doc))
		if err == nil {
			_, err = Compile(c, 1)
		}
		d := time.Since(start)
		t.Logf("%-32s %8v accepted=%v", name, d.Round(time.Millisecond), err == nil)
		if d > 4*time.Second {
			t.Errorf("%s: Load and Compile took %v", name, d)
		}
	}
}
