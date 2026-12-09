//go:build !race

package rules

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// At the limits (the glob budget spent on NFA globs that never die, every
// value at the input cap) one Evaluate stays bounded: about one to two
// seconds on a typical machine. Two-word globs cost the most per word;
// non-ASCII pattern characters and invalid UTF-8 input take the slower
// lookup path.
func TestGlobEvaluateCostBounded(t *testing.T) {
	const fields = 4 // path and three headers per rule
	for _, tc := range []struct {
		name, unit string
		reps       int
		input      string
	}{
		{"ascii-2word", "a?", 32, "a"},
		{"ascii-1word", "a?", 4, "a"},
		{"nonascii-2word", "\u00e9?", 32, "\u00e9"},
		{"invalid-utf8-2word", "\ufffd?", 32, "\xff"},
		{"invalid-utf8-1word", "\ufffd?", 4, "\xff"},
		{"ascii-16word", "a?", 500, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pat := func(i int) string { return fmt.Sprintf("*%s%d", strings.Repeat(tc.unit, tc.reps), i) }
			words := globNFAWords(pat(0), false)
			n := MaxGlobWords / words // distinct (field, glob) pairs
			var b strings.Builder
			for i := 0; i < n; i += fields {
				fmt.Fprintf(&b, "  - {name: r%d, proxy: web, match: {path: '/%s', headers: {x-a: '%s', x-b: '%s', x-c: '%s'}}, actions: [drop]}\n",
					i, pat(i), pat(i+1), pat(i+2), pat(i+3))
			}
			rs := mustRuleSet(t, b.String())
			val := strings.Repeat(tc.input, MaxGlobMatchBytes/len(tc.input))
			h := http.Header{}
			for _, k := range []string{"X-A", "X-B", "X-C"} {
				h[k] = []string{val}
			}
			f := webReq("GET", "/"+val[:len(val)-len(tc.input)], h)
			start := time.Now()
			rs.Evaluate(f)
			d := time.Since(start)
			t.Logf("Evaluate took %v with %d NFA glob words (%d-word globs)", d, n*words, words)
			if d > 15*time.Second {
				t.Fatalf("Evaluate took %v", d)
			}
		})
	}
}

// evalTime is the best of three Evaluate times.
func evalTime(rs *RuleSet, f *Facts) time.Duration {
	best := time.Duration(1<<63 - 1)
	for i := 0; i < 3; i++ {
		start := time.Now()
		rs.Evaluate(f)
		best = min(best, time.Since(start))
	}
	return best
}

// Route-scoped counting rules compute the route key once per Evaluate,
// not once per rule (and a rate_limit does not compute it again).
func TestRouteKeyComputedOncePerEvaluate(t *testing.T) {
	routeRules := func(proxy, rest string, n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  - {name: r%d, proxy: %s, scope: route, %s}\n", i, proxy, rest)
		}
		return b.String()
	}
	const every = "trigger: {every_nth: 1000000}, "
	for _, tc := range []struct {
		name, proxy, rest string
		n                 int
		facts             *Facts
	}{
		{"pg", "db", every + "actions: [{pg_delay: {ms: 1}}]", 64,
			&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: "select '" + strings.Repeat("a", 16<<20) + "'"}},
		{"pg-comment", "db", every + "actions: [{pg_delay: {ms: 1}}]", 64,
			&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: "select 1 -- " + strings.Repeat("a", 16<<20)}},
		{"http-rate-limit", "web", "actions: [{rate_limit: {requests: 1000000, per: 1s}}]", MaxRules,
			webReq("GET", "/"+strings.Repeat("a", 1<<20), nil)},
		{"http", "web", every + "actions: [drop]", MaxRules, webReq("GET", "/"+strings.Repeat("a", 1<<20), nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			one := evalTime(mustRuleSet(t, routeRules(tc.proxy, tc.rest, 1)), tc.facts)
			many := evalTime(mustRuleSet(t, routeRules(tc.proxy, tc.rest, tc.n)), tc.facts)
			t.Logf("1 rule %v, %d rules %v", one, tc.n, many)
			if many > 8*one+20*time.Millisecond {
				t.Fatalf("%d route rules took %v, 1 took %v", tc.n, many, one)
			}
		})
	}
}
