package rules

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// caseVariants returns the 2^len(s) upper/lower case spellings of s.
func caseVariants(s string) []string {
	out := []string{""}
	for _, c := range s {
		var next []string
		for _, p := range out {
			next = append(next, p+strings.ToLower(string(c)), p+strings.ToUpper(string(c)))
		}
		out = next
	}
	return out
}

// countingHeader is a case-insensitive Facts.Header over h that counts
// lookups.
func countingHeader(h http.Header, n *atomic.Int64) func(string) (string, bool) {
	return func(name string) (string, bool) {
		n.Add(1)
		vs := h.Values(name)
		if len(vs) == 0 {
			return "", false
		}
		return strings.Join(vs, ", "), true
	}
}

// The finding's repro: 4 rules, each matching the 64 case spellings of one
// header against one aliased 1023-character glob. The header is looked
// up, and the glob matched, once per Evaluate instead of 256 times.
func TestGlobAliasCaseVariantsMatchedOnce(t *testing.T) {
	pat := "*" + strings.Repeat("a?", 511)
	var b strings.Builder
	for r := 0; r < 4; r++ {
		fmt.Fprintf(&b, "  - name: r%d\n    proxy: web\n    match:\n      headers:\n", r)
		for i, v := range caseVariants("xhdrab") {
			if r == 0 && i == 0 {
				fmt.Fprintf(&b, "        %s: &g '%s'\n", v, pat)
			} else {
				fmt.Fprintf(&b, "        %s: *g\n", v)
			}
		}
		b.WriteString("    actions: [{delay: {ms: 1}}]\n")
	}
	rs := mustRuleSet(t, b.String())
	var n atomic.Int64
	h := http.Header{}
	h.Set("Xhdrab", strings.Repeat("a", 4000))
	f := webReq("GET", "/", nil)
	f.Header = countingHeader(h, &n)
	if got := len(rs.Evaluate(f)); got != 4 {
		t.Fatalf("fired %d rules, want 4", got)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("header looked up %d times, want 1", got)
	}
	// A value the glob does not match: nothing fires, still one lookup.
	n.Store(0)
	h.Set("Xhdrab", "b")
	if got := len(rs.Evaluate(f)); got != 0 {
		t.Fatalf("fired %d rules, want 0", got)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("header looked up %d times, want 1", got)
	}
}

// Case spellings of one header name with different globs still all have
// to match (memoizing by field must not merge different patterns).
func TestGlobCaseVariantsDifferentPatterns(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: r, proxy: web, match: {headers: {x-a: "*1*2*", X-A: "*2*3*"}}, actions: [drop]}
  - {name: s, proxy: web, match: {headers: {x-a: "*2*3*"}}, actions: [drop]}
`)
	h := http.Header{}
	h.Set("X-A", "1 2 3")
	if got := len(rs.Evaluate(webReq("GET", "/", h))); got != 2 {
		t.Fatalf("fired %d, want 2", got)
	}
	h.Set("X-A", "1 2")
	if got := len(rs.Evaluate(webReq("GET", "/", h))); got != 0 {
		t.Fatalf("fired %d, want 0", got)
	}
	h.Set("X-A", "2 3")
	fd := rs.Evaluate(webReq("GET", "/", h))
	if len(fd) != 1 || fd[0].Rule.Name != "s" {
		t.Fatalf("fired %v, want only s", fd)
	}
}

// globRules returns n rules on proxy web, rule i matching path pat(i).
func globRules(n int, pat func(i int) string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: web, match: {path: '%s'}, actions: [drop]}\n", i, pat(i))
	}
	return b.String()
}

// Distinct globs that differ by one character cannot share work, so the
// config-wide budget on their NFA size rejects a config with too many.
func TestGlobBudgetRejectsDistinctGlobs(t *testing.T) {
	long := func(i int) string { return fmt.Sprintf("*%s%d", strings.Repeat("a?", 500), i) }
	words := globNFAWords(long(0), false)
	if words != 16 {
		t.Fatalf("words = %d", words)
	}
	n := MaxGlobWords / words
	if _, err := Load([]byte(evalProxies + globRules(n, long))); err != nil {
		t.Fatalf("at the budget: %v", err)
	}
	_, err := Load([]byte(evalProxies + globRules(n+1, long)))
	if err == nil {
		t.Fatal("over the budget: accepted")
	}
	ve := fieldErrs(t, err)
	if len(ve) != 1 || ve[0].Field != fmt.Sprintf("rules[%d].match.path", n) || !strings.Contains(ve[0].Message, "glob") {
		t.Fatalf("errors = %v", ve)
	}
	// The same 1024 rules with one aliased glob cost it once.
	same := func(int) string { return long(0) }
	if _, err := Load([]byte(evalProxies + globRules(MaxRules, same))); err != nil {
		t.Fatalf("aliased: %v", err)
	}
	// Literal, prefix, suffix and match-all globs are not NFA globs and
	// cost nothing.
	fast := func(i int) string { return fmt.Sprintf("/api/%d/*", i) }
	if _, err := Load([]byte(evalProxies + globRules(MaxRules, fast))); err != nil {
		t.Fatalf("fast-path globs: %v", err)
	}
	// One glob counts once per field it matches.
	var b strings.Builder
	for i := 0; i < n+1; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: web, match: {headers: {x-h%d: '%s'}}, actions: [drop]}\n", i, i, long(0))
	}
	if _, err := Load([]byte(evalProxies + b.String())); err == nil {
		t.Fatal("one glob on many headers over the budget: accepted")
	}
}

func TestGlobNFAWords(t *testing.T) {
	for _, tc := range []struct {
		p    string
		fold bool
		want int
	}{
		{"", false, 0},
		{"*", false, 0},
		{"/a/b", false, 0},
		{"/a/*", false, 0},
		{"*.json", false, 0},
		{"**", false, 0},
		{"/a/*/b", false, 1},
		{"/a/?", false, 1},
		{"localhost", true, 1},
		{strings.Repeat("?", 62), false, 1},
		{strings.Repeat("?", 63), false, 1},
		{strings.Repeat("?", 64), false, 2},
		{"*" + strings.Repeat("a?", 511), false, 16},
		{"a***b*c", false, 1},
	} {
		got := globNFAWords(tc.p, tc.fold)
		if got != tc.want {
			t.Errorf("globNFAWords(%q, %v) = %d, want %d", tc.p, tc.fold, got, tc.want)
		}
		if tc.p == "" {
			continue
		}
		g := MustCompileGlob(tc.p, tc.fold)
		if (g.kind == globNFA) != (got > 0) || (got > 0 && g.words != got) {
			t.Errorf("%q: kind %d words %d, globNFAWords %d", tc.p, g.kind, g.words, got)
		}
	}
}

func TestMatchHeadersPerRuleLimit(t *testing.T) {
	hdrs := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "x-h%d: a, ", i)
		}
		return strings.TrimSuffix(b.String(), ", ")
	}
	rule := func(n int) string {
		return fmt.Sprintf("  - {name: r, proxy: web, match: {headers: {%s}}, actions: [drop]}\n", hdrs(n))
	}
	if _, err := Load([]byte(evalProxies + rule(MaxMatchHeaders))); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	_, err := Load([]byte(evalProxies + rule(MaxMatchHeaders+1)))
	if err == nil {
		t.Fatal("over the limit: accepted")
	}
	ve := fieldErrs(t, err)
	if len(ve) != 1 || ve[0].Field != "rules[0].match.headers" {
		t.Fatalf("errors = %v", ve)
	}
}

// NFA globs see at most MaxGlobMatchBytes of input: a longer value does
// not match them. Literal, prefix, suffix and match-all globs still
// match values of any length.
func TestGlobInputCap(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: nfa, proxy: web, match: {path: "/a/*/b*"}, actions: [drop]}
  - {name: prefix, proxy: web, match: {path: "/a/*"}, actions: [drop]}
  - {name: hdr, proxy: web, match: {headers: {x-a: "*?"}}, actions: [drop]}
  - {name: hdr-all, proxy: web, match: {headers: {x-a: "*"}}, actions: [drop]}
  - {name: host, proxy: web, match: {host: "API.*"}, actions: [drop]}
`)
	names := func(f *Facts) string {
		var s []string
		for _, fd := range rs.Evaluate(f) {
			s = append(s, fd.Rule.Name)
		}
		return strings.Join(s, ",")
	}
	h := http.Header{}
	h.Set("X-A", strings.Repeat("v", MaxGlobMatchBytes))
	f := webReq("GET", "/a/x/b"+strings.Repeat("c", MaxGlobMatchBytes-len("/a/x/b")), h)
	if got := names(f); got != "nfa,prefix,hdr,hdr-all,host" {
		t.Fatalf("at the cap: %q", got)
	}
	h.Set("X-A", strings.Repeat("v", MaxGlobMatchBytes+1))
	f = webReq("GET", "/a/x/b"+strings.Repeat("c", MaxGlobMatchBytes), h)
	f.Host = "api." + strings.Repeat("h", MaxGlobMatchBytes)
	if got := names(f); got != "prefix,hdr-all" {
		t.Fatalf("over the cap: %q", got)
	}
}

// A worst-case variant: 1024 rules matching one aliased 1023-character
// path glob. Allowed (it is one glob), and a path over the cap does not
// match it.
func TestGlobAliasedPathRules(t *testing.T) {
	var b strings.Builder
	fmt.Fprintf(&b, "  - {name: r0, proxy: web, match: {path: &p '/*%s'}, actions: [drop]}\n", strings.Repeat("a?", 511))
	for i := 1; i < MaxRules; i++ {
		fmt.Fprintf(&b, "  - {name: r%d, proxy: web, match: {path: *p}, actions: [drop]}\n", i)
	}
	rs := mustRuleSet(t, b.String())
	if got := len(rs.Evaluate(webReq("GET", "/"+strings.Repeat("a", 2000), nil))); got != MaxRules {
		t.Fatalf("fired %d", got)
	}
	if got := len(rs.Evaluate(webReq("GET", "/"+strings.Repeat("a", 200_000), nil))); got != 0 {
		t.Fatalf("fired %d over the cap", got)
	}
}

// routeKey copies at most maxRouteKeyLen bytes and keeps the keys it
// always had: the first maxRouteKeyLen bytes of the full key.
func TestRouteKeyTruncation(t *testing.T) {
	for _, n := range []int{0, 1, 100, 250, 251, 252, 253, 254, 255, 256, 300, 1 << 20} {
		p := "/" + strings.Repeat("é", n)
		f := &Facts{Protocol: ProtocolHTTP, Method: "GET", Path: p}
		want := "GET " + p
		if len(want) > maxRouteKeyLen {
			want = want[:maxRouteKeyLen]
		}
		if got := routeKey(f); got != want {
			t.Fatalf("http n=%d: %q, want %q", n, got, want)
		}
		f = &Facts{Protocol: ProtocolGRPC, GRPCService: "pkg.S", GRPCMethod: p}
		want = "/pkg.S/" + p
		if len(want) > maxRouteKeyLen {
			want = want[:maxRouteKeyLen]
		}
		if got := routeKey(f); got != want {
			t.Fatalf("grpc n=%d: %q, want %q", n, got, want)
		}
		f = &Facts{Protocol: ProtocolGRPC, GRPCService: p}
		want = "/" + p + "/"
		if len(want) > maxRouteKeyLen {
			want = want[:maxRouteKeyLen]
		}
		if got := routeKey(f); got != want {
			t.Fatalf("grpc service n=%d: %q, want %q", n, got, want)
		}
	}
	if got := routeKey(&Facts{Protocol: ProtocolTCP}); got != "" {
		t.Fatalf("tcp: %q", got)
	}
}
