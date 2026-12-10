package rules

import (
	"strings"
	"testing"
	"time"
	"unicode"
)

// globOracle is a straightforward DP matcher with the same semantics as
// Glob (runes, '*' any run, '?' one rune, invalid UTF-8 as U+FFFD).
func globOracle(pattern, s string, fold bool) bool {
	p := []rune(pattern)
	t := []rune(s)
	if fold {
		for i, r := range p {
			if r != '*' && r != '?' {
				p[i] = unicode.ToLower(r)
			}
		}
		for i, r := range t {
			t[i] = unicode.ToLower(r)
		}
	}
	// dp[j] = p[:i] matches t[:j]
	dp := make([]bool, len(t)+1)
	dp[0] = true
	for i := 1; i <= len(p); i++ {
		next := make([]bool, len(t)+1)
		if p[i-1] == '*' {
			next[0] = dp[0]
		}
		for j := 1; j <= len(t); j++ {
			switch p[i-1] {
			case '*':
				next[j] = dp[j] || next[j-1]
			case '?':
				next[j] = dp[j-1]
			default:
				next[j] = dp[j-1] && p[i-1] == t[j-1]
			}
		}
		dp = next
	}
	return dp[len(t)]
}

func TestGlobCases(t *testing.T) {
	cases := []struct {
		pattern, s string
		fold, want bool
	}{
		{"", "", false, true},
		{"", "a", false, false},
		{"*", "", false, true},
		{"*", "anything/at/all", false, true},
		{"**", "x", false, true},
		{"?", "", false, false},
		{"?", "a", false, true},
		{"?", "é", false, true},
		{"?", "ab", false, false},
		{"a*", "a", false, true},
		{"a*", "abc", false, true},
		{"a*", "ba", false, false},
		{"*c", "abc", false, true},
		{"*c", "abd", false, false},
		{"a*c", "ac", false, true},
		{"a*c", "abbbc", false, true},
		{"a*c", "abbbcd", false, false},
		{"/v1/charges*", "/v1/charges/ch_123", false, true},
		{"/v1/*/refunds", "/v1/charges/refunds", false, true},
		{"/v1/*/refunds", "/v1/a/b/refunds", false, true},
		{"/v1/?/x", "/v1/ab/x", false, false},
		{"*a*a*a*b", strings.Repeat("a", 50), false, false},
		{"*a*a*a*b", strings.Repeat("a", 50) + "b", false, true},
		{"*.example.com", "API.Example.COM", true, true},
		{"*.example.com", "API.Example.COM", false, false},
		{"Exact", "exact", true, true},
		{"Exact", "exact", false, false},
		{"a?c*", "abcdef", false, true},
		{"x\xffy", "x\xfey", false, true},      // both invalid bytes are U+FFFD
		{"k:\uFFFD*", "k:\xfe:1", false, true}, // a literal U+FFFD matches an invalid byte
		{"k:\uFFFD", "k:\xef\xbf\xbd", false, true},
		{"日本*", "日本語", false, true},
		{"*語", "日本語", false, true},
		{"[a]", "[a]", false, true}, // no character classes
		{"\\*", "\\x", false, true}, // no escapes
	}
	for _, tc := range cases {
		g, err := CompileGlob(tc.pattern, tc.fold)
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Match(tc.s); got != tc.want {
			t.Errorf("glob %q (fold=%v) on %q = %v, want %v", tc.pattern, tc.fold, tc.s, got, tc.want)
		}
		if o := globOracle(tc.pattern, tc.s, tc.fold); o != tc.want {
			t.Errorf("oracle disagrees on %q %q", tc.pattern, tc.s)
		}
	}
}

func TestGlobMultiWord(t *testing.T) {
	// Patterns longer than 63 tokens use the multi-word NFA.
	p := strings.Repeat("a?", 40) + "*" + strings.Repeat("b", 30) + "*"
	s := strings.Repeat("ax", 40) + "zz" + strings.Repeat("b", 30) + "tail"
	g := MustCompileGlob(p, false)
	if !g.Match(s) || !globOracle(p, s, false) {
		t.Fatal("expected match")
	}
	if g.Match(s[:len(s)-40]) {
		t.Fatal("unexpected match")
	}
	if g.String() != p {
		t.Fatal("String()")
	}
}

func TestGlobLinearTime(t *testing.T) {
	p := strings.Repeat("*a", MaxGlobLen/2-1) + "*b"
	g := MustCompileGlob(p, false)
	s := strings.Repeat("a", 100_000)
	start := time.Now()
	if g.Match(s) {
		t.Fatal("unexpected match")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("pathological glob took %v", d)
	}
	if _, err := CompileGlob(strings.Repeat("a", MaxGlobLen+1), false); err == nil {
		t.Fatal("overlong glob accepted")
	}
}

func FuzzGlob(f *testing.F) {
	for _, s := range [][2]string{
		{"a*b?c", "axxbyc"}, {"*", ""}, {"?*?", "ab"}, {"*.Example.com", "x.example.COM"},
		{"x\xffy*", "x\xfey"}, {strings.Repeat("a*", 40), strings.Repeat("a", 90)},
	} {
		f.Add(s[0], s[1], false)
		f.Add(s[0], s[1], true)
	}
	f.Fuzz(func(t *testing.T, pattern, s string, fold bool) {
		if len(pattern) > 200 || len(s) > 400 {
			return
		}
		g, err := CompileGlob(pattern, fold)
		if err != nil {
			return
		}
		if got, want := g.Match(s), globOracle(pattern, s, fold); got != want {
			t.Fatalf("glob %q fold=%v on %q: got %v, oracle %v", pattern, fold, s, got, want)
		}
	})
}
