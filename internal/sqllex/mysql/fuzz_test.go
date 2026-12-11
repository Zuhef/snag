package mysql

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// fuzzSeeds are statements recorded against mysqld plus the multi-byte
// charset cases whose trail byte is a backtick or a backslash.
var fuzzSeeds = []string{
	"SELECT 1", "SELECT 'a''b'", `SELECT 'a\'b'`, `SELECT "pw"`, "SELECT `a``b`", "_utf8mb4'x'", "X'41'",
	"SELECT 0x41, 0b01, 1.5e-3, 1e5abc", "# c\nSELECT 1", "SELECT 1 --c", "SELECT 1 -- c", "SELECT 1 --\x01x",
	"/*!80000 'x' */", "/*! 'a*/MARKER' */", "/*!99999 'a*/MARKER' */", "/*+ QB_NAME(`a*/b`) */ 'MARKER', `c`",
	"/*!99999 /* */ ' */ 'MARKER', ' '", "/* 'a*/ 'MARKER'", "/*M! COMMIT */", "BEGIN NOT ATOMIC", "CREATE TEMPORARY TABLE t",
	"SELECT \x81\x60, 'MARKER'", "SELECT `a\x81\x60b`, 'MARKER'", "\xe4\xb8\x81\x60\x2c\x27MARKER\x27",
	"SELECT '\x95\x5c', 'MARKER'", "SELECT '\xa5\x5c', 'MARKER'", "SELECT `\x95\x5c`, 'MARKER'", "SELECT \x95\x5c', 'MARKER'",
	"SELECT 'a", "SELECT `a", "SELECT /* a", "a--/**/b", "\x00\x1b[31m\x7f",
	"SELECT 1 /*!/*/ , ' */ , ' MARKER ' */", "SELECT 1 AS [x'], 'MARKER' AS [y']", "SELECT 1 /*! AS [a*/ ' ] */ , ' MARKER '",
	"1", "99999 1", "000001", "SELECT .5e-- 0, '\nMARKER'", "SELECT 2 /*!1.e*/* ' */ 3, 'MARKER' */",
	"SELECT @a`, 'MARKER' AS m, 1 AS `b`", "BEGIN--;",
}

func addSeeds(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s, "MARKER")
	}
}

// checkMarker asserts the high-byte rule: when a byte >= 0x80 comes before
// every "marker" in the input, the output has none.
func checkMarker(t *testing.T, in, out string) {
	t.Helper()
	hb := strings.IndexFunc(in, func(r rune) bool { return r >= utf8.RuneSelf })
	m := strings.Index(strings.ToLower(in), "marker")
	if hb >= 0 && (m < 0 || hb < m) && strings.Contains(strings.ToLower(out), "marker") {
		t.Fatalf("marker after a byte >= 0x80 survived: %q -> %q", in, out)
	}
}

// inLiteral builds inputs where MARKER is inside a quoted literal under
// both backslash readings, or behind a byte >= 0x80: the prefix cannot
// open a comment, identifier or literal, and the quote char appears in
// the body only doubled or behind a backslash. It also puts the prefix in
// an executable comment or hint that ends in /, where the server opens a
// nested comment that hides a decoy quote before MARKER's literal, and
// before a '.' number with a bare e, where mysqld swallows the - of -- or
// the * of */, and before @a` or @a{`, which under SET NAMES swe7 is one
// name, so the backtick opens no identifier.
func inLiteral(prefix, body string) []string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= utf8.RuneSelf, strings.ContainsRune("'\"`#-/*\\mM", r):
			return -1
		}
		return r
	}, prefix)
	noM := strings.Map(func(r rune) rune {
		if r == 'm' || r == 'M' {
			return -1
		}
		return r
	}, prefix)
	host := strings.TrimRight(clean, "@") // @@a is a system variable
	var out []string
	for _, q := range []string{"'", `"`} {
		b := strings.ReplaceAll(body, q, q+q)
		esc := strings.ReplaceAll(body, q, `\`+q)
		for _, intro := range []string{"", "_utf8mb4", "N", "X", " "} {
			out = append(out,
				clean+intro+q+b+"MARKER"+q+noM,
				clean+intro+q+esc+"MARKER"+q+noM,
				clean+intro+q+`\`+q+"MARKER"+q+noM,
			)
		}
		out = append(out, clean+" .5e-- 0, "+q+"\n"+b+"MARKER"+q+noM,
			host+"@a`, "+q+b+"MARKER"+q+" `", host+"@a{`, "+q+b+"MARKER"+q+" `")
		out = append(out, noM+"\x81"+body+q+"MARKER"+q, noM+"\x81"+body+"MARKER")
		for _, open := range []string{"/*!", "/*M!", "/*+"} {
			out = append(out, open+clean+"/*/ "+q+" */ , "+q+"MARKER"+q+" */",
				open+clean+" 1.e*/* "+q+" */ , "+q+"MARKER"+q+" */")
		}
	}
	return out
}

func checkNoMarker(t *testing.T, in, out string) {
	t.Helper()
	if strings.Contains(strings.ToLower(out), "marker") {
		t.Fatalf("literal or post-0x80 MARKER survived: %q -> %q", in, out)
	}
}

// clean reports whether s is printable ASCII and spaces only, with no
// leading or trailing space and, outside backtick identifiers, no double
// space.
func clean(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return !strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ") && (strings.Contains(s, "`") || !strings.Contains(s, "  "))
}

func FuzzNormalize(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, in := range []string{a, a + b} {
			got := Normalize(in, 0)
			if !clean(got) {
				t.Fatalf("Normalize(%q) = %q: control, non-ASCII or untrimmed", in, got)
			}
			if again := Normalize(got, 0); again != got {
				t.Fatalf("not idempotent: %q -> %q -> %q", in, got, again)
			}
			checkMarker(t, in, got)
			for _, max := range []int{1, 2, 10, 64} {
				cut := Normalize(in, max)
				if utf8.RuneCountInString(cut) > max || !clean(strings.TrimSuffix(cut, "…")) {
					t.Fatalf("Normalize(%q, %d) = %q", in, max, cut)
				}
				if cut != got && (!strings.HasSuffix(cut, "…") || !strings.HasPrefix(got, strings.TrimSuffix(cut, "…"))) {
					t.Fatalf("Normalize(%q, %d) = %q is not a cut of %q", in, max, cut, got)
				}
			}
		}
		for _, in := range inLiteral(a, b) {
			checkNoMarker(t, in, Normalize(in, 0))
		}
	})
}

func FuzzFingerprint(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, in := range []string{a, a + b} {
			got := Fingerprint(in)
			if len(got) > maxFingerprint || !clean(got) || strings.ToLower(got) != got {
				t.Fatalf("Fingerprint(%q) = %q", in, got)
			}
			if again := Fingerprint(got); again != got {
				t.Fatalf("not idempotent: %q -> %q -> %q", in, got, again)
			}
			checkMarker(t, in, got)
		}
		for _, in := range inLiteral(a, b) {
			checkNoMarker(t, in, Fingerprint(in))
		}
	})
}

func FuzzClassify(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, a, b string) {
		switch got := Classify(a + b); got {
		case Commit, Implicit, Other, Unclassified:
		default:
			t.Fatalf("Classify(%q) = %q", a+b, got)
		}
		// A high byte, an executable comment or a second statement undoes Commit and Implicit.
		if got := Classify(a + b); got == Commit || got == Implicit {
			tails := []string{"\x80"}
			if !strings.Contains(a+b, "/*") { // an unclosed comment would swallow the tail
				tails = append(tails, "\n/*! */", "\n; x")
			}
			for _, tail := range tails {
				if in := a + b + tail; Classify(in) != Unclassified {
					t.Fatalf("Classify(%q) = %q, want unclassified", in, Classify(in))
				}
			}
		}
		// The server drops trailing ';' and charset whitespace (bytes >= 0x80
		// in some charsets) before lexing, so the shorter text's class must
		// not turn into Other.
		for _, in := range []string{a, a + b} {
			trim := strings.TrimRightFunc(in, func(r rune) bool { return r >= utf8.RuneSelf || strings.ContainsRune("; \t\n\v\f\r", r) })
			if got, short := Classify(in), Classify(trim); got == Other && (short == Commit || short == Implicit) {
				t.Fatalf("Classify(%q) = %q, but %q after the trailing strip", in, got, short)
			}
		}
		// Leading whitespace and ordinary comments, then an executable
		// comment: always unclassified.
		lead := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\t' {
				return r
			}
			return -1
		}, a)
		for _, open := range []string{"/*!", "/*M!", "/*!80000"} {
			for _, pre := range []string{lead, lead + "/* c */ ", "# c\n" + lead, "-- c\n"} {
				if in := pre + open + b; Classify(in) != Unclassified {
					t.Fatalf("Classify(%q) = %q, want unclassified", in, Classify(in))
				}
			}
		}
	})
}
