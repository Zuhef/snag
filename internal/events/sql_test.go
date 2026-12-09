package events

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeSQL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"SELECT 1", "SELECT ?"},
		{"select * from t1 where id = 42", "select * from t1 where id = ?"},
		{"SELECT 'abc', 'it''s', ''", "SELECT ?, ?, ?"},
		{"SELECT E'a\\'b\\\\', e'x'", "SELECT ?, ?"},
		{"SELECT $$a 'b' c$$, $tag$ x $$ y $tag$", "SELECT ?, ?"},
		{"SELECT $1, $23 FROM t WHERE a = $2", "SELECT $1, $23 FROM t WHERE a = $2"},
		{"SELECT 3.14, .5, 1e10, 2.5E-3, 1_000, 0x1F, 0o17, 0b101", "SELECT ?, ?, ?, ?, ?, ?, ?, ?"},
		{"SELECT -5", "SELECT -?"},
		{"SELECT t1.c2, x2y FROM s3.t4", "SELECT t1.c2, x2y FROM s3.t4"},
		{"SELECT 1 -- comment 'x'\n, 2", "SELECT ? , ?"},
		{"SELECT /* a /* nested */ still comment */ 1", "SELECT ?"},
		{"  SELECT\n\t  1  \r\n ", "SELECT ?"},
		{`SELECT "Weird ""Col""", "a b" FROM "T1"`, `SELECT "Weird ""Col""", "a b" FROM "T1"`},
		{"SELECT B'0101', X'1F', N'text', U&'d\\0061t'", "SELECT ?, ?, ?, ?"},
		{"SELECT name'lit'", "SELECT name?"},
		{"SELECT foo$bar, $", "SELECT foo$bar, $"},
		{"SELECT 'unterminated", "SELECT ?"},
		{"SELECT $q$ never closed", "SELECT ?"},
		{"SELECT /* never closed", "SELECT"},
		{`SELECT "x FROM t WHERE pw = 'hunter2'`, "SELECT ?"},
		{`SELECT "ok", "a""b" , "open 'secret' 42`, `SELECT "ok", "a""b" , ?`},
		{"SELECT \"a\nb\"", `SELECT "a b"`},
		{"SELECT 1::int4, 2.0::numeric", "SELECT ?::int4, ?::numeric"},
		{"a\x00b", "a b"},
		{"SELECT '\xff'", "SELECT ?"},
		{"SELECT \xff", "SELECT �"},
		{"INSERT INTO t VALUES (1, 'x', NULL), (2, 'y', TRUE)", "INSERT INTO t VALUES (?, ?, NULL), (?, ?, TRUE)"},
		{"", ""},
		{"   ", ""},
	}
	for _, c := range cases {
		if got := NormalizeSQL(c.in, 0); got != c.want {
			t.Errorf("NormalizeSQL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeSQLTruncate(t *testing.T) {
	in := "SELECT a, b, c FROM some_table WHERE x = 'secret' AND y = 123"
	full := NormalizeSQL(in, 0)
	if full != "SELECT a, b, c FROM some_table WHERE x = ? AND y = ?" {
		t.Fatalf("full = %q", full)
	}
	if got := NormalizeSQL(in, utf8.RuneCountInString(full)); got != full {
		t.Fatalf("exact max: %q", got)
	}
	got := NormalizeSQL(in, 10)
	if utf8.RuneCountInString(got) > 10 || !strings.HasSuffix(got, "…") {
		t.Fatalf("max 10: %q", got)
	}
	if got != "SELECT a,…" {
		t.Fatalf("max 10: %q", got)
	}
	if got := NormalizeSQL(in, 1); got != "…" {
		t.Fatalf("max 1: %q", got)
	}
	// Multi-byte runes count as one.
	if got := NormalizeSQL("SELECT ünïcödé_cölumn FROM t", 12); utf8.RuneCountInString(got) > 12 || !utf8.ValidString(got) {
		t.Fatalf("runes: %q", got)
	}
	// 200 is the engine's limit; a huge input must be cheap and bounded.
	huge := "SELECT " + strings.Repeat("col, ", 1<<20)
	if got := NormalizeSQL(huge, 200); utf8.RuneCountInString(got) != 200 {
		t.Fatalf("huge: %d runes", utf8.RuneCountInString(got))
	}
}

// stripQuotedIdents replaces balanced "..." spans (with "" escapes) in a
// normalized string by a neutral identifier, so text on either side cannot
// join into "--" or "/*"; a span cut by truncation runs to the end.
func stripQuotedIdents(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			b.WriteByte(s[i])
			continue
		}
		b.WriteByte('I')
		j := i + 1
		for ; j < len(s); j++ {
			if s[j] == '"' {
				if j+1 < len(s) && s[j+1] == '"' {
					j++
					continue
				}
				break
			}
		}
		i = j
	}
	return b.String()
}

func checkNormalized(t *testing.T, in string, max int) {
	t.Helper()
	got := NormalizeSQL(in, max)
	if !utf8.ValidString(got) {
		t.Fatalf("invalid UTF-8 for %q: %q", in, got)
	}
	if max > 0 && utf8.RuneCountInString(got) > max {
		t.Fatalf("too long for %q (max %d): %q", in, max, got)
	}
	for _, r := range got {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
			t.Fatalf("control char %U in %q (input %q)", r, got, in)
		}
	}
	// Outside quoted identifiers no literal or comment may survive.
	rest := stripQuotedIdents(got)
	if strings.ContainsAny(rest, "'") || strings.Contains(rest, "--") || strings.Contains(rest, "/*") {
		t.Fatalf("literal or comment survived for %q: %q", in, got)
	}
	if strings.HasPrefix(got, " ") || strings.HasSuffix(got, " ") {
		t.Fatalf("whitespace not trimmed for %q: %q", in, got)
	}
	if !strings.ContainsRune(in, '"') && strings.Contains(got, "  ") {
		t.Fatalf("whitespace not collapsed for %q: %q", in, got)
	}
	if max <= 0 {
		if again := NormalizeSQL(got, 0); again != got {
			t.Fatalf("not idempotent for %q: %q -> %q", in, got, again)
		}
	}
}

func FuzzNormalizeSQL(f *testing.F) {
	seeds := []string{
		"SELECT 1", "SELECT 'a''b'", "E'\\''", "$$x$$", "$a$ $b$ $a$", "$1", "1.5e-3",
		"/* /* */ */", "-- x", "\"q\"\"q\"", "\"open 'x' 1", "\"a\" 'b' \"c", "-0-\"-00-\"-0", "U&'x'", "0x", "1..2", "x$", "\xff\xfe", "é'ü'",
		"SELECT * FROM t WHERE a IN (1,2,3) AND b = 'x' -- trailing",
		"SELECT 'O\\'Brien', 'x'", "N'a\\' b '", "'c:\\\\' 1",
	}
	for _, s := range seeds {
		f.Add(s, 0)
		f.Add(s, 5)
	}
	f.Fuzz(func(t *testing.T, in string, max int) {
		if max > 1<<16 {
			max = 1 << 16
		}
		checkNormalized(t, in, max)
		checkNormalized(t, in, 0)
	})
}

// With standard_conforming_strings=off a backslash escapes a quote inside a
// plain literal, so the two lexings disagree about where the literal ends.
// No fragment of either lexing's literals may reach the output.
func TestNormalizeSQLBackslashAmbiguity(t *testing.T) {
	cases := []struct{ in, want string }{
		{`SELECT * FROM u WHERE name = 'O\'Brien' AND ssn = '123-45-6789'`, `SELECT * FROM u WHERE name = ?`},
		{`SELECT 'a\' secret '`, `SELECT ?`},
		{`SELECT N'a\' secret ', 1`, `SELECT ?`},
		// Same end under both lexings: normal handling continues.
		{`SELECT 'a\_%', 'b\\', 1`, `SELECT ?, ?, ?`},
		{`SELECT E'x\'y', 'z'`, `SELECT ?, ?`},
	}
	for _, c := range cases {
		got := NormalizeSQL(c.in, 0)
		if got != c.want {
			t.Errorf("NormalizeSQL(%q) = %q, want %q", c.in, got, c.want)
		}
		for _, leak := range []string{"Brien", "secret", "123", "6789"} {
			if strings.Contains(got, leak) {
				t.Errorf("NormalizeSQL(%q) leaked %q: %q", c.in, leak, got)
			}
		}
	}
}

// Places where the Postgres 16 lexer splits tokens differently from a
// naive one. NormalizeSQL must follow Postgres, or literal text leaks.
func TestNormalizeSQLPostgresLexing(t *testing.T) {
	cases := []struct{ in, want string }{
		// A -- comment ends at \r as well as \n.
		{"SELECT 1 --x\r, 'a\nSECRET1 b' AS lit;", "SELECT ? , ? AS lit;"},
		{"SELECT 1 --x\r\n, 'SECRET1'", "SELECT ? , ?"},
		// Bytes >= 0x80, including C1 controls, start and continue an
		// identifier, as does $ after the first character, so no dollar
		// quote or E'' prefix starts inside it. C1 controls are shown as
		// U+FFFD.
		{"SELECT 1 AS x\u0085$$, '$$ SECRET2' AS lit;", "SELECT ? AS x\ufffd$$, ? AS lit;"},
		{"SELECT \u0085$$, '$$ SECRET2'", "SELECT \ufffd$$, ?"},
		{"SELECT x\u0085E'a\\' , ' SECRET2 '", "SELECT x\ufffdE?"},
		{"SELECT a\u0085b, \u009f1", "SELECT a\ufffdb, \ufffd1"},
		// Postgres 16 accepts _ right after a radix prefix.
		{"SELECT 0x_DEADBEEF AS a, 0b_1010 AS b, 0o_777 AS c;", "SELECT ? AS a, ? AS b, ? AS c;"},
		{"SELECT 0x_1F_2E, 0X_a", "SELECT ?, ?"},
	}
	for _, c := range cases {
		got := NormalizeSQL(c.in, 0)
		if got != c.want {
			t.Errorf("NormalizeSQL(%q) = %q, want %q", c.in, got, c.want)
		}
		for _, leak := range []string{"SECRET1", "SECRET2", "DEADBEEF", "1010", "777", "1F_2E"} {
			if strings.Contains(c.want, leak) {
				continue
			}
			if strings.Contains(got, leak) {
				t.Errorf("NormalizeSQL(%q) leaked %q: %q", c.in, leak, got)
			}
		}
		checkNormalized(t, c.in, 0)
	}
}
