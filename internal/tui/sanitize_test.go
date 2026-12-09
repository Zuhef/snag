package tui

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// assertPlain fails when s contains anything but printable text and
// newlines: escape sequences, C0/DEL/C1 controls or format characters.
func assertPlain(t *testing.T, what, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Fatalf("%s: invalid UTF-8: %q", what, s)
	}
	for i, r := range s {
		switch {
		case r == '\n':
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
			t.Fatalf("%s: control character %U at byte %d in %q", what, r, i, s)
		case unicode.Is(unicode.Cf, r):
			t.Fatalf("%s: format character %U at byte %d in %q", what, r, i, s)
		case r == '\u2028' || r == '\u2029':
			t.Fatalf("%s: line separator %U in %q", what, r, s)
		}
	}
}

// hostile holds strings that try to escape plain-text rendering.
var hostile = []string{
	"\x1b[2J\x1b[H pwned",
	"\x1b]0;evil title\x07name",
	"\x1b]52;c;ZXZpbA==\x1b\\clipboard",
	"\x1b]8;;http://evil.example/\x1b\\link\x1b]8;;\x1b\\",
	"\x1bP+q544e\x1b\\dcs",
	"\u009b31mC1-CSI",
	"\u009d0;t\u009cC1-OSC",
	"a\u202eevil\u202cb",
	"\u2066iso\u2069\u200e\u200f\u061c\ufeffzw\u200dj",
	"line1\nline2\rline3\ttab\u2028sep",
	"nul\x00bell\x07bs\x08del\x7f",
	"\xff\xfe invalid utf8 \xc3",
	"SELECT '\x1b[31m' FROM t; -- \x1b[?1049h",
	"/v1/charges?\x1b[6n",
	"\x1b", "\x1b[", "\x1b]unterminated",
	strings.Repeat("宽", 50),
}

func TestCleanStripsEverythingDangerous(t *testing.T) {
	for _, s := range hostile {
		got := clean(s)
		assertPlain(t, "clean", got)
		if strings.Contains(got, "\n") {
			t.Errorf("clean(%q) kept a newline: %q", s, got)
		}
	}
}

func TestCleanKeepsText(t *testing.T) {
	cases := map[string]string{
		"plain":                           "plain",
		"\x1b[31mred\x1b[0m":              "red",
		"a\x1b]0;title\x07b":              "ab",
		"a\x1b]52;c;Zm9v\x1b\\b":          "ab",
		"x\u202ey":                        "xy",
		"tab\there":                       "tab here",
		"two\nlines":                      "two lines",
		"\u009b1mbold":                    "bold",
		"café 東京":                         "café 東京",
		"UPDATE t SET a = '?' WHERE id=?": "UPDATE t SET a = '?' WHERE id=?",
		"\xff":                            "�",
		"esc\x1bcRIS":                     "escRIS",
	}
	for in, want := range cases {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFitWidth(t *testing.T) {
	for _, s := range append(hostile, "", "short", "exactly-ten") {
		for _, w := range []int{0, 1, 2, 5, 10, 33} {
			got := fit(s, w)
			assertPlain(t, "fit", got)
			if width(got) != w {
				t.Errorf("fit(%q, %d) is %d cells wide: %q", s, w, width(got), got)
			}
		}
	}
	if got := fit("abcdefghij", 5); got != "abcd…" {
		t.Errorf("fit truncation = %q", got)
	}
	if got := fit("宽宽宽", 4); width(got) != 4 || !strings.Contains(got, "…") {
		t.Errorf("wide truncation = %q (%d cells)", got, width(got))
	}
}

func FuzzClean(f *testing.F) {
	for _, s := range hostile {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := clean(s)
		assertPlain(t, "clean", got)
		if strings.Contains(got, "\n") {
			t.Fatalf("newline survived: %q", got)
		}
		for _, w := range []int{0, 1, 7, 40} {
			if fw := width(fit(s, w)); fw != w {
				t.Fatalf("fit(%q, %d) width %d", s, w, fw)
			}
		}
	})
}
