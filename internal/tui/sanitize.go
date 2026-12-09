package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// clean turns an untrusted string (anything that came from the server,
// from proxied traffic, from the editor or from the OS) into plain,
// single-line text that is safe to put on a terminal:
//
//   - invalid UTF-8 becomes U+FFFD;
//   - ANSI escape sequences (CSI, OSC, DCS, SOS, PM, APC, and their C1
//     single-byte introducers) are removed whole;
//   - every remaining C0 control, DEL and C1 control is dropped, except
//     that tab, newline and carriage return become a space;
//   - every Unicode format character (category Cf: bidi embeddings and
//     overrides U+202A..U+202E, isolates U+2066..U+2069, LRM/RLM, zero
//     width joiners, BOM, soft hyphen...) is dropped;
//   - line and paragraph separators become a space;
//   - at most maxMarks combining marks follow a character, so a short
//     string cannot carry thousands of zero-width code points into one
//     cell.
//
// The result never contains a byte below 0x20, 0x7f, a C1 code point or
// a Cf code point, so it renders as exactly the text it shows.
func clean(s string) string {
	if s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = stripEscapes(s)
	var b strings.Builder
	b.Grow(len(s))
	marks := 0
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
			marks = 0
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// C0, DEL, C1: drop.
		case unicode.Is(unicode.Cf, r):
			// Format characters, including every bidi control.
		case unicode.In(r, unicode.Mn, unicode.Me):
			if marks < maxMarks {
				b.WriteRune(r)
				marks++
			}
		default:
			b.WriteRune(r)
			marks = 0
		}
	}
	return b.String()
}

// maxMarks is the number of combining marks kept after one character;
// real text needs far fewer.
const maxMarks = 8

// stripEscapes removes escape sequences from s, which must be valid UTF-8.
// It handles 7-bit introducers (ESC [, ESC ], ESC P, ESC X, ESC ^, ESC _,
// and two-byte ESC sequences) as well as their C1 forms (U+009B CSI,
// U+009D OSC, U+0090 DCS, U+0098 SOS, U+009E PM, U+009F APC). Strings
// are terminated by BEL or ST (ESC \ or U+009C); an unterminated string
// swallows the rest of the input, which is the safe choice.
func stripEscapes(s string) string {
	if !strings.ContainsAny(s, "\x1b\u0090\u0098\u009b\u009d\u009e\u009f") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == 0x1b:
			if i+1 >= len(rs) {
				return b.String()
			}
			n := rs[i+1]
			switch n {
			case '[':
				i = skipCSI(rs, i+2)
			case ']', 'P', 'X', '^', '_':
				i = skipString(rs, i+2)
			default:
				// ESC followed by intermediates (0x20..0x2f) and one
				// final byte, or a single-character sequence.
				j := i + 1
				for j < len(rs) && rs[j] >= 0x20 && rs[j] <= 0x2f {
					j++
				}
				i = j // skip the final byte too (loop increments past it)
			}
		case r == 0x9b:
			i = skipCSI(rs, i+1)
		case r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f:
			i = skipString(rs, i+1)
		default:
			b.WriteRune(r)
		}
	}
	// ansi.Strip handles anything this scanner left behind (it never adds
	// characters), keeping both layers in agreement.
	return ansi.Strip(b.String())
}

// skipCSI returns the index of the final byte of a control sequence whose
// parameters start at i (or len(rs)-1 when it is unterminated).
func skipCSI(rs []rune, i int) int {
	for ; i < len(rs); i++ {
		r := rs[i]
		if r >= 0x40 && r <= 0x7e {
			return i
		}
		if r < 0x20 || r > 0x7e {
			// Not a valid CSI byte: abort the sequence here and let the
			// main loop deal with this rune.
			return i - 1
		}
	}
	return len(rs) - 1
}

// skipString returns the index of the last rune of a control string (OSC,
// DCS, SOS, PM, APC) starting at i, terminated by BEL, ST or ESC \.
func skipString(rs []rune, i int) int {
	for ; i < len(rs); i++ {
		switch rs[i] {
		case 0x07, 0x9c:
			return i
		case 0x1b:
			if i+1 < len(rs) && rs[i+1] == '\\' {
				return i + 1
			}
			return i
		}
	}
	return len(rs) - 1
}

// width is the number of terminal cells s occupies. s must be clean.
func width(s string) int {
	return ansi.StringWidthWc(s)
}

// fit cleans s and makes it exactly w cells wide: shorter text is padded
// with spaces, longer text is cut and ends with an ellipsis.
func fit(s string, w int) string {
	return pad(trunc(clean(s), w), w)
}

// trunc cuts an already clean string to at most w cells, ending with "…"
// when it had to cut.
func trunc(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	return ansi.TruncateWc(s, w-1, "") + "…"
}

// pad right-pads an already clean string with spaces to w cells.
func pad(s string, w int) string {
	if n := w - width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

// short cleans and truncates s to at most w cells without padding.
func short(s string, w int) string {
	return trunc(clean(s), w)
}
