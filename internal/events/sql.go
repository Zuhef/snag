package events

import (
	"strings"
	"unicode/utf8"
)

// NormalizeSQL turns a SQL statement into a short, literal-free form that
// is safe to record:
//
//   - string literals ('...' with doubled-quote escapes; E'...' with backslash
//     escapes; B'...', X'...', N'...', U&'...') become ?. A plain or N'...'
//     literal whose end depends on standard_conforming_strings (a backslash
//     before a quote) turns the rest of the statement into ?, so no literal
//     text leaks whichever setting the server uses
//   - dollar-quoted strings ($$...$$, $tag$...$tag$) become ?
//   - numeric literals (integers, decimals, exponents, 0x/0o/0b forms,
//     _ separators, including 0x_1F) become ?, but digits inside
//     identifiers (t1) and positional parameters ($1) are kept
//   - -- line comments (ending at \n or \r) and /* */ block comments
//     (nested) are removed
//   - runs of ASCII whitespace and control characters collapse to one
//     space; leading and trailing whitespace is dropped
//   - invalid UTF-8 becomes U+FFFD
//
// Token boundaries follow the Postgres 16 lexer: every byte >= 0x80 and $
// continue an identifier (a C1 control character inside an identifier is
// shown as U+FFFD), so text such as x<U+0085>$$ is one identifier and does
// not open a dollar quote.
//
// Quoted identifiers ("...") are kept, with control characters replaced
// by spaces; an unterminated one becomes ?. When max > 0 the result is at
// most max runes long; a cut result ends in "…". max <= 0 means no limit. Unterminated literals and
// comments extend to the end of the input. NormalizeSQL never panics and
// stops scanning once the output limit is exceeded.
func NormalizeSQL(sql string, max int) string {
	n := sqlNormalizer{src: sql, max: max}
	n.run()
	return n.result()
}

type sqlNormalizer struct {
	src     string
	max     int
	out     strings.Builder
	runes   int
	pending bool // whitespace seen since the last emitted token
}

// full reports whether the output already exceeds the limit.
func (n *sqlNormalizer) full() bool { return n.max > 0 && n.runes > n.max }

func (n *sqlNormalizer) sep() {
	if n.pending && n.runes > 0 {
		n.out.WriteByte(' ')
		n.runes++
	}
	n.pending = false
}

func (n *sqlNormalizer) emitByte(c byte) {
	n.sep()
	n.out.WriteByte(c)
	n.runes++
}

func (n *sqlNormalizer) emitRune(r rune) {
	n.sep()
	n.out.WriteRune(r)
	n.runes++
}

func (n *sqlNormalizer) emitString(s string) {
	n.sep()
	n.out.WriteString(s)
	n.runes += utf8.RuneCountInString(s)
}

func isSQLDigit(c byte) bool { return c >= '0' && c <= '9' }

func isSQLIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}

func isSQLIdentCont(c byte) bool { return isSQLIdentStart(c) || isSQLDigit(c) || c == '$' }

// isSQLSpaceRune reports ASCII whitespace and control characters, which
// all act as token separators. C1 controls (U+0080..U+009F) are not
// separators: Postgres reads every byte >= 0x80 as an identifier character.
func isSQLSpaceRune(r rune) bool {
	return r <= 0x20 || r == 0x7f
}

// isC1Rune reports C1 control characters, which are never copied to the
// output.
func isC1Rune(r rune) bool { return r >= 0x80 && r <= 0x9f }

func (n *sqlNormalizer) at(i int) byte {
	if i < len(n.src) {
		return n.src[i]
	}
	return 0
}

// decode returns the rune at i (U+FFFD for invalid UTF-8) and its width.
func (n *sqlNormalizer) decode(i int) (rune, int) {
	c := n.src[i]
	if c < utf8.RuneSelf {
		return rune(c), 1
	}
	r, size := utf8.DecodeRuneInString(n.src[i:])
	return r, size // RuneError with size 1 for invalid input
}

func (n *sqlNormalizer) run() {
	s := n.src
	i := 0
	for i < len(s) && !n.full() {
		c := s[i]
		r, size := n.decode(i)
		switch {
		case isSQLSpaceRune(r):
			n.pending = true
			i += size
		case c == '-' && n.at(i+1) == '-':
			// Postgres ends a line comment at \n or \r.
			if j := strings.IndexAny(s[i+2:], "\n\r"); j >= 0 {
				i += 2 + j
			} else {
				i = len(s)
			}
			n.pending = true
		case c == '/' && n.at(i+1) == '*':
			i = skipBlockComment(s, i+2)
			n.pending = true
		case c == '\'':
			i = plainString(s, i+1)
			n.emitByte('?')
		case (c == 'e' || c == 'E') && n.at(i+1) == '\'':
			i = skipQuoted(s, i+2, true)
			n.emitByte('?')
		case (c == 'n' || c == 'N') && n.at(i+1) == '\'':
			i = plainString(s, i+2)
			n.emitByte('?')
		case (c == 'b' || c == 'B' || c == 'x' || c == 'X') && n.at(i+1) == '\'':
			i = skipQuoted(s, i+2, false)
			n.emitByte('?')
		case (c == 'u' || c == 'U') && n.at(i+1) == '&' && n.at(i+2) == '\'':
			i = skipQuoted(s, i+3, false)
			n.emitByte('?')
		case c == '"':
			i = n.quotedIdent(i)
		case c == '$':
			i = n.dollar(i)
		case isSQLDigit(c) || c == '.' && isSQLDigit(n.at(i+1)):
			i = skipNumber(s, i)
			n.emitByte('?')
		case isSQLIdentStart(c):
			i = n.ident(i)
		default:
			n.emitByte(c)
			i++
		}
	}
}

// skipBlockComment returns the index after the comment whose body starts
// at i, honouring nesting.
func skipBlockComment(s string, i int) int {
	depth := 1
	for i < len(s) {
		switch {
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			depth++
			i += 2
		case s[i] == '*' && i+1 < len(s) && s[i+1] == '/':
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return i
}

// skipQuoted returns the index after the single-quoted literal whose body
// starts at i. Two quotes are an escaped quote; with backslash, \x escapes x.
func skipQuoted(s string, i int, backslash bool) int {
	for i < len(s) {
		switch s[i] {
		case '\\':
			if backslash {
				i += 2
				continue
			}
		case '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return len(s)
}

// plainString returns the index after the plain ('...' or N'...') literal
// whose body starts at i. Postgres reads a backslash in such a literal as
// an escape when standard_conforming_strings is off, and the lexer cannot
// know the server setting. When the two readings disagree about where the
// literal ends, either reading could put literal text outside the other's
// literal, so the rest of the input is treated as part of the literal.
func plainString(s string, i int) int {
	end := skipQuoted(s, i, false)
	if skipQuoted(s, i, true) != end {
		return len(s)
	}
	return end
}

// skipNumber returns the index after the numeric literal starting at i.
func skipNumber(s string, i int) int {
	digits := func(i int, ok func(byte) bool) int {
		for i < len(s) {
			if ok(s[i]) {
				i++
				continue
			}
			if s[i] == '_' && i+1 < len(s) && ok(s[i+1]) {
				i += 2
				continue
			}
			break
		}
		return i
	}
	if s[i] == '0' && i+2 < len(s) {
		var ok func(byte) bool
		switch s[i+1] {
		case 'x', 'X':
			ok = func(c byte) bool { return isSQLDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
		case 'o', 'O':
			ok = func(c byte) bool { return c >= '0' && c <= '7' }
		case 'b', 'B':
			ok = func(c byte) bool { return c == '0' || c == '1' }
		}
		// Postgres 16 also accepts a _ right after the prefix (0x_1F).
		if ok != nil {
			j := i + 2
			if s[j] == '_' {
				j++
			}
			if j < len(s) && ok(s[j]) {
				return digits(j, ok)
			}
		}
	}
	i = digits(i, isSQLDigit)
	if i < len(s) && s[i] == '.' && !(i+1 < len(s) && s[i+1] == '.') {
		i = digits(i+1, isSQLDigit)
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isSQLDigit(s[j]) {
			i = digits(j, isSQLDigit)
		}
	}
	return i
}

// quotedIdent copies a "..." identifier (with "" escapes) starting at i,
// replacing control characters and invalid UTF-8, and returns the index
// after it. An unterminated identifier could swallow literals that follow
// it, so it is replaced by ? like an unterminated string.
func (n *sqlNormalizer) quotedIdent(i int) int {
	s := n.src
	end := -1
	for j := i + 1; j < len(s); j++ {
		if s[j] == '"' {
			if j+1 < len(s) && s[j+1] == '"' {
				j++
				continue
			}
			end = j
			break
		}
	}
	if end < 0 {
		n.emitByte('?')
		return len(s)
	}
	n.emitByte('"')
	i++
	for i < end && !n.full() {
		if s[i] == '"' { // the first half of an escaped ""
			n.emitString(`""`)
			i += 2
			continue
		}
		r, size := n.decode(i)
		if isSQLSpaceRune(r) || isC1Rune(r) {
			r = ' '
		}
		n.emitRune(r)
		i += size
	}
	if i >= end {
		n.emitByte('"')
	}
	return end + 1
}

// dollar handles '$' at i: a dollar-quoted string becomes ?, a positional
// parameter ($1) is kept, anything else is copied as a lone '$'.
func (n *sqlNormalizer) dollar(i int) int {
	s := n.src
	j := i + 1
	if j < len(s) && isSQLDigit(s[j]) {
		for j < len(s) && isSQLDigit(s[j]) {
			j++
		}
		n.emitString(s[i:j])
		return j
	}
	if j < len(s) && isSQLIdentStart(s[j]) {
		for j < len(s) && (isSQLIdentStart(s[j]) || isSQLDigit(s[j])) {
			j++
		}
	}
	if j < len(s) && s[j] == '$' {
		delim := s[i : j+1]
		body := j + 1
		n.emitByte('?')
		if k := strings.Index(s[body:], delim); k >= 0 {
			return body + k + len(delim)
		}
		return len(s)
	}
	n.emitByte('$')
	return i + 1
}

// ident copies an identifier or keyword starting at i. Like Postgres, it
// reads every byte >= 0x80 (C1 controls and invalid UTF-8 included) and $
// as identifier characters; C1 controls are written as U+FFFD.
func (n *sqlNormalizer) ident(i int) int {
	s := n.src
	n.sep()
	for i < len(s) && isSQLIdentCont(s[i]) && !n.full() {
		r, size := n.decode(i)
		if isC1Rune(r) {
			r = utf8.RuneError
		}
		n.out.WriteRune(r)
		n.runes++
		i += size
	}
	return i
}

func (n *sqlNormalizer) result() string {
	out := n.out.String()
	if !n.full() {
		return out
	}
	// Keep max-1 runes and append the ellipsis.
	keep := n.max - 1
	cut := 0
	for k := 0; k < keep && cut < len(out); k++ {
		_, size := utf8.DecodeRuneInString(out[cut:])
		cut += size
	}
	return strings.TrimRight(out[:cut], " ") + "…"
}
