package rules

import (
	"strings"
	"unicode/utf8"
)

// maxFingerprintLen bounds the length of a statement fingerprint.
const maxFingerprintLen = 256

// StatementFingerprint normalizes SQL text into a route key: comments are
// dropped, string literals (including E-prefixed and dollar-quoted) and numeric
// literals become '?', whitespace collapses to one space and the result is
// lowercased and truncated to 256 bytes. Quoted identifiers are kept.
func StatementFingerprint(sql string) string {
	var b strings.Builder
	b.Grow(min(len(sql), maxFingerprintLen))
	space := false
	emit := func(s string) {
		if b.Len() >= maxFingerprintLen {
			return
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteString(s)
	}
	i := 0
	for i < len(sql) && b.Len() < maxFingerprintLen {
		c := sql[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			space = true
			i++
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			space = true
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				i = len(sql)
			} else {
				i += end + 4
			}
			space = true
		case c == '\'' || ((c == 'e' || c == 'E') && i+1 < len(sql) && sql[i+1] == '\'' && !identByteBefore(sql, i)):
			if c != '\'' {
				i++
			}
			i = skipQuoted(sql, i, c != '\'')
			emit("?")
		case c == '$' && !identByteBefore(sql, i):
			if tagEnd, ok := dollarTag(sql, i); ok {
				tag := sql[i : tagEnd+1]
				end := strings.Index(sql[tagEnd+1:], tag)
				if end < 0 {
					i = len(sql)
				} else {
					i = tagEnd + 1 + end + len(tag)
				}
				emit("?")
				continue
			}
			j := i + 1
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				j++
			}
			emit(sql[i:j])
			i = j
		case c >= '0' && c <= '9' && !identByteBefore(sql, i):
			j := scanNumber(sql, i)
			emit("?")
			i = j
		case c == '"':
			j := i + 1
			for j < len(sql) {
				if sql[j] == '"' {
					if j+1 < len(sql) && sql[j+1] == '"' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			emit(sql[i:j])
			i = j
		default:
			r, size := utf8.DecodeRuneInString(sql[i:])
			if r == utf8.RuneError && size <= 1 {
				emit("�")
				i++
				continue
			}
			emit(strings.ToLower(sql[i : i+size]))
			i += size
		}
	}
	s := b.String()
	if len(s) > maxFingerprintLen {
		s = s[:maxFingerprintLen]
	}
	return strings.ToValidUTF8(s, "")
}

// scanNumber returns the index after the numeric literal starting at s[i].
func scanNumber(s string, i int) int {
	j := i
	if j+1 < len(s) && s[j] == '0' && (s[j+1] == 'x' || s[j+1] == 'X') {
		j += 2
		for j < len(s) && (isDigit(s[j]) || s[j] == '_' || (s[j]|0x20 >= 'a' && s[j]|0x20 <= 'f')) {
			j++
		}
		return j
	}
	for j < len(s) && (isDigit(s[j]) || s[j] == '_' || s[j] == '.') {
		j++
	}
	if j < len(s) && (s[j] == 'e' || s[j] == 'E') {
		k := j + 1
		if k < len(s) && (s[k] == '+' || s[k] == '-') {
			k++
		}
		if k < len(s) && isDigit(s[k]) {
			for k < len(s) && isDigit(s[k]) {
				k++
			}
			j = k
		}
	}
	return j
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func identByteBefore(s string, i int) bool {
	if i == 0 {
		return false
	}
	c := s[i-1]
	return c == '_' || isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

// skipQuoted returns the index after the single-quoted literal starting at
// s[i], which is a single quote. Doubled quotes are escapes; with backslash
// set, a backslash escapes the next byte too.
func skipQuoted(s string, i int, backslash bool) int {
	j := i + 1
	for j < len(s) {
		switch s[j] {
		case '\\':
			if backslash {
				j += 2
				continue
			}
		case '\'':
			if j+1 < len(s) && s[j+1] == '\'' {
				j += 2
				continue
			}
			return j + 1
		}
		j++
	}
	return len(s)
}

// dollarTag reports whether s[i:] starts a dollar-quote tag ($$ or $tag$)
// and returns the index of the closing '$' of the tag.
func dollarTag(s string, i int) (int, bool) {
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '$' {
			return j, true
		}
		if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (j > i+1 && isDigit(c)) || c >= 0x80) {
			return 0, false
		}
		j++
	}
	return 0, false
}
