package events

import (
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

// sensitiveExact are header names that are never recorded.
var sensitiveExact = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
}

// sensitiveParts: a header whose lower-cased name contains any of these is
// never recorded.
var sensitiveParts = []string{"token", "secret", "key", "auth", "password"}

// IsSensitiveHeader reports whether a header (HTTP or gRPC metadata) must
// never be recorded. Matching is case-insensitive.
func IsSensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveExact[n]; ok {
		return true
	}
	for _, p := range sensitiveParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// RedactedValue replaces the value of a sensitive header.
const RedactedValue = "[redacted]"

// RedactHeaders returns a copy of h in which every sensitive header's
// values are replaced by RedactedValue. h is not modified.
func RedactHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		if IsSensitiveHeader(k) {
			out[k] = []string{RedactedValue}
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// FormatHeaders renders h as "Name: value; Name: value" for an Event
// detail, in sorted order, with sensitive values redacted.
func FormatHeaders(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := strings.Join(h[k], ", ")
		if IsSensitiveHeader(k) {
			v = RedactedValue
		}
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(v)
	}
	return b.String()
}

// StripQuery returns the path without its query string or fragment.
func StripQuery(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

// TruncateDetail cuts s to at most MaxDetailBytes bytes without splitting
// a UTF-8 sequence, replaces invalid UTF-8 with U+FFFD and control
// characters (C0 other than tab, DEL and C1) with a space, and appends "…"
// when it cut. The result never exceeds MaxDetailBytes bytes.
func TruncateDetail(s string) string {
	return truncateClean(s, MaxDetailBytes)
}

// isDetailControl reports characters that must not reach a terminal or log
// line verbatim.
func isDetailControl(r rune) bool {
	return r < 0x20 && r != '\t' || r == 0x7f || r >= 0x80 && r <= 0x9f
}

// detailIsClean reports whether s needs no rewriting: short enough, valid
// UTF-8 and free of control characters.
func detailIsClean(s string, max int) bool {
	if len(s) > max {
		return false
	}
	ascii := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			ascii = false
			continue
		}
		if isDetailControl(rune(c)) {
			return false
		}
	}
	if ascii {
		return true
	}
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if isDetailControl(r) {
			return false
		}
	}
	return true
}

func truncateClean(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if detailIsClean(s, max) {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), max))
	cut := false
	for i, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size <= 1 {
				r = '\uFFFD'
			}
		}
		if isDetailControl(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > max {
			cut = true
			break
		}
		b.WriteRune(r)
	}
	if cut {
		out := b.String()
		for len(out)+len("…") > max && len(out) > 0 {
			_, size := utf8.DecodeLastRuneInString(out)
			out = out[:len(out)-size]
		}
		if len(out)+len("…") > max {
			return out
		}
		return out + "…"
	}
	return b.String()
}
