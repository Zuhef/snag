package rules

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/redact"
)

// mockEscape is how substituted values are escaped.
type mockEscape uint8

const (
	escapeJSON   mockEscape = iota // JSON string content, HTML-safe
	escapePlain                    // text/plain and text/event-stream (lossy)
	escapeHeader                   // X-* header values (lossy)
)

// mockPH is a placeholder kind; mockLit is literal text.
type mockPH uint8

const (
	mockLit mockPH = iota
	mockMethod
	mockPath
	mockHost
	mockQuery
	mockHeader
	mockID
	mockRoute
	mockHit
)

var mockPHNames = map[string]mockPH{
	"request.method": mockMethod, "request.path": mockPath, "request.host": mockHost,
	"request.id": mockID, "mock.route": mockRoute, "mock.hit": mockHit,
}

type mockPart struct {
	ph mockPH
	s  string // literal text, or the query/header name
	at int    // byte offset of a placeholder
}

// MockTemplate is a parsed template: literal text and placeholders. It is
// expanded in a single pass; substituted values are never rescanned.
type MockTemplate struct {
	parts []mockPart
	n     int // placeholders
	mode  mockEscape
}

// MockRequest is what a template may reflect. Header returns a header's
// values joined with ", " ("" when absent); the caller hides headers that
// must not be reflected.
type MockRequest struct {
	Method, Path, Host string
	Query              url.Values
	Header             func(name string) string
	ID                 uint64
	Route              string
	Hit                uint64
}

// parseMockTemplate parses s: "{{ NAME }}" with optional spaces, "{{open}}"
// for a literal "{{", and "}}" outside a placeholder is literal.
func parseMockTemplate(s string) (*MockTemplate, error) {
	t := &MockTemplate{}
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			t.parts = append(t.parts, mockPart{s: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], "{{")
		if j < 0 {
			lit.WriteString(s[i:])
			break
		}
		at := i + j
		lit.WriteString(s[i:at])
		k := strings.Index(s[at+2:], "}}")
		if k < 0 {
			return nil, fmt.Errorf("unterminated placeholder at byte %d", at)
		}
		name := strings.Trim(s[at+2:at+2+k], " ")
		i = at + 2 + k + 2
		if name == "open" {
			lit.WriteString("{{")
			continue
		}
		p, err := parseMockPlaceholder(name, at)
		if err != nil {
			return nil, err
		}
		flush()
		p.at = at
		t.parts = append(t.parts, p)
		t.n++
	}
	flush()
	return t, nil
}

func parseMockPlaceholder(name string, at int) (mockPart, error) {
	if ph, ok := mockPHNames[name]; ok {
		return mockPart{ph: ph}, nil
	}
	if q, ok := strings.CutPrefix(name, "request.query."); ok && validQueryName(q) {
		if redact.IsSensitiveParam(q) {
			return mockPart{}, fmt.Errorf("placeholder at byte %d: query parameter %q is sensitive and is never reflected", at, q)
		}
		return mockPart{ph: mockQuery, s: q}, nil
	}
	if h, ok := strings.CutPrefix(name, "request.header."); ok && len(h) <= maxMockPlaceholderArg && isToken(h) {
		// A URL header's value can carry a credential the HAR request side hides.
		if redact.IsSensitiveHARHeader(h) || redact.IsURLHeader(h) {
			return mockPart{}, fmt.Errorf("placeholder at byte %d: header %q is sensitive and is never reflected", at, h)
		}
		return mockPart{ph: mockHeader, s: h}, nil
	}
	return mockPart{}, fmt.Errorf("invalid placeholder at byte %d", at)
}

// checkJSONStrings refuses a placeholder that reflects the request outside
// a JSON string literal, or inside an escape sequence: escaping keeps a
// value inert only inside a string, and a value completing "\u00" would
// make the escape invalid. mock.hit, request.id and mock.route are not
// client-controlled and may stand outside one (as numbers, say): their
// values are digits or name characters, which add no structure.
func (t *MockTemplate) checkJSONStrings() error {
	in, esc, hex := false, false, 0
	for _, p := range t.parts {
		switch {
		case p.ph == mockLit:
			for i := 0; i < len(p.s); i++ {
				switch c := p.s[i]; {
				case hex > 0:
					hex--
				case esc:
					esc = false
					if c == 'u' {
						hex = 4
					}
				case in && c == '\\':
					esc = true
				case c == '"':
					in = !in
				}
			}
		case esc || hex > 0:
			return fmt.Errorf("placeholder at byte %d: must not follow a backslash or sit in a \\u escape", p.at)
		case p.ph == mockID || p.ph == mockRoute || p.ph == mockHit:
		case !in:
			return fmt.Errorf("placeholder at byte %d: must be inside a JSON string (\"...\")", p.at)
		}
	}
	return nil
}

// validQueryName matches [A-Za-z0-9._~-]{1,128}.
func validQueryName(s string) bool {
	if s == "" || len(s) > maxMockPlaceholderArg {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-", c) >= 0) {
			return false
		}
	}
	return true
}

// render expands t for in.
func (t *MockTemplate) render(in *MockRequest) string {
	var b strings.Builder
	for _, p := range t.parts {
		if p.ph == mockLit {
			b.WriteString(p.s)
			continue
		}
		b.WriteString(escapeMockValue(t.mode, in.value(p)))
	}
	if t.mode == escapeHeader {
		return cutUTF8(b.String(), maxHeaderValueLen)
	}
	return b.String()
}

func (in *MockRequest) value(p mockPart) string {
	switch p.ph {
	case mockMethod:
		return in.Method
	case mockPath:
		return in.Path
	case mockHost:
		return in.Host
	case mockQuery:
		return in.Query.Get(p.s)
	case mockHeader:
		if in.Header != nil {
			return in.Header(p.s)
		}
	case mockID:
		return strconv.FormatUint(in.ID, 10)
	case mockRoute:
		return in.Route
	case mockHit:
		return strconv.FormatUint(in.Hit, 10)
	}
	return ""
}

// escapeMockValue cuts v to MaxMockValueBytes of valid UTF-8 and escapes it
// for mode, so the result never holds a raw < > & ' or ", CR or LF.
func escapeMockValue(mode mockEscape, v string) string {
	v = validPrefix(v, MaxMockValueBytes)
	if mode == escapeJSON {
		b, _ := json.Marshal(v) // HTML-safe: < > & U+2028 U+2029 become \u escapes
		s := string(b[1 : len(b)-1])
		// json.Marshal wrote each quote as backslash-quote; replacing the quote
		// with u0022 turns that into the unicode escape for a quote.
		return strings.NewReplacer(`"`, `u0022`, `'`, `\u0027`).Replace(s)
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '<' || r == '>' || r == '&' || r == '\'' || r == '"':
			return utf8.RuneError
		case r == 0x7f, r < 0x20 && (mode == escapePlain || r != '\t'):
			return -1
		}
		return r
	}, v)
}

// validPrefix returns cutUTF8(strings.ToValidUTF8(v, "\uFFFD"), n): the
// cap applies after invalid bytes become U+FFFD, so a cut never turns a
// valid rune into one. It copies at most n bytes, whatever len(v).
func validPrefix(v string, n int) string {
	if len(v) <= n && utf8.ValidString(v) {
		return v
	}
	b := make([]byte, 0, n)
	bad := false
	for i := 0; i < len(v); {
		r, w := utf8.DecodeRuneInString(v[i:])
		i += w
		invalid := r == utf8.RuneError && w == 1
		if invalid && bad {
			continue // one U+FFFD per run of invalid bytes, as ToValidUTF8
		}
		bad = invalid
		if len(b)+utf8.RuneLen(r) > n {
			break
		}
		b = utf8.AppendRune(b, r)
	}
	return string(b)
}

// cutUTF8 cuts valid UTF-8 s to at most n bytes at a rune boundary.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
