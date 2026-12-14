package rules

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/redact"
)

func TestMockTemplateParse(t *testing.T) {
	good := map[string]int{
		"":                                    0,
		"plain }} text":                       0,
		"{{request.method}}":                  1,
		"{{ request.path }}/{{request.host}}": 2,
		"{{  open  }}{{open}}":                0,
		"a{{request.query.page}}b{{request.query.A-b.c_~9}}":  2,
		"{{request.header.X-Trace-Id}}{{request.id}}":         2,
		"{{mock.route}}#{{mock.hit}}":                         2,
		"{{request.query." + strings.Repeat("q", 128) + "}}":  1,
		"{{request.header." + strings.Repeat("h", 128) + "}}": 1,
	}
	for src, n := range good {
		tm, err := parseMockTemplate(src)
		if err != nil || tm.n != n {
			t.Errorf("%q: n=%v err=%v, want n=%d", src, tm, err, n)
		}
	}
	bad := map[string]string{
		"{{request.nope}}":       "invalid placeholder at byte 0",
		"ab{{x}}":                "invalid placeholder at byte 2",
		"{{Request.Method}}":     "invalid placeholder at byte 0",
		"{{}}":                   "invalid placeholder at byte 0",
		"{{{request.id}}":        "invalid placeholder at byte 0",
		"x{{request.method":      "unterminated placeholder at byte 1",
		"ok {{request.id}} {{":   "unterminated placeholder at byte 18",
		"{{request.query.}}":     "invalid placeholder",
		"{{request.query.a b}}":  "invalid placeholder",
		"{{request.query.a/b}}":  "invalid placeholder",
		"{{request.header.a:b}}": "invalid placeholder",
		"{{request.header.}}":    "invalid placeholder",
		"{{\trequest.id}}":       "invalid placeholder",
		"{{request.query." + strings.Repeat("q", 129) + "}}":  "invalid placeholder",
		"{{request.header." + strings.Repeat("h", 129) + "}}": "invalid placeholder",
		"{{request.header.cookie}}":                           "sensitive",
		"{{request.header.Authorization}}":                    "sensitive",
		"{{request.header.x-api-key}}":                        "sensitive",
		"{{request.header.X-Csrf-Token}}":                     "sensitive",
		"{{request.header.X-Session-Id}}":                     "sensitive",
		"{{request.header.X-Forwarded-For}}":                  "sensitive",
		"{{request.header.Cookie2}}":                          "sensitive",
		"{{request.header.Sec-WebSocket-Protocol}}":           "sensitive",
		"{{request.header.X-Hub-Signature}}":                  "sensitive",
		"{{request.header.X-Amz-Credential}}":                 "sensitive",
		"{{request.header.From}}":                             "sensitive",
		"{{request.header.Referer}}":                          "sensitive",
		"{{request.header.referer}}":                          "sensitive",
		"{{request.header.X-Original-Url}}":                   "sensitive",
		"{{request.header.x-original-url}}":                   "sensitive",
		"{{request.header.DESTINATION}}":                      "sensitive",
		"{{request.header.Link}}":                             "sensitive",
		"{{request.header.LINK}}":                             "sensitive",
		"{{request.header.Refresh}}":                          "sensitive",
		"{{request.header.refresh}}":                          "sensitive",
		"{{request.query.token}}":                             "sensitive",
		"{{request.query.code}}":                              "sensitive",
		"{{request.query.sig}}":                               "sensitive",
		"{{request.query.client_secret}}":                     "sensitive",
		"{{request.query.X-Amz-Signature}}":                   "sensitive",
	}
	for src, msg := range bad {
		if _, err := parseMockTemplate(src); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v, want %q", src, err, msg)
		}
	}
}

// Every header a default capture hides or rewrites as a URL is refused,
// taken from redact's own sets so a name added there must be refused too.
func TestMockTemplateRefusesHARHeaders(t *testing.T) {
	exact, parts := redact.HARHeaderNames()
	if len(exact) == 0 || len(parts) == 0 {
		t.Fatalf("empty sets: %d exact, %d parts", len(exact), len(parts))
	}
	for _, n := range slices.Concat(exact, parts) {
		for _, v := range []string{n, strings.ToUpper(n), http.CanonicalHeaderKey(n)} {
			_, err := parseMockTemplate("{{request.header." + v + "}}")
			if want := fmt.Sprintf("header %q is sensitive and is never reflected", v); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", v, err, want)
			}
		}
	}
}

// The JSON escapes are encoding/json's HTML-safe string escapes without the
// quotes, plus the apostrophe and double quote as \u escapes.
func TestMockEscape(t *testing.T) {
	cases := []struct {
		mode    mockEscape
		in, out string
	}{
		{escapeJSON, "<", "\\u003c"},
		{escapeJSON, ">", "\\u003e"},
		{escapeJSON, "&", "\\u0026"},
		{escapeJSON, "\u2028", "\\u2028"},
		{escapeJSON, "\u2029", "\\u2029"},
		{escapeJSON, "'", "\\u0027"},
		{escapeJSON, "\"", "\\u0022"},
		{escapeJSON, "\\", "\\\\"},
		{escapeJSON, "\\\"", "\\\\\\u0022"},
		{escapeJSON, "a\nb\tc\x01", "a\\nb\\tc\\u0001"},
		{escapeJSON, "caf\u00e9 \xff", "caf\u00e9 \ufffd"},
		{escapePlain, "a<b>&'\"c", "a\ufffdb\ufffd\ufffd\ufffd\ufffdc"},
		{escapePlain, "a\r\nb\tc\x7f\x00\x1bd", "abcd"},
		{escapePlain, "data: x\n\nevent: y", "data: xevent: y"},
		{escapeHeader, "a\r\nb\tc\x00\x1b\x7fd", "ab\tcd"},
		{escapeHeader, "<i>", "\ufffdi\ufffd"},
		{escapeJSON, strings.Repeat("a", 2000), strings.Repeat("a", 1024)},
		{escapePlain, strings.Repeat("a", 1023) + "\u00e9", strings.Repeat("a", 1023)},
		{escapeJSON, strings.Repeat("<", 1024), strings.Repeat("\\u003c", 1024)},
		// A rune straddling the cap is dropped whole, never turned into U+FFFD.
		{escapePlain, strings.Repeat("a", 1021) + "\U0001F600", strings.Repeat("a", 1021)},
		{escapePlain, strings.Repeat("\x80", 2000), "\ufffd"},
		// The cap counts the U+FFFD that invalid bytes become, not the bytes.
		{escapePlain, strings.Repeat("\x80", 10) + strings.Repeat("a", 1016) + "\U0001F600", "\ufffd" + strings.Repeat("a", 1016) + "\U0001F600"},
		{escapePlain, strings.Repeat("\x80", 5000) + strings.Repeat("a", 1020) + "\xff", "\ufffd" + strings.Repeat("a", 1020)},
		{escapePlain, "\xffa\xff\xfe\ufffd\xff", "\ufffda\ufffd\ufffd\ufffd"},
	}
	for _, c := range cases {
		if got := escapeMockValue(c.mode, c.in); got != c.out {
			t.Errorf("mode %d %q = %q, want %q", c.mode, c.in, got, c.out)
		}
	}
}

func TestMockTemplateRender(t *testing.T) {
	in := &MockRequest{
		Method: "POST", Path: "/a b", Host: "h", ID: 42, Route: "r", Hit: 7,
		Query: url.Values{"page": {"2", "3"}},
		Header: func(n string) string {
			return map[string]string{"x-a": "{{request.method}}", "x-big": strings.Repeat("b", 2000)}[strings.ToLower(n)]
		},
	}
	render := func(src string, mode mockEscape) string {
		t.Helper()
		tm, err := parseMockTemplate(src)
		if err != nil {
			t.Fatal(err)
		}
		tm.mode = mode
		return tm.render(in)
	}
	got := render("{{request.method}} {{request.path}} {{request.host}} {{request.query.page}}{{request.query.none}} {{request.id}} {{mock.route}} {{mock.hit}} {{request.header.x-none}}}}", escapeJSON)
	if want := "POST /a b h 2 42 r 7 }}"; got != want {
		t.Errorf("render = %q, want %q", got, want)
	}
	// Single pass: a value that looks like a placeholder stays literal.
	if got := render("{{request.header.x-a}}|{{open}}request.method}}", escapePlain); got != "{{request.method}}|{{request.method}}" {
		t.Errorf("single pass = %q", got)
	}
	// Header mode cuts the whole value to 8192 bytes.
	if got := render("z"+strings.Repeat("{{request.header.x-big}}", 9), escapeHeader); len(got) != 8192 || got[0] != 'z' {
		t.Errorf("header value length %d", len(got))
	}
	// No header accessor, no query: empty values.
	tm, _ := parseMockTemplate("[{{request.header.x-a}}{{request.query.q}}]")
	if got := tm.render(&MockRequest{}); got != "[]" {
		t.Errorf("empty request = %q", got)
	}
}

func TestMockTemplateMode(t *testing.T) {
	for ct, want := range map[string]int{
		"application/json": int(escapeJSON), "Application/JSON; charset=utf-8": int(escapeJSON),
		"application/problem+json": int(escapeJSON), "text/plain": int(escapePlain),
		"text/plain; charset=utf-8": int(escapePlain), "text/event-stream": int(escapePlain),
		"text/html": -1, "application/xml": -1, "image/svg+xml": -1, "text/json": -1, "": -1, "a": -1,
	} {
		m, ok := mockTemplateMode(ct)
		if got := int(m); !ok {
			got = -1
		} else if got != want {
			t.Errorf("%q: mode %d, want %d", ct, got, want)
		}
		if ok != (want >= 0) {
			t.Errorf("%q: allowed %v", ct, ok)
		}
	}
}
