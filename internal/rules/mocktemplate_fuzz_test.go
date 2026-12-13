package rules

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzMockTemplateParse(f *testing.F) {
	for _, s := range []string{
		"", "plain", "{{request.method}}", "{{ open }}}}{{", "a{{request.query.page}}b", "{{request.header.x-a}}",
		"{{request.header.cookie}}", "{{request.query.token}}", "{{{{}}}}", "{{mock.hit}}{{mock.route}}{{request.id}}",
		"x{{request.path", "{{request.query." + strings.Repeat("q", 129) + "}}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tm, err := parseMockTemplate(s)
		if err != nil {
			if !strings.Contains(err.Error(), "at byte ") {
				t.Fatalf("error without offset: %v", err)
			}
			return
		}
		if tm.n > strings.Count(s, "{{") {
			t.Fatalf("%d placeholders from %d openers", tm.n, strings.Count(s, "{{"))
		}
		in := &MockRequest{Method: "{{request.method}}", Path: "<p>", Host: "h", Query: url.Values{"q": {"\r\n"}},
			Header: func(string) string { return "'\"&" }, ID: 1, Route: "r", Hit: 2}
		for _, mode := range []mockEscape{escapeJSON, escapePlain, escapeHeader} {
			tm.mode = mode
			out := tm.render(in)
			if tm.n == 0 && out != tm.render(&MockRequest{}) {
				t.Fatalf("%q without placeholders depends on the request: %q", s, out)
			}
			if !strings.Contains(s, "{{") && mode != escapeHeader && out != s {
				t.Fatalf("literal %q rendered as %q", s, out)
			}
			if mode != escapeJSON && !strings.ContainsAny(s, "\r\n") && strings.ContainsAny(out, "\r\n") {
				t.Fatalf("a value added CR or LF: %q", out)
			}
		}
	})
}

// FuzzMockTemplateRender renders lit1{{request.header.x-v}}lit2 with a
// fuzzed value in every mode and checks the substituted segment.
func FuzzMockTemplateRender(f *testing.F) {
	f.Add("{\"a\":\"", "\"}", "<script>'\"&\u2028</script>", uint8(0))
	f.Add("data: ", "\n\n", "x\r\nevent: evil\r\n\r\ndata: y", uint8(1))
	f.Add("v=", "", "a\x00b\tc\r\nSet-Cookie: x", uint8(2))
	f.Add("", "", strings.Repeat("\xff<", 900), uint8(0))
	f.Add("{{open}}", "}}", "{{request.method}}", uint8(1))
	f.Add("\"", "\"", strings.Repeat("\x80", 10)+strings.Repeat("a", 1016)+"\U0001F600", uint8(0))
	f.Fuzz(func(t *testing.T, lit1, lit2, v string, m uint8) {
		lit1, lit2 = strings.TrimRight(noOpeners(lit1), "{"), noOpeners(lit2) // a trailing { would join the opener
		mode := mockEscape(m % 3)
		tm, err := parseMockTemplate(lit1 + "{{request.header.x-v}}" + lit2)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		tm.mode = mode
		out := tm.render(&MockRequest{Header: func(string) string { return v }})
		if mode == escapeHeader {
			if len(out) > maxHeaderValueLen {
				t.Fatalf("header value %d bytes", len(out))
			}
			if len(lit1)+len(lit2)+6*MaxMockValueBytes > maxHeaderValueLen {
				return
			}
		}
		if !strings.HasPrefix(out, lit1) || !strings.HasSuffix(out, lit2) || len(out) < len(lit1)+len(lit2) {
			t.Fatalf("literals changed: %q", out)
		}
		seg := out[len(lit1) : len(out)-len(lit2)]
		if len(seg) > 6*MaxMockValueBytes {
			t.Fatalf("segment %d bytes", len(seg))
		}
		if strings.ContainsAny(seg, "<>&'\"") {
			t.Fatalf("raw HTML character in %q", seg)
		}
		if !utf8.ValidString(seg) {
			t.Fatalf("invalid UTF-8 in %q", seg)
		}
		if mode == escapeJSON {
			var back string
			if err := json.Unmarshal([]byte(`"`+seg+`"`), &back); err != nil {
				t.Fatalf("not a JSON string body: %q: %v", seg, err)
			}
			// Any input comes back as the longest whole-rune prefix, within
			// the cap, of its valid form (each run of invalid bytes one
			// U+FFFD), so the cut never makes a U+FFFD of its own.
			valid := strings.ToValidUTF8(v, "\uFFFD")
			want := valid
			if len(want) > MaxMockValueBytes {
				for i := range valid {
					if i > MaxMockValueBytes {
						break
					}
					want = valid[:i]
				}
			}
			if back != want {
				t.Fatalf("JSON escape lost data: %q -> %q", want, back)
			}
			if len(back) > MaxMockValueBytes || !utf8.ValidString(back) {
				t.Fatalf("value not cut to valid UTF-8: %q", back)
			}
		} else if strings.ContainsAny(seg, "\r\n") {
			t.Fatalf("CR or LF in %q", seg)
		}
	})
}

func noOpeners(s string) string {
	for strings.Contains(s, "{{") {
		s = strings.ReplaceAll(s, "{{", "")
	}
	return s
}

// FuzzMockJSONTemplate checks that a JSON body template validation accepts
// keeps its JSON structure whatever the request holds: when the template
// with each placeholder as "0" (as "x" for mock.route) is valid JSON,
// every rendering is too, with the same tokens apart from string and
// number contents. "0" is also valid outside a string, so a placeholder
// the position check wrongly lets out of one is caught. request.id,
// mock.route and mock.hit may stand outside strings, so their values must
// be digits or name characters.
func FuzzMockJSONTemplate(f *testing.F) {
	f.Add(`{"a":"{{request.path}}","b":["{{request.query.q}}","\\{{open}}"],"{{request.host}}":1}`, "\"],\"x\":{\\", "r-1", uint64(7))
	f.Add(`["{{request.header.x-a}}","\u0041{{mock.hit}}0","{{ request.method }}",{"\"":{{mock.route}}}]`, "\u2028</script>'", "r", uint64(12))
	f.Add(`["\"",{{request.path}}]`, "1,2", "r", uint64(0))
	f.Add(`{"hit":-{{mock.hit}}.5e{{request.id}},"id":"{{request.id}}","r":"{{mock.route}}"}`, "\\u0022", "route", uint64(1<<63))
	f.Fuzz(func(t *testing.T, body, v, route string, n uint64) {
		var errs ValidationErrors
		validateMockTemplate("r", &MockResponse{Template: true, ContentType: "application/json", Body: body}, &errs)
		if len(errs) > 0 || !utf8.ValidString(body) {
			return
		}
		tm, err := parseMockTemplate(body)
		if err != nil {
			t.Fatalf("validated template does not parse: %v", err)
		}
		tm.mode = escapeJSON
		if !ValidName(route) {
			route = "r"
		}
		in := &MockRequest{Method: v, Path: v, Host: v, Query: url.Values{}, Header: func(string) string { return v }, ID: n, Route: route, Hit: n / 3}
		var ref strings.Builder
		for _, p := range tm.parts {
			switch p.ph {
			case mockLit:
				ref.WriteString(p.s)
				continue
			case mockQuery:
				in.Query.Set(p.s, v)
			case mockID, mockHit, mockRoute:
				if s := escapeMockValue(escapeJSON, in.value(p)); strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
					t.Fatalf("value %q could add JSON structure", s)
				}
			}
			if p.ph == mockRoute {
				ref.WriteString("x")
			} else {
				ref.WriteString("0")
			}
		}
		if !json.Valid([]byte(ref.String())) {
			return
		}
		out := tm.render(in)
		if !json.Valid([]byte(out)) {
			t.Fatalf("%q rendered invalid JSON %q", body, out)
		}
		if a, b := jsonShape(t, ref.String()), jsonShape(t, out); !slices.Equal(a, b) {
			t.Fatalf("%q changed JSON structure: %v -> %v\n%s", body, a, b, out)
		}
	})
}

// jsonShape lists the tokens of JSON s: delimiters as themselves, other
// tokens by kind only.
func jsonShape(t *testing.T, s string) []string {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var out []string
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if dl, ok := tok.(json.Delim); ok {
			out = append(out, dl.String())
		} else {
			out = append(out, fmt.Sprintf("%T", tok))
		}
	}
}
