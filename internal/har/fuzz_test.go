package har

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/har/harcheck"
)

// docStrings returns every key and string value of a JSON document,
// decoded, so HTML escaping cannot hide a value.
func docStrings(t *testing.T, doc []byte) []string {
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for k, e := range v {
				out = append(out, k)
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

func containsIn(ss []string, s string) bool {
	for _, x := range ss {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

// checkDoc encodes e, checks the document is valid UTF-8 HAR and returns
// its strings.
func checkDoc(t *testing.T, e *Entry) []string {
	var b bytes.Buffer
	if err := Encode(&b, "fuzz", Snapshot{Slots: []Slot{{1, e}}}, nil); err != nil {
		t.Fatal(err)
	}
	if !utf8.Valid(b.Bytes()) {
		t.Fatalf("invalid UTF-8: %q", b.Bytes())
	}
	if err := harcheck.Check(b.Bytes()); err != nil {
		t.Fatalf("harcheck: %v\n%s", err, b.Bytes())
	}
	// Cut before its end, the document must not look whole: the entry's
	// only newline ends it, and it does not end as the document does.
	cut := b.Bytes()[:b.Len()-len("]}}\n")]
	if bytes.Count(b.Bytes(), []byte("\n")) != 2 || bytes.HasSuffix(cut, []byte("]}}\n")) {
		t.Fatalf("a document cut after its entry looks whole: %q", b.Bytes())
	}
	return docStrings(t, b.Bytes())
}

// FuzzRedactSetCookie: no Set-Cookie line leaks its cookie's value, and
// the entry is always valid HAR.
func FuzzRedactSetCookie(f *testing.F) {
	for _, s := range []string{
		"id=s3cret; Path=/; HttpOnly", `q="quoted"; Domain=example.test; Secure`,
		"e=abcd; Expires=Wed, 21 Oct 2015 07:28:00 GMT", "x=<b>&amp;", "bad", "=v", "a=b=c; Max-Age=0",
		"n=v; Path=/abcd", "n=\xff\xfe\xfd\xfc", "",
	} {
		f.Add(s)
	}
	p := NewPolicy(true, 64, nil, nil)
	f.Fuzz(func(t *testing.T, line string) {
		resp := plainResp()
		base := checkDoc(t, Build(p, plainReq(), resp, plainMeta()))
		resp.Header = http.Header{"Set-Cookie": {line}}
		got := checkDoc(t, Build(p, plainReq(), resp, plainMeta()))
		c, err := http.ParseSetCookie(line)
		if err != nil || len(c.Value) < 4 {
			return
		}
		kept := append(base, c.Name, c.Path, c.Domain, c.Expires.UTC().Format(time.RFC3339))
		if !containsIn(kept, c.Value) && containsIn(got, c.Value) {
			t.Fatalf("Set-Cookie %q leaks %q: %q", line, c.Value, got)
		}
	})
}

// FuzzHARBuild: arbitrary URLs, headers and bodies always build a valid
// HAR entry that holds no secret sent in a sensitive place.
func FuzzHARBuild(f *testing.F) {
	f.Add("a=1&b=2", "X-Thing", "value", []byte("hello"), "text/plain", "", "s3cret-value")
	f.Add("x=1;sig=2", "Referer", "http://u:p@h/?code=abc#f", []byte("a=1&password=pw"), "application/x-www-form-urlencoded", "", "pw-12345")
	f.Add("", "Location", "%zz", []byte{0xff, 0, 0x80}, "", "gzip", "<script>")
	f.Add("%zz=1&&", "Content-Encoding", "br", []byte(""), "a/b; c=\"", "identity", "tok;en=x")
	f.Add("", "Link", "<http://h/?token=abcd>; rel=next, </p", []byte(""), "", "", "abcd-1")
	f.Add("", "Refresh", "0;URL='/r?sig=abcd'", []byte(""), "", "", "abcd-2")
	p := NewPolicy(true, 128, []string{"x-thing"}, []string{"b"})
	f.Fuzz(func(t *testing.T, query, hname, hval string, body []byte, ctype, cenc, secret string) {
		build := func(secret string) *Entry {
			req := Request{
				Method: "POST", Proto: "HTTP/1.1", Body: body, BodySize: int64(len(body)),
				URL: "http://example.test/p?token=" + url.QueryEscape(secret) + "&b=" + url.QueryEscape(secret) + "&" + query,
				Header: http.Header{
					"Authorization":    {"Bearer " + secret},
					"X-Original-Url":   {"/o?sig=" + url.QueryEscape(secret)},
					"X-Forwarded-For":  {secret},
					"Cookie":           {"sid=" + secret},
					"Content-Type":     {ctype},
					"Content-Encoding": {cenc},
				},
			}
			req.Header[hname] = append(req.Header[hname], hval)
			resp := Response{
				Status: 200, Proto: "HTTP/1.1", Body: body, BodySize: int64(len(body)),
				Header: http.Header{
					"Set-Cookie":       {"sid=" + secret + "; Path=/"},
					"X-Thing":          {secret},
					"Location":         {"/next?api_key=" + url.QueryEscape(secret)},
					"Link":             {"</n?access_token=" + url.QueryEscape(secret) + ">; rel=next"},
					"Refresh":          {"0; url=/r?token=" + url.QueryEscape(secret)},
					"Content-Type":     {ctype},
					"Content-Encoding": {cenc},
				},
			}
			resp.Header[hname] = append(resp.Header[hname], hval)
			return Build(p, req, resp, plainMeta())
		}
		base := checkDoc(t, build(""))
		got := checkDoc(t, build(secret))
		if len(secret) < 4 || containsIn(base, secret) || containsIn(base, url.QueryEscape(secret)) {
			return
		}
		if containsIn(got, secret) || containsIn(got, url.QueryEscape(secret)) {
			t.Fatalf("secret %q leaked: %q", secret, got)
		}
	})
}
