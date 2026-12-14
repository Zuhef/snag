package har

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/internal/redact"
)

var start = time.Date(2026, 3, 4, 5, 6, 7, 891234567, time.FixedZone("x", 3600))

func plainReq() Request {
	return Request{
		Method: "GET", URL: "http://user:pw@example.test/p?q=1&token=s3cret#frag", Proto: "HTTP/1.1",
		Header: http.Header{
			"Accept":          {"text/html", "*/*"},
			"Authorization":   {"Bearer s3cret"},
			"X-Forwarded-For": {"10.0.0.1"},
			"X-Custom":        {"visible"},
		},
		BodySize: 0,
	}
}

func plainResp() Response {
	return Response{Status: 200, Proto: "HTTP/1.1", Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("hello"), BodySize: 5}
}

func plainMeta() Meta {
	return Meta{Proxy: "api", ConnID: 7, ReqID: 42, Start: start, Wait: 1500 * time.Microsecond, Receive: 250 * time.Microsecond}
}

// encode writes entries as one document and checks it is valid HAR.
func encode(t testing.TB, es ...*Entry) []byte {
	t.Helper()
	slots := make([]Slot, len(es))
	for i, e := range es {
		slots[i] = Slot{Seq: uint64(i + 1), Entry: e}
	}
	var b bytes.Buffer
	if err := Encode(&b, "test", Snapshot{Slots: slots}, nil); err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(b.Bytes()); err != nil {
		t.Fatalf("harcheck: %v\n%s", err, b.Bytes())
	}
	return b.Bytes()
}

// decoded returns the single entry of e's document as generic JSON.
func decoded(t testing.TB, e *Entry) map[string]any {
	t.Helper()
	var doc struct {
		Log struct{ Entries []map[string]any }
	}
	if err := json.Unmarshal(encode(t, e), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Log.Entries[0]
}

func get(m map[string]any, path ...string) any {
	var v any = m
	for _, k := range path {
		mm, _ := v.(map[string]any)
		v = mm[k]
	}
	return v
}

func TestBuildPlain(t *testing.T) {
	p := NewPolicy(false, 0, []string{"x-custom"}, nil)
	e := Build(p, plainReq(), plainResp(), plainMeta())
	h := e.har
	if h.Request.URL != "http://example.test/p?q=1&token=%5Bredacted%5D" {
		t.Errorf("url = %q", h.Request.URL)
	}
	if want := pairs("q", "1", "token", redact.RedactedValue); !slices.Equal(h.Request.QueryString, want) {
		t.Errorf("queryString = %q", h.Request.QueryString)
	}
	wantHdr := pairs("Accept", "text/html", "Accept", "*/*", "Authorization", redact.RedactedValue, "X-Custom", redact.RedactedValue, "X-Forwarded-For", redact.RedactedValue)
	if !slices.Equal(h.Request.Headers, wantHdr) {
		t.Errorf("headers = %q", h.Request.Headers)
	}
	if h.StartedDateTime != "2026-03-04T04:06:07.891Z" || h.Connection != "7" {
		t.Errorf("startedDateTime %q connection %q", h.StartedDateTime, h.Connection)
	}
	if h.Timings != (harTimings{Blocked: -1, DNS: -1, Connect: -1, Send: 0, Wait: 1.5, Receive: 0.25, SSL: -1}) || h.Time != 1.75 {
		t.Errorf("timings %+v time %v", h.Timings, h.Time)
	}
	if r := h.Response; r.Status != 200 || r.StatusText != "OK" || r.HTTPVersion != "HTTP/1.1" || r.RedirectURL != "" ||
		r.Content != (harContent{Size: 5, MimeType: "text/plain"}) || r.HeadersSize != -1 || r.BodySize != 5 {
		t.Errorf("response = %+v", r)
	}
	if h.Request.PostData != nil || e.reqBody != nil || e.respBody != nil {
		t.Error("bodies off kept a body")
	}
	if s := h.Snag; s.Proxy != "api" || s.ConnID != 7 || s.ReqID != 42 || s.Rules != nil || s.RetryAfter != nil || s.SSE != nil {
		t.Errorf("_snag = %+v", s)
	}
	m := decoded(t, e)
	snag := m["_snag"].(map[string]any)
	if fmt.Sprint(snag) != "map[conn_id:7 proxy:api req_id:42 seq:1]" {
		t.Errorf("_snag JSON = %v", snag)
	}
	if get(m, "cache") == nil || get(m, "response", "content", "text") != nil {
		t.Errorf("cache %v, text %v", get(m, "cache"), get(m, "response", "content", "text"))
	}
	if doc := string(encode(t, e)); strings.Contains(doc, "s3cret") || strings.Contains(doc, "10.0.0.1") || strings.Contains(doc, "frag") || strings.Contains(doc, "pw@") {
		t.Errorf("leak: %s", doc)
	}
}

func TestBuildQueryString(t *testing.T) {
	p := NewPolicy(false, 0, nil, []string{"user"})
	for _, tc := range []struct {
		url  string
		want []redact.Pair
	}{
		{"http://h/p#f?token=x", pairs()},
		{"http://h/p?a=1;sig=x&user=bob", pairs(redact.RedactedValue, "", "user", redact.RedactedValue)},
		{"http://h/%zz?a=1", pairs()},
		{"http://h/p", pairs()},
	} {
		req := plainReq()
		req.URL = tc.url
		if got := Build(p, req, plainResp(), plainMeta()).har.Request.QueryString; !slices.Equal(got, tc.want) {
			t.Errorf("%s: queryString = %q, want %q", tc.url, got, tc.want)
		}
	}
	req := plainReq()
	req.URL = "http://h/p?" + strings.Repeat("a=1&", MaxURLBytes/4)
	e := Build(p, req, plainResp(), plainMeta())
	if e.har.Request.URL != redact.RedactedValue || len(e.har.Request.QueryString) != 0 {
		t.Errorf("oversized URL: %.40q, %d pairs", e.har.Request.URL, len(e.har.Request.QueryString))
	}
	encode(t, e)
}

func TestBuildFormBody(t *testing.T) {
	p := NewPolicy(true, 1024, nil, nil)
	req := plainReq()
	req.Method, req.Body, req.BodySize = "POST", []byte("a=1&password=hunter22&b=x+y"), 26
	req.Header.Set("Content-Type", "Application/X-WWW-Form-Urlencoded; charset=utf-8")
	e := Build(p, req, plainResp(), plainMeta())
	pd := e.har.Request.PostData
	want := pairs("a", "1", "password", redact.RedactedValue, "b", "x y")
	if pd == nil || !slices.Equal(pd.Params, want) || e.reqBody != nil || pd.MimeType != "Application/X-WWW-Form-Urlencoded; charset=utf-8" {
		t.Fatalf("postData = %+v, body %q", pd, e.reqBody)
	}
	if m := decoded(t, e); get(m, "request", "postData", "text") != nil {
		t.Error("form body written as text too")
	}

	// A hidden Content-Type still parses the form, so no value leaks as text.
	e = Build(NewPolicy(true, 1024, []string{"content-type"}, nil), req, plainResp(), plainMeta())
	if pd := e.har.Request.PostData; pd.MimeType != redact.RedactedValue || len(pd.Params) != 3 || e.reqBody != nil ||
		e.har.Response.Content.MimeType != redact.RedactedValue {
		t.Errorf("hidden content type: %+v, body %q, response %q", pd, e.reqBody, e.har.Response.Content.MimeType)
	}

	// Form pairs are capped; the cut is flagged.
	for _, tc := range []struct {
		n    int
		want int
		cut  bool
	}{{maxFormParams, maxFormParams, false}, {maxFormParams + 1, maxFormParams, true}} {
		big := req
		big.Body = []byte(strings.TrimSuffix(strings.Repeat("a=1&", tc.n), "&"))
		e := Build(NewPolicy(true, 1<<20, nil, nil), big, plainResp(), plainMeta())
		if len(e.har.Request.PostData.Params) != tc.want || e.har.Snag.RequestBodyTruncated != tc.cut {
			t.Errorf("%d pairs: kept %d, cut %v", tc.n, len(e.har.Request.PostData.Params), e.har.Snag.RequestBodyTruncated)
		}
	}

	// A malformed parameter does not stop net/http parsing a form, so it does not stop redaction.
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; =bad")
	if e := Build(p, req, plainResp(), plainMeta()); len(e.har.Request.PostData.Params) != 3 || e.reqBody != nil {
		t.Errorf("malformed form type kept as text: %q", e.reqBody)
	}

	// Parameters mime.ParseMediaType refuses, a comma-joined second type and
	// a form type on a later line are still forms.
	for _, cts := range [][]string{
		{"application/x-www-form-urlencoded; charset=utf-8; charset=latin1"},
		{"application/x-www-form-urlencoded, text/plain"},
		{"text/plain", "application/x-www-form-urlencoded"},
	} {
		req.Header["Content-Type"] = cts
		if e := Build(p, req, plainResp(), plainMeta()); len(e.har.Request.PostData.Params) != 3 || e.reqBody != nil {
			t.Errorf("form type %q kept as text: %q", cts, e.reqBody)
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// A second, non-identity Content-Encoding line makes the form encoded too.
	req.Header["Content-Encoding"] = []string{"identity", "gzip"}
	if e := Build(p, req, plainResp(), plainMeta()); e.har.Request.PostData.Params != nil || e.reqBody != nil {
		t.Errorf("form with a gzip line parsed: %+v", e.har.Request.PostData)
	}
	req.Header.Del("Content-Encoding")

	// An encoded form cannot be redacted pair by pair, so none of it is kept.
	req.Header.Set("Content-Encoding", "gzip")
	e = Build(p, req, plainResp(), plainMeta())
	if pd := e.har.Request.PostData; pd.Params != nil || e.reqBody != nil || pd.Comment != "body not decoded (Content-Encoding: gzip)" {
		t.Errorf("encoded form kept: %+v, body %q", pd, e.reqBody)
	}
	if pd := get(decoded(t, e), "request", "postData").(map[string]any); pd["text"] != nil || pd["comment"] == nil {
		t.Errorf("encoded form postData = %v", pd)
	}
}

// TestBuildBudgetOmitted: bodies the in-flight budget had no room for may
// be partial, so neither side keeps one.
func TestBuildBudgetOmitted(t *testing.T) {
	req := plainReq()
	req.Method, req.Body, req.BodySize = "POST", []byte("abcd"), 8
	resp := plainResp()
	resp.Body, resp.BodySize = []byte("abcd"), 8
	resp.Header.Set("Content-Encoding", "gzip")
	meta := plainMeta()
	meta.BodyOmitted = "budget"
	e := Build(NewPolicy(true, 8, nil, nil), req, resp, meta)
	if e.reqBody != nil || e.respBody != nil || e.har.Request.PostData != nil || e.har.Response.Content.Encoding != "" || e.har.Response.Content.Comment != "" {
		t.Errorf("budget-omitted entry kept a body: %+v %+v", e.har.Request.PostData, e.har.Response.Content)
	}
	if m := decoded(t, e); get(m, "_snag", "body_omitted") != "budget" || get(m, "response", "content", "text") != nil {
		t.Errorf("entry = %v", m)
	}
}

func TestBuildBodies(t *testing.T) {
	p := NewPolicy(true, 1024, nil, nil)
	for _, tc := range []struct {
		name, ce, mime string
		body           []byte
		text, enc, cmt string
	}{
		{"utf8", "", "text/plain; charset=utf-8", []byte("héllo <b>"), "héllo <b>", "", ""},
		{"identity", "Identity", "text/plain", []byte("ok"), "ok", "", ""},
		{"binary", "", "application/octet-stream", []byte{0xff, 0x00, 0x80}, "/wCA", "base64", ""},
		{"gzip", "gzip", "text/plain", []byte("text"), "dGV4dA==", "base64", "body not decoded (Content-Encoding: gzip)"},
		{"long encoding", strings.Repeat("é", 100), "text/plain", []byte("text"), "dGV4dA==", "base64",
			"body not decoded (Content-Encoding: " + strings.Repeat("é", 64) + ")"},
		{"empty", "gzip", "text/plain", nil, "", "", ""},
	} {
		resp := plainResp()
		resp.Header.Set("Content-Type", tc.mime)
		resp.Header.Set("Content-Encoding", tc.ce)
		resp.Body, resp.BodySize = tc.body, int64(len(tc.body))
		m := decoded(t, Build(p, plainReq(), resp, plainMeta()))
		c := get(m, "response", "content").(map[string]any)
		if text, _ := c["text"].(string); text != tc.text || fmt.Sprint(c["encoding"]) != fmt.Sprint(map[bool]any{true: nil, false: tc.enc}[tc.enc == ""]) ||
			fmt.Sprint(c["comment"]) != fmt.Sprint(map[bool]any{true: nil, false: tc.cmt}[tc.cmt == ""]) || c["mimeType"] != tc.mime {
			t.Errorf("%s: content = %v", tc.name, c)
		}
	}

	// A hidden Content-Encoding is not quoted in the comment.
	resp := plainResp()
	resp.Header.Set("Content-Encoding", "br")
	e := Build(NewPolicy(true, 1024, []string{"content-encoding"}, nil), plainReq(), resp, plainMeta())
	if c := e.har.Response.Content.Comment; c != "body not decoded (Content-Encoding: [redacted])" {
		t.Errorf("comment = %q", c)
	}

	// Request bodies: text, or base64 flagged with _encoding.
	for _, tc := range []struct {
		body      []byte
		text, enc string
		wantPost  bool
	}{
		{[]byte(`{"a":1}`), `{"a":1}`, "", true},
		{[]byte{0xc3}, "ww==", "base64", true},
		{nil, "", "", false},
	} {
		req := plainReq()
		req.Method, req.Body, req.BodySize = "POST", tc.body, int64(len(tc.body))
		req.Header.Set("Content-Type", "application/json")
		m := decoded(t, Build(p, req, plainResp(), plainMeta()))
		pd, ok := get(m, "request", "postData").(map[string]any)
		if ok != tc.wantPost {
			t.Errorf("%q: postData = %v", tc.body, pd)
			continue
		}
		if text, _ := pd["text"].(string); ok && (text != tc.text || fmt.Sprint(pd["_encoding"]) != fmt.Sprint(map[bool]any{true: nil, false: tc.enc}[tc.enc == ""]) || pd["mimeType"] != "application/json") {
			t.Errorf("%q: postData = %v", tc.body, pd)
		}
	}
}

func TestBuildBodyCap(t *testing.T) {
	p := NewPolicy(true, 4, nil, nil)
	req := plainReq()
	req.Method = "POST"
	reqBody := []byte("0123456789")
	req.Body, req.BodySize = reqBody, 10
	resp := plainResp()
	resp.Body, resp.BodySize = bytes.Repeat([]byte("r"), 64), 64
	e := Build(p, req, resp, plainMeta())
	if string(e.reqBody) != "0123" || string(e.respBody) != "rrrr" || !e.har.Snag.RequestBodyTruncated || !e.har.Snag.ResponseBodyTruncated {
		t.Errorf("capped bodies %q %q, flags %+v", e.reqBody, e.respBody, e.har.Snag)
	}
	if cap(e.reqBody) != 4 || cap(e.respBody) != 4 {
		t.Errorf("bodies pin %d and %d bytes", cap(e.reqBody), cap(e.respBody))
	}
	reqBody[0] = 'X'
	if e.reqBody[0] != '0' {
		t.Error("entry aliases the caller's body")
	}
	if e.har.Response.Content.Size != 64 || e.har.Request.BodySize != 10 {
		t.Errorf("sizes %d %d", e.har.Response.Content.Size, e.har.Request.BodySize)
	}

	// Each side is flagged on its own.
	small := plainResp()
	small.Body = []byte("ok")
	if e := Build(p, req, small, plainMeta()); !e.har.Snag.RequestBodyTruncated || e.har.Snag.ResponseBodyTruncated {
		t.Errorf("only the request was cut: %+v", e.har.Snag)
	}

	// Under the cap nothing is flagged, unless the tee already cut it.
	p = NewPolicy(true, 100, nil, nil)
	req.BodyTruncated = true
	e = Build(p, req, resp, plainMeta())
	if !e.har.Snag.RequestBodyTruncated || e.har.Snag.ResponseBodyTruncated {
		t.Errorf("flags %+v", e.har.Snag)
	}
	// With bodies off the tee's flag is still reported.
	e = Build(NewPolicy(false, 0, nil, nil), req, resp, plainMeta())
	if !e.har.Snag.RequestBodyTruncated || e.reqBody != nil {
		t.Errorf("bodies off: flags %+v", e.har.Snag)
	}
}

func TestBuildHeaderCaps(t *testing.T) {
	p := NewPolicy(false, 0, nil, nil)
	many := func(n int) http.Header {
		h := http.Header{}
		for i := range n {
			h.Add(fmt.Sprintf("X-H%03d", i), "v")
		}
		return h
	}
	for _, tc := range []struct {
		n     int
		pairs int
		cut   bool
	}{{MaxHeaderPairs, MaxHeaderPairs, false}, {MaxHeaderPairs + 1, MaxHeaderPairs, true}} {
		req, resp := plainReq(), plainResp()
		req.Header, resp.Header = many(tc.n), many(tc.n)
		e := Build(p, req, resp, plainMeta())
		if len(e.har.Request.Headers) != tc.pairs || e.har.Snag.RequestHeadersTruncated != tc.cut ||
			len(e.har.Response.Headers) != tc.pairs || e.har.Snag.ResponseHeadersTruncated != tc.cut {
			t.Errorf("%d headers: kept %d/%d, flags %v/%v", tc.n, len(e.har.Request.Headers), len(e.har.Response.Headers),
				e.har.Snag.RequestHeadersTruncated, e.har.Snag.ResponseHeadersTruncated)
		}
		if e.har.Request.Headers[0].Name != "X-H000" {
			t.Errorf("first header %q", e.har.Request.Headers[0].Name)
		}
	}
	// Bytes: names and values count; what fits before the limit is kept.
	val := strings.Repeat("v", MaxHeaderBytes/2-1) // with its one-byte name, exactly half the limit
	for _, tc := range []struct {
		h    http.Header
		kept int
		cut  bool
	}{
		{http.Header{"A": {val}, "B": {val}}, 2, false},
		{http.Header{"A": {val}, "B": {val + "x"}}, 1, true},
		{http.Header{"A": {strings.Repeat("v", 1<<20)}, "B": {"small"}}, 0, true},
	} {
		resp := plainResp()
		resp.Header = tc.h
		e := Build(p, plainReq(), resp, plainMeta())
		if len(e.har.Response.Headers) != tc.kept || e.har.Snag.ResponseHeadersTruncated != tc.cut {
			t.Errorf("kept %d, cut %v; want %d, %v", len(e.har.Response.Headers), e.har.Snag.ResponseHeadersTruncated, tc.kept, tc.cut)
		}
	}
	// Names are canonicalized and their order does not depend on the map.
	req := plainReq()
	req.Header = http.Header{"x-a": {"1"}, "X-A": {"2"}, "b": {"3"}}
	want := pairs("B", "3", "X-A", "2", "X-A", "1")
	for range 20 {
		if got := Build(p, req, plainResp(), plainMeta()).har.Request.Headers; !slices.Equal(got, want) {
			t.Fatalf("headers = %q, want %q", got, want)
		}
	}
}

func TestBuildCookies(t *testing.T) {
	p := NewPolicy(false, 0, nil, nil)
	req := plainReq()
	req.Header["Cookie"] = []string{"a=secret1; b=secret2", "bad=\x01secret3", "c=secret4"}
	resp := plainResp()
	resp.Header["Set-Cookie"] = []string{
		"s=secret5; Path=/x; Domain=example.test; Expires=Wed, 21 Oct 2015 07:28:00 GMT; HttpOnly; Secure",
		"=nameless",
		"t=secret6",
	}
	e := Build(p, req, resp, plainMeta())
	want := []harCookie{{Name: "a", Value: redact.RedactedValue}, {Name: "b", Value: redact.RedactedValue}, {Name: "c", Value: redact.RedactedValue}}
	if !slices.Equal(e.har.Request.Cookies, want) {
		t.Errorf("request cookies = %+v", e.har.Request.Cookies)
	}
	want = []harCookie{
		{Name: "s", Value: redact.RedactedValue, Path: "/x", Domain: "example.test", Expires: "2015-10-21T07:28:00Z", HTTPOnly: true, Secure: true},
		{Name: "t", Value: redact.RedactedValue},
	}
	if !slices.Equal(e.har.Response.Cookies, want) {
		t.Errorf("response cookies = %+v", e.har.Response.Cookies)
	}
	if doc := encode(t, e); bytes.Contains(doc, []byte("secret")) || bytes.Contains(doc, []byte("nameless")) {
		t.Errorf("cookie value leaked: %s", doc)
	}

	// At most MaxCookies per side.
	var line []string
	req.Header["Cookie"] = nil
	resp.Header["Set-Cookie"] = nil
	for i := range MaxCookies + 10 {
		line = append(line, fmt.Sprintf("c%d=v", i))
		resp.Header.Add("Set-Cookie", fmt.Sprintf("c%d=v", i))
	}
	req.Header.Add("Cookie", strings.Join(line[:50], "; "))
	req.Header.Add("Cookie", strings.Join(line[50:], "; "))
	e = Build(p, req, resp, plainMeta())
	if len(e.har.Request.Cookies) != MaxCookies || len(e.har.Response.Cookies) != MaxCookies || e.har.Request.Cookies[MaxCookies-1].Name != "c127" {
		t.Errorf("cookies kept: %d, %d", len(e.har.Request.Cookies), len(e.har.Response.Cookies))
	}
	if got := Build(p, plainReq(), plainResp(), plainMeta()).har; got.Request.Cookies == nil || got.Response.Cookies == nil {
		t.Error("no cookies must encode as []")
	}
}

func TestBuildURLHeaders(t *testing.T) {
	p := NewPolicy(false, 0, nil, []string{"user"})
	req := plainReq()
	req.Header.Set("Referer", "http://a:b@h/r?user=bob&x=1#f")
	resp := plainResp()
	resp.Status = 302
	resp.Header.Set("Location", "/next?code=abc&y=2")
	resp.Header.Set("Content-Location", "http://h/c?sig=zz")
	e := Build(p, req, resp, plainMeta())
	hv := func(ps []redact.Pair, name string) string {
		for _, p := range ps {
			if p.Name == name {
				return p.Value
			}
		}
		return "<none>"
	}
	if v := hv(e.har.Request.Headers, "Referer"); v != "http://h/r?user=%5Bredacted%5D&x=1" {
		t.Errorf("Referer = %q", v)
	}
	if v := hv(e.har.Response.Headers, "Location"); v != "/next?code=%5Bredacted%5D&y=2" || e.har.Response.RedirectURL != v {
		t.Errorf("Location = %q, redirectURL %q", v, e.har.Response.RedirectURL)
	}
	if v := hv(e.har.Response.Headers, "Content-Location"); v != "http://h/c?sig=%5Bredacted%5D" {
		t.Errorf("Content-Location = %q", v)
	}
	for _, tc := range []struct{ name, in, want string }{
		{"X-Original-Url", "/a?token=s1&x=1", "/a?token=%5Bredacted%5D&x=1"},
		{"X-Rewrite-Url", "/a?sig=s1", "/a?sig=%5Bredacted%5D"},
		{"X-Forwarded-Uri", "/a?user=s1", "/a?user=%5Bredacted%5D"},
		{"X-Original-Uri", "/a?token=s1", "/a?token=%5Bredacted%5D"},
		{"X-Envoy-Original-Path", "/a?sig=s1&x=1", "/a?sig=%5Bredacted%5D&x=1"},
		{"X-Request-Uri", "/a?user=s1", "/a?user=%5Bredacted%5D"},
		{"Destination", "http://u:p@h/a?code=s1#f", "http://h/a?code=%5Bredacted%5D"},
		{"Link", `<http://h/next?access_token=s2&page=2>; rel="next", </p?sig=s3>; rel=prev`,
			`<http://h/next?access_token=%5Bredacted%5D&page=2>; rel="next", </p?sig=%5Bredacted%5D>; rel=prev`},
		{"Link", "</p?a=1>; rel=next", "</p?a=1>; rel=next"},
		{"Link", "<http://h/?token=s4; rel=next", redact.RedactedValue},
		{"Link", "http://h/?token=s4; rel=next", redact.RedactedValue},
		{"Refresh", "0; url=http://h/?token=s5", "0; url=http://h/?token=%5Bredacted%5D"},
		{"Refresh", "5,URL = '/x?sig=s6#f' junk", "5, url=/x?sig=%5Bredacted%5D"},
		{"Refresh", `3;"/y?code=s7"`, "3; url=/y?code=%5Bredacted%5D"},
		{"Refresh", "0; url=/q?a=1", "0; url=/q?a=1"},
		{"Refresh", "5", "5"},
		{"Refresh", "/z?token=s8", redact.RedactedValue},
		{"Refresh", "http://h/?token=s8;x", redact.RedactedValue},
		{"Refresh", " 1.5 ", " 1.5 "},
		{"Set-Cookie2", "sid=s9; Version=1", redact.RedactedValue},
		{"Sec-Websocket-Protocol", "base64url.bearer.authorization.k8s.io.s10", redact.RedactedValue},
		{"X-Custom", "/a?token=kept", "/a?token=kept"},
		// net/http keeps a response key with a space before the colon as sent.
		{"Link ", "</a?a=1>, </b?access_token=s11>", "</a?a=1>, </b?access_token=%5Bredacted%5D>"},
		{" Refresh", "0; url=/r?sig=s12", "0; url=/r?sig=%5Bredacted%5D"},
		{"Location ", "/l?code=s13", "/l?code=%5Bredacted%5D"},
		{"link ", "</a?a=1>, </b?access_token=s14>", "</a?a=1>, </b?access_token=%5Bredacted%5D>"},
		{"REFRESH ", "0; url=/r?sig=s15", "0; url=/r?sig=%5Bredacted%5D"},
	} {
		if got := headerValue(p, tc.name, tc.in); got != tc.want {
			t.Errorf("%s: %q = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}

	// A hidden Location hides redirectURL too.
	e = Build(NewPolicy(false, 0, []string{"location"}, nil), req, resp, plainMeta())
	if e.har.Response.RedirectURL != redact.RedactedValue {
		t.Errorf("redirectURL = %q", e.har.Response.RedirectURL)
	}
}

func TestBuildStatus(t *testing.T) {
	p := NewPolicy(false, 0, nil, nil)
	meta := plainMeta()
	meta.Dropped, meta.ClientGone, meta.UpstreamError, meta.Upgraded = true, true, true, true
	resp := plainResp()
	resp.Status = 502
	e := Build(p, plainReq(), resp, meta)
	if r := e.har.Response; r.Status != 0 || r.StatusText != "" {
		t.Errorf("dropped: status %d %q", r.Status, r.StatusText)
	}
	m := decoded(t, e)
	for _, k := range []string{"dropped", "client_gone", "upstream_error", "upgraded"} {
		if get(m, "_snag", k) != true {
			t.Errorf("_snag.%s = %v", k, get(m, "_snag", k))
		}
	}

	req := plainReq()
	req.Proto = "HTTP/1.0"
	resp = plainResp()
	resp.Proto, resp.Status = "HTTP/1.0", 599
	e = Build(p, req, resp, plainMeta())
	if e.har.Request.HTTPVersion != "HTTP/1.0" || e.har.Response.HTTPVersion != "HTTP/1.0" || e.har.Response.Status != 599 || e.har.Response.StatusText != "" {
		t.Errorf("HTTP/1.0: %q %q %d %q", e.har.Request.HTTPVersion, e.har.Response.HTTPVersion, e.har.Response.Status, e.har.Response.StatusText)
	}
}

func TestBuildSizesAndTimings(t *testing.T) {
	p := NewPolicy(false, 0, nil, nil)
	req := plainReq()
	req.BodySize = -7
	resp := plainResp()
	resp.BodySize = -9
	meta := plainMeta()
	meta.Wait, meta.Receive = -time.Second, 3*time.Millisecond+1
	e := Build(p, req, resp, meta)
	if e.har.Request.BodySize != -1 || e.har.Response.BodySize != -1 || e.har.Response.Content.Size != 5 {
		t.Errorf("sizes %d %d %d", e.har.Request.BodySize, e.har.Response.BodySize, e.har.Response.Content.Size)
	}
	if tm := e.har.Timings; tm.Wait != 0 || tm.Receive != 3.000001 || e.har.Time != 3.000001 {
		t.Errorf("timings %+v, time %v", tm, e.har.Time)
	}
	encode(t, e)
}

func TestBuildSnagInfo(t *testing.T) {
	meta := plainMeta()
	for i := range 100 {
		meta.Applied = append(meta.Applied, events.Applied{Rule: fmt.Sprintf("r%d", i), Action: "latency"})
	}
	meta.Mock, meta.MockMiss, meta.BodyOmitted = "m", true, "budget"
	meta.Notes = strings.Repeat("n", 2*events.MaxDetailBytes)
	meta.RetryAfter = &events.RetryAfterInfo{ArmedMS: 5}
	meta.SSE = &events.SSEInfo{EventsIn: 3, Cut: "events"}
	e := Build(NewPolicy(false, 0, nil, nil), plainReq(), plainResp(), meta)
	s := e.har.Snag
	if len(s.Rules) != events.MaxApplied || s.Rules[63].Rule != "r63" || len(s.Notes) > events.MaxDetailBytes {
		t.Errorf("rules %d, notes %d", len(s.Rules), len(s.Notes))
	}
	meta.Applied[0].Rule = "changed"
	meta.RetryAfter.ArmedMS = 9
	meta.SSE.Cut = "time"
	if s.Rules[0].Rule != "r0" || s.RetryAfter.ArmedMS != 5 || s.SSE.Cut != "events" {
		t.Error("entry aliases the caller's meta")
	}
	m := decoded(t, e)
	if get(m, "_snag", "retry_after", "armed_ms") != 5.0 || get(m, "_snag", "sse", "cut") != "events" ||
		get(m, "_snag", "mock") != "m" || get(m, "_snag", "mock_miss") != true || get(m, "_snag", "body_omitted") != "budget" {
		t.Errorf("_snag = %v", m["_snag"])
	}
	if r := get(m, "_snag", "rules").([]any)[0]; fmt.Sprint(r) != "map[action:latency rule:r0]" {
		t.Errorf("rule = %v", r)
	}
}

// TestBuildPerPolicy builds the same exchange for two policies: each entry
// is redacted for its own policy only.
func TestBuildPerPolicy(t *testing.T) {
	req := plainReq()
	req.Method, req.Body, req.BodySize = "POST", []byte(`{"user":"bob"}`), 14
	req.URL = "http://h/p?user=bob&q=1"
	strict := NewPolicy(false, 0, []string{"x-custom"}, []string{"user"})
	loose := NewPolicy(true, 1024, nil, nil)
	a, b := Build(strict, req, plainResp(), plainMeta()), Build(loose, req, plainResp(), plainMeta())
	if a.har.Request.URL != "http://h/p?user=%5Bredacted%5D&q=1" || a.har.Request.PostData != nil || a.respBody != nil {
		t.Errorf("strict entry: %q %+v", a.har.Request.URL, a.har.Request.PostData)
	}
	if b.har.Request.URL != "http://h/p?user=bob&q=1" || string(b.reqBody) != `{"user":"bob"}` || string(b.respBody) != "hello" {
		t.Errorf("loose entry: %q %q", b.har.Request.URL, b.reqBody)
	}
	if !slices.Contains(a.har.Request.Headers, redact.Pair{Name: "X-Custom", Value: redact.RedactedValue}) ||
		!slices.Contains(b.har.Request.Headers, redact.Pair{Name: "X-Custom", Value: "visible"}) {
		t.Error("x-custom redaction not per policy")
	}
}

// retained walks v and adds up the bytes it holds: string and slice
// contents and the structs they point to.
func retained(v reflect.Value) int64 {
	switch v.Kind() {
	case reflect.String:
		return int64(v.Len())
	case reflect.Pointer:
		if v.IsNil() {
			return 0
		}
		return int64(v.Elem().Type().Size()) + retained(v.Elem())
	case reflect.Slice:
		n := int64(v.Cap()) * int64(v.Type().Elem().Size())
		for i := range v.Len() {
			n += retained(v.Index(i))
		}
		return n
	case reflect.Struct:
		var n int64
		for i := range v.NumField() {
			n += retained(v.Field(i))
		}
		return n
	}
	return 0
}

func TestEntrySize(t *testing.T) {
	p := NewPolicy(true, 1<<20, nil, nil)
	headers := func() Request {
		r := plainReq()
		for i := range MaxHeaderPairs {
			r.Header.Add("X", strings.Repeat("v", i%3))
		}
		return r
	}
	query := plainReq()
	query.URL = "http://h/?" + strings.Repeat("a&", 4000)
	cookies := func() Response {
		r := plainResp()
		for i := range MaxCookies {
			r.Header.Add("Set-Cookie", fmt.Sprintf("c%d=v; Path=/; Domain=d; Expires=Wed, 21 Oct 2015 07:28:00 GMT", i))
		}
		return r
	}
	form := plainReq()
	form.Body = []byte(strings.Repeat("a&", 10000))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body := plainResp()
	body.Body = bytes.Repeat([]byte{0xff}, 100000)
	reqBody := plainReq()
	reqBody.Body = bytes.Repeat([]byte("b"), 100000)
	meta := plainMeta()
	for range 64 {
		meta.Applied = append(meta.Applied, events.Applied{})
	}
	meta.RetryAfter, meta.SSE = &events.RetryAfterInfo{}, &events.SSEInfo{Cut: "x"}
	meta.TraceID, meta.SpanID = strings.Repeat("a", 32), strings.Repeat("b", 16)
	for name, e := range map[string]*Entry{
		"minimal": Build(NewPolicy(false, 0, nil, nil), Request{}, Response{}, Meta{}),
		"headers": Build(p, headers(), plainResp(), plainMeta()),
		"query":   Build(p, query, plainResp(), plainMeta()),
		"request": Build(p, reqBody, plainResp(), plainMeta()),
		"cookies": Build(p, plainReq(), cookies(), plainMeta()),
		"form":    Build(p, form, plainResp(), plainMeta()),
		"body":    Build(p, plainReq(), body, plainMeta()),
		"meta":    Build(p, plainReq(), plainResp(), meta),
	} {
		held := int64(reflect.TypeFor[Entry]().Size()) + retained(reflect.ValueOf(e).Elem())
		if e.Size() < held {
			t.Errorf("%s: Size %d < %d held", name, e.Size(), held)
		}
		if e.Size() > 3*held+entryCost {
			t.Errorf("%s: Size %d is far above the %d held", name, e.Size(), held)
		}
	}

	// The tight loops carry trace IDs, so a size that leaves them out fails.
	traced := func() Meta {
		m := plainMeta()
		m.TraceID, m.SpanID = strings.Repeat("a", 32), strings.Repeat("b", 16)
		return m
	}
	// Slices grow by append, so their spare capacity depends on the count.
	check := func(what string, n int, e *Entry) {
		if held := int64(reflect.TypeFor[Entry]().Size()) + retained(reflect.ValueOf(e).Elem()); e.Size() < held {
			t.Fatalf("%d %s: Size %d < %d held", n, what, e.Size(), held)
		}
	}
	for n := range MaxCookies + 1 {
		req, resp := plainReq(), plainResp()
		for i := range n {
			req.Header.Add("Cookie", fmt.Sprintf("c%d=v", i))
			resp.Header.Add("Set-Cookie", fmt.Sprintf("c%d=v", i))
		}
		check("cookies", n, Build(p, req, resp, traced()))
	}
	for n := range MaxHeaderPairs + 1 {
		req, resp := plainReq(), plainResp()
		req.Header, resp.Header = http.Header{}, http.Header{}
		for range n {
			req.Header.Add("X", "")
			resp.Header.Add("X", "")
		}
		check("headers", n, Build(p, req, resp, traced()))
	}
	for _, n := range []int{0, 1, 2, 3, 5, 9, 17, 33, 100, 257, 1000, maxFormParams} {
		req := plainReq()
		req.URL = "http://h/?" + strings.Repeat("a&", n)
		req.Body = []byte(strings.Repeat("a&", n))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		check("pairs", n, Build(p, req, plainResp(), plainMeta()))
	}
	for n := range events.MaxApplied + 1 {
		meta := plainMeta()
		for range n {
			meta.Applied = append(meta.Applied, events.Applied{})
		}
		check("rules", n, Build(p, plainReq(), plainResp(), meta))
	}
}

// heapInUse returns the bytes of live heap objects.
func heapInUse() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// TestBuildCopiesWhatItKeeps: entries hold no more than their Size even
// when what they keep was cut from much larger caller strings, as net/http
// cuts cookie names and the method from their whole line.
func TestBuildCopiesWhatItKeeps(t *testing.T) {
	const big = 1 << 20
	p := NewPolicy(true, 8<<20, nil, nil)
	pad := strings.Repeat("v", big)
	for _, tc := range []struct {
		name  string
		build func() *Entry // each call cuts from a new big string
	}{
		{"cookie", func() *Entry {
			req := plainReq()
			req.Header.Set("Cookie", "a="+pad)
			return Build(p, req, plainResp(), plainMeta())
		}},
		{"set-cookie", func() *Entry {
			resp := plainResp()
			resp.Header.Set("Set-Cookie", "a=x; Path=/p; Domain=d; Comment="+pad)
			return Build(p, plainReq(), resp, plainMeta())
		}},
		{"request line", func() *Entry {
			line := "GET http://h/?" + pad + " HTTP/1.1"
			req := plainReq()
			req.Method, req.URL, req.Proto = line[:3], line[4:len(line)-9], line[len(line)-8:]
			return Build(p, req, plainResp(), plainMeta())
		}},
		{"status line", func() *Entry {
			resp := plainResp()
			resp.Proto = ("HTTP/1.1 200 " + pad)[:8]
			return Build(p, plainReq(), resp, plainMeta())
		}},
		{"header", func() *Entry {
			s := "X-Big" + pad
			req := plainReq()
			req.Header[s[:5]] = []string{s[:3]}
			req.Header["Refresh"] = []string{("5" + pad)[:1]}
			return Build(p, req, plainResp(), plainMeta())
		}},
		{"form", func() *Entry {
			req := plainReq()
			req.Method, req.Body = "POST", []byte("a=b&x="+strings.Repeat("%41", big/3))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return Build(p, req, plainResp(), plainMeta())
		}},
	} {
		before := heapInUse()
		es := make([]*Entry, 8)
		var size int64
		for i := range es {
			es[i] = tc.build()
			size += es[i].Size()
		}
		if grew := heapInUse() - before; grew > size+big {
			t.Errorf("%s: %d entries of Size %d in all hold %d bytes", tc.name, len(es), size, grew)
		}
		runtime.KeepAlive(es)
	}
}

func pairs(kv ...string) []redact.Pair {
	out := []redact.Pair{}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, redact.Pair{Name: kv[i], Value: kv[i+1]})
	}
	return out
}
