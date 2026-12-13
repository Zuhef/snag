package rules

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const mockFull = `
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:1
    upstream: a:1
    mock:
      block_unmatched: true
      unmatched: {status: 503, body: "nope\n", content_type: text/plain}
      routes:
        - name: get-user
          match: {method: GET, path: /users/*, headers: {accept: "application/json*"}}
          responses:
            - {status: 503, times: 2, headers: {Retry-After: "1"}}
            - status: 200
              content_type: application/json
              template: true
              body: '{"path":"{{request.path}}","trace":"{{ request.header.x-trace-id }}","q":"{{request.query.q}}","hit":{{mock.hit}},"lit":"{{open}}"}'
              headers: {X-Echo: "{{request.method}} {{mock.route}}", Cache-Control: no-store}
        - name: off
          enabled: false
          responses: [{body_file: users/1.json}]
        - name: any
          match: {host: "*.Example.com"}
          responses: [{status: 204}]
  - name: api
    protocol: http
    listen: 127.0.0.1:2
    upstream: a:1
    mock: {}
`

func mockLoad(t *testing.T, doc string) *Config {
	t.Helper()
	c, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func mockCompile(t *testing.T, c *Config, prev *MockTables) *MockTables {
	t.Helper()
	mt, err := CompileMocks(c, map[string][]byte{"users/1.json": []byte(`{"id":1}`)}, prev)
	if err != nil {
		t.Fatalf("CompileMocks: %v", err)
	}
	return mt
}

func mockReq(method, path, host string, h http.Header) *Facts {
	return &Facts{Method: method, Path: path, Host: host, Header: func(n string) (string, bool) {
		v, ok := h[http.CanonicalHeaderKey(n)]
		if !ok {
			return "", false
		}
		return strings.Join(v, ", "), true
	}}
}

func TestMockDecodeStrict(t *testing.T) {
	bad := map[string]string{
		"mock":      "mock: {bogus: 1}",
		"unmatched": "mock: {unmatched: {bogus: 1}}",
		"route":     "mock: {routes: [{name: a, bogus: 1, responses: [{}]}]}",
		"response":  "mock: {routes: [{name: a, responses: [{bogus: 1}]}]}",
		"match":     "mock: {routes: [{name: a, match: {bogus: 1}, responses: [{}]}]}",
		"type":      "mock: {routes: [{name: a, responses: [{times: lots}]}]}",
	}
	for name, m := range bad {
		doc := "proxies: [{name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1', " + m + "}]"
		_, err := Load([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "proxies[0].mock") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"mock":     `{"name":"a","mock":{"bogus":1}}`,
		"route":    `{"name":"a","mock":{"routes":[{"name":"r","bogus":1}]}}`,
		"response": `{"name":"a","mock":{"routes":[{"name":"r","responses":[{"bogus":1}]}]}}`,
	} {
		var p ProxySpec
		if err := json.Unmarshal([]byte(doc), &p); err == nil {
			t.Errorf("json %s: unknown field accepted", name)
		}
	}
	var r MockRoute
	if err := yaml.Unmarshal([]byte("name: a\nbogus: 1\n"), &r); err == nil {
		t.Error("yaml.Unmarshal into MockRoute accepted an unknown field")
	}
	if err := yaml.Unmarshal([]byte("name: a\nresponses: [{}]\n"), &r); err != nil || !r.Enabled {
		t.Errorf("yaml.Unmarshal into MockRoute: %+v %v", r, err)
	}
}

func TestMockDefaults(t *testing.T) {
	c := mockLoad(t, mockFull)
	m := c.Proxies[0].Mock
	if !m.Routes[0].Enabled || m.Routes[1].Enabled || !m.Routes[2].Enabled {
		t.Errorf("enabled defaults: %v %v %v", m.Routes[0].Enabled, m.Routes[1].Enabled, m.Routes[2].Enabled)
	}
	if r := m.Routes[2].Responses[0]; r.Times != 0 || r.Status != 204 || m.Routes[1].Responses[0].Status != 0 {
		t.Errorf("status/times written back: %+v", r)
	}
	if c.Proxies[1].Mock == nil || !reflect.DeepEqual(*c.Proxies[1].Mock, MockSpec{}) {
		t.Errorf("mock: {} = %#v", c.Proxies[1].Mock)
	}
}

func TestMockRoundTrip(t *testing.T) {
	c := mockLoad(t, mockFull)
	j1, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(j1), `"mock":{}`) {
		t.Errorf("JSON lost mock: {}: %s", j1)
	}
	cj, err := LoadJSON(j1)
	if err != nil {
		t.Fatal(err)
	}
	j2, _ := json.Marshal(cj)
	if string(j1) != string(j2) || !reflect.DeepEqual(c, cj) {
		t.Fatalf("JSON round trip differs:\n%s\n%s", j1, j2)
	}
	y1, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(y1), "mock: {}") {
		t.Errorf("YAML lost mock: {}:\n%s", y1)
	}
	cy := mockLoad(t, string(y1))
	y2, _ := cy.MarshalYAML()
	if string(y1) != string(y2) || !reflect.DeepEqual(c, cy) {
		t.Fatalf("YAML round trip differs:\n%s\n%s", y1, y2)
	}
	// Strings yaml.v3 writes as block scalars that do not load back are
	// double-quoted; others keep their block style.
	for _, body := range []string{"\n", "\nx", "\t\n", "\n{\"a\":1}\n", " a\nb", "a\n\tb\n"} {
		c := mockLoad(t, mockResp("{body: x}"))
		c.Proxies[0].Mock.Routes[0].Responses[0].Body = body
		y1, err := c.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Load(y1)
		if err != nil {
			t.Fatalf("%q: %v\n%s", body, err, y1)
		}
		if y2, _ := back.MarshalYAML(); string(y1) != string(y2) || !reflect.DeepEqual(c, back) {
			t.Fatalf("%q: YAML round trip differs:\n%s\n%s", body, y1, y2)
		}
	}
	// Plain json.Unmarshal gives the canonical value DecodeJSON does.
	doc := `{"name":"a","protocol":"http","listen":"127.0.0.1:1","upstream":"a:1","mock":{"routes":[]}}`
	doc2 := `{"name":"a","protocol":"http","listen":"127.0.0.1:1","upstream":"a:1","mock":{"routes":[{"name":"r","match":{"headers":{}},"responses":[{"headers":{}}]}]}}`
	for _, d := range []string{doc, doc2} {
		var plain, decoded ProxySpec
		if err := json.Unmarshal([]byte(d), &plain); err != nil {
			t.Fatal(err)
		}
		if err := DecodeJSON([]byte(d), &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(plain, decoded) {
			t.Errorf("json.Unmarshal and DecodeJSON differ:\n%#v\n%#v", plain.Mock, decoded.Mock)
		}
	}
}

// A config with every mock field encodes exactly as yaml.v3 does, so the
// quoting pass leaves mock strings alone.
func TestMockMarshalYAMLPlainUnchanged(t *testing.T) {
	c := mockLoad(t, mockFull)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil || enc.Close() != nil {
		t.Fatal(err)
	}
	want := buf.Bytes()
	if got, err := c.MarshalYAML(); err != nil || string(got) != string(want) {
		t.Fatalf("MarshalYAML differs from yaml.v3 (%v):\n%s\n%s", err, got, want)
	}
	q := &yamlQuoter{nonce: "0", safe: yamlProbes(c)}
	if got, err := yamlIndent2(q.walk(reflect.ValueOf(c)).Interface()); err != nil || len(q.pairs) != 0 || string(got) != string(want) {
		t.Fatalf("rebuilt copy encodes differently (%v):\n%s\n%s", err, got, want)
	}
}

func TestMockDeepCopyIndependent(t *testing.T) {
	c := mockLoad(t, mockFull)
	before, _ := json.Marshal(c)
	cp := c.DeepCopy()
	if !reflect.DeepEqual(c, cp) {
		t.Fatal("DeepCopy differs")
	}
	m := cp.Proxies[0].Mock
	m.BlockUnmatched = false
	m.Unmatched.Status = 500
	m.Routes[0].Name = "x"
	m.Routes[0].Match.Headers["accept"] = "x"
	m.Routes[0].Responses[0].Headers["Retry-After"] = "9"
	m.Routes[0].Responses[1].Body = "x"
	m.Routes = append(m.Routes[:1], m.Routes[2:]...)
	cp.Proxies[1].Mock.Routes = append(cp.Proxies[1].Mock.Routes, MockRoute{Name: "n"})
	if after, _ := json.Marshal(c); string(before) != string(after) {
		t.Fatalf("mutating the copy changed the original:\n%s\n%s", before, after)
	}
	if (*MockSpec)(nil).DeepCopy() != nil {
		t.Fatal("nil DeepCopy")
	}
}

func TestMockCursorAndMatch(t *testing.T) {
	c := mockLoad(t, mockFull)
	mt := mockCompile(t, c, nil)
	web := mt.Mock("web")
	if web == nil || !web.Block || mt.Mock("api") == nil || mt.Mock("nope") != nil {
		t.Fatalf("tables: %+v", mt)
	}
	if u := web.Unmatched; u.Status != 503 || string(u.Body) != "nope\n" || u.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("unmatched = %d %q %v", u.Status, u.Body, u.Header)
	}
	h := http.Header{"Accept": {"application/json"}, "X-Trace-Id": {`t<1'"&`}}
	req := mockReq("get", "/users/1", "x", h)
	var got []int
	for i := 1; i <= 5; i++ {
		e := web.Match(req)
		if e == nil || e.Name != "get-user" {
			t.Fatalf("request %d matched %v", i, e)
		}
		rep, hit := e.Next()
		if hit != uint64(i) {
			t.Fatalf("hit = %d, want %d", hit, i)
		}
		got = append(got, rep.Status)
	}
	if !reflect.DeepEqual(got, []int{503, 503, 200, 200, 200}) {
		t.Fatalf("statuses = %v", got)
	}

	e := web.Match(req)
	rep, hit := e.Next()
	if rep.Header.Get("Retry-After") != "" || rep.Header.Get("Cache-Control") != "no-store" ||
		rep.Header.Get("X-Content-Type-Options") != "nosniff" || rep.Header.Get("Content-Type") != "application/json" {
		t.Errorf("headers = %v", rep.Header)
	}
	out := rep.Header.Clone()
	body := rep.Render(&MockRequest{Method: "GET", Path: "/users/1", Query: url.Values{"q": {"<b>"}}, Header: func(n string) string { v, _ := req.Header(n); return v }, Route: e.Name, Hit: hit}, out)
	want := "{\"path\":\"/users/1\",\"trace\":\"t\\u003c1\\u0027\\u0022\\u0026\",\"q\":\"\\u003cb\\u003e\",\"hit\":6,\"lit\":\"{{\"}"
	if string(body) != want {
		t.Errorf("body = %s\nwant   %s", body, want)
	}
	if out.Get("X-Echo") != "GET get-user" || rep.Header.Get("X-Echo") != "" {
		t.Errorf("X-Echo = %q, shared %q", out.Get("X-Echo"), rep.Header.Get("X-Echo"))
	}

	// The first route needs the accept header; "off" is disabled; host
	// matching folds case.
	if e := web.Match(mockReq("GET", "/users/1", "API.example.COM", nil)); e == nil || e.Name != "any" {
		t.Fatalf("fallthrough matched %v", e)
	}
	if rep, _ := web.Match(mockReq("GET", "/", "a.example.com", nil)).Next(); rep.Status != 204 || len(rep.Body) != 0 || rep.Header.Get("Content-Type") != "" {
		t.Errorf("204 reply = %+v", rep)
	}
	if e := web.Match(mockReq("GET", "/users/1", "other", nil)); e != nil {
		t.Errorf("unmatched request matched %s", e.Name)
	}
	if e := (*MockTable)(nil).Match(req); e != nil {
		t.Error("nil table matched")
	}
}

// Routes sharing a header and glob look the header up and match it once
// per request, as the glob budget counts it once.
func TestMockMatchMemo(t *testing.T) {
	c := mockLoad(t, mockDoc("{routes: [{name: a, match: {path: '/a*b*', headers: {X-A: 'v*', X-B: 'no'}}, responses: [{}]}, {name: b, match: {path: '/a*b*', headers: {x-a: 'v*', x-b: 'nope'}}, responses: [{}]}, {name: c, match: {path: '/a*b*', headers: {X-A: 'v*'}}, responses: [{}]}]}"))
	tab := mockCompile(t, c, nil).Mock("web")
	calls := map[string]int{}
	f := &Facts{Path: "/axb", Header: func(n string) (string, bool) { calls[strings.ToLower(n)]++; return "v1", true }}
	if e := tab.Match(f); e == nil || e.Name != "c" || calls["x-a"] != 1 || calls["x-b"] != 1 {
		t.Fatalf("matched %v with header lookups %v", e, calls)
	}
	// The shared path glob and header globs have one memo slot each, and
	// the memo Match uses records their results.
	r := tab.routes
	if r[0].path.idx != r[1].path.idx || r[0].path.idx != r[2].path.idx || r[0].headers[0].ref.idx != r[2].headers[0].ref.idx {
		t.Fatal("shared globs got separate memo slots")
	}
	gm := tab.memo()
	if r[0].matches(f, &gm) || len(gm.res) != 4 || gm.res[r[0].path.idx] != 1 || gm.res[r[0].headers[0].ref.idx] != 1 {
		t.Fatalf("memo = %+v", gm)
	}
}

// Match keeps one memo across routes: a route whose path glob shares the
// first route's memo slot reuses that "no match", even though its own
// glob would match.
func TestMockMatchSharesMemo(t *testing.T) {
	c := mockLoad(t, mockDoc("{routes: [{name: a, match: {path: '/no*'}, responses: [{}]}, {name: b, match: {path: '/a*'}, responses: [{}]}]}"))
	tab := mockCompile(t, c, nil).Mock("web")
	f := &Facts{Path: "/axb"}
	if e := tab.Match(f); e == nil || e.Name != "b" {
		t.Fatalf("matched %v before sharing the slot", e)
	}
	tab.routes[1].path.idx = tab.routes[0].path.idx
	if e := tab.Match(f); e != nil {
		t.Fatalf("matched %s: Match did not reuse the memo", e.Name)
	}
}

// A changed upstream flips blocking without touching the mock block, so
// the table is rebuilt.
func TestMockBlockRebuild(t *testing.T) {
	c := mockLoad(t, mockResp("{}"))
	mt := mockCompile(t, c, nil)
	c.Proxies[0].Upstream = ""
	mt2 := mockCompile(t, c, mt)
	if mt.Mock("web").Block || !mt2.Mock("web").Block || mt2.Mock("web") == mt.Mock("web") {
		t.Fatalf("block %v -> %v, rebuilt %v", mt.Mock("web").Block, mt2.Mock("web").Block, mt2.Mock("web") != mt.Mock("web"))
	}
}

// A body_file response can template X-* headers (the file stays static),
// and a header holding only {{open}} is a static value.
func TestMockTemplateHeadersOnly(t *testing.T) {
	c := mockLoad(t, mockResp("{template: true, body_file: users/1.json, headers: {X-Id: 'id {{request.id}}', Link: '<{{open}}>'}}"))
	rep, _ := mockCompile(t, c, nil).Mock("web").Match(&Facts{}).Next()
	h := rep.Header.Clone()
	if body := rep.Render(&MockRequest{ID: 7}, h); string(body) != `{"id":1}` || h.Get("X-Id") != "id 7" || h.Get("Link") != "<{{>" || rep.Header.Get("Link") != "<{{>" {
		t.Fatalf("body %q, headers %v", body, h)
	}
}

func TestMockCarryOver(t *testing.T) {
	c := mockLoad(t, mockFull)
	mt := mockCompile(t, c, nil)
	req := mockReq("GET", "/users/1", "x", http.Header{"Accept": {"application/json"}})
	hit := func(mt *MockTables, f *Facts) uint64 {
		_, n := mt.Mock("web").Match(f).Next()
		return n
	}
	hit(mt, req)
	hit(mt, req)

	// Unchanged: the whole table carries.
	same := mockCompile(t, mockLoad(t, mockFull), mt)
	if same.Mock("web") != mt.Mock("web") || same.Mock("api") != mt.Mock("api") {
		t.Fatal("unchanged tables rebuilt")
	}
	// Another route changed: the table is rebuilt, get-user keeps its count.
	edited := mockLoad(t, strings.Replace(mockFull, "{status: 204}", "{status: 202}", 1))
	mt2 := mockCompile(t, edited, mt)
	if mt2.Mock("web") == mt.Mock("web") || mt2.Mock("api") != mt.Mock("api") {
		t.Fatal("table reuse")
	}
	if n := hit(mt2, req); n != 3 {
		t.Errorf("carried hit = %d, want 3", n)
	}
	if n := hit(mt2, mockReq("GET", "/", "a.example.com", nil)); n != 1 {
		t.Errorf("changed route hit = %d, want 1", n)
	}
	// The old table shares the carried counter.
	if n := hit(mt, req); n != 4 {
		t.Errorf("old table hit = %d, want 4", n)
	}
	// Toggling enabled keeps the count; a match change resets it.
	disabled := mockCompile(t, mockLoad(t, strings.Replace(mockFull, "- name: get-user\n", "- name: get-user\n          enabled: false\n", 1)), mt2)
	if e := disabled.Mock("web").Match(req); e != nil {
		t.Fatalf("disabled route matched: %s", e.Name)
	}
	if n := hit(mockCompile(t, c, disabled), req); n != 5 {
		t.Errorf("hit after disable and enable = %d, want 5", n)
	}
	if n := hit(mockCompile(t, mockLoad(t, strings.Replace(mockFull, "/users/*", "/users/**", 1)), mt2), req); n != 1 {
		t.Errorf("hit after a match change = %d, want 1", n)
	}
	// Changed responses reset the count even with the same name and match.
	if n := hit(mockCompile(t, mockLoad(t, strings.Replace(mockFull, "times: 2", "times: 3", 1)), mt), req); n != 1 {
		t.Errorf("hit after a responses change = %d, want 1", n)
	}
	// Changed file content alone rebuilds the table, serves the new bytes
	// and keeps counters.
	mt3, err := CompileMocks(c, map[string][]byte{"users/1.json": []byte(`{"id":2}`)}, mt)
	if err != nil {
		t.Fatal(err)
	}
	old, web3 := mt.Mock("web"), mt3.Mock("web")
	if web3 == old || string(web3.route("off").replies[0].Body) != `{"id":2}` {
		t.Error("table reused although a file changed")
	}
	if web3.route("get-user").hits != old.route("get-user").hits {
		t.Error("a file change dropped the hit counter")
	}
	// An in-place edit of the compiled config is seen: the table keeps its
	// own copy of the block, so it is rebuilt and the old one is unchanged.
	ed := mockLoad(t, mockFull)
	before := mockCompile(t, ed, nil)
	ed.Proxies[0].Mock.Routes[2].Responses[0].Status = 202
	after := mockCompile(t, ed, before)
	r2 := mockReq("GET", "/", "a.example.com", nil)
	if a, _ := after.Mock("web").Match(r2).Next(); after.Mock("web") == before.Mock("web") || a.Status != 202 {
		t.Errorf("in-place edit: rebuilt %v, status %d", after.Mock("web") != before.Mock("web"), a.Status)
	}
	if b, _ := before.Mock("web").Match(r2).Next(); b.Status != 204 {
		t.Errorf("old table status %d after an in-place edit", b.Status)
	}
	// Without prev everything restarts.
	if n := hit(mockCompile(t, c, nil), req); n != 1 {
		t.Errorf("fresh hit = %d", n)
	}
}

func TestCompileMocksLiteral(t *testing.T) {
	file := []byte("0123456789")
	c := &Config{Proxies: []ProxySpec{
		{Name: "a", Protocol: ProtocolHTTP, Mock: &MockSpec{Routes: []MockRoute{{Name: "r", Enabled: true, Responses: []MockResponse{{BodyFile: "f.bin"}, {Times: 3}}}}}},
		{Name: "b", Protocol: ProtocolHTTP, Upstream: "x:1", Mock: &MockSpec{Unmatched: &MockUnmatched{Status: 204}}},
		{Name: "c", Protocol: ProtocolHTTP, Upstream: "x:1", Mock: &MockSpec{BlockUnmatched: true}},
		{Name: "d", Protocol: ProtocolHTTP, Upstream: "x:1"},
	}}
	mt, err := CompileMocks(c, map[string][]byte{"f.bin": file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b, cc := mt.Mock("a"), mt.Mock("b"), mt.Mock("c")
	if !a.Block || b.Block || !cc.Block || mt.Mock("d") != nil {
		t.Errorf("block: %v %v %v", a.Block, b.Block, cc.Block)
	}
	rep, _ := a.Match(&Facts{}).Next()
	if &rep.Body[0] != &file[0] || rep.Status != 200 || rep.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("file reply: status %d, shared %v, %v", rep.Status, &rep.Body[0] == &file[0], rep.Header)
	}
	if u := a.Unmatched; u.Status != 404 || string(u.Body) != "snag: no mock route matched\n" {
		t.Errorf("default unmatched = %d %q", u.Status, u.Body)
	}
	if u := b.Unmatched; u.Status != 204 || len(u.Body) != 0 || len(u.Header) != 0 {
		t.Errorf("204 unmatched = %d %q %v", u.Status, u.Body, u.Header)
	}
	if _, err := CompileMocks(c, nil, nil); err == nil || !strings.Contains(err.Error(), "proxies[0].mock.routes[0].responses[0].body_file") {
		t.Errorf("missing file: %v", err)
	}
}

func TestMockFileRefs(t *testing.T) {
	c := mockLoad(t, `
proxies:
  - name: a
    protocol: http
    listen: 127.0.0.1:1
    upstream: a:1
    mock:
      routes:
        - {name: r, responses: [{body: x}, {body_file: b.json}, {body_file: a.json}]}
        - {name: s, responses: [{body_file: a.json}]}
  - {name: b, protocol: http, listen: 127.0.0.1:2, upstream: a:1, mock: {routes: [{name: r, responses: [{body_file: c.json}]}]}}
`)
	want := []FileRef{
		{"b.json", "proxies[0].mock.routes[0].responses[1].body_file"},
		{"a.json", "proxies[0].mock.routes[0].responses[2].body_file"},
		{"c.json", "proxies[1].mock.routes[0].responses[0].body_file"},
	}
	if got := MockFileRefs(c); !reflect.DeepEqual(got, want) {
		t.Errorf("refs = %v", got)
	}
}

func TestRuleSetWithMocks(t *testing.T) {
	c := mockLoad(t, mockFull)
	rs, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Mocks() != nil || rs.Mock("web") != nil {
		t.Fatal("Compile attached mocks")
	}
	mt := mockCompile(t, c, nil)
	rs2 := rs.WithMocks(mt)
	if rs.Mocks() != nil || rs2.Mocks() != mt || rs2.Mock("web") != mt.Mock("web") || rs2.Version() != rs.Version() {
		t.Fatal("WithMocks")
	}
	if p := rs2.WithPanic(true); p.Mocks() != mt || !p.Panic() {
		t.Fatal("WithPanic dropped the mock tables")
	}
	var nilRS *RuleSet
	if nilRS.WithMocks(mt) != nil || nilRS.Mock("web") != nil || nilRS.Mocks() != nil {
		t.Fatal("nil RuleSet")
	}
}

// A mock header pattern "" matches only a present, empty header, alone or
// beside a path glob (the rules side is TestEmptyHeaderGlob).
func TestMockEmptyHeaderGlob(t *testing.T) {
	tab := mockCompile(t, mockLoad(t, mockDoc("{routes: [{name: a, match: {headers: {X-A: ''}}, responses: [{}]}, {name: b, match: {path: '/a*', headers: {X-B: ''}}, responses: [{}]}]}")), nil).Mock("web")
	for _, c := range emptyHeaderCases {
		got := ""
		if e := tab.Match(mockReq("GET", c.path, "h", c.h)); e != nil {
			got = e.Name
		}
		if got != c.want {
			t.Errorf("mock: %s %v matched %q, want %q", c.path, c.h, got, c.want)
		}
	}
}
