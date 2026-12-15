package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// mockDoc is a config with one http proxy whose mock block is m (YAML flow).
func mockDoc(m string) string {
	return "proxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1', mock: " + m + "}\n"
}

// mockResp is a mock block with one route answering with response r.
func mockResp(r string) string { return mockDoc("{routes: [{name: r, responses: [" + r + "]}]}") }

func TestMockValidateGood(t *testing.T) {
	for name, doc := range map[string]string{
		"full":           mockFull,
		"empty":          mockDoc("{}"),
		"unmatched only": mockDoc("{block_unmatched: true, unmatched: {status: 200}}"),
		"304":            mockResp("{status: 304, headers: {ETag: x}}"),
		"times max":      mockResp("{times: 2147483647}"),
		"body file":      mockResp("{body_file: users/1.json}"),
		"nested file":    mockResp("{body_file: a/b-c/d_e.json.gz}"),
		"tilde file":     mockResp("{body_file: a~b/c~.json}"),
		"plain template": mockResp("{template: true, content_type: 'text/plain; charset=utf-8', body: 'hi {{request.query.page}}'}"),
		"sse template":   mockResp("{template: true, content_type: text/event-stream, body: 'data: {{request.id}}'}"),
		"+json template": mockResp("{template: true, content_type: application/problem+json, body: '{}'}"),
		"header only":    mockResp("{template: true, headers: {X-Id: '{{request.id}}', X-Lit: 'a}}b'}}"),
		"open in X-":     mockResp("{template: true, headers: {X-A: '{{open}}'}}"),
		"open in Link":   mockResp("{template: true, content_type: text/plain, body: x, headers: {Link: '<{{open}}>'}}"),
		"file and X-":    mockResp("{template: true, body_file: a.json, headers: {X-Id: '{{request.id}}'}}"),
		"json strings":   mockResp(`{template: true, content_type: application/json, body: '{"a":"\\{{open}}{{request.path}}","b\"":"{{request.method}}","n":{{request.id}},"r":{{mock.route}}}'}`),
		"literal braces": mockResp("{headers: {Location: '/{{x}}'}, body: '{{bad'}"),
		"trigger header": mockResp("{template: true, content_type: text/plain, body: '{{request.header.x-snag-fault}}'}"),
		"64 placeholders": mockResp("{template: true, content_type: text/plain, body: '" + strings.Repeat("{{mock.hit}}", 32) + "', headers: {X-A: '" +
			strings.Repeat("{{request.id}}", 32) + "'}}"),
	} {
		if _, err := Load([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMockValidateBad(t *testing.T) {
	r0 := "proxies[0].mock.routes[0]"
	p0 := r0 + ".responses[0]"
	routes := func(n int, extra string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "{name: r%d, responses: [{%s}]},", i, extra)
		}
		return b.String()
	}
	cases := []struct{ name, doc, field, msg string }{
		{"not http", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1', mock: {}}]", "proxies[0].mock", "only http proxies"},
		{"unmatched status", mockDoc("{unmatched: {status: 101}}"), "proxies[0].mock.unmatched.status", "200..599"},
		{"unmatched body", mockDoc("{unmatched: {body: '" + strings.Repeat("a", 4097) + "'}}"), "proxies[0].mock.unmatched.body", "4096"},
		{"unmatched 204 body", mockDoc("{unmatched: {status: 204, body: x}}"), "proxies[0].mock.unmatched.body", "not allowed with status 204"},
		{"unmatched 304 type", mockDoc("{unmatched: {status: 304, content_type: text/plain}}"), "proxies[0].mock.unmatched.content_type", "not allowed with status 304"},
		{"unmatched type", mockDoc("{unmatched: {content_type: \"a\\x01\"}}"), "proxies[0].mock.unmatched.content_type", "invalid header value"},
		{"route name", mockDoc("{routes: [{name: R, responses: [{}]}]}"), r0 + ".name", "must match"},
		{"dup route", mockDoc("{routes: [{name: r, responses: [{}]}, {name: r, responses: [{}]}]}"), "proxies[0].mock.routes[1].name", "duplicate"},
		{"statement", mockDoc("{routes: [{name: r, match: {statement: x}, responses: [{}]}]}"), r0 + ".match.statement", "not valid for mock routes"},
		{"grpc", mockDoc("{routes: [{name: r, match: {grpc_method: x}, responses: [{}]}]}"), r0 + ".match.grpc_method", "not valid for mock routes"},
		{"direction", mockDoc("{routes: [{name: r, match: {direction: up}, responses: [{}]}]}"), r0 + ".match.direction", "not valid for mock routes"},
		{"method", mockDoc("{routes: [{name: r, match: {method: 'G T'}, responses: [{}]}]}"), r0 + ".match.method", "HTTP method"},
		{"long glob", mockDoc("{routes: [{name: r, match: {path: '" + scnLongGlob + "'}, responses: [{}]}]}"), r0 + ".match.path", "glob longer"},
		{"match header", mockDoc("{routes: [{name: r, match: {headers: {'a b': x}}, responses: [{}]}]}"), r0 + `.match.headers["a b"]`, "invalid header name"},
		{"no responses", mockDoc("{routes: [{name: r, responses: []}]}"), r0 + ".responses", "1..64"},
		{"65 responses", mockDoc("{routes: [{name: r, responses: [" + strings.Repeat("{},", 65) + "]}]}"), r0 + ".responses", "1..64"},
		{"status 101", mockResp("{status: 101}"), p0 + ".status", "200..599"},
		{"status 600", mockResp("{status: 600}"), p0 + ".status", "200..599"},
		{"204 body", mockResp("{status: 204, body: x}"), p0 + ".body", "not allowed with status 204"},
		{"304 body_file", mockResp("{status: 304, body_file: a}"), p0 + ".body_file", "not allowed with status 304"},
		{"204 content type", mockResp("{status: 204, content_type: text/plain}"), p0 + ".content_type", "not allowed with status 204"},
		{"304 template", mockResp("{status: 304, template: true}"), p0 + ".template", "not allowed with status 304"},
		{"times negative", mockResp("{times: -1}"), p0 + ".times", "0..2147483647"},
		{"times big", mockResp("{times: 2147483648}"), p0 + ".times", "0..2147483647"},
		{"65 headers", mockResp("{headers: {" + headerFlow(65) + "}}"), p0 + ".headers", "at most 64"},
		{"header name", mockResp("{headers: {'a b': x}}"), p0 + `.headers["a b"]`, "invalid header name"},
		{"header CR", mockResp("{headers: {X-A: \"a\\rb\"}}"), p0 + ".headers.X-A", "invalid header value"},
		{"header C0", mockResp("{headers: {X-A: \"a\\x1bb\"}}"), p0 + ".headers.X-A", "control character"},
		{"header long", mockResp("{headers: {X-A: '" + strings.Repeat("a", 8193) + "'}}"), p0 + ".headers.X-A", "invalid header value"},
		{"content-length", mockResp("{headers: {Content-Length: '1'}}"), p0 + ".headers.Content-Length", "not allowed"},
		{"connection", mockResp("{headers: {connection: close}}"), p0 + ".headers.connection", "not allowed"},
		{"transfer-encoding", mockResp("{headers: {Transfer-Encoding: chunked}}"), p0 + ".headers.Transfer-Encoding", "not allowed"},
		{"te", mockResp("{headers: {TE: trailers}}"), p0 + ".headers.TE", "not allowed"},
		{"content type twice", mockResp("{content_type: a/b, headers: {content-type: a/c}}"), p0 + ".content_type", "not both"},
		{"body and file", mockResp("{body: x, body_file: a}"), p0 + ".body_file", "not both"},
		{"body long", mockResp("{body: '" + strings.Repeat("a", 64<<10+1) + "'}"), p0 + ".body", "65536"},
		{"file ..", mockResp("{body_file: ../x}"), p0 + ".body_file", "relative path"},
		{"file inner ..", mockResp("{body_file: a/../../x}"), p0 + ".body_file", "relative path"},
		{"file abs", mockResp("{body_file: /etc/passwd}"), p0 + ".body_file", "relative path"},
		{"file dot", mockResp("{body_file: a/./b}"), p0 + ".body_file", "dot"},
		{"file dotdot inside", mockResp("{body_file: a/../b}"), p0 + ".body_file", "dot"},
		{"file hidden", mockResp("{body_file: .env}"), p0 + ".body_file", "dot"},
		{"file hidden dir", mockResp("{body_file: a/.git/config}"), p0 + ".body_file", "dot"},
		{"file empty part", mockResp("{body_file: a//b}"), p0 + ".body_file", "non-empty"},
		{"file trailing slash", mockResp("{body_file: a/}"), p0 + ".body_file", "non-empty"},
		{"file har", mockResp("{body_file: caps/run.HAR}"), p0 + ".body_file", "HAR"},
		{"file backslash", mockResp("{body_file: 'a\\b'}"), p0 + ".body_file", "backslash"},
		{"file long", mockResp("{body_file: '" + strings.Repeat("a", 1025) + "'}"), p0 + ".body_file", "1024"},
		{"template file", mockResp("{template: true, body_file: a.json}"), p0 + ".template", "needs an inline body"},
		{"template file no placeholder", mockResp("{template: true, body_file: a.json, headers: {X-A: x}}"), p0 + ".template", "needs an inline body"},
		{"json outside string", mockResp(`{template: true, content_type: application/json, body: '{"a": {{request.query.x}} }'}`), p0 + ".body", "byte 6: must be inside a JSON string"},
		{"json after string", mockResp(`{template: true, content_type: application/json, body: '{"a":"\\"}{{request.path}}'}`), p0 + ".body", "byte 10: must be inside a JSON string"},
		{"json route after backslash", mockResp(`{template: true, content_type: application/json, body: '["\{{mock.route}}",{{request.query.x}}]'}`), p0 + ".body", "byte 3: must not follow a backslash"},
		{"json after backslash", mockResp(`{template: true, content_type: application/problem+json, body: '{"a":"\{{request.host}}"}'}`), p0 + ".body", "byte 7: must not follow a backslash"},
		{"json in unicode escape", mockResp(`{template: true, content_type: application/json, body: '["\u00{{mock.hit}}"]'}`), p0 + ".body", "byte 6: must not follow a backslash or sit in a \\u escape"},
		{"dup header", mockResp("{headers: {Content-Type: text/html, content-type: application/json}, body: x}"), p0 + ".headers.content-type", "duplicate header name"},
		{"dup templated header", mockResp("{template: true, headers: {X-A: '{{request.method}}', x-a: '{{request.path}}'}}"), p0 + ".headers.x-a", "duplicate header name"},
		{"bad placeholder in Link", mockResp("{template: true, content_type: text/plain, body: x, headers: {Link: '<{{x}}>'}}"), p0 + ".headers.Link", "only allowed in X-* headers"},
		{"file short name dir", mockResp("{body_file: GIT~1/config}"), p0 + ".body_file", "Windows short name"},
		{"file short name", mockResp("{body_file: ENV~1}"), p0 + ".body_file", "Windows short name"},
		{"file inner short name", mockResp("{body_file: a/PROGRA~2/x}"), p0 + ".body_file", "Windows short name"},
		{"file trailing dot", mockResp("{body_file: traffic.har.}"), p0 + ".body_file", "end with a dot or space"},
		{"file trailing space", mockResp("{body_file: 'traffic.har '}"), p0 + ".body_file", "end with a dot or space"},
		{"dir trailing dot", mockResp("{body_file: a./b}"), p0 + ".body_file", "end with a dot or space"},
		{"template no type", mockResp("{template: true, body: x}"), p0 + ".content_type", "required"},
		{"template header type", mockResp("{template: true, body: x, headers: {Content-Type: text/plain}}"), p0 + ".content_type", "required"},
		{"template html", mockResp("{template: true, content_type: text/html, body: x}"), p0 + ".template", "not allowed with content_type text/html"},
		{"template xml", mockResp("{template: true, content_type: application/xml, body: x}"), p0 + ".template", "allowed: application/json"},
		{"template bad type", mockResp("{template: true, content_type: '/', body: x}"), p0 + ".template", "not allowed"},
		{"template nothing", mockResp("{template: true}"), p0 + ".template", "needs an inline body"},
		{"template no X header", mockResp("{template: true, headers: {Cache-Control: max-age=1}}"), p0 + ".template", "needs an inline body"},
		{"placeholder", mockResp("{template: true, content_type: text/plain, body: 'ab{{request.nope}}'}"), p0 + ".body", "invalid placeholder at byte 2"},
		{"unterminated", mockResp("{template: true, content_type: text/plain, body: 'x{{request.id'}"), p0 + ".body", "unterminated placeholder at byte 1"},
		{"sensitive header", mockResp("{template: true, content_type: text/plain, body: '{{request.header.Authorization}}'}"), p0 + ".body", "sensitive"},
		{"HAR-hidden header", mockResp("{template: true, content_type: text/plain, body: '{{request.header.X-Session-Id}}'}"), p0 + ".body", `header "X-Session-Id" is sensitive and is never reflected`},
		{"HAR-hidden header in X- header", mockResp("{template: true, headers: {X-A: '{{request.header.X-Forwarded-For}}'}}"), p0 + ".headers.X-A", `header "X-Forwarded-For" is sensitive`},
		{"sensitive query", mockResp("{template: true, content_type: text/plain, body: '{{request.query.access_token}}'}"), p0 + ".body", "sensitive"},
		{"X- header placeholder", mockResp("{template: true, headers: {X-A: '{{bad}}'}}"), p0 + ".headers.X-A", "invalid placeholder at byte 0"},
		{"65 placeholders", mockResp("{template: true, content_type: text/plain, body: '" + strings.Repeat("{{mock.hit}}", 65) + "'}"), p0 + ".template", "at most 64"},
		{"257 routes", mockDoc("{routes: [" + routes(257, "") + "]}"), "proxies[0].mock.routes", "per proxy"},
	}
	for _, h := range []string{"Set-Cookie", "Access-Control-Allow-Origin", "Location", "Refresh", "Link", "Content-Type", "X-Frame-Options", "X-Content-Type-Options", "x-xss-protection"} {
		cases = append(cases, struct{ name, doc, field, msg string }{
			"template in " + h, mockResp("{template: true, headers: {" + h + ": '{{request.id}}'}}"), p0 + ".headers." + h, "only allowed in X-* headers",
		})
	}
	for _, ph := range []string{"request.method", "request.path", "request.host", "request.header.x"} {
		cases = append(cases, struct{ name, doc, field, msg string }{
			ph + " outside string", mockResp(`{template: true, content_type: application/json, body: '{"a": {{` + ph + `}} }'}`), p0 + ".body", "byte 6: must be inside a JSON string",
		})
	}
	for _, ct := range []string{"\\r", "\\n", "\\x00"} {
		cases = append(cases,
			struct{ name, doc, field, msg string }{"unmatched type " + ct, mockDoc(`{unmatched: {content_type: "a` + ct + `b"}}`), "proxies[0].mock.unmatched.content_type", "invalid header value"},
			struct{ name, doc, field, msg string }{"type " + ct, mockResp(`{content_type: "a` + ct + `b"}`), p0 + ".content_type", "invalid header value"},
		)
	}
	for _, c := range cases {
		_, err := Load([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !hasFieldErr(fieldErrs(t, err), c.field, c.msg) {
			t.Errorf("%s: want %s: %q, got %v", c.name, c.field, c.msg, err)
		}
	}
}

func headerFlow(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "X-H%d: v,", i)
	}
	return b.String()
}

// Invalid UTF-8 cannot come from YAML or JSON, only from Go callers.
func TestMockValidateInvalidUTF8(t *testing.T) {
	bad := string([]byte{'a', 0xff})
	c := mockLoad(t, mockResp("{}")+"  - {name: b, protocol: http, listen: '127.0.0.1:2', upstream: 'a:1', mock: {unmatched: {}}}\n")
	c.Proxies[0].Mock.Routes[0].Responses[0].Body = bad
	c.Proxies[0].Mock.Routes[0].Responses = append(c.Proxies[0].Mock.Routes[0].Responses, MockResponse{BodyFile: bad}, MockResponse{BodyFile: "a\x00b"})
	c.Proxies[1].Mock.Unmatched.Body = bad
	ve := fieldErrs(t, c.Validate())
	for field, msg := range map[string]string{
		"proxies[0].mock.routes[0].responses[0].body":      "UTF-8",
		"proxies[0].mock.routes[0].responses[1].body_file": "UTF-8",
		"proxies[0].mock.routes[0].responses[2].body_file": "NUL",
		"proxies[1].mock.unmatched.body":                   "UTF-8",
	} {
		if !hasFieldErr(ve, field, msg) {
			t.Errorf("want %s: %s, got %v", field, msg, ve)
		}
	}
}

func TestMockValidateTotals(t *testing.T) {
	proxy := func(i int, routes string) string {
		return fmt.Sprintf("  - {name: p%d, protocol: http, listen: '127.0.0.1:%d', upstream: 'a:1', mock: {routes: [%s]}}\n", i, i+1, routes)
	}
	routes := func(n int, resp func(j int) string) string {
		var b strings.Builder
		for j := range n {
			fmt.Fprintf(&b, "{name: r%d, responses: [%s]},", j, resp(j))
		}
		return b.String()
	}
	one := func(int) string { return "{}" }
	full := func(int) string { return strings.Repeat("{},", MaxMockResponses) }

	doc := "proxies:\n" + proxy(0, routes(256, one)) + proxy(1, routes(256, one))
	if _, err := Load([]byte(doc)); err != nil {
		t.Fatalf("512 routes: %v", err)
	}
	_, err := Load([]byte(doc + proxy(2, routes(1, one))))
	if !hasFieldErr(fieldErrs(t, err), "proxies[2].mock.routes", "512 mock routes per config") {
		t.Fatalf("513 routes: %v", err)
	}

	doc = "proxies:\n" + proxy(0, routes(32, full))
	if _, err := Load([]byte(doc)); err != nil {
		t.Fatalf("2048 responses: %v", err)
	}
	_, err = Load([]byte("proxies:\n" + proxy(0, routes(32, full)+"{name: x, responses: [{}]}")))
	if !hasFieldErr(fieldErrs(t, err), "proxies[0].mock.routes[32].responses", "2048 mock responses per config") {
		t.Fatalf("2049 responses: %v", err)
	}

	file := func(off int) func(int) string {
		return func(j int) string { return fmt.Sprintf("{body_file: f%d}", off+j) }
	}
	doc = "proxies:\n" + proxy(0, routes(128, file(0))) + proxy(1, routes(128, file(128)))
	if _, err := Load([]byte(doc)); err != nil {
		t.Fatalf("256 files: %v", err)
	}
	_, err = Load([]byte(doc + proxy(2, routes(1, file(256)))))
	if !hasFieldErr(fieldErrs(t, err), "proxies", "256 distinct body_file") {
		t.Fatalf("257 files: %v", err)
	}
}

// The encoded cap counts the compact JSON of all mock blocks: a config at
// the cap loads, one byte more does not, and the error names the block
// that crossed it.
func TestMockEncodedCap(t *testing.T) {
	build := func(pad int) *Config {
		c := &Config{Version: 1}
		for i := range 2 {
			var resps []MockResponse
			for range 3 {
				resps = append(resps, MockResponse{Body: strings.Repeat("<", 10000)}) // 60000 bytes encoded
			}
			c.Proxies = append(c.Proxies, ProxySpec{
				Name: fmt.Sprintf("p%d", i), Protocol: ProtocolHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", i+1), Upstream: "a:1", Enabled: true,
				Mock: &MockSpec{Routes: []MockRoute{{Name: "r", Enabled: true, Responses: resps}}},
			})
		}
		c.Proxies[1].Mock.Routes[0].Responses = append(c.Proxies[1].Mock.Routes[0].Responses, MockResponse{Body: strings.Repeat("a", pad)})
		return c
	}
	size := func(c *Config) int {
		n := 0
		for _, p := range c.Proxies {
			b, _ := json.Marshal(p.Mock)
			n += len(b)
		}
		return n
	}
	pad := 1 + MaxMockEncodedBytes - size(build(1))
	at := build(pad)
	if size(at) != MaxMockEncodedBytes {
		t.Fatalf("size = %d", size(at))
	}
	j, _ := json.Marshal(at)
	if _, err := LoadJSON(j); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	j, _ = json.Marshal(build(pad + 1))
	_, err := LoadJSON(j)
	if !hasFieldErr(fieldErrs(t, err), "proxies[1].mock", "exceed 393216 bytes encoded") {
		t.Fatalf("one byte over: %v", err)
	}
}

// Mock route globs share the config-wide glob budget with rules.
func TestMockGlobBudget(t *testing.T) {
	glob := func(i int) string { return fmt.Sprintf("*%s%d", strings.Repeat("a?", 400), i) }
	w := globNFAWords(glob(0), false)
	var b strings.Builder
	b.WriteString(evalProxies)
	for i := range MaxGlobWords / w {
		fmt.Fprintf(&b, "  - {name: g%d, proxy: web, enabled: false, match: {path: '%s'}, actions: [drop]}\n", i, glob(i))
	}
	doc := func(match string) string {
		return strings.Replace(b.String(), `upstream: "a:1"}`, `upstream: "a:1", mock: {routes: [{name: a, match: {path: '`+glob(0)+`'}, responses: [{}]}, {name: b, match: {`+match+`}, responses: [{}]}]}}`, 1)
	}
	if _, err := Load([]byte(doc("path: '" + glob(1) + "'"))); err != nil {
		t.Fatalf("mock globs reusing counted ones: %v", err)
	}
	for field, match := range map[string]string{
		"path":        "path: '" + glob(-1) + "'",
		"host":        "host: '" + glob(-1) + "'",
		"headers.X-A": "headers: {X-A: '" + glob(-1) + "'}",
	} {
		_, err := Load([]byte(doc(match)))
		if !hasFieldErr(fieldErrs(t, err), "proxies[0].mock.routes[1].match."+field, "globs too costly") {
			t.Errorf("a mock %s glob over the budget: %v", field, err)
		}
	}
}

// Every Match field except method, path, host and headers is refused,
// including fields added later.
func TestMockMatchAllowList(t *testing.T) {
	allowed := map[string]bool{"Method": true, "Path": true, "Host": true, "Headers": true}
	rt := reflect.TypeOf(Match{})
	for i := range rt.NumField() {
		f := rt.Field(i)
		var m Match
		v := reflect.ValueOf(&m).Elem().Field(i)
		switch v.Kind() {
		case reflect.String:
			v.SetString("x")
		case reflect.Map:
			v.Set(reflect.ValueOf(map[string]string{"x": "y"}))
		default:
			t.Fatalf("Match.%s: teach this test about kind %s", f.Name, v.Kind())
		}
		var errs ValidationErrors
		validateMockMatch("m", &m, &errs)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		refused := hasFieldErr(errs, "m."+name, "not valid for mock routes")
		if refused == allowed[f.Name] {
			t.Errorf("Match.%s: refused = %v (%v)", f.Name, refused, errs)
		}
	}
}

// TestMockUpstreamless: only an http proxy with a mock block may leave out
// its upstream, and then it may not ask for upstream TLS (client TLS is
// fine).
func TestMockUpstreamless(t *testing.T) {
	doc := func(proto, extra string) string {
		return "proxies:\n  - {name: web, protocol: " + proto + ", listen: '127.0.0.1:1'" + extra + "}\n"
	}
	for name, d := range map[string]string{
		"mock":         doc("http", ", mock: {}"),
		"routes":       doc("http", ", mock: {routes: [{name: r, responses: [{}]}]}"),
		"empty tls":    doc("http", ", tls: {}, mock: {}"),
		"upstream tls": doc("http", ", upstream: 'a:443', tls: {upstream: true}, mock: {}"),
		"client tls":   doc("http", ", tls: {client: terminate, cert_names: [localhost], client_auth: none}, mock: {}"),
	} {
		if _, err := Load([]byte(d)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	cases := []struct{ name, doc, field, msg string }{
		{"no mock", doc("http", ""), "proxies[0].upstream", "required"},
		{"tcp mock", doc("tcp", ", mock: {}"), "proxies[0].upstream", "required"},
		{"grpc mock", doc("grpc", ", mock: {}"), "proxies[0].upstream", "required"},
		{"tls upstream", doc("http", ", tls: {upstream: true}, mock: {}"), "proxies[0].tls", "needs an upstream"},
		{"tls server_name", doc("http", ", tls: {server_name: x}, mock: {}"), "proxies[0].tls", "needs an upstream"},
		{"tls ca_file", doc("http", ", tls: {ca_file: ca.pem}, mock: {}"), "proxies[0].tls", "needs an upstream"},
		{"tls insecure", doc("http", ", tls: {insecure_skip_verify: true}, mock: {}"), "proxies[0].tls", "needs an upstream"},
		{"tls upstream and client", doc("http", ", tls: {upstream: true, client: terminate, cert_names: [localhost]}, mock: {}"), "proxies[0].tls", "needs an upstream"},
	}
	for _, c := range cases {
		_, err := Load([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !hasFieldErr(fieldErrs(t, err), c.field, c.msg) {
			t.Errorf("%s: want %s: %q, got %v", c.name, c.field, c.msg, err)
		}
	}
}
