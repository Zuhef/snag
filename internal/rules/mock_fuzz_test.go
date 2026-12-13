package rules

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

// mockFuzzSeeds load and validate; the last ones are http proxies without
// an upstream.
var mockFuzzSeeds = []string{
	mockFull,
	mockDoc("{}"),
	mockDoc("{block_unmatched: true, unmatched: {status: 204}}"),
	mockResp("{status: 304, headers: {ETag: x}}"),
	mockResp("{template: true, headers: {X-Id: '{{request.id}}', X-Lit: 'a}}b'}}"),
	mockResp("{template: true, content_type: text/event-stream, body: 'data: {{request.query.q}}\n\n'}"),
	mockDoc("{routes: [{name: a, match: {method: POST, host: '*.x', headers: {x-a: 'b*'}}, responses: [{body_file: a/b.json, times: 3}, {body_file: c.txt}]}, {name: b, enabled: false, responses: [{body_file: a/b.json}]}]}"),
	`{"proxies": [{"name": "web", "protocol": "http", "listen": "127.0.0.1:1", "upstream": "a:1", "mock": {"routes": [{"name": "r", "match": {"headers": {}}, "responses": [{"headers": {}, "body_file": "x"}]}]}}]}`,
	mockResp("{template: true, body_file: a.json}"),
	mockDoc("{unmatched: {}, routes: [{name: r, match: {headers: {}}, responses: [{headers: {}, body_file: x}]}]}"),
	mockDoc("{routes: [{name: r, match: {statement: x}, responses: [{}]}]}"),
	mockResp("{body: \"\\nx\"}"),
	mockResp("{body: \"\\t\\n\"}"),
	mockDoc("{unmatched: {body: \"\\n\"}}"),
	mockDoc("{routes: [{name: r, match: {headers: {X-A: ''}}, responses: [{body: x}]}, {name: s, match: {path: '/a*', headers: {X-B: ''}}, responses: [{}]}]}"),
	mockResp("{body: \"a\\nb\\n\"}") + "rules: [{name: j, proxy: web, actions: [{json_mutate: {set: {\"\\na\": 1, \"\\t\\n\": {\"\\nb\": [\"\\t\\n\"]}, snagqk: 2}}}]}, {name: k, proxy: web, actions: [{json_mutate: {set: {\"\\nc\": {\"\\nd\": 1}}}}]}]\n",
	"proxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:1', mock: {routes: [{name: r, match: {path: '/a*'}, responses: [{status: 503, times: 2, body_file: a.json}, {}]}]}}\n",
	"proxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:1', tls: {}, mock: {block_unmatched: true, unmatched: {status: 503, body: down}}}\n",
	`{"proxies": [{"name": "web", "protocol": "http", "listen": "127.0.0.1:1", "mock": {}}]}`,
}

func TestMockFuzzSeedsReachCompile(t *testing.T) {
	files := 0
	for _, s := range mockFuzzSeeds[:8] {
		c, err := Load([]byte(s))
		if err != nil {
			if c, err = LoadJSON([]byte(s)); err != nil {
				t.Fatalf("seed does not load: %v\n%s", err, s)
			}
		}
		files += len(MockFileRefs(c))
	}
	if files < 3 {
		t.Fatalf("seeds reference %d files", files)
	}
}

func TestMockFuzzSeedsUpstreamless(t *testing.T) {
	for _, s := range mockFuzzSeeds[len(mockFuzzSeeds)-3:] {
		c, err := Load([]byte(s))
		if err != nil {
			c, err = LoadJSON([]byte(s))
		}
		if err != nil || c.Proxies[0].Upstream != "" {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
}

// FuzzMockConfig checks that a config that passed Validate always compiles
// its mock tables once every referenced file is present, whatever the file
// bytes, and round-trips.
func FuzzMockConfig(f *testing.F) {
	for _, s := range mockFuzzSeeds {
		f.Add([]byte(s))
	}
	dummy := []byte("{{request.method}} {{ {{open}} }} <&'\"> \x00\xff\r\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Load(data)
		if err != nil {
			if c, err = LoadJSON(data); err != nil {
				return
			}
		}
		_ = CheckMockExpectRefs(c)
		files := map[string][]byte{}
		for _, r := range MockFileRefs(c) {
			files[r.Path] = dummy
		}
		mt, err := CompileMocks(c, files, nil)
		if err != nil {
			t.Fatalf("valid config failed to compile its mocks: %v", err)
		}
		if _, err := CompileMocks(c, files, mt); err != nil {
			t.Fatalf("recompile with prev: %v", err)
		}
		hdr := http.Header{"Accept": {"application/json"}, "X-A": {"b<"}}
		for _, p := range c.Proxies {
			tab := mt.Mock(p.Name)
			if (tab == nil) != (p.Mock == nil) {
				t.Fatalf("proxy %s: table %v, mock %v", p.Name, tab, p.Mock)
			}
			if tab == nil {
				continue
			}
			for _, path := range []string{"/", "/users/1", "/a"} {
				e := tab.Match(mockReq("GET", path, "h.x", hdr))
				if e == nil {
					continue
				}
				if !ValidName(e.Name) { // mock.route may stand outside a JSON string
					t.Fatalf("route name %q", e.Name)
				}
				rep, hit := e.Next()
				h := rep.Header.Clone()
				rep.Render(&MockRequest{Method: "GET", Path: path, Query: url.Values{"q": {"<"}}, Header: func(string) string { return "'" }, Route: e.Name, Hit: hit}, h)
			}
		}
		j, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		cj, err := LoadJSON(j)
		if err != nil {
			t.Fatalf("JSON round trip Load: %v\n%s", err, j)
		}
		for i := range c.Proxies {
			if !reflect.DeepEqual(c.Proxies[i].Mock, cj.Proxies[i].Mock) {
				t.Fatalf("JSON round trip changed proxies[%d].mock:\n%s", i, j)
			}
		}
		if !reflect.DeepEqual(c, c.DeepCopy()) {
			t.Fatal("DeepCopy mismatch")
		}
		// The engine reads no fixture for a commit whose mock blocks equal
		// the committed ones after a copy and defaults (rule expiry, Reset).
		d := c.DeepCopy()
		d.ApplyDefaults()
		for i := range c.Proxies {
			if !reflect.DeepEqual(c.Proxies[i].Mock, d.Proxies[i].Mock) {
				t.Fatalf("defaults changed proxies[%d].mock", i)
			}
		}
		out, err := c.MarshalYAML()
		if err != nil {
			t.Fatalf("MarshalYAML: %v", err)
		}
		c2, err := Load(out)
		if err != nil {
			t.Fatalf("round trip Load: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(c, c2) {
			t.Fatalf("round trip mismatch:\n%s", out)
		}
		if out2, err := c2.MarshalYAML(); err != nil || string(out2) != string(out) {
			t.Fatalf("re-export differs (%v):\n%s\n%s", err, out, out2)
		}
	})
}
