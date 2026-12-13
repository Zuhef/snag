package engine_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

const js, yml = "application/json", "application/yaml"

// routesDoc has http proxies web (an upstream and a route answering from
// a.txt), solo (no upstream; route x answers 503 twice, then ok) and bare
// (no mock block), and a tcp proxy db.
const routesDoc = `version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: '127.0.0.1:0'
    upstream: '127.0.0.1:1'
    enabled: false
    mock:
      routes:
        - {name: a, match: {path: /a}, responses: [{body_file: a.txt}]}
  - name: solo
    protocol: http
    listen: '127.0.0.1:0'
    enabled: false
    mock:
      routes:
        - {name: x, responses: [{status: 503, times: 2}, {body: ok}]}
  - {name: bare, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:1', enabled: false}
  - {name: db, protocol: tcp, listen: '127.0.0.1:0', upstream: '127.0.0.1:1', enabled: false}
`

// configEvents counts the config events published so far.
func configEvents(e *engine.Engine) int {
	return len(e.Bus().Recent(events.Query{Kind: events.KindConfig, Limit: 1 << 20}))
}

// mockOf returns proxy's committed mock block.
func mockOf(e *engine.Engine, proxy string) *rules.MockSpec {
	cfg := e.Config()
	i := slices.IndexFunc(cfg.Proxies, func(p rules.ProxySpec) bool { return p.Name == proxy })
	if i < 0 {
		return nil
	}
	return cfg.Proxies[i].Mock
}

// routeNames lists the routes of proxy's committed mock block.
func routeNames(e *engine.Engine, proxy string) []string {
	var out []string
	if m := mockOf(e, proxy); m != nil {
		for _, r := range m.Routes {
			out = append(out, r.Name)
		}
	}
	return out
}

// TestAPIMockEndpoints walks every mock endpoint: answers, 404s, 409s,
// 422 field paths relative to the document, YAML bodies, merge patches,
// ?before, and one version and one config event per commit (none for a
// refused request).
func TestAPIMockEndpoints(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	steps := []struct {
		method, path, ct, body string
		code                   int
		want                   string
		commits                bool
	}{
		{"GET", "/v1/proxies/web/mock", "", "", 200, `{"routes":[{"name":"a","enabled":true,"match":{"path":"/a"},"responses":[{"body_file":"a.txt"}]}],` +
			`"status":{"block_unmatched_effective":false,"upstream_less":false,"routes":[{"name":"a","hits":0,"next_response":1}],"mocked":0,"mock_misses":0}}`, false},
		{"GET", "/v1/proxies/solo/mock", "", "", 200, `"status":{"block_unmatched_effective":true,"upstream_less":true,`, false},
		{"GET", "/v1/proxies/nope/mock", "", "", 404, `"proxy not found"`, false},
		{"GET", "/v1/proxies/Bad%21/mock", "", "", 404, `"proxy not found"`, false},
		{"GET", "/v1/proxies/bare/mock", "", "", 404, `"no mock block"`, false},
		{"GET", "/v1/proxies/bare/mock/routes", "", "", 404, `"no mock block"`, false},
		{"GET", "/v1/proxies/web/mock/routes", "", "", 200, `[{"name":"a",`, false},
		{"POST", "/v1/proxies/web/mock/routes", js, `{"name":"b","responses":[{"status":201}]}`, 201, `{"name":"b","enabled":true,"responses":[{"status":201}]}`, true},
		{"POST", "/v1/proxies/web/mock/routes?before=a", yml, "name: c\nresponses: [{body: c}]\n", 201, `{"name":"c","enabled":true,"responses":[{"body":"c"}]}`, true},
		{"GET", "/v1/proxies/web/mock/routes", "", "", 200, `[{"name":"c",`, false},
		{"POST", "/v1/proxies/web/mock/routes", js, `{"name":"a","responses":[{}]}`, 409, `"field":"name"`, false},
		{"POST", "/v1/proxies/web/mock/routes?before=zz", js, `{"name":"d","responses":[{}]}`, 422, `"field":"before"`, false},
		{"POST", "/v1/proxies/web/mock/routes?before=Bad", js, `{"name":"d","responses":[{}]}`, 422, `"field":"before"`, false},
		{"POST", "/v1/proxies/web/mock/routes", js, `{"name":"d","responses":[{"status":99}]}`, 422, `"field":"responses[0].status"`, false},
		{"POST", "/v1/proxies/web/mock/routes", yml, "name: d\nresponses: [{}]\nbogus: 1\n", 400, `"field":"bogus"`, false},
		{"POST", "/v1/proxies/db/mock/routes", js, `{"name":"d","responses":[{}]}`, 422, `"errors":[{"field":"","error":"only http proxies support mock"}]`, false},
		{"POST", "/v1/proxies/nope/mock/routes", js, `{"name":"d","responses":[{}]}`, 404, `"proxy not found"`, false},
		{"POST", "/v1/proxies/bare/mock/routes", js, `{"name":"b1","responses":[{}]}`, 201, `"name":"b1"`, true},
		{"GET", "/v1/proxies/bare/mock", "", "", 200, `{"routes":[{"name":"b1",`, false},
		{"GET", "/v1/proxies/web/mock/routes/a", "", "", 200, `{"name":"a","enabled":true,`, false},
		{"GET", "/v1/proxies/web/mock/routes/zz", "", "", 404, `"route not found"`, false},
		{"GET", "/v1/proxies/web/mock/routes/Bad", "", "", 404, `"route not found"`, false},
		{"GET", "/v1/proxies/db/mock/routes/a", "", "", 404, `"no mock block"`, false},
		{"PUT", "/v1/proxies/web/mock/routes/b", js, `{"responses":[{"status":202}]}`, 200, `{"name":"b","enabled":true,"responses":[{"status":202}]}`, true},
		{"PUT", "/v1/proxies/web/mock/routes/b", js, `{"name":"x","responses":[{}]}`, 422, `"field":"name"`, false},
		{"PUT", "/v1/proxies/web/mock/routes/zz", js, `{"responses":[{}]}`, 404, `"route not found"`, false},
		{"PUT", "/v1/proxies/web/mock/routes/b", yml, "responses: [{status: 203}]\n", 200, `"responses":[{"status":203}]`, true},
		{"PUT", "/v1/proxies/web/mock/routes/b", js, `{"responses":[{"status":1000}]}`, 422, `"field":"responses[0].status"`, false},
		{"PATCH", "/v1/proxies/web/mock/routes/b", js, `{"enabled":false}`, 200, `{"name":"b","enabled":false,"responses":[{"status":203}]}`, true},
		{"PATCH", "/v1/proxies/web/mock/routes/b", js, `{"name":"z"}`, 422, `"cannot be changed"`, false},
		{"PATCH", "/v1/proxies/web/mock/routes/b", js, `{"responses":[{"status":99}]}`, 422, `"field":"responses[0].status"`, false},
		{"PATCH", "/v1/proxies/web/mock/routes/b", js, `not json`, 400, `"invalid merge patch`, false},
		{"PATCH", "/v1/proxies/web/mock/routes/b", yml, "enabled: true\n", 415, ``, false},
		{"POST", "/v1/proxies/web/mock/routes/b/enable", "", "", 200, `"name":"b","enabled":true`, true},
		{"POST", "/v1/proxies/web/mock/routes/b/enable", "", "", 200, `"name":"b","enabled":true`, true},
		{"POST", "/v1/proxies/web/mock/routes/b/disable", "", "", 200, `"name":"b","enabled":false`, true},
		{"POST", "/v1/proxies/web/mock/routes/b/disable", "", "", 200, `"name":"b","enabled":false`, true},
		{"POST", "/v1/proxies/web/mock/routes/zz/enable", "", "", 404, `"route not found"`, false},
		{"GET", "/v1/proxies/web/mock/routes/b/enable", "", "", 405, ``, false},
		{"DELETE", "/v1/proxies/web/mock/routes/c", "", "", 204, ``, true},
		{"DELETE", "/v1/proxies/web/mock/routes/c", "", "", 404, `"route not found"`, false},
		{"PUT", "/v1/proxies/web/mock", yml, "block_unmatched: true\nroutes:\n  - {name: a, match: {path: /a}, responses: [{body_file: a.txt}]}\n", 200,
			`{"block_unmatched":true,"routes":[{"name":"a",`, true},
		{"GET", "/v1/proxies/web/mock", "", "", 200, `"block_unmatched_effective":true,"upstream_less":false`, false},
		{"PUT", "/v1/proxies/web/mock", js, `{"routes":[{"name":"a","responses":[{"status":99}]}]}`, 422, `"field":"routes[0].responses[0].status"`, false},
		{"PUT", "/v1/proxies/db/mock", js, `{}`, 422, `"only http proxies support mock"`, false},
		{"PUT", "/v1/proxies/web/mock", js, `null`, 400, `"document must be a JSON object"`, false},
		{"PUT", "/v1/proxies/web/mock", yml, "~\n", 400, `"document must be a YAML mapping"`, false},
		{"PUT", "/v1/proxies/web/mock", yml, "null\n", 400, `"document must be a YAML mapping"`, false},
		{"PUT", "/v1/proxies/web/mock", js, `[]`, 400, ``, false},
		{"POST", "/v1/proxies/web/mock/routes", js, `null`, 400, `"document must be a JSON object"`, false},
		{"POST", "/v1/proxies/web/mock/routes", yml, "~\n", 400, `"document must be a YAML mapping"`, false},
		{"PUT", "/v1/proxies/web/mock/routes/a", js, `null`, 400, `"document must be a JSON object"`, false},
		{"PUT", "/v1/proxies/web/mock/routes/a", yml, "~\n", 400, `"document must be a YAML mapping"`, false},
		{"PUT", "/v1/proxies/nope/mock", js, `{}`, 404, `"proxy not found"`, false},
		{"DELETE", "/v1/proxies/solo/mock", "", "", 422, `"field":"upstream"`, false},
		{"PUT", "/v1/proxies/bare/mock", js, `{}`, 200, `{"status":{"block_unmatched_effective":false,"upstream_less":false,"routes":[],`, true},
		{"GET", "/v1/proxies/bare/mock/routes", "", "", 200, `[]`, false},
		{"DELETE", "/v1/proxies/bare/mock", "", "", 204, ``, true},
		{"DELETE", "/v1/proxies/bare/mock", "", "", 404, `"no mock block"`, false},
		{"POST", "/v1/proxies/nope/mock/reset", "", "", 404, `"proxy not found"`, false},
		{"POST", "/v1/proxies/db/mock/reset", "", "", 404, `"no mock block"`, false},
		{"POST", "/v1/proxies/db/mock/reload", "", "", 404, `"no mock block"`, false},
		{"POST", "/v1/proxies/nope/mock/reload", "", "", 404, `"proxy not found"`, false},
		{"PATCH", "/v1/proxies/web/mock", js, `{}`, 405, ``, false},
		{"GET", "/v1/proxies/web/mock/reset", "", "", 405, ``, false},
		{"DELETE", "/v1/proxies/web/mock/routes", "", "", 405, ``, false},
		{"POST", "/v1/proxies/web/mock/routes/a", js, `{}`, 405, ``, false},
		{"GET", "/v1/proxies/web/mock/bogus", "", "", 404, `"not found"`, false},
	}
	for _, s := range steps {
		v, n := h.eng.Version(), configEvents(h.eng)
		code, body := h.do(s.method, s.path, s.ct, s.body)
		if code != s.code || !strings.Contains(body, s.want) {
			t.Fatalf("%s %s %s: %d %s; want %d with %s", s.method, s.path, s.body, code, body, s.code, s.want)
		}
		dv, dn := h.eng.Version()-v, configEvents(h.eng)-n
		if want := map[bool]int{true: 1}[s.commits]; dv != uint64(want) || dn != want {
			t.Fatalf("%s %s: version +%d, %d config events; want %d", s.method, s.path, dv, dn, want)
		}
	}
	if got := routeNames(h.eng, "web"); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("web routes %v", got)
	}
	if code, body := h.do("POST", "/v1/proxies/web/mock/routes", js, `{"name":"z","responses":[{}]}`); code != 201 {
		t.Fatalf("add z: %d %s", code, body)
	}
	if code, _ := h.do("POST", "/v1/proxies/web/mock/routes?before=a", js, `{"name":"y","responses":[{}]}`); code != 201 {
		t.Fatal("add y")
	}
	if got := routeNames(h.eng, "web"); !slices.Equal(got, []string{"y", "a", "z"}) {
		t.Fatalf("web routes %v, want y a z", got)
	}
}

// TestAPIMockRoutesConcurrent: route POSTs and keep-rule proxy PUTs in
// parallel lose no route.
func TestAPIMockRoutesConcurrent(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan string, 2*n)
	check := func(code int, body string, err error, want int) {
		if err != nil || code != want {
			errs <- fmt.Sprintf("%d %s %v", code, body, err)
		}
	}
	for i := range n {
		wg.Add(2)
		go func() {
			defer wg.Done()
			code, body, err := h.try("POST", "/v1/proxies/solo/mock/routes", js, fmt.Sprintf(`{"name":"r%d","responses":[{}]}`, i))
			check(code, body, err, http.StatusCreated)
		}()
		go func() {
			defer wg.Done()
			code, body, err := h.try("PUT", "/v1/proxies/solo", js, `{"protocol":"http","listen":"127.0.0.1:0","enabled":false}`)
			check(code, body, err, http.StatusOK)
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	got := routeNames(h.eng, "solo")
	if len(got) != n+1 {
		t.Fatalf("routes %v", got)
	}
	for i := range n {
		if !slices.Contains(got, fmt.Sprintf("r%d", i)) {
			t.Fatalf("r%d lost: %v", i, got)
		}
	}
}

// TestAPIMockKeepRule: PUT /v1/proxies/{name} keeps the mock block when
// the body has no mock member (JSON, YAML, a view sent back), replaces it
// with mock: {}, deletes it with null in each spelling, refuses a kept
// block on a protocol that cannot mock, and PUT /v1/config replaces all.
func TestAPIMockKeepRule(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	block := mockOf(h.eng, "web")
	restore := func() {
		t.Helper()
		if _, err := h.eng.Apply(func(c *rules.Config) error { c.Proxies[0].Mock = block.DeepCopy(); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	const spec = `"protocol":"http","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false`
	const yspec = "protocol: http\nlisten: '127.0.0.1:0'\nupstream: '127.0.0.1:1'\nenabled: false\n"
	_, view := h.do("GET", "/v1/proxies/web", "", "")
	if strings.Contains(view, `"routes":[`) {
		t.Fatalf("view carries the block: %s", view)
	}
	for _, c := range []struct {
		ct, body string
		want     *rules.MockSpec
	}{
		{js, `{` + spec + `}`, block},
		{yml, yspec, block},
		{js, withoutStatus(t, view), block},
		{js, `{` + spec + `,"mock":{}}`, &rules.MockSpec{}},
		{yml, yspec + "mock: {}\n", &rules.MockSpec{}},
		{js, `{` + spec + `,"mock":null}`, nil},
		{yml, yspec + "mock:\n", nil},
		{yml, yspec + "mock: ~\n", nil},
	} {
		restore()
		if code, body := h.do("PUT", "/v1/proxies/web", c.ct, c.body); code != http.StatusOK {
			t.Fatalf("PUT %q: %d %s", c.body, code, body)
		}
		if got := mockOf(h.eng, "web"); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("PUT %q: block %+v, want %+v", c.body, got, c.want)
		}
	}
	restore()
	v := h.eng.Version()
	code, body := h.do("PUT", "/v1/proxies/web", js, `{"protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false}`)
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, `"field":"mock"`) || !strings.Contains(body, "only http proxies support mock") || h.eng.Version() != v {
		t.Fatalf("tcp with kept mock: %d %s", code, body)
	}
	full := strings.Replace(routesDoc, "    mock:\n      routes:\n        - {name: a, match: {path: /a}, responses: [{body_file: a.txt}]}\n", "", 1)
	if code, body := h.do("PUT", "/v1/config", yml, full); code != http.StatusOK || mockOf(h.eng, "web") != nil || mockOf(h.eng, "solo") == nil {
		t.Fatalf("config replace: %d %s", code, body)
	}
}

// TestAPIMockKeepRuleRetry: a keep-rule PUT that must read fixtures
// first keeps the block as it stands when it commits, not as it was on
// its first try.
func TestAPIMockKeepRuleRetry(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	engine.ForgetFiles(h.eng)
	var once sync.Once
	engine.OnFileRead(h.eng, func() {
		once.Do(func() {
			if _, err := h.eng.Apply(func(c *rules.Config) error {
				c.Proxies[0].Mock = nil
				c.Proxies[1].Mock.Routes = append(c.Proxies[1].Mock.Routes, rules.MockRoute{Name: "late", Enabled: true, Responses: []rules.MockResponse{{}}})
				return nil
			}); err != nil {
				t.Errorf("add late: %v", err)
			}
		})
	})
	if code, body := h.do("PUT", "/v1/proxies/solo", js, `{"protocol":"http","listen":"127.0.0.1:0","enabled":false}`); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	if got := routeNames(h.eng, "solo"); !slices.Equal(got, []string{"x", "late"}) {
		t.Fatalf("solo routes %v, want x late", got)
	}
}

// TestAPIMockKeepRuleNoRestart: a keep-rule PUT that changes nothing
// keeps the table with its hits, reads no fixture (the one on disk is
// gone), and leaves the listener alone.
func TestAPIMockKeepRuleNoRestart(t *testing.T) {
	h := newAPIHarnessDoc(t, `version: 1
proxies:
  - name: live
    protocol: http
    listen: '127.0.0.1:0'
    enabled: true
    mock:
      routes: [{name: a, responses: [{body_file: a.txt}, {status: 202, body_file: a.txt}]}]
`, "a.txt")
	if err := h.eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	addr := h.eng.Status()[0].Addr
	tab := h.eng.RuleSet().Mock("live")
	get := func() (int, string) {
		t.Helper()
		resp, body := getResp(t, "http://"+addr+"/x")
		return resp, body
	}
	if code, body := get(); code != 200 || body != "a.txt" {
		t.Fatalf("first: %d %q", code, body)
	}
	if err := os.Remove(filepath.Join(h.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	reads := engine.CountFileReads(h.eng)
	if code, body := h.do("PUT", "/v1/proxies/live", js, `{"protocol":"http","listen":"127.0.0.1:0","enabled":true}`); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	if reads.Load() != 0 || h.eng.RuleSet().Mock("live") != tab || h.eng.Status()[0].Addr != addr {
		t.Fatalf("reads %d, table kept %v, addr %s (was %s)", reads.Load(), h.eng.RuleSet().Mock("live") == tab, h.eng.Status()[0].Addr, addr)
	}
	if code, body := get(); code != 202 || body != "a.txt" {
		t.Fatalf("second: %d %q", code, body)
	}
}

// getResp performs a GET and returns its status and body.
func getResp(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// TestAPIMockStatus: views omit the block (which the config keeps) and
// summarize it in status.mock; the mock view counts hits per route with
// the next response, and the proxy's statistics; the state names the
// files root.
func TestAPIMockStatus(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	if _, err := h.eng.Apply(func(c *rules.Config) error {
		c.Proxies[0].Mock.BlockUnmatched = true
		c.Proxies[0].Mock.Routes = append(c.Proxies[0].Mock.Routes, rules.MockRoute{Name: "off", Responses: []rules.MockResponse{{}}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var state struct {
		FilesRoot string                       `json:"files_root"`
		Proxies   []map[string]json.RawMessage `json:"proxies"`
	}
	_, body := h.do("GET", "/v1/state", "", "")
	if err := json.Unmarshal([]byte(body), &state); err != nil {
		t.Fatal(err)
	}
	if state.FilesRoot != h.dir {
		t.Fatalf("files_root %q, want %q", state.FilesRoot, h.dir)
	}
	_, list := h.do("GET", "/v1/proxies", "", "")
	want := []string{
		`{"listening":false,"addr":"","active_conns":0,"error":"","mock":{"routes":2,"enabled_routes":1,"block_unmatched":true,"upstream_less":false}}`,
		`{"listening":false,"addr":"","active_conns":0,"error":"","mock":{"routes":1,"enabled_routes":1,"block_unmatched":true,"upstream_less":true}}`,
		`{"listening":false,"addr":"","active_conns":0,"error":""}`,
		`{"listening":false,"addr":"","active_conns":0,"error":""}`,
	}
	for i, p := range state.Proxies {
		name := strings.Trim(string(p["name"]), `"`)
		if _, ok := p["mock"]; ok || string(p["status"]) != want[i] {
			t.Fatalf("state %s: %s", name, p)
		}
		if !strings.Contains(list, `"status":`+want[i]) {
			t.Fatalf("list %s: %s", name, list)
		}
		_, one := h.do("GET", "/v1/proxies/"+name, "", "")
		if strings.Contains(one, `"routes":[`) || !strings.Contains(one, `"status":`+want[i]) {
			t.Fatalf("view %s: %s", name, one)
		}
	}
	if _, cfg := h.do("GET", "/v1/config", "", ""); !strings.Contains(cfg, `"mock":{"block_unmatched":true,"routes":[{"name":"a"`) {
		t.Fatalf("config lost the block: %s", cfg)
	}

	tab := h.eng.RuleSet().Mock("solo")
	for hits, next := range []int{1, 1, 2, 2} {
		_, mv := h.do("GET", "/v1/proxies/solo/mock", "", "")
		if w := fmt.Sprintf(`"routes":[{"name":"x","hits":%d,"next_response":%d}]`, hits, next); !strings.Contains(mv, w) {
			t.Fatalf("after %d hits: %s, want %s", hits, mv, w)
		}
		tab.Match(&rules.Facts{Method: "GET", Path: "/"}).Next()
	}
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "solo", ReqID: 1, Status: 503, Mock: "x"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "solo", ReqID: 2, Status: 404, MockMiss: true})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "solo", ReqID: 3, Status: 404, MockMiss: true})
	if _, mv := h.do("GET", "/v1/proxies/solo/mock", "", ""); !strings.Contains(mv, `"mocked":1,"mock_misses":2}`) {
		t.Fatalf("stats: %s", mv)
	}
}

// TestAPIValidateKinds: ?kind= picks the document kind (400 when
// unknown), also on a document that is not an object; mock blocks and
// routes are checked as the block of a new proxy, with paths relative to
// the document and without reading files; without ?kind=, "responses"
// means a mock route.
func TestAPIValidateKinds(t *testing.T) {
	h := newAPIHarnessDoc(t, strings.Replace(routesDoc, "name: bare", "name: mock", 1), "a.txt")
	for _, c := range []struct{ kind, ct, doc, want string }{
		{"rule", js, `{"name":"r","proxy":"web","actions":[{"latency":{"ms":1}}]}`, `{"ok":true,"kind":"rule","errors":[]}`},
		{"proxy", js, `{"name":"p","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1"}`, `{"ok":true,"kind":"proxy","errors":[]}`},
		{"config", yml, routesDoc, `{"ok":true,"kind":"config","errors":[]}`},
		{"scenario", js, `{"name":"s","phases":[{"name":"p","duration":"1s"}]}`, `{"ok":true,"kind":"scenario","errors":[]}`},
		{"mock", yml, "block_unmatched: true\nroutes: [{name: a, responses: [{body_file: none/such.json}]}]\n", `{"ok":true,"kind":"mock","errors":[]}`},
		{"mock_route", js, `{"name":"a","responses":[{"body_file":"none.json"}]}`, `{"ok":true,"kind":"mock_route","errors":[]}`},
		{"", js, `{"name":"a","responses":[{"status":200}]}`, `{"ok":true,"kind":"mock_route","errors":[]}`},
		{"mock", js, `{"routes":[{"name":"a","responses":[{"status":99}]}]}`, `"field":"routes[0].responses[0].status"`},
		{"mock_route", js, `{"name":"a","responses":[{"body_file":"../x"}]}`, `"field":"responses[0].body_file"`},
		{"mock_route", js, `{"name":"a","responses":[{"bogus":1}]}`, `"field":"responses[0].bogus"`},
		{"", js, `{"name":"a","responses":[{"status":99}]}`, `"field":"responses[0].status"`},
		{"proxy", js, `{"name":"solo","protocol":"http","listen":"127.0.0.1:0"}`, `{"ok":true,"kind":"proxy","errors":[]}`},
		{"proxy", yml, "name: solo\nprotocol: http\nlisten: '127.0.0.1:0'\nmock: ~\n", `"field":"upstream"`},
		{"proxy", js, `{"name":"solo2","protocol":"http","listen":"127.0.0.1:0"}`, `"field":"upstream"`},
		{"mock", js, `[]`, `{"ok":false,"kind":"mock","errors":[{"field":"","error":"document must be a JSON or YAML object"}]}`},
		{"mock", js, `null`, `{"ok":false,"kind":"mock","errors":[{"field":"","error":"document must be a JSON or YAML object"}]}`},
		{"", js, `null`, `{"ok":false,"kind":"config","errors":[{"field":"","error":"document must be a JSON or YAML object"}]}`},
	} {
		code, body := h.do("POST", "/v1/validate?kind="+c.kind, c.ct, c.doc)
		if code != 200 || !strings.Contains(body, c.want) {
			t.Fatalf("kind %q %s: %d %s; want %s", c.kind, c.doc, code, body, c.want)
		}
	}
	if code, body := h.do("POST", "/v1/validate?kind=capture", js, `{}`); code != 400 || !strings.Contains(body, `"field":"kind"`) {
		t.Fatalf("unknown kind: %d %s", code, body)
	}
}

// TestAPIValidateMockTarget: with ?proxy= a mock block or route is checked
// in place of that proxy's block or same-named route, so validate agrees
// with the PUT that commits it even when the document holds more than half
// a mock budget; an unknown proxy is a 404 and other kinds a 400.
func TestAPIValidateMockTarget(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	body := strings.Repeat("x", 55<<10)
	var block strings.Builder
	block.WriteString(`{"routes":[`)
	for i := range 4 {
		fmt.Fprintf(&block, `%s{"name":"r%d","responses":[{"body":"%s"}]}`, map[bool]string{true: ","}[i > 0], i, body)
	}
	block.WriteString(`]}`)
	route := `{"name":"x","responses":[{"body":"` + body + `"},{"body":"` + body + `"},{"body":"` + body + `"},{"body":"` + body + `"}]}`
	for _, c := range []struct {
		path, doc string
		code      int
		want      string
	}{
		{"/v1/validate?kind=mock&proxy=solo", block.String(), 200, `{"ok":true,"kind":"mock","errors":[]}`},
		{"/v1/validate?kind=mock_route&proxy=solo", route, 200, `{"ok":true,"kind":"mock_route","errors":[]}`},
		{"/v1/validate?kind=mock", block.String(), 200, `{"ok":true,"kind":"mock","errors":[]}`},
	} {
		if code, got := h.do("POST", c.path, js, c.doc); code != c.code || !strings.Contains(got, c.want) {
			t.Fatalf("before the PUTs, %s: %d %s", c.path, code, got)
		}
	}
	if code, got := h.do("PUT", "/v1/proxies/solo/mock", js, block.String()); code != 200 {
		t.Fatalf("PUT block: %d %.200s", code, got)
	}
	if code, got := h.do("POST", "/v1/proxies/solo/mock/routes", js, `{"name":"x","responses":[{}]}`); code != 201 {
		t.Fatalf("POST x: %d %s", code, got)
	}
	if code, got := h.do("PUT", "/v1/proxies/solo/mock", js, block.String()); code != 200 {
		t.Fatalf("PUT block again: %d %.200s", code, got)
	}
	budget := `mock blocks exceed`
	r1 := `{"name":"r1","responses":[{"body":"` + body + `"},{"body":"` + body + `"},{"body":"` + body + `"}]}`
	for _, c := range []struct {
		path, doc string
		code      int
		want      string
	}{
		{"/v1/validate?kind=mock&proxy=solo", block.String(), 200, `{"ok":true,"kind":"mock","errors":[]}`},
		{"/v1/validate?kind=mock", block.String(), 200, budget},
		{"/v1/validate?kind=mock_route&proxy=solo", r1, 200, `{"ok":true,"kind":"mock_route","errors":[]}`},
		{"/v1/validate?kind=mock_route", r1, 200, budget},
		{"/v1/validate?proxy=solo", r1, 200, `{"ok":true,"kind":"mock_route","errors":[]}`},
		{"/v1/validate?kind=mock_route&proxy=web", `{"name":"a","responses":[{"status":99}]}`, 200, `"errors":[{"field":"responses[0].status"`},
		{"/v1/validate?kind=mock_route&proxy=web", `{"name":"n","responses":[{"status":99}]}`, 200, `"errors":[{"field":"responses[0].status"`},
		{"/v1/validate?kind=mock&proxy=bare", `{"routes":[{"name":"n","responses":[{}]}]}`, 200, `{"ok":true,"kind":"mock","errors":[]}`},
		{"/v1/validate?kind=mock&proxy=db", `{}`, 200, `{"ok":false,"kind":"mock","errors":[{"field":"","error":"only http proxies support mock"}]}`},
		{"/v1/validate?kind=mock&proxy=nope", `{}`, 404, `"proxy not found"`},
		{"/v1/validate?kind=rule&proxy=web", `{"name":"r","proxy":"web","actions":[{"latency":{"ms":1}}]}`, 400, `"field":"proxy"`},
		{"/v1/validate?proxy=web", `{"name":"r","proxy":"web","actions":[{"latency":{"ms":1}}]}`, 400, `"field":"proxy"`},
	} {
		if code, got := h.do("POST", c.path, js, c.doc); code != c.code || !strings.Contains(got, c.want) {
			t.Fatalf("%s %.80s: %d %.300s; want %d with %s", c.path, c.doc, code, got, c.code, c.want)
		}
	}
	if mockOf(h.eng, "bare") != nil {
		t.Fatal("validate changed the config")
	}
	if code, got := h.do("PUT", "/v1/proxies/solo/mock/routes/r1", js, r1); code != 200 {
		t.Fatalf("PUT r1: %d %.200s", code, got)
	}
}

// TestAPIMockRouteLocation: a created route's Location names the route,
// also when inserted before another one.
func TestAPIMockRouteLocation(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	for _, c := range []struct{ query, name string }{{"", "b"}, {"?before=a", "c"}} {
		req, err := http.NewRequest("POST", h.base+"/v1/proxies/web/mock/routes"+c.query, strings.NewReader(`{"name":"`+c.name+`","responses":[{}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if want := "/v1/proxies/web/mock/routes/" + c.name; resp.StatusCode != 201 || resp.Header.Get("Location") != want {
			t.Fatalf("POST %s: %d Location %q, want %q", c.name, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
}

// TestAPIMockBodyFileConfined: every mutation that can write a body_file
// sends it through the files root rules: escapes are 422 at the field and
// the table in force keeps answering.
func TestAPIMockBodyFileConfined(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := []string{"../x.json", "/etc/passwd", "a.har"}
	if os.Symlink(outside, filepath.Join(h.dir, "esc.txt")) == nil {
		bad = append(bad, "esc.txt")
	}
	tab, v := h.eng.RuleSet().Mock("web"), h.eng.Version()
	for _, p := range bad {
		for _, c := range []struct{ method, path, body, field string }{
			{"PUT", "/v1/proxies/web/mock", `{"routes":[{"name":"a","responses":[{"body_file":"` + p + `"}]}]}`, "routes[0].responses[0].body_file"},
			{"POST", "/v1/proxies/web/mock/routes", `{"name":"n","responses":[{"body_file":"` + p + `"}]}`, "responses[0].body_file"},
			{"PUT", "/v1/proxies/web/mock/routes/a", `{"responses":[{"body_file":"` + p + `"}]}`, "responses[0].body_file"},
			{"PATCH", "/v1/proxies/web/mock/routes/a", `{"responses":[{"status":201,"body_file":"` + p + `"}]}`, "responses[0].body_file"},
		} {
			code, body := h.do(c.method, c.path, js, c.body)
			if code != http.StatusUnprocessableEntity || !strings.Contains(body, `"field":"`+c.field+`"`) {
				t.Fatalf("%s %s %s: %d %s", c.method, c.path, p, code, body)
			}
		}
	}
	if h.eng.Version() != v || h.eng.RuleSet().Mock("web") != tab {
		t.Fatal("a refused fixture changed the table")
	}
	if rep, _ := tab.Match(&rules.Facts{Method: "GET", Path: "/a"}).Next(); string(rep.Body) != "a.txt" {
		t.Fatalf("body %q", rep.Body)
	}

	// A route edit reads only the fixtures of routes whose responses it
	// changes: with a.txt now escaping the root (or gone), toggling or
	// deleting other routes reads nothing and succeeds, and the fixture is
	// refused only when its own route is edited, at its field.
	for _, rt := range []string{`{"name":"b","responses":[{}]}`, `{"name":"c","enabled":false,"responses":[{}]}`} {
		if code, body := h.do("POST", "/v1/proxies/web/mock/routes", js, rt); code != 201 {
			t.Fatalf("add %s: %d %s", rt, code, body)
		}
	}
	if err := os.Remove(filepath.Join(h.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if os.Symlink(outside, filepath.Join(h.dir, "a.txt")) != nil {
		t.Log("no symlinks: a.txt is just missing")
	}
	reads := engine.CountFileReads(h.eng)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/proxies/web/mock/routes/b/disable", ""},
		{"POST", "/v1/proxies/web/mock/routes/c/enable", ""},
		{"POST", "/v1/proxies/web/mock/routes/a/disable", ""},
		{"POST", "/v1/proxies/web/mock/routes/a/enable", ""},
		{"PATCH", "/v1/proxies/web/mock/routes/a", `{"enabled":false}`},
		{"PUT", "/v1/proxies/web/mock/routes/a", `{"match":{"path":"/a","method":"GET"},"responses":[{"body_file":"a.txt"}]}`},
		{"PUT", "/v1/proxies/web/mock/routes/b", `{"responses":[{"status":202}]}`},
		{"POST", "/v1/proxies/web/mock/routes", `{"name":"d","responses":[{"body":"d"}]}`},
		{"DELETE", "/v1/proxies/web/mock/routes/b", ""},
	} {
		if code, body := h.do(c.method, c.path, js, c.body); code >= 300 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("edits of other routes, toggles and a delete read %d files", n)
	}
	if rep, _ := h.eng.RuleSet().Mock("web").Match(&rules.Facts{Method: "GET", Path: "/a"}).Next(); string(rep.Body) != "a.txt" {
		t.Fatalf("body %q after toggles", rep.Body)
	}
	tab, v = h.eng.RuleSet().Mock("web"), h.eng.Version()
	code, body := h.do("PATCH", "/v1/proxies/web/mock/routes/a", js, `{"responses":[{"status":201,"body_file":"a.txt"}]}`)
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, `"field":"responses[0].body_file"`) || strings.Contains(body, "secret") {
		t.Fatalf("edit a: %d %s", code, body)
	}
	if h.eng.Version() != v || h.eng.RuleSet().Mock("web") != tab {
		t.Fatal("a refused edit changed the table")
	}
	if code, body := h.do("DELETE", "/v1/proxies/web/mock/routes/a", "", ""); code != http.StatusNoContent {
		t.Fatalf("delete the route of the broken fixture: %d %s", code, body)
	}
}

// TestAPIMockReset: reset restarts the sequences of one proxy only, keeps
// the version and publishes one config event.
func TestAPIMockReset(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	webTab, soloTab := h.eng.RuleSet().Mock("web"), h.eng.RuleSet().Mock("solo")
	for range 3 {
		webTab.Match(&rules.Facts{Method: "GET", Path: "/a"}).Next()
		soloTab.Match(&rules.Facts{Method: "GET", Path: "/"}).Next()
	}
	v, n := h.eng.Version(), configEvents(h.eng)
	if code, body := h.do("POST", "/v1/proxies/solo/mock/reset", "", ""); code != 200 || body != fmt.Sprintf("{\"version\":%d}\n", v) {
		t.Fatalf("reset: %d %s", code, body)
	}
	if h.eng.Version() != v || configEvents(h.eng) != n+1 {
		t.Fatalf("version %d (was %d), %d config events", h.eng.Version(), v, configEvents(h.eng)-n)
	}
	if ev := h.eng.Bus().Recent(events.Query{Kind: events.KindConfig, Limit: 1}); ev[0].Detail != "mock reset solo" {
		t.Fatalf("detail %q", ev[0].Detail)
	}
	if hits, next, _ := soloTab.RouteHits("x"); hits != 0 || next != 1 {
		t.Fatalf("solo x: %d hits, next %d", hits, next)
	}
	if hits, _, _ := webTab.RouteHits("a"); hits != 3 {
		t.Fatalf("web a: %d hits, want 3", hits)
	}
	if rep, _ := soloTab.Match(&rules.Facts{Method: "GET", Path: "/"}).Next(); rep.Status != 503 {
		t.Fatalf("after reset: %d", rep.Status)
	}
}

// TestAPIMockReload: reload serves a fixture edited on disk in a commit;
// a fixture gone from disk is a 422 at its field and the bytes read
// before keep being served; a read that cannot finish is a 503.
func TestAPIMockReload(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	serve := func() string {
		t.Helper()
		rep, _ := h.eng.RuleSet().Mock("web").Match(&rules.Facts{Method: "GET", Path: "/a"}).Next()
		return string(rep.Body)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "a.txt"), []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := serve(); got != "a.txt" {
		t.Fatalf("before reload %q", got)
	}
	v, n := h.eng.Version(), configEvents(h.eng)
	if code, body := h.do("POST", "/v1/proxies/web/mock/reload", "", ""); code != 200 || body != fmt.Sprintf("{\"version\":%d}\n", v+1) {
		t.Fatalf("reload: %d %s", code, body)
	}
	if configEvents(h.eng) != n+1 {
		t.Fatal("not one config event")
	}
	if ev := h.eng.Bus().Recent(events.Query{Kind: events.KindConfig, Limit: 1}); ev[0].Detail != fmt.Sprintf("mock reload v%d: web, 1 files", v+1) {
		t.Fatalf("detail %q", ev[0].Detail)
	}
	if got := serve(); got != "v2" {
		t.Fatalf("after reload %q", got)
	}
	if code, body := h.do("POST", "/v1/proxies/solo/mock/reload", "", ""); code != 200 || body != fmt.Sprintf("{\"version\":%d}\n", v+2) {
		t.Fatalf("reload without files: %d %s", code, body)
	}
	if err := os.Remove(filepath.Join(h.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	v = h.eng.Version()
	if code, body := h.do("POST", "/v1/proxies/web/mock/reload", "", ""); code != 422 || !strings.Contains(body, `"field":"routes[0].responses[0].body_file"`) {
		t.Fatalf("missing fixture: %d %s", code, body)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "a.txt"), []byte("v3"), 0o600); err != nil {
		t.Fatal(err)
	}
	release := engine.HangFileReads(h.eng, 20*time.Millisecond)
	if code, body := h.do("POST", "/v1/proxies/web/mock/reload", "", ""); code != 503 || !strings.Contains(body, "timed out") {
		t.Fatalf("hung read: %d %s", code, body)
	}
	release()
	if h.eng.Version() != v || serve() != "v2" {
		t.Fatalf("version %d (was %d), serving %q", h.eng.Version(), v, serve())
	}
}

// TestAPIMockReloadRaces: a block deleted while its fixtures are read
// is a 404, and reset and reload on a closed engine are 503s.
func TestAPIMockReloadRaces(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	engine.OnFileRead(h.eng, func() {
		if _, err := h.eng.Apply(func(c *rules.Config) error { c.Proxies[0].Mock = nil; return nil }); err != nil {
			t.Errorf("delete block: %v", err)
		}
	})
	if code, body := h.do("POST", "/v1/proxies/web/mock/reload", "", ""); code != 404 || !strings.Contains(body, `"no mock block"`) {
		t.Fatalf("block deleted during reload: %d %s", code, body)
	}
	h.eng.Close()
	for _, verb := range []string{"reset", "reload"} {
		if code, body := h.do("POST", "/v1/proxies/solo/mock/"+verb, "", ""); code != 503 || !strings.Contains(body, "shutting down") {
			t.Fatalf("%s on a closed engine: %d %s", verb, code, body)
		}
	}
}

// TestAPIMockMutationsRunTwice runs every mock mutation on two engines,
// one of which must read its fixture again first, so the mutation runs
// twice there; the answers and the committed configs must be the same.
func TestAPIMockMutationsRunTwice(t *testing.T) {
	steps := []struct{ method, path, ct, body string }{
		{"PUT", "/v1/proxies/solo", js, `{"protocol":"http","listen":"127.0.0.1:0","enabled":false}`},
		{"POST", "/v1/proxies/bare/mock/routes", js, `{"name":"b","responses":[{}]}`},
		{"POST", "/v1/proxies/bare/mock/routes?before=b", yml, "name: c\nresponses: [{status: 201}]\n"},
		{"PUT", "/v1/proxies/bare/mock/routes/b", js, `{"responses":[{"status":202}]}`},
		{"PATCH", "/v1/proxies/bare/mock/routes/b", js, `{"enabled":false}`},
		{"POST", "/v1/proxies/bare/mock/routes/b/enable", "", ""},
		{"POST", "/v1/proxies/bare/mock/routes/b/disable", "", ""},
		{"DELETE", "/v1/proxies/bare/mock/routes/c", "", ""},
		{"PUT", "/v1/proxies/bare/mock", js, `{"block_unmatched":true,"routes":[{"name":"z","responses":[{}]}]}`},
		{"DELETE", "/v1/proxies/bare/mock", "", ""},
		{"POST", "/v1/proxies/web/mock/reload", "", ""},
	}
	plain, forced := newAPIHarnessDoc(t, routesDoc, "a.txt"), newAPIHarnessDoc(t, routesDoc, "a.txt")
	forcedReads := engine.CountFileReads(forced.eng)
	for _, s := range steps {
		engine.ForgetFiles(forced.eng)
		before := forcedReads.Load()
		code, body := plain.do(s.method, s.path, s.ct, s.body)
		fcode, fbody := forced.do(s.method, s.path, s.ct, s.body)
		if code >= 300 || code != fcode || body != fbody {
			t.Fatalf("%s %s: %d %s; run twice: %d %s", s.method, s.path, code, body, fcode, fbody)
		}
		if forcedReads.Load() == before {
			t.Fatalf("%s %s: no read on the forced engine", s.method, s.path)
		}
		_, cfg := plain.do("GET", "/v1/config", "", "")
		if _, fcfg := forced.do("GET", "/v1/config", "", ""); cfg != fcfg {
			t.Fatalf("%s %s: committed\n%s\nrun twice\n%s", s.method, s.path, cfg, fcfg)
		}
	}
}

// TestAPIMockBodyLimit: a mock document over the body limit is a 413 that
// points at body_file.
func TestAPIMockBodyLimit(t *testing.T) {
	h := newAPIHarnessDoc(t, routesDoc, "a.txt")
	big := `{"name":"n","responses":[{"body":"` + strings.Repeat("x", 1<<20) + `"}]}`
	for _, c := range []struct{ method, path string }{
		{"PUT", "/v1/proxies/web/mock"},
		{"POST", "/v1/proxies/web/mock/routes"},
		{"PUT", "/v1/proxies/web/mock/routes/a"},
		{"PATCH", "/v1/proxies/web/mock/routes/a"},
	} {
		if code, body := h.do(c.method, c.path, js, big); code != 413 || !strings.Contains(body, "; use body_file for large bodies") {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	if code, body := h.do("PUT", "/v1/proxies/web", js, big); code != 413 || strings.Contains(body, "body_file") {
		t.Fatalf("proxy PUT: %d %s", code, body)
	}
}
