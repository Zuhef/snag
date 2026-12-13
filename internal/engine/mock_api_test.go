package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

const apiToken = "test-token-0123456789-abcdefghij"

// apiDoc has an http proxy "web" answering from a.txt, a tcp proxy "db",
// a rule and a scenario.
const apiDoc = `version: 1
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
  - {name: db, protocol: tcp, listen: '127.0.0.1:0', upstream: '127.0.0.1:1', enabled: false}
rules:
  - {name: m, proxy: '*', enabled: false, actions: [{latency: {ms: 5}}]}
scenarios:
  - {name: s, phases: [{name: one, duration: 10s, enable: [m]}]}
`

type apiHarness struct {
	t    *testing.T
	eng  *engine.Engine
	base string
	clk  *clock.Fake
	dir  string // the files root
}

// newAPIHarness serves apiDoc's engine (unstarted, on a Fake clock) over
// the control API.
func newAPIHarness(t *testing.T) *apiHarness {
	return newAPIHarnessDoc(t, apiDoc, "a.txt")
}

// newAPIHarnessDoc serves doc's engine (unstarted, on a Fake clock) over
// the control API, with files holding their own names.
func newAPIHarnessDoc(t *testing.T, doc string, files ...string) *apiHarness {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC))
	eng, err := engine.New(cfg, engine.Options{FilesRoot: root, FilesRootPath: dir, Clock: clk,
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	srv, err := api.New(eng, api.Options{Listen: "127.0.0.1:0", Token: apiToken})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return &apiHarness{t: t, eng: eng, base: "http://" + addr, clk: clk, dir: dir}
}

func (h *apiHarness) do(method, path, ct, body string) (int, string) {
	h.t.Helper()
	code, b, err := h.try(method, path, ct, body)
	if err != nil {
		h.t.Fatal(err)
	}
	return code, b
}

// try is do for other goroutines than the test's.
func (h *apiHarness) try(method, path, ct, body string) (int, string, error) {
	req, err := http.NewRequest(method, h.base+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// TestAPIMutationsRunTwice runs every API mutation on two engines, one of
// which must read its fixture again first, so the mutation runs twice
// there; the answers and the committed configs must be the same.
func TestAPIMutationsRunTwice(t *testing.T) {
	const js, yml = "application/json", "application/yaml"
	steps := []struct{ method, path, ct, body string }{
		{"POST", "/v1/proxies", js, `{"name":"db2","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false}`},
		{"PUT", "/v1/proxies/db", js, `{"protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:2","enabled":false}`},
		{"DELETE", "/v1/proxies/db2", "", ""},
		{"POST", "/v1/rules", js, `{"name":"r","proxy":"*","ttl":"1h","actions":[{"latency":{"ms":1}}]}`},
		{"PUT", "/v1/rules/r", js, `{"proxy":"*","actions":[{"latency":{"ms":2}}]}`},
		{"PUT", "/v1/rules/r", js, `{"proxy":"*","expires_at":"2026-12-09T21:00:00Z","actions":[{"latency":{"ms":2}}]}`},
		{"PATCH", "/v1/rules/r", js, `{"ttl":"2h"}`},
		{"PATCH", "/v1/rules/r", js, `{"expires_at":"2026-12-09T19:00:00Z"}`},
		{"POST", "/v1/rules", js, `{"name":"r2","proxy":"*","expires_at":"2026-12-09T20:00:00Z","actions":[{"latency":{"ms":1}}]}`},
		{"POST", "/v1/rules/r/disable", "", ""},
		{"POST", "/v1/rules/r/enable", "", ""},
		{"DELETE", "/v1/rules/r", "", ""},
		{"POST", "/v1/scenarios", js, `{"name":"s2","phases":[{"name":"x","duration":"1s","enable":["m"]}]}`},
		{"PUT", "/v1/scenarios/s2", js, `{"phases":[{"name":"x","duration":"2s","enable":["m"]}]}`},
		{"DELETE", "/v1/scenarios/s2", "", ""},
		{"PUT", "/v1/config", yml, strings.Replace(apiDoc, "ms: 5", "ms: 6", 1)},
	}
	plain, forced := newAPIHarness(t), newAPIHarness(t)
	plainReads, forcedReads := engine.CountFileReads(plain.eng), engine.CountFileReads(forced.eng)
	for i, s := range steps {
		engine.ForgetFiles(forced.eng)
		code, body := plain.do(s.method, s.path, s.ct, s.body)
		fcode, fbody := forced.do(s.method, s.path, s.ct, s.body)
		if code >= 300 || code != fcode || body != fbody {
			t.Fatalf("%s %s: %d %s; run twice: %d %s", s.method, s.path, code, body, fcode, fbody)
		}
		if plainReads.Load() != 0 || forcedReads.Load() != int64(i+1) {
			t.Fatalf("%s %s: %d reads, %d forced (want 0, %d)", s.method, s.path, plainReads.Load(), forcedReads.Load(), i+1)
		}
		_, cfg := plain.do("GET", "/v1/config", "", "")
		if _, fcfg := forced.do("GET", "/v1/config", "", ""); cfg != fcfg {
			t.Fatalf("%s %s: committed\n%s\nrun twice\n%s", s.method, s.path, cfg, fcfg)
		}
	}
}

// TestAPIMockFileErrors: a fixture that cannot be read is a 422 at the
// field, relative to the proxy addressed; a read that cannot finish is a
// 503 and commits nothing.
func TestAPIMockFileErrors(t *testing.T) {
	h := newAPIHarness(t)
	put := func(file string) (int, string) {
		return h.do("PUT", "/v1/proxies/web", "application/json",
			`{"protocol":"http","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false,`+
				`"mock":{"routes":[{"name":"a","match":{"path":"/a"},"responses":[{"status":500,"body_file":"`+file+`"}]}]}}`)
	}
	if code, body := put("missing.txt"); code != http.StatusUnprocessableEntity || !strings.Contains(body, `"field":"mock.routes[0].responses[0].body_file"`) {
		t.Fatalf("missing fixture: %d %s", code, body)
	}
	v := h.eng.Version()
	release := engine.HangFileReads(h.eng, 20*time.Millisecond)
	if code, body := put("a.txt"); code != http.StatusServiceUnavailable || !strings.Contains(body, "timed out") {
		t.Fatalf("hung read: %d %s", code, body)
	}
	if code, body := put("a.txt"); code != http.StatusServiceUnavailable || !strings.Contains(body, "still in progress") {
		t.Fatalf("busy loader: %d %s", code, body)
	}
	release()
	if h.eng.Version() != v {
		t.Fatalf("version %d, want %d", h.eng.Version(), v)
	}
}

// TestAPIMockFilesChanged: a config that keeps changing while its fixtures
// are read is a 409 asking for a retry, and commits nothing.
func TestAPIMockFilesChanged(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("version: 1\nproxies:\n")
	for _, p := range []string{"web", "p1", "p2", "p3"} {
		fmt.Fprintf(&doc, "  - {name: %s, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:1', enabled: false, "+
			"mock: {routes: [{name: a, responses: [{status: 503, body_file: %s.txt}]}]}}\n", p, p)
	}
	h := newAPIHarnessDoc(t, doc.String(), "web.txt", "p1.txt", "p2.txt", "p3.txt")
	reads := engine.CountFileReads(h.eng)
	// Each read deletes the next proxy, so the following try of the PUT
	// below adds it back and must read its fixture.
	deleted := 0
	engine.OnFileRead(h.eng, func() {
		deleted++
		name := fmt.Sprintf("p%d", deleted)
		if _, err := h.eng.Apply(func(c *rules.Config) error {
			c.Proxies = slices.DeleteFunc(c.Proxies, func(p rules.ProxySpec) bool { return p.Name == name })
			return nil
		}); err != nil {
			t.Errorf("delete %s: %v", name, err)
		}
	})
	v := h.eng.Version()
	code, body := h.do("PUT", "/v1/config", "application/yaml", strings.Replace(doc.String(), "503", "500", 1))
	if code != http.StatusConflict || !strings.Contains(body, `"config changed while reading mock files; retry"`) {
		t.Fatalf("config kept changing: %d %s", code, body)
	}
	if reads.Load() != 3 || h.eng.Version() != v+3 {
		t.Fatalf("%d reads, version %d; want 3, %d", reads.Load(), h.eng.Version(), v+3)
	}
}

// TestAPIMockBlockStable: a mock block written through the API with
// explicit empty maps is not seen as changed by later commits, so
// rule expiry reads no fixture even after it is gone.
func TestAPIMockBlockStable(t *testing.T) {
	h := newAPIHarness(t)
	yml := strings.Replace(apiDoc, "{name: a, match: {path: /a}, responses: [{body_file: a.txt}]}",
		"{name: a, match: {path: /a, headers: {}}, responses: [{headers: {}, body_file: a.txt}]}\n      unmatched: {}", 1)
	if code, body := h.do("PUT", "/v1/config", "application/yaml", yml); code != http.StatusOK {
		t.Fatalf("config: %d %s", code, body)
	}
	if code, body := h.do("PUT", "/v1/proxies/web", "application/json",
		`{"protocol":"http","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false,`+
			`"mock":{"unmatched":{},"routes":[{"name":"a","match":{"path":"/a","headers":{}},"responses":[{"headers":{},"body_file":"a.txt"}]},{"name":"b","match":{"headers":{}},"responses":[{"headers":{}}]}]}}`); code != http.StatusOK {
		t.Fatalf("proxy: %d %s", code, body)
	}
	if code, body := h.do("POST", "/v1/rules", "application/json", `{"name":"x","proxy":"*","ttl":"1m","actions":[{"latency":{"ms":1}}]}`); code != http.StatusCreated {
		t.Fatalf("rule: %d %s", code, body)
	}
	if err := os.Remove(filepath.Join(h.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	reads := engine.CountFileReads(h.eng)
	h.clk.Advance(2 * time.Minute)
	if slices.ContainsFunc(h.eng.Config().Rules, func(r rules.Rule) bool { return r.Name == "x" }) {
		t.Fatal("x did not expire")
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("expiry read %d files", n)
	}
}

// TestAPIUpstreamlessKeepsMock: a PUT of an upstream-less proxy without a
// mock member keeps its block (JSON, YAML, and a view sent back); a null
// mock deletes it, which a proxy with no upstream refuses at its upstream,
// and the table in force keeps answering.
func TestAPIUpstreamlessKeepsMock(t *testing.T) {
	h := newAPIHarnessDoc(t, `version: 1
proxies:
  - name: web
    protocol: http
    listen: '127.0.0.1:0'
    enabled: false
    mock:
      routes: [{name: a, responses: [{body: A}]}]
`)
	tab := h.eng.RuleSet().Mock("web")
	_, view := h.do("GET", "/v1/proxies/web", "", "")
	sentBack := withoutStatus(t, view)
	for _, c := range []struct{ ct, body string }{
		{"application/json", `{"protocol":"http","listen":"127.0.0.1:0","enabled":false}`},
		{"application/yaml", "protocol: http\nlisten: '127.0.0.1:0'\nenabled: false\n"},
		{"application/json", sentBack},
	} {
		code, body := h.do("PUT", "/v1/proxies/web", c.ct, c.body)
		if code != http.StatusOK || !strings.Contains(body, `"mock":{"routes":1,"enabled_routes":1,"block_unmatched":true,"upstream_less":true}`) {
			t.Fatalf("keep %s: %d %s", c.body, code, body)
		}
		if h.eng.Config().Proxies[0].Mock == nil || h.eng.RuleSet().Mock("web") != tab {
			t.Fatalf("keep %s: block or table replaced", c.body)
		}
	}
	v := h.eng.Version()
	for _, c := range []struct{ ct, body string }{
		{"application/json", `{"protocol":"http","listen":"127.0.0.1:0","enabled":false,"mock":null}`},
		{"application/yaml", "protocol: http\nlisten: '127.0.0.1:0'\nenabled: false\nmock:\n"},
		{"application/yaml", "protocol: http\nlisten: '127.0.0.1:0'\nenabled: false\nmock: ~\n"},
	} {
		code, body := h.do("PUT", "/v1/proxies/web", c.ct, c.body)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, `"field":"upstream"`) || !strings.Contains(body, "required") {
			t.Fatalf("drop mock %q: %d %s", c.body, code, body)
		}
	}
	if h.eng.Version() != v || h.eng.RuleSet().Mock("web") != tab {
		t.Fatalf("version %d (was %d), table replaced", h.eng.Version(), v)
	}
	if e := tab.Match(&rules.Facts{Method: "GET", Path: "/"}); e == nil {
		t.Fatal("route a no longer matches")
	} else if rep, _ := e.Next(); string(rep.Body) != "A" {
		t.Fatalf("body %q", rep.Body)
	}
}

// withoutStatus returns the JSON object view without its status member,
// as a client sends a view back.
func withoutStatus(t *testing.T, view string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(view), &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "status")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
