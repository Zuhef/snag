package client_test

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// mockDoc has a tcp proxy db, a partially mocked http proxy web (a
// two-response route a and a disabled route off) and an upstream-less
// http proxy solo whose route s starts with a body_file.
const mockDoc = `version: 1
seed: 7
proxies:
  - name: db
    protocol: tcp
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
    mock:
      routes:
        - { name: a, match: { path: /a }, responses: [{ body: a1 }, { body: a2 }] }
        - { name: "off", enabled: false, match: { path: /off }, responses: [{ body: "off" }] }
  - name: solo
    protocol: http
    listen: 127.0.0.1:0
    mock:
      routes:
        - { name: s, match: { path: /s }, responses: [{ body_file: s.txt }, { body: s2 }] }
rules:
  - name: slow
    proxy: db
    actions: [{ latency: { ms: 1 } }]
`

// newMockHarness serves mockDoc with http proxies and a files root
// holding s.txt ("s1"), and returns the harness and the root.
func newMockHarness(t *testing.T) (*harness, string) {
	t.Helper()
	checkGoroutines(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s.txt"), []byte("s1"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	h := startHarness(t, "", mockDoc, engine.Options{FilesRoot: root, FilesRootPath: dir,
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	return h, dir
}

// hit sends GET path to proxy and returns the status and body.
func (h *harness) hit(proxy, path string) (int, string) {
	h.t.Helper()
	var addr string
	for _, st := range h.eng.Status() {
		if st.Name == proxy {
			addr = st.Addr
		}
	}
	if addr == "" {
		h.t.Fatalf("proxy %s is not listening", proxy)
	}
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := hc.Get("http://" + addr + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func (h *harness) version() uint64 {
	h.t.Helper()
	st, err := h.c.State(testCtx(h.t))
	if err != nil {
		h.t.Fatal(err)
	}
	return st.Version
}

func wantValidation(t *testing.T, err error, field string) {
	t.Helper()
	var ae *client.APIError
	if !errors.As(err, &ae) || !client.IsValidation(err) || ae.Field != field {
		t.Fatalf("want a validation error on %q, got %v", field, err)
	}
}

func routeNames(rs []client.MockRoute) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

// TestMockClientMethods drives every mock method against the real API:
// views and their status, Before (sent as a query value, so "&" cannot add
// a second one), YAML defaults, PUT and PATCH with their name checks,
// toggles, deletes, the 404s, 409 and 422s the server maps, and the
// version each call leaves.
func TestMockClientMethods(t *testing.T) {
	h, dir := newMockHarness(t)
	ctx := testCtx(t)
	c := h.c

	st, err := c.State(ctx)
	if err != nil || st.FilesRoot != dir {
		t.Fatalf("files root %q, want %q (%v)", st.FilesRoot, dir, err)
	}
	v, err := c.Mock(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	want := client.MockStatus{Routes: []client.MockRouteStatus{{Name: "a", NextResponse: 1}, {Name: "off", NextResponse: 1}}}
	if len(v.Routes) != 2 || v.Routes[1].Enabled || !reflect.DeepEqual(v.Status, want) {
		t.Fatalf("web mock %+v", v)
	}
	if _, err := c.Mock(ctx, "db"); !client.IsNotFound(err) {
		t.Fatalf("no block: %v", err)
	}
	if _, err := c.Mock(ctx, "nope"); !client.IsNotFound(err) {
		t.Fatalf("no proxy: %v", err)
	}

	ver := h.version()
	b := client.MockRoute{Name: "b", Enabled: true, Match: client.Match{Path: "/b"}, Responses: []client.MockResponse{{Body: "b"}}}
	if r, err := c.AddMockRoute(ctx, "web", b, nil, client.Before("a")); err != nil || r.Name != "b" || !r.Enabled {
		t.Fatalf("add b: %+v %v", r, err)
	}
	if _, err := c.AddMockRoute(ctx, "web", b); !client.IsConflict(err) {
		t.Fatalf("duplicate: %v", err)
	}
	b.Name = "c"
	_, err = c.AddMockRoute(ctx, "web", b, client.Before("zz"))
	wantValidation(t, err, "before")
	_, err = c.AddMockRoute(ctx, "web", b, client.Before("a&before=b"))
	wantValidation(t, err, "before")
	y, err := c.AddMockRouteYAML(ctx, "web", []byte("name: y\nresponses: [{body: Y}]\n"), client.Before("b"))
	if err != nil || !y.Enabled || y.Responses[0].Body != "Y" {
		t.Fatalf("add yaml: %+v %v", y, err)
	}
	rs, err := c.MockRoutes(ctx, "web")
	if err != nil || !reflect.DeepEqual(routeNames(rs), []string{"y", "b", "a", "off"}) {
		t.Fatalf("routes %v %v", routeNames(rs), err)
	}
	if got := h.version(); got != ver+2 {
		t.Fatalf("version %d after two adds from %d", got, ver)
	}

	y.Name = ""
	y.Responses = []client.MockResponse{{Status: 201, Body: "Y2"}}
	if r, err := c.PutMockRoute(ctx, "web", "y", *y); err != nil || r.Name != "y" || r.Responses[0].Status != 201 {
		t.Fatalf("put: %+v %v", r, err)
	}
	y.Name = "other"
	_, err = c.PutMockRoute(ctx, "web", "y", *y)
	wantValidation(t, err, "name")
	var ae *client.APIError
	if _, err := c.PatchMockRoute(ctx, "web", "y", nil); err == nil || errors.As(err, &ae) {
		t.Fatalf("nil patch reached the server: %v", err)
	}
	r, err := c.PatchMockRoute(ctx, "web", "y", map[string]any{"responses": []any{map[string]any{"body": "Z"}}})
	if err != nil || len(r.Responses) != 1 || r.Responses[0].Body != "Z" || r.Responses[0].Status != 0 {
		t.Fatalf("patch: %+v %v", r, err)
	}
	_, err = c.PatchMockRoute(ctx, "web", "y", map[string]any{"name": "q"})
	wantValidation(t, err, "name")
	for range 2 { // each is idempotent
		if r, err := c.DisableMockRoute(ctx, "web", "y"); err != nil || r.Enabled {
			t.Fatalf("disable: %+v %v", r, err)
		}
	}
	if r, err := c.MockRoute(ctx, "web", "y"); err != nil || r.Enabled || r.Responses[0].Body != "Z" {
		t.Fatalf("get: %+v %v", r, err)
	}
	for range 2 {
		if r, err := c.EnableMockRoute(ctx, "web", "y"); err != nil || !r.Enabled {
			t.Fatalf("enable: %+v %v", r, err)
		}
	}
	if err := c.DeleteMockRoute(ctx, "web", "y"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MockRoute(ctx, "web", "y"); !client.IsNotFound(err) {
		t.Fatalf("deleted route: %v", err)
	}
	if _, err := c.EnableMockRoute(ctx, "web", "y"); !client.IsNotFound(err) {
		t.Fatalf("enable deleted route: %v", err)
	}

	m, err := c.PutMock(ctx, "solo", client.MockSpec{BlockUnmatched: true, Routes: []client.MockRoute{b}})
	if err != nil || len(m.Routes) != 1 || !m.Status.UpstreamLess || !m.Status.BlockUnmatchedEffective {
		t.Fatalf("put mock: %+v %v", m, err)
	}
	m, err = c.PutMockYAML(ctx, "solo", []byte("routes:\n  - {name: s, match: {path: /s}, responses: [{body_file: s.txt}]}\n"))
	if err != nil || len(m.Routes) != 1 || m.Routes[0].Name != "s" || !m.Routes[0].Enabled || m.Status.Routes[0].Name != "s" {
		t.Fatalf("put mock yaml: %+v %v", m, err)
	}
	_, err = c.PutMock(ctx, "db", client.MockSpec{})
	wantValidation(t, err, "")
	if _, err := c.PutMock(ctx, "nope", client.MockSpec{}); !client.IsNotFound(err) {
		t.Fatalf("put mock on no proxy: %v", err)
	}
	wantValidation(t, c.DeleteMock(ctx, "solo"), "upstream")
	if err := c.DeleteMock(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MockRoutes(ctx, "web"); !client.IsNotFound(err) {
		t.Fatalf("deleted block: %v", err)
	}
	if err := c.DeleteMock(ctx, "web"); !client.IsNotFound(err) {
		t.Fatalf("delete deleted block: %v", err)
	}
	// A route added to a proxy without a block creates the block.
	if _, err := c.AddMockRoute(ctx, "web", b); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Proxy(ctx, "web"); err != nil || v.Mock != nil || v.Status.Mock == nil || v.Status.Mock.Routes != 1 {
		t.Fatalf("view after add: %+v %v", v, err)
	}
	if _, err := c.ResetMock(ctx, "db"); !client.IsNotFound(err) {
		t.Fatalf("reset without block: %v", err)
	}
	if _, err := c.ReloadMock(ctx, "nope"); !client.IsNotFound(err) {
		t.Fatalf("reload without proxy: %v", err)
	}
}

// TestMockClientNames: a proxy or route name that is not a valid name is
// refused by every mock method before a request is sent, so no name can
// change the path (a "/enable" suffix, "..", a query).
func TestMockClientNames(t *testing.T) {
	h, _ := newMockHarness(t)
	ctx := testCtx(t)
	c := h.c
	r := client.MockRoute{Name: "x", Enabled: true, Responses: []client.MockResponse{{}}}
	calls := map[string]func(proxy, route string) error{
		"Mock":             func(p, _ string) error { _, err := c.Mock(ctx, p); return err },
		"PutMock":          func(p, _ string) error { _, err := c.PutMock(ctx, p, client.MockSpec{}); return err },
		"PutMockYAML":      func(p, _ string) error { _, err := c.PutMockYAML(ctx, p, []byte("{}")); return err },
		"DeleteMock":       func(p, _ string) error { return c.DeleteMock(ctx, p) },
		"MockRoutes":       func(p, _ string) error { _, err := c.MockRoutes(ctx, p); return err },
		"AddMockRoute":     func(p, _ string) error { _, err := c.AddMockRoute(ctx, p, r); return err },
		"AddMockRouteYAML": func(p, _ string) error { _, err := c.AddMockRouteYAML(ctx, p, []byte("name: x")); return err },
		"ResetMock":        func(p, _ string) error { _, err := c.ResetMock(ctx, p); return err },
		"ReloadMock":       func(p, _ string) error { _, err := c.ReloadMock(ctx, p); return err },
		"MockRoute":        func(p, rt string) error { _, err := c.MockRoute(ctx, p, rt); return err },
		"PutMockRoute":     func(p, rt string) error { _, err := c.PutMockRoute(ctx, p, rt, r); return err },
		"PatchMockRoute": func(p, rt string) error {
			_, err := c.PatchMockRoute(ctx, p, rt, map[string]any{"enabled": false})
			return err
		},
		"DeleteMockRoute":  func(p, rt string) error { return c.DeleteMockRoute(ctx, p, rt) },
		"EnableMockRoute":  func(p, rt string) error { _, err := c.EnableMockRoute(ctx, p, rt); return err },
		"DisableMockRoute": func(p, rt string) error { _, err := c.DisableMockRoute(ctx, p, rt); return err },
	}
	takesRoute := map[string]bool{"MockRoute": true, "PutMockRoute": true, "PatchMockRoute": true,
		"DeleteMockRoute": true, "EnableMockRoute": true, "DisableMockRoute": true}
	ver := h.version()
	for name, call := range calls {
		for _, bad := range []string{"web/mock", "..", "a b", "web?x=1", "Web", ""} {
			if err := call(bad, "a"); !errors.Is(err, client.ErrInvalidName) {
				t.Errorf("%s(proxy %q): %v", name, bad, err)
			}
			if takesRoute[name] {
				if err := call("web", bad); !errors.Is(err, client.ErrInvalidName) {
					t.Errorf("%s(route %q): %v", name, bad, err)
				}
			}
		}
	}
	if got := h.version(); got != ver {
		t.Fatalf("version %d, want %d: a refused name reached the server", got, ver)
	}
	if rs, err := c.MockRoutes(ctx, "web"); err != nil || len(rs) != 2 || !rs[0].Enabled {
		t.Fatalf("routes changed: %+v %v", rs, err)
	}
}

// TestMockClientResetReload: hits and the next response come back in the
// view; ResetMock restarts one proxy's sequences without a new version;
// ReloadMock serves a rewritten fixture under a new version; a body_file
// outside the root is a 422 at its field and the old route keeps serving.
func TestMockClientResetReload(t *testing.T) {
	h, dir := newMockHarness(t)
	ctx := testCtx(t)
	c := h.c
	for i, want := range []string{"a1", "a2", "a2"} {
		if code, body := h.hit("web", "/a"); code != 200 || body != want {
			t.Fatalf("web hit %d: %d %q", i, code, body)
		}
	}
	if code, body := h.hit("solo", "/s"); code != 200 || body != "s1" {
		t.Fatalf("solo: %d %q", code, body)
	}
	if code, _ := h.hit("solo", "/nope"); code != 404 {
		t.Fatalf("solo miss: %d", code)
	}
	// Statistics trail the answers: wait for the events.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		v, err := c.Mock(ctx, "web")
		if err != nil || v.Status.Routes[0] != (client.MockRouteStatus{Name: "a", Hits: 3, NextResponse: 2}) {
			t.Fatalf("web status %+v %v", v, err)
		}
		s, err := c.Mock(ctx, "solo")
		if err != nil {
			t.Fatal(err)
		}
		if v.Status.Mocked == 3 && s.Status.MockMisses == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("web mocked %d, solo misses %d, want 3 and 1", v.Status.Mocked, s.Status.MockMisses)
		}
	}

	ver := h.version()
	got, err := c.ResetMock(ctx, "web")
	if err != nil || got != ver || h.version() != ver {
		t.Fatalf("reset: %d %v, version %d before", got, err, ver)
	}
	if code, body := h.hit("web", "/a"); code != 200 || body != "a1" {
		t.Fatalf("after reset: %d %q", code, body)
	}
	if s, err := c.Mock(ctx, "solo"); err != nil || s.Status.Routes[0].Hits != 1 {
		t.Fatalf("reset of web touched solo: %+v %v", s, err)
	}

	if err := os.WriteFile(filepath.Join(dir, "s.txt"), []byte("s1 edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ResetMock(ctx, "solo"); err != nil {
		t.Fatal(err)
	}
	if code, body := h.hit("solo", "/s"); code != 200 || body != "s1" {
		t.Fatalf("before reload: %d %q", code, body)
	}
	if _, err := c.ResetMock(ctx, "solo"); err != nil {
		t.Fatal(err)
	}
	got, err = c.ReloadMock(ctx, "solo")
	if err != nil || got != ver+1 || h.version() != ver+1 {
		t.Fatalf("reload: %d %v, version %d before", got, err, ver)
	}
	if code, body := h.hit("solo", "/s"); code != 200 || body != "s1 edited" {
		t.Fatalf("after reload: %d %q", code, body)
	}

	bad := client.MockRoute{Name: "x", Enabled: true, Match: client.Match{Path: "/x"}, Responses: []client.MockResponse{{BodyFile: "../secret"}}}
	_, err = c.AddMockRoute(ctx, "solo", bad)
	wantValidation(t, err, "responses[0].body_file")
	if h.version() != ver+1 {
		t.Fatal("a refused route changed the version")
	}
	if code, body := h.hit("solo", "/s"); code != 200 || body != "s2" {
		t.Fatalf("after refused add: %d %q", code, body)
	}
}

// TestMockClientProxyRoundTrip is the CLI's proxy disable and enable path
// (Proxy, flip Enabled, PutProxy) on an upstream-less and on a partially
// mocked proxy: views carry no block but its summary, and writing them
// back keeps the block, its table and its hits.
func TestMockClientProxyRoundTrip(t *testing.T) {
	h, _ := newMockHarness(t)
	ctx := testCtx(t)
	c := h.c
	sums := map[string]client.MockStatusSummary{
		"solo": {Routes: 1, EnabledRoutes: 1, BlockUnmatched: true, UpstreamLess: true},
		"web":  {Routes: 2, EnabledRoutes: 1},
	}
	paths := map[string][2]string{"solo": {"/s", "s2"}, "web": {"/a", "a2"}}
	for _, name := range []string{"solo", "web"} {
		if code, _ := h.hit(name, paths[name][0]); code != 200 {
			t.Fatalf("%s first hit: %d", name, code)
		}
		before, err := c.Mock(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, on := range []bool{false, true} {
			v, err := c.Proxy(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			if v.Mock != nil || v.Status.Mock == nil || *v.Status.Mock != sums[name] {
				t.Fatalf("%s view: mock %+v, status %+v", name, v.Mock, v.Status.Mock)
			}
			spec := v.ProxySpec
			spec.Enabled = on
			if v, err = c.PutProxy(ctx, name, spec); err != nil || v.Enabled != on || v.Mock != nil || v.Status.Mock == nil || *v.Status.Mock != sums[name] {
				t.Fatalf("%s put enabled=%v: %+v %v", name, on, v, err)
			}
		}
		after, err := c.Mock(ctx, name)
		if err != nil || !reflect.DeepEqual(after.MockSpec, before.MockSpec) || after.Status.Routes[0].Hits != 1 {
			t.Fatalf("%s mock after round trip: %+v %v", name, after, err)
		}
		if code, body := h.hit(name, paths[name][0]); code != 200 || body != paths[name][1] {
			t.Fatalf("%s second hit: %d %q", name, code, body)
		}
	}
	st, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Proxies {
		if p.Mock != nil || (p.Name == "db") != (p.Status.Mock == nil) {
			t.Fatalf("state view %s: mock %+v, status %+v", p.Name, p.Mock, p.Status.Mock)
		}
		if p.Name != "db" {
			if _, err := c.PutProxy(ctx, p.Name, p.ProxySpec); err != nil {
				t.Fatalf("put back state view %s: %v", p.Name, err)
			}
		}
	}
	if m, err := c.Mock(ctx, "web"); err != nil || len(m.Routes) != 2 {
		t.Fatalf("web after state round trip: %+v %v", m, err)
	}
}

// TestMockClientValidateKind: each kind is sent as given (a mock block has
// no shape the guess knows, so only the kind makes it one), error paths
// are relative to the document, an unknown kind is a 400, Validate still
// guesses, and ForProxy checks a mock document in place.
func TestMockClientValidateKind(t *testing.T) {
	h, _ := newMockHarness(t)
	ctx := testCtx(t)
	c := h.c
	block := `{"routes":[{"name":"r","responses":[{"body_file":"missing.json"}]}]}`
	for _, tc := range []struct {
		kind string
		doc  any
	}{
		{client.ValidateKindRule, latencyRule("x", "db", 1)},
		{client.ValidateKindProxy, client.ProxySpec{Name: "p2", Protocol: client.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"}},
		{client.ValidateKindConfig, "version: 1\nproxies: []\n"},
		{client.ValidateKindScenario, `{"name":"sc","phases":[{"name":"one","duration":"10s","enable":["slow"]}]}`},
		{client.ValidateKindMock, block},
		{client.ValidateKindMock, []byte("routes: []\n")},
		{client.ValidateKindMockRoute, client.MockRoute{Name: "r", Enabled: true, Responses: []client.MockResponse{{Body: "x"}}}},
	} {
		res, err := c.ValidateKind(ctx, tc.kind, tc.doc)
		if err != nil || !res.OK || res.Kind != tc.kind {
			t.Fatalf("kind %s: %+v %v", tc.kind, res, err)
		}
	}
	res, err := c.ValidateKind(ctx, client.ValidateKindMock, `{"routes":[{"name":"Bad","responses":[{}]}]}`)
	if err != nil || res.OK || res.Kind != client.ValidateKindMock || res.Errors[0].Field != "routes[0].name" {
		t.Fatalf("invalid block: %+v %v", res, err)
	}
	res, err = c.ValidateKind(ctx, client.ValidateKindMockRoute, `{"name":"r","responses":[{"body_file":"../x"}]}`)
	if err != nil || res.OK || res.Errors[0].Field != "responses[0].body_file" {
		t.Fatalf("invalid route: %+v %v", res, err)
	}
	res, err = c.Validate(ctx, block)
	if err != nil || res.OK || res.Kind != client.ValidateKindConfig {
		t.Fatalf("guessed block: %+v %v", res, err)
	}
	res, err = c.ValidateKind(ctx, "", `{"name":"r","responses":[{}]}`)
	if err != nil || !res.OK || res.Kind != client.ValidateKindMockRoute {
		t.Fatalf("guessed route: %+v %v", res, err)
	}
	var ae *client.APIError
	if _, err := c.ValidateKind(ctx, "capture", block); !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "kind" {
		t.Fatalf("unknown kind: %v", err)
	}

	// ForProxy checks a route in place of the same-named one: a second "s"
	// is no duplicate there, and paths stay relative to the document.
	res, err = c.ValidateKind(ctx, client.ValidateKindMockRoute, `{"name":"s","responses":[{"status":99}]}`, client.ForProxy("web"))
	if err != nil || res.OK || len(res.Errors) != 1 || res.Errors[0].Field != "responses[0].status" {
		t.Fatalf("route in place: %+v %v", res, err)
	}
	res, err = c.ValidateKind(ctx, client.ValidateKindMock, block, nil, client.ForProxy("web"))
	if err != nil || !res.OK {
		t.Fatalf("block in place: %+v %v", res, err)
	}
	if _, err := c.ValidateKind(ctx, client.ValidateKindMock, block, client.ForProxy("nope")); !client.IsNotFound(err) {
		t.Fatalf("unknown proxy: %v", err)
	}
	if _, err := c.ValidateKind(ctx, client.ValidateKindRule, latencyRule("x", "db", 1), client.ForProxy("web")); !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "proxy" {
		t.Fatalf("proxy with a rule: %v", err)
	}
}
