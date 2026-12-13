package httpx

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// mockRS compiles a config whose proxy "web" has upstream ("" for none)
// and the mock block mock (a YAML flow mapping), with rules (YAML list
// items, "" for none) and extra top-level YAML, and attaches its mock
// tables.
func mockRS(t testing.TB, upstream, mock, rulesYAML, extra string) *rules.RuleSet {
	t.Helper()
	doc := "version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: '" + upstream + "'\n    mock: " + mock + "\nrules:"
	if strings.TrimSpace(rulesYAML) == "" {
		doc += " []\n"
	} else {
		doc += "\n" + rulesYAML
	}
	cfg, err := rules.Load([]byte(doc + extra))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc+extra)
	}
	cfg.ApplyDefaults()
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	mt, err := rules.CompileMocks(cfg, nil, nil)
	if err != nil {
		t.Fatalf("compile mocks: %v", err)
	}
	return rs.WithMocks(mt)
}

// newMockHarness runs a handler for proxy "web" with upstream ("" for
// none) on rule set rs.
func newMockHarness(t testing.TB, upstream string, rs *rules.RuleSet, opts ...harnessOpts) *harness {
	t.Helper()
	var o harnessOpts
	if len(opts) > 0 {
		o = opts[0]
	}
	o.rs = rs
	return newHarness(t, upstream, "", o)
}

// mockGet sends method path with header pairs and returns the response
// and its body.
func (hs *harness) mockGet(t testing.TB, method, path string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, hs.url(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if strings.EqualFold(hdr[i], "host") {
			req.Host = hdr[i+1]
			continue
		}
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: body: %v", method, path, err)
	}
	return resp, string(b)
}

// rawDo writes req on a new connection and reads one response with its
// body.
func rawDo(t testing.TB, hs *harness, req string) (*http.Response, string) {
	t.Helper()
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(waitLimit))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// byReq sorts events by request id: a terminal event can be emitted after
// the client has its response, so arrival order is not request order.
func byReq(evs []events.Event) []events.Event {
	slices.SortFunc(evs, func(a, b events.Event) int { return cmp.Compare(a.ReqID, b.ReqID) })
	return evs
}

// hits returns the hit count of the route that answers GET path in rs.
func hits(t testing.TB, rs *rules.RuleSet, path string) uint64 {
	t.Helper()
	e := rs.Mock("web").Match(&rules.Facts{Method: "GET", Path: path})
	if e == nil {
		t.Fatalf("no route for %s", path)
	}
	return e.Hits()
}

func TestMockMatchOrder(t *testing.T) {
	up, upHits := countingUpstream(t)
	rs := mockRS(t, up, "{routes: ["+
		"{name: post, match: {method: POST, path: /x}, responses: [{body: post}]},"+
		"{name: x, match: {path: /x}, responses: [{body: x}]},"+
		"{name: off, enabled: false, match: {path: /y}, responses: [{body: off}]},"+
		"{name: y, match: {path: '/y*'}, responses: [{body: y}]},"+
		"{name: h, match: {headers: {X-Route: 'h*'}}, responses: [{body: h}]},"+
		"{name: host, match: {host: 'api.localhost'}, responses: [{body: host}]}]}", "", "")
	hs := newMockHarness(t, up, rs)
	for i, c := range []struct{ method, path, want, route string }{
		{"GET", "/x", "x", "x"},
		{"POST", "/x", "post", "post"},
		{"GET", "/y", "y", "y"},
		{"GET", "/z", "SECRET", ""},
	} {
		if _, body := hs.mockGet(t, c.method, c.path); body != c.want {
			t.Fatalf("%s %s: %q, want %q", c.method, c.path, body, c.want)
		}
		ev := hs.rec.waitTerminals(t, i+1)[i]
		if ev.Mock != c.route || ev.MockMiss || ev.Kind != events.KindPass {
			t.Fatalf("%s %s: event %+v", c.method, c.path, ev)
		}
		if c.route != "" && ev.Detail != "mock "+c.route+" #1" || c.route == "" && ev.Detail != "" {
			t.Fatalf("%s %s: detail %q", c.method, c.path, ev.Detail)
		}
		if j := eventsJSON(t, []events.Event{ev}); c.route != "" && !strings.Contains(j, `"mock":"`+c.route+`"`) || c.route == "" && strings.Contains(j, `"mock`) {
			t.Fatalf("%s %s: %s", c.method, c.path, j)
		}
	}
	if _, body := hs.mockGet(t, "GET", "/z", "X-Route", "hit"); body != "h" {
		t.Fatalf("header route: %q", body)
	}
	if _, body := hs.mockGet(t, "GET", "/z", "Host", "API.localhost:8080"); body != "host" {
		t.Fatalf("host route: %q", body)
	}
	if upHits.Load() != 1 {
		t.Fatalf("upstream hits %d", upHits.Load())
	}
}

func TestMockSequence(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{status: 503, times: 2, body: busy}, {body: ok}]}]}", "", "")
	hs := newMockHarness(t, "", rs)
	for i, want := range []struct {
		status int
		body   string
		k      string
	}{{503, "busy", "#1"}, {503, "busy", "#1"}, {200, "ok", "#2"}, {200, "ok", "#2"}} {
		resp, body := hs.mockGet(t, "GET", "/")
		ev := hs.rec.waitTerminals(t, i+1)[i]
		if resp.StatusCode != want.status || body != want.body || ev.Status != want.status || ev.Detail != "mock a "+want.k || ev.Bytes != int64(len(want.body)) {
			t.Fatalf("request %d: %d %q, event %+v", i+1, resp.StatusCode, body, ev)
		}
	}
	if hs.dials.Load() != 0 {
		t.Fatalf("%d dials", hs.dials.Load())
	}
}

// TestMockNoBody: HEAD gets the length a GET would get and no body; 204
// and 304 get neither.
func TestMockNoBody(t *testing.T) {
	rs := mockRS(t, "", "{routes: ["+
		"{name: g, match: {path: /g}, responses: [{body: hello}]},"+
		"{name: nc, match: {path: /204}, responses: [{status: 204}]},"+
		"{name: nm, match: {path: /304}, responses: [{status: 304, headers: {ETag: '\"v1\"'}}]}]}", "", "")
	hs := newMockHarness(t, "", rs)
	resp, body := hs.mockGet(t, "HEAD", "/g")
	if resp.StatusCode != 200 || body != "" || resp.Header.Get("Content-Length") != "5" || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("HEAD: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	for _, c := range []struct {
		path   string
		status int
	}{{"/204", 204}, {"/304", 304}} {
		resp, body := rawDo(t, hs, "GET "+c.path+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		if resp.StatusCode != c.status || body != "" || resp.Header.Get("Content-Length") != "" || resp.Header.Get("Content-Type") != "" {
			t.Fatalf("%s: %d %q %v", c.path, resp.StatusCode, body, resp.Header)
		}
	}
	if _, body := hs.mockGet(t, "GET", "/g"); body != "hello" {
		t.Fatalf("GET: %q", body)
	}
	for _, ev := range exactlyOneTerminal(t, hs.rec, 4) {
		if want := map[string]int64{"HEAD": 0, "GET": 5}[ev.Method]; ev.Path != "/g" && ev.Bytes != 0 || ev.Path == "/g" && ev.Bytes != want || ev.Mock == "" {
			t.Fatalf("event %+v", ev)
		}
	}
}

// TestMockBodyActions: response rules act on a mocked body as on an
// upstream one.
func TestMockBodyActions(t *testing.T) {
	const route = "{routes: [{name: j, match: {path: /j}, responses: [{content_type: application/json, body: '{\"a\":1}'}]}, {name: a, responses: [{body: hello}]}]}"
	rule := func(actions string) string {
		return "  - {name: r, proxy: web, actions: [" + actions + "]}\n"
	}
	get := func(t *testing.T, hs *harness, path string) (*http.Response, string, error) {
		t.Helper()
		resp, err := hs.client.Get(hs.url(path))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp, string(b), err
	}
	t.Run("truncate fix_length", func(t *testing.T) {
		hs := newMockHarness(t, "", mockRS(t, "", route, rule("{truncate: {bytes: 3, fix_length: true}}"), ""))
		resp, body, err := get(t, hs, "/")
		if err != nil || body != "hel" || resp.ContentLength != 3 {
			t.Fatalf("%q %d %v", body, resp.ContentLength, err)
		}
		if ev := oneTerminal(t, hs); ev.Kind != events.KindFault || ev.Mock != "a" || ev.Detail != "mock a #1; truncate at 3 bytes" {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("truncate cut", func(t *testing.T) {
		hs := newMockHarness(t, "", mockRS(t, "", route, rule("{truncate: {bytes: 3}}"), ""))
		resp, body, err := get(t, hs, "/")
		if err == nil || body != "hel" || resp.ContentLength != 5 {
			t.Fatalf("%q %d %v", body, resp.ContentLength, err)
		}
		if ev := oneTerminal(t, hs); ev.Mock != "a" || !applied(ev, "truncate") || ev.UpstreamError {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("corrupt_body", func(t *testing.T) {
		rs := mockRS(t, "", route, rule("{corrupt_body: {percent_bytes: 100}}"), "")
		var bodies []string
		for range 2 {
			hs := newMockHarness(t, "", rs)
			_, body, err := get(t, hs, "/")
			if err != nil || len(body) != 5 || body == "hello" {
				t.Fatalf("%q %v", body, err)
			}
			bodies = append(bodies, body)
			if ev := oneTerminal(t, hs); ev.Detail != "mock a #1; corrupt_body 5 bytes" {
				t.Fatalf("event %+v", ev)
			}
		}
		if bodies[0] != bodies[1] {
			t.Fatalf("same seed and request id, different bodies: %q %q", bodies[0], bodies[1])
		}
	})
	t.Run("json_mutate", func(t *testing.T) {
		hs := newMockHarness(t, "", mockRS(t, "", route, rule("{json_mutate: {set: {a: 2}}}"), ""))
		resp, body, err := get(t, hs, "/j")
		if err != nil || body != `{"a":2}` || resp.ContentLength != 7 {
			t.Fatalf("%q %d %v", body, resp.ContentLength, err)
		}
		if ev := oneTerminal(t, hs); ev.Mock != "j" || !applied(ev, "json_mutate") {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("delay_body", func(t *testing.T) {
		hs := newMockHarness(t, "", mockRS(t, "", route, rule("{delay_body: {after_bytes: 2, ms: 150}}"), ""))
		start := time.Now()
		_, body, err := get(t, hs, "/")
		if err != nil || body != "hello" || time.Since(start) < 150*time.Millisecond {
			t.Fatalf("%q %v after %v", body, err, time.Since(start))
		}
		if ev := oneTerminal(t, hs); ev.Detail != "mock a #1; delay_body 150ms after 2 bytes" {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("headers", func(t *testing.T) {
		rs := mockRS(t, "", "{routes: [{name: a, responses: [{headers: {X-Gone: v, X-Kept: k}, body: x}]}]}",
			rule("{set_headers: {response: {X-Added: 'yes'}}}, {remove_headers: {response: [X-Gone]}}"), "")
		hs := newMockHarness(t, "", rs)
		resp, _, err := get(t, hs, "/")
		if err != nil || resp.Header.Get("X-Added") != "yes" || resp.Header.Get("X-Gone") != "" || resp.Header.Get("X-Kept") != "k" {
			t.Fatalf("%v %v", resp.Header, err)
		}
	})
}

// TestMockHeaderOpsDoNotLeak: a response header op on one mocked request
// does not reach the next one answered by the same reply.
func TestMockHeaderOpsDoNotLeak(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: x}]}]}",
		"  - {name: s, proxy: web, match: {path: /a}, actions: [{set_headers: {response: {X-Added: 'yes'}}}]}\n", "")
	hs := newMockHarness(t, "", rs)
	if resp, _ := hs.mockGet(t, "GET", "/a"); resp.Header.Get("X-Added") != "yes" {
		t.Fatalf("/a: %v", resp.Header)
	}
	if resp, _ := hs.mockGet(t, "GET", "/b"); resp.Header.Get("X-Added") != "" {
		t.Fatalf("/b got /a's header: %v", resp.Header)
	}
}

// TestMockPreempted: abort, rate_limit and drop answer before the mock, so
// the route's hit count does not move; panic mode turns them off and the
// mock answers.
func TestMockPreempted(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: all, responses: [{body: m}]}]}",
		"  - {name: ab, proxy: web, match: {path: /ab}, actions: [{abort: {status: 500}}]}\n"+
			"  - {name: rl, proxy: web, match: {path: /rl}, actions: [{rate_limit: {requests: 1, per: 1m}}]}\n"+
			"  - {name: dr, proxy: web, match: {path: /dr}, actions: [drop]}\n", "")
	hs := newMockHarness(t, "", rs)
	if resp, _ := hs.mockGet(t, "GET", "/ab"); resp.StatusCode != 500 {
		t.Fatalf("abort: %d", resp.StatusCode)
	}
	if _, body := hs.mockGet(t, "GET", "/rl"); body != "m" {
		t.Fatalf("first rate_limit request: %q", body)
	}
	if resp, _ := hs.mockGet(t, "GET", "/rl"); resp.StatusCode != 429 {
		t.Fatalf("rate_limit: %d", resp.StatusCode)
	}
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, "GET /dr HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("drop: got %q", b)
	}
	ts := byReq(exactlyOneTerminal(t, hs.rec, 4))
	for i, want := range []string{"", "all", "", ""} {
		if ts[i].Mock != want || ts[i].MockMiss {
			t.Fatalf("event %d: %+v", i, ts[i])
		}
	}
	if n := hits(t, rs, "/"); n != 1 {
		t.Fatalf("route hit %d times, want 1", n)
	}

	hs.rs.Store(rs.WithPanic(true))
	resp, body := hs.mockGet(t, "GET", "/ab")
	ev := byReq(hs.rec.waitTerminals(t, 5))[4]
	if resp.StatusCode != 200 || body != "m" || ev.Kind != events.KindPass || ev.Mock != "all" || len(ev.Applied) != 0 {
		t.Fatalf("panic: %d %q, event %+v", resp.StatusCode, body, ev)
	}
}

// TestMockHostGuardFirst: the DNS-rebinding guard answers before the mock.
func TestMockHostGuardFirst(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: all, responses: [{body: m}]}]}", "", "")
	hs := newMockHarness(t, "", rs)
	if resp, _ := hs.mockGet(t, "GET", "/", "Host", "evil.example"); resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ev := oneTerminal(t, hs); ev.Mock != "" || ev.MockMiss || hits(t, rs, "/") != 0 {
		t.Fatalf("event %+v, %d hits", ev, hits(t, rs, "/"))
	}
}

// TestMockBlock: an unmatched request gets Unmatched, not the upstream,
// when the block blocks or the proxy has no upstream: one pass event with
// mock_miss, no error event and no upstream error.
func TestMockBlock(t *testing.T) {
	const a = "{name: a, match: {path: /a}, responses: [{body: A}]}"
	up, upHits := countingUpstream(t)
	for _, c := range []struct {
		name, upstream, mock string
		status               int
		body                 string
	}{
		{"block_unmatched", up, "{block_unmatched: true, routes: [" + a + "]}", 404, "snag: no mock route matched\n"},
		{"no upstream", "", "{routes: [" + a + "]}", 404, "snag: no mock route matched\n"},
		{"unmatched", "", "{unmatched: {status: 503, body: down}, routes: [" + a + "]}", 503, "down"},
		{"passes", up, "{routes: [" + a + "]}", 200, "SECRET"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := upHits.Load()
			hs := newMockHarness(t, c.upstream, mockRS(t, c.upstream, c.mock, "", ""))
			resp, body := hs.mockGet(t, "GET", "/b")
			if resp.StatusCode != c.status || body != c.body {
				t.Fatalf("%d %q", resp.StatusCode, body)
			}
			ev := exactlyOneTerminal(t, hs.rec, 1)[0]
			miss := c.name != "passes"
			if ev.Kind != events.KindPass || ev.MockMiss != miss || ev.Mock != "" || ev.UpstreamError || len(hs.rec.errors()) != 0 {
				t.Fatalf("event %+v, errors %+v", ev, hs.rec.errors())
			}
			if miss && (ev.Detail != "mock: no route matched" || upHits.Load() != before) || !miss && ev.Detail != "" {
				t.Fatalf("detail %q, %d upstream hits", ev.Detail, upHits.Load()-before)
			}
			if j := eventsJSON(t, []events.Event{ev}); strings.Contains(j, `"mock_miss":true`) != miss || strings.Contains(j, `"mock"`) {
				t.Fatalf("event %s", j)
			}
			if c.upstream == "" && hs.dials.Load() != 0 {
				t.Fatalf("%d dials", hs.dials.Load())
			}
		})
	}
}

// TestMockUpstreamlessNeverDials: a proxy without an upstream answers
// from Unmatched whatever its rule set holds (a commit replacing it may
// leave it no table, or one that does not block), Upgrade requests
// included, and never dials. A request ReverseProxy refuses before the
// transport gets a client error, not an upstream one.
func TestMockUpstreamlessNeverDials(t *testing.T) {
	const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	for _, c := range []struct {
		name string
		rs   *rules.RuleSet
	}{
		{"no table", compileRules(t, "127.0.0.1:1", "")},
		{"not blocking", mockRS(t, "127.0.0.1:1", "{routes: [{name: a, match: {path: /a}, responses: [{body: A}]}]}", "", "")},
		{"blocking", mockRS(t, "", "{routes: [{name: a, match: {path: /a}, responses: [{body: A}]}]}", "", "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			hs := newMockHarness(t, "", c.rs)
			n := 0
			for _, path := range []string{"/a", "/b"} {
				for _, hdr := range []string{"", upgrade} {
					resp, body := rawDo(t, hs, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\n"+hdr+"\r\n")
					n++
					ev := hs.rec.waitTerminals(t, n)[n-1]
					if path == "/a" && c.name != "no table" {
						if resp.StatusCode != 200 || body != "A" || ev.Mock != "a" {
							t.Fatalf("%s %q: %d %q, event %+v", path, hdr, resp.StatusCode, body, ev)
						}
						continue
					}
					if resp.StatusCode != 404 || body != "snag: no mock route matched\n" || !ev.MockMiss || ev.UpstreamError {
						t.Fatalf("%s %q: %d %q, event %+v", path, hdr, resp.StatusCode, body, ev)
					}
				}
			}
			for _, r := range []struct {
				req, note string
				status    int
			}{
				{"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n", "CONNECT not supported", 405},
				{"GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: w\xc3\xa9b\r\n\r\n", "invalid Upgrade", 400},
			} {
				resp, _ := rawDo(t, hs, r.req)
				n++
				ev := hs.rec.waitTerminals(t, n)[n-1]
				if resp.StatusCode != r.status || ev.Status != r.status || ev.Kind != events.KindPass || ev.UpstreamError ||
					ev.Mock != "" || ev.MockMiss || ev.Detail != "request refused: "+r.note {
					t.Fatalf("%q: %d, event %+v", r.req, resp.StatusCode, ev)
				}
			}
			if hs.dials.Load() != 0 || len(hs.rec.errors()) != 0 {
				t.Fatalf("%d dials, errors %+v", hs.dials.Load(), hs.rec.errors())
			}
		})
	}
}

// TestMockRequestHeaderOps: a mock matches and renders the request as the
// client sent it, so a request-side header edit, which only a forwarded
// request carries, is not applied to a mocked or refused request; its
// response side still is.
func TestMockRequestHeaderOps(t *testing.T) {
	const mock = "{routes: [" +
		"{name: a, match: {headers: {X-Steer: y}}, responses: [{body: steered}]}," +
		"{name: b, match: {path: '/m/*'}, responses: [{template: true, content_type: text/plain, body: 'v={{request.header.x-steer}}'}]}]}"
	const ops = "  - {name: s, proxy: web, match: {headers: {X-Op: req}}, actions: [{set_headers: {request: {X-Steer: y}}}]}\n" +
		"  - {name: both, proxy: web, match: {headers: {X-Op: both}}, actions: [{set_headers: {request: {X-Steer: y}, response: {X-R: '1'}}}]}\n"
	hs := newMockHarness(t, "", mockRS(t, "", mock, ops, ""))
	for i, c := range []struct {
		path, op, body, detail string
		applied                bool
	}{
		{"/m/1", "req", "v=", "mock b #1", false},
		{"/x", "req", "snag: no mock route matched\n", "mock: no route matched", false},
		{"/m/2", "both", "v=", "mock b #1; set_headers", true},
	} {
		resp, body := hs.mockGet(t, "GET", c.path, "X-Op", c.op)
		ev := hs.rec.waitTerminals(t, i+1)[i]
		if body != c.body || ev.Detail != c.detail || (len(ev.Applied) > 0) != c.applied ||
			(ev.Kind == events.KindFault) != c.applied || (resp.Header.Get("X-R") == "1") != c.applied {
			t.Fatalf("%s %s: %q %v, event %+v", c.path, c.op, body, resp.Header, ev)
		}
	}
	rawDo(t, hs, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nX-Op: req\r\n\r\n")
	if ev := hs.rec.waitTerminals(t, 4)[3]; ev.Kind != events.KindPass || len(ev.Applied) != 0 {
		t.Fatalf("CONNECT: event %+v", ev)
	}

	up, upHits := countingUpstream(t)
	hs = newMockHarness(t, up, mockRS(t, up, mock, ops, ""))
	if _, body := hs.mockGet(t, "GET", "/x", "X-Op", "req"); body != "SECRET" || upHits.Load() != 1 {
		t.Fatalf("forwarded: %q, %d upstream hits", body, upHits.Load())
	}
	if ev := oneTerminal(t, hs); ev.Kind != events.KindFault || len(ev.Applied) != 1 || ev.Applied[0].Action != "set_headers" {
		t.Fatalf("forwarded: event %+v", ev)
	}
}

// TestMockOneRuleSet: the mock table and the trigger headers it hides come
// from the rule set the request's rules were evaluated against, even when
// a newer one is in force by the time the request reaches the transport.
func TestMockOneRuleSet(t *testing.T) {
	const echo = "{template: true, content_type: text/plain, body: '{{request.header.x-old}}/{{request.header.x-new}}'}"
	trig := func(h string) string {
		return "  - {name: t, proxy: web, match: {path: /never}, trigger: {header: " + h + "}, actions: [{abort: {status: 500}}]}\n"
	}
	oldRS := mockRS(t, "", "{routes: [{name: e, match: {path: /e}, responses: ["+echo+"]}, {name: a, responses: [{body: old}]}]}", trig("x-old"), "")
	newRS := mockRS(t, "", "{routes: [{name: e, match: {path: /e}, responses: ["+echo+"]}, {name: a, responses: [{body: new}]}]}", trig("x-new"), "")
	var loads atomic.Int64
	hs := newMockHarness(t, "", oldRS, harnessOpts{ruleSet: func() *rules.RuleSet {
		if loads.Add(1) == 1 {
			return oldRS
		}
		return newRS
	}})
	if _, body := hs.mockGet(t, "GET", "/"); body != "old" || loads.Load() < 2 {
		t.Fatalf("%q after %d loads", body, loads.Load())
	}
	if hits(t, oldRS, "/") != 1 || hits(t, newRS, "/") != 0 {
		t.Fatal("hit counted on the wrong table")
	}
	loads.Store(0) // this request's rules see oldRS again, later loads newRS
	if _, body := hs.mockGet(t, "GET", "/e", "X-Old", "abort=503", "X-New", "abort=503"); body != "/abort=503" {
		t.Fatalf("hid the trigger header of the wrong rule set: %q", body)
	}
}

// TestMockTemplateRequest: a template reflects the request as the route
// matched it and the hit number, which counts every hit of the route.
func TestMockTemplateRequest(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: echo, responses: [{times: 2, template: true, content_type: text/plain, "+
		"body: 'm={{request.method}} p={{request.path}} h={{request.host}} q={{request.query.q}} r={{mock.route}} n={{mock.hit}}'}, {body: done}]}]}", "", "")
	hs := newMockHarness(t, "", rs)
	for i, want := range []string{"m=GET p=/a b h=localhost q=x r=echo n=1", "m=GET p=/a b h=localhost q=x r=echo n=2", "done"} {
		_, body := hs.mockGet(t, "GET", "/a%20b?q=x", "Host", "LOCALHOST:8080")
		ev := hs.rec.waitTerminals(t, i+1)[i]
		if k := []string{"#1", "#1", "#2"}[i]; body != want || ev.Detail != "mock echo "+k {
			t.Fatalf("request %d: %q, detail %q", i+1, body, ev.Detail)
		}
	}
}

// TestMockTriggerHeadersHidden: a mock neither matches on nor reflects a
// trigger header, which snag strips before forwarding.
func TestMockTriggerHeadersHidden(t *testing.T) {
	rs := mockRS(t, "", "{routes: ["+
		"{name: trig, match: {headers: {X-Snag-Fault: '*'}}, responses: [{body: seen}]},"+
		"{name: echo, responses: [{template: true, content_type: text/plain, body: 'f={{request.header.x-snag-fault}} o={{request.header.x-other}}'}]}]}",
		"  - {name: t, proxy: web, match: {path: /never}, trigger: {header: x-snag-fault}, actions: [{abort: {status: 500}}]}\n", "")
	hs := newMockHarness(t, "", rs)
	if _, body := hs.mockGet(t, "GET", "/", "X-Snag-Fault", "abort=503", "X-Other", "v"); body != "f= o=v" {
		t.Fatalf("body %q", body)
	}
}

// TestMockTemplateContentType: a templated reply keeps its own
// Content-Type and nosniff whatever the rules do to its headers, with a
// note when a rule changed them, and is rendered per request; a static
// reply is not protected.
func TestMockTemplateContentType(t *testing.T) {
	rs := mockRS(t, "", "{routes: ["+
		"{name: tj, match: {path: /tj}, responses: [{template: true, content_type: application/json, body: '{\"id\":\"{{request.id}}\"}'}]},"+
		"{name: th, match: {path: /th}, responses: [{template: true, headers: {X-Id: '{{request.id}}'}}]},"+
		"{name: st, match: {path: /st}, responses: [{content_type: application/json, body: '{}'}]}]}",
		"  - {name: ct, proxy: web, match: {headers: {X-Op: ct}}, actions: [{set_headers: {response: {Content-Type: text/html}}}]}\n"+
			"  - {name: ns, proxy: web, match: {headers: {X-Op: ns}}, actions: [{remove_headers: {response: [X-Content-Type-Options]}}]}\n"+
			"  - {name: same, proxy: web, match: {headers: {X-Op: same}}, actions: [{set_headers: {response: {Content-Type: application/json}}}]}\n", "")
	hs := newMockHarness(t, "", rs)
	const kept = "; mock: content-type kept on templated response"
	for i, c := range []struct{ path, op, ct, detail string }{
		{"/tj", "ct", "application/json", "mock tj #1; set_headers" + kept},
		{"/tj", "ns", "application/json", "mock tj #1; remove_headers" + kept},
		{"/tj", "same", "application/json", "mock tj #1; set_headers"},
		{"/tj", "", "application/json", "mock tj #1"},
		{"/th", "ct", "", "mock th #1; set_headers" + kept},
		{"/th", "ns", "", "mock th #1; remove_headers" + kept},
		{"/st", "ct", "text/html", "mock st #1; set_headers"},
	} {
		resp, body := hs.mockGet(t, "GET", c.path, "X-Op", c.op)
		ev := hs.rec.waitTerminals(t, i+1)[i]
		id := fmt.Sprint(i + 1)
		ok := resp.Header.Get("Content-Type") == c.ct && ev.Detail == c.detail
		switch c.path {
		case "/tj":
			ok = ok && body == `{"id":"`+id+`"}` && resp.Header.Get("X-Content-Type-Options") == "nosniff"
		case "/th":
			ok = ok && resp.Header.Get("X-Id") == id && resp.Header.Get("X-Content-Type-Options") == "nosniff"
		}
		if !ok {
			t.Fatalf("%s %s: %q %v, detail %q", c.path, c.op, body, resp.Header, ev.Detail)
		}
	}
}

// TestMockSharedBody: requests that corrupt and mutate a reply body at
// the same time each work on their own copy; the reply stays as compiled.
func TestMockSharedBody(t *testing.T) {
	const body = `{"a":1,"b":"0123456789abcdef"}`
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{content_type: application/json, body: '"+body+"'}]}]}",
		"  - {name: c, proxy: web, match: {path: /c*}, actions: [{corrupt_body: {percent_bytes: 50}}]}\n"+
			"  - {name: j, proxy: web, match: {path: '/*j'}, actions: [{json_mutate: {set: {a: 2}}}]}\n", "")
	rep, _ := rs.Mock("web").Match(&rules.Facts{Method: "GET", Path: "/"}).Next()
	if string(rep.Body) != body {
		t.Fatalf("compiled body %q", rep.Body)
	}
	hs := newMockHarness(t, "", rs)
	hs.client.Transport.(*http.Transport).MaxIdleConnsPerHost = 64
	var wg sync.WaitGroup
	for g := range 64 {
		wg.Go(func() {
			for i := range 8 {
				path := []string{"/c", "/j", "/cj"}[(g+i)%3]
				resp, err := hs.client.Get(hs.url(path))
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if path == "/j" && string(b) != `{"a":2,"b":"0123456789abcdef"}` {
					t.Errorf("/j: %q", b)
				}
			}
		})
	}
	wg.Wait()
	if string(rep.Body) != body {
		t.Fatalf("shared body changed: %q", rep.Body)
	}
}

// TestMockStaticBodyNotCopied: a static reply's body reaches the response
// as the compiled slice itself.
func TestMockStaticBodyNotCopied(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: hello}]}]}", "", "")
	rep, _ := rs.Mock("web").Match(&rules.Facts{Method: "GET", Path: "/"}).Next()
	h := &handler{env: &adapter.Env{Spec: rules.ProxySpec{Name: "web"}}}
	r := httptest.NewRequest("GET", "/", nil)
	st := &reqState{rs: rs, req: r, method: "GET"}
	resp, err := mockTransport{h: h}.RoundTrip(r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	resp.Body.(io.WriterTo).WriteTo(writerFunc(func(p []byte) (int, error) { got = p; return len(p), nil }))
	if len(got) != 5 || &got[0] != &rep.Body[0] {
		t.Fatalf("body %q is a copy", got)
	}
}

// TestMockTemplateHeaderJoinedOnce: a template that names a header many
// times, in any letter case, joins the client's values once, so a large
// repeated header costs about the same as for one placeholder.
func TestMockTemplateHeaderJoinedOnce(t *testing.T) {
	route := func(name string, n int) string {
		var b strings.Builder
		for i := range n {
			// x-abcde with the letters of i's low five bits upper-cased
			k := []byte("x-abcde")
			for j := range 5 {
				if i>>j&1 == 1 {
					k[2+j] -= 'a' - 'A'
				}
			}
			b.WriteString("{{request.header." + string(k) + "}}")
		}
		return "{name: " + name + ", match: {path: /" + name + "}, responses: [{template: true, content_type: text/plain, body: '" +
			b.String() + "'}]}"
	}
	rs := mockRS(t, "", "{routes: ["+route("one", 1)+", "+route("many", 64)+"]}", "", "")
	h := &handler{env: &adapter.Env{Spec: rules.ProxySpec{Name: "web"}}}
	alloc := func(path string) uint64 {
		r := httptest.NewRequest("GET", path, nil)
		for range 230 {
			r.Header.Add("X-Abcde", strings.Repeat("a", 4000))
		}
		do := func() {
			st := &reqState{rs: rs, req: r, method: "GET"}
			resp, err := mockTransport{h: h}.RoundTrip(r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
			if err != nil || resp.ContentLength == 0 {
				t.Fatalf("%s: %v", path, err)
			}
		}
		do()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 4 {
			do()
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / 4
	}
	if one, many := alloc("/one"), alloc("/many"); many > 4*one {
		t.Fatalf("64 placeholders allocate %d bytes, one %d", many, one)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestMockRetryAfter: a mocked 503 with Retry-After arms the checker when
// it counts every response, not when it counts only injected faults.
func TestMockRetryAfter(t *testing.T) {
	for _, source := range []string{"any", "injected"} {
		t.Run(source, func(t *testing.T) {
			rs := mockRS(t, "", "{routes: [{name: busy, responses: [{status: 503, headers: {Retry-After: '30'}, body: busy}]}]}", "", "retry_after: {source: "+source+"}\n")
			hs := newMockHarness(t, "", rs)
			hs.mockGet(t, "GET", "/u")
			hs.mockGet(t, "GET", "/u")
			ts := byReq(exactlyOneTerminal(t, hs.rec, 2))
			if ts[0].Mock != "busy" || ts[1].Mock != "busy" {
				t.Fatalf("events %+v", ts)
			}
			if source == "injected" {
				if ts[0].RetryAfter != nil || ts[1].RetryAfter != nil {
					t.Fatalf("mock armed with source injected: %+v", ts)
				}
				return
			}
			if a := raOf(t, ts[0]); a.ArmedMS != 30000 {
				t.Fatalf("first %+v", a)
			}
			if b := raOf(t, ts[1]); !b.Violation || b.ArmedMS != 30000 {
				t.Fatalf("second %+v", b)
			}
		})
	}
}

// TestMockSSE: the event-stream actions work on a mocked event stream.
func TestMockSSE(t *testing.T) {
	const stream = `{routes: [{name: s, responses: [{content_type: text/event-stream, body: "data: 1\n\ndata: 2\n\ndata: 3\n\n"}]}]}`
	for _, c := range []struct{ action, want string }{
		{"sse_truncate: {after_events: 2, end: clean}", "data: 1\n\ndata: 2\n\n"},
		{"sse_error: {provider: openai, after_events: 2}", "data: 1\n\ndata: 2\n\n" +
			"data: {\"error\":{\"message\":\"The server had an error while processing your request (simulated by snag).\",\"type\":\"server_error\",\"param\":null,\"code\":null}}\n\n"},
	} {
		hs := newMockHarness(t, "", mockRS(t, "", stream, sseRule("      - "+c.action+"\n"), ""))
		_, body, err := getBody(t, hs, "/")
		if err != nil || body != c.want {
			t.Fatalf("%s: err %v\n%q\nwant\n%q", c.action, err, body, c.want)
		}
		if ev := oneTerminal(t, hs); ev.Mock != "s" || ev.SSE == nil || ev.SSE.Cut == "" || ev.Kind != events.KindFault {
			t.Fatalf("%s: event %+v", c.action, ev)
		}
	}
}

// TestMockClientGone: a client that hangs up while a mocked body is held
// back gets a fault event naming the mock, the bytes it was sent and
// "client gone", with no error event.
func TestMockClientGone(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: '0123456789'}]}]}",
		"  - {name: d, proxy: web, actions: [{delay_body: {after_bytes: 2, ms: 5000}}]}\n", "")
	hs := newMockHarness(t, "", rs)
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ev := oneTerminal(t, hs)
	if ev.Kind != events.KindFault || ev.Mock != "a" || ev.Bytes != 2 || ev.UpstreamError || ev.Status != 200 ||
		ev.Detail != "mock a #1; delay_body 5000ms after 2 bytes; client gone" || len(hs.rec.errors()) != 0 {
		t.Fatalf("event %+v, errors %+v", ev, hs.rec.errors())
	}
}

// TestMockUnreadRequestBody pins how net/http treats the body of a
// mocked request, which snag does not read: net/http reads up to 256 KiB
// of it before it writes the answer, so the answer waits for a small body; a
// larger declared body, or one the client waits for 100 Continue to send,
// gets the answer and Connection: close. A client that hangs up while the
// answer waits still gets its terminal event.
func TestMockUnreadRequestBody(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: A}]}]}", "", "")
	hs := newMockHarness(t, "", rs)
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", hs.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c, bufio.NewReader(c)
	}

	c, br := dial()
	io.WriteString(c, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := br.Peek(1); err == nil {
		t.Fatal("answered before the request body arrived")
	}
	c.SetReadDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, "0123456789")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "A" || resp.Close {
		t.Fatalf("small body: %q, close %v", b, resp.Close)
	}

	c, br = dial()
	c.SetReadDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 300000\r\n\r\n")
	if resp, err = http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "A" || !resp.Close {
		t.Fatalf("large body: %q, close %v", b, resp.Close)
	}

	c, br = dial()
	c.SetReadDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, "POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n")
	if resp, err = http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "A" || !resp.Close {
		t.Fatalf("100-continue: %d %q, close %v", resp.StatusCode, b, resp.Close)
	}

	c, _ = dial()
	io.WriteString(c, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
	time.Sleep(50 * time.Millisecond)
	c.Close()
	// The answer was written to a connection already closed: the event is
	// a pass with no client gone note.
	if ev := byReq(hs.rec.waitTerminals(t, 4))[3]; ev.Kind != events.KindPass || ev.Mock != "a" || ev.Detail != "mock a #1" || ev.UpstreamError {
		t.Fatalf("hung up: event %+v", ev)
	}
}

func BenchmarkMockStatic(b *testing.B) {
	rs := mockRS(b, "", "{routes: [{name: a, responses: [{body: '"+strings.Repeat("x", 4096)+"'}]}]}", "", "")
	benchMock(b, rs, 4096)
}

func BenchmarkMockTemplate(b *testing.B) {
	rs := mockRS(b, "", "{routes: [{name: a, responses: [{template: true, content_type: application/json, "+
		"body: '{\"id\":\"{{request.id}}\",\"path\":\"{{request.path}}\",\"q\":\"{{request.query.q}}\",\"pad\":\""+strings.Repeat("x", 4000)+"\"}'}]}]}", "", "")
	benchMock(b, rs, -1)
}

func benchMock(b *testing.B, rs *rules.RuleSet, size int) {
	hs := newMockHarness(b, "", rs)
	b.ReportAllocs()
	if size > 0 {
		b.SetBytes(int64(size))
	}
	b.ResetTimer()
	for b.Loop() {
		resp, err := hs.client.Get(hs.url("/bench?q=1"))
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
