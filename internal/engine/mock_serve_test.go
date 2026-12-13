package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// mockServeDoc is a started http proxy "web" listening on %s, upstream
// %s (” for none), whose route a answers %s; other paths are unmatched.
const mockServeDoc = `version: 1
proxies:
  - name: web
    protocol: http
    listen: '%s'
    upstream: '%s'
    mock:
      routes:
        - {name: a, match: {path: /a}, responses: [{body: %s}]}
%s`

func httpFactories() map[rules.Protocol]adapter.Factory {
	return map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}
}

// upstreamServer answers every request with "upstream".
func upstreamServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream")
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// get sends a GET of path to addr on a new connection and returns the
// status, the body and the request's terminal event.
func get(t *testing.T, e *Engine, addr, path string) (int, string, events.Event) {
	t.Helper()
	n := len(terminal(e))
	c := dial(t, addr)
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", path)
	code, body := readReply(t, bufio.NewReader(c))
	waitFor(t, "terminal event of "+path, func() bool { return len(terminal(e)) > n })
	evs := terminal(e)
	return code, body, evs[len(evs)-1]
}

// terminal returns the terminal request events of web, oldest first.
func terminal(e *Engine) []events.Event {
	var out []events.Event
	for _, ev := range e.Bus().Recent(events.Query{Proxy: "web", Limit: 10000}) {
		if ev.ReqID != 0 && (ev.Kind == events.KindPass || ev.Kind == events.KindFault) {
			out = append(out, ev)
		}
	}
	return out
}

// lastConfig returns the detail of the latest config event.
func lastConfig(e *Engine) string {
	evs := recent(e, events.KindConfig)
	return evs[len(evs)-1].Detail
}

func readReply(t *testing.T, br *bufio.Reader) (int, string) {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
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

func setWebMock(body, upstream string) func(c *rules.Config) error {
	return func(c *rules.Config) error {
		c.Proxies[0].Upstream = upstream
		c.Proxies[0].Mock.Routes[0].Responses[0].Body = body
		return nil
	}
}

// TestMockServeEditKeepsListener: a mock-only edit keeps the listener and
// its open connections; the next request on a kept-alive connection gets
// the new reply.
func TestMockServeEditKeepsListener(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, fmt.Sprintf(mockServeDoc, "127.0.0.1:0", "", "one", ""), Options{Factories: httpFactories()})
	addr := status(t, e, "web").Addr
	c := dial(t, addr)
	defer c.Close()
	br := bufio.NewReader(c)
	fmt.Fprint(c, "GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if code, body := readReply(t, br); code != 200 || body != "one" {
		t.Fatalf("before: %d %q", code, body)
	}
	if _, err := e.Apply(setWebMock("two", "")); err != nil {
		t.Fatal(err)
	}
	if d := lastConfig(e); !strings.Contains(d, "apply v2") || strings.Contains(d, "started") || strings.Contains(d, "stopped") || status(t, e, "web").Addr != addr {
		t.Fatalf("mock-only edit: %q, listening on %s (was %s)", d, status(t, e, "web").Addr, addr)
	}
	fmt.Fprint(c, "GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if code, body := readReply(t, br); code != 200 || body != "two" {
		t.Fatalf("after, same connection: %d %q", code, body)
	}
}

// listenLog records the rule set version in force each time a proxy
// starts serving.
type listenLog struct {
	e        **Engine
	mu       sync.Mutex
	versions []uint64
}

func (l *listenLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *listenLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *listenLog) WithGroup(string) slog.Handler            { return l }
func (l *listenLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "proxy listening" && *l.e != nil {
		l.mu.Lock()
		l.versions = append(l.versions, (*l.e).RuleSet().Version())
		l.mu.Unlock()
	}
	return nil
}

func (l *listenLog) last() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.versions) == 0 {
		return 0
	}
	return l.versions[len(l.versions)-1]
}

// TestMockServeUpstreamToggle: giving an upstream-less mock proxy an
// upstream, and taking it away, restarts its listener (on the same port
// here). The new rule set, with its table, is in force before the new
// listener serves its first request, so a matched route always gets the
// reply of the config the listener runs, and an unmatched path goes
// upstream only while there is one.
func TestMockServeUpstreamToggle(t *testing.T) {
	checkGoroutines(t)
	up := upstreamServer(t)
	listen := freePort(t)
	var e *Engine
	ll := &listenLog{e: &e}
	e = newEngine(t, fmt.Sprintf(mockServeDoc, listen, "", "one", ""), Options{Factories: httpFactories(), Logger: slog.New(ll)})
	check := func(step, wantA string, wantB int, bodyB string) {
		t.Helper()
		if code, body, ev := get(t, e, listen, "/a"); code != 200 || body != wantA || ev.Mock != "a" {
			t.Fatalf("%s: /a %d %q, want %q; event %+v", step, code, body, wantA, ev)
		}
		code, body, ev := get(t, e, listen, "/b")
		if code != wantB || (bodyB != "" && body != bodyB) {
			t.Fatalf("%s: /b %d %q, want %d %q", step, code, body, wantB, bodyB)
		}
		if ev.Kind != events.KindPass || ev.MockMiss != (bodyB == "") || ev.UpstreamError {
			t.Fatalf("%s: /b event %+v", step, ev)
		}
	}
	check("upstream-less", "one", 404, "")
	for _, tc := range []struct{ body, upstream string }{{"two", up}, {"three", ""}} {
		v, err := e.Apply(setWebMock(tc.body, tc.upstream))
		if err != nil {
			t.Fatal(err)
		}
		if d := lastConfig(e); !strings.Contains(d, "stopped web") || !strings.Contains(d, "started web") {
			t.Fatalf("upstream %q: listener kept: %q", tc.upstream, d)
		}
		if got := ll.last(); got != v {
			t.Fatalf("upstream %q: listener served under v%d, committed v%d", tc.upstream, got, v)
		}
		if tc.upstream != "" {
			check("with upstream", tc.body, 200, "upstream")
		} else {
			check("upstream removed", tc.body, 404, "")
		}
	}
}

// TestMockServePanic: panic mode turns rules off, not mocks. On a proxy
// with an upstream, a matched route keeps answering from the table and an
// unmatched path passes through to the upstream, both with no rule
// applied.
func TestMockServePanic(t *testing.T) {
	checkGoroutines(t)
	up := upstreamServer(t)
	e := newEngine(t, fmt.Sprintf(mockServeDoc, "127.0.0.1:0", up, "mock",
		"rules:\n  - {name: boom, proxy: web, actions: [{abort: {status: 500}}]}\n"), Options{Factories: httpFactories()})
	addr := status(t, e, "web").Addr
	for _, path := range []string{"/a", "/b"} {
		if code, _, _ := get(t, e, addr, path); code != 500 {
			t.Fatalf("rule on: %s %d, want the abort", path, code)
		}
	}
	e.SetPanic(true)
	for _, tc := range []struct{ path, body, route string }{{"/a", "mock", "a"}, {"/b", "upstream", ""}} {
		code, body, ev := get(t, e, addr, tc.path)
		if code != 200 || body != tc.body {
			t.Fatalf("panic: %s %d %q, want %q", tc.path, code, body, tc.body)
		}
		if ev.Kind != events.KindPass || ev.Mock != tc.route || ev.MockMiss || len(ev.Applied) != 0 {
			t.Fatalf("panic: %s event %+v", tc.path, ev)
		}
	}
	e.SetPanic(false)
	if code, _, _ := get(t, e, addr, "/a"); code != 500 {
		t.Fatalf("panic off: /a %d, want the abort", code)
	}
}
