package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

const testToken = "test-token-0123456789-abcdefghij"

// checkGoroutines fails the test if goroutines started during it are
// still running shortly after it ends. Register it first so it runs last.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			n := runtime.NumGoroutine()
			if n <= before {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("goroutine leak: %d before, %d after\n%s", before, n, buf)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

// echoServer runs a TCP echo server on loopback and returns its address.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					c.Close()
				}()
				_, _ = io.Copy(c, c)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// harness is a running engine + API server.
type harness struct {
	t        *testing.T
	eng      *engine.Engine
	srv      *Server
	addr     string
	base     string
	upstream string
	logs     *syncBuffer
	client   *http.Client
	tr       *http.Transport
	shutOnce sync.Once
}

type harnessOpt func(*Options)

func testUI() fstest.MapFS {
	return fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><title>snag</title><script type=module src=/assets/app.js></script>")},
		"assets/app.js":     {Data: []byte("console.log('snag')")},
		"assets/app.css":    {Data: []byte("body{}")},
		"assets/font.woff2": {Data: []byte("wOF2")},
		"favicon.svg":       {Data: []byte("<svg xmlns='http://www.w3.org/2000/svg'/>")},
	}
}

// newHarness starts an engine with one tcp proxy "db" (to an echo
// upstream) and one rule "slow", and an API server on 127.0.0.1:0.
func newHarness(t *testing.T, opts ...harnessOpt) *harness {
	t.Helper()
	return newHarnessEngine(t, engine.Options{}, opts...)
}

// newHarnessEngine is newHarness with extra engine options (for example a
// fake clock).
func newHarnessEngine(t *testing.T, engOpts engine.Options, opts ...harnessOpt) *harness {
	t.Helper()
	checkGoroutines(t)
	up := echoServer(t)
	doc := `version: 1
seed: 7
proxies:
  - name: db
    protocol: tcp
    listen: 127.0.0.1:0
    upstream: ` + up + `
rules:
  - name: slow
    proxy: db
    actions:
      - latency: { ms: 10 }
`
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	engOpts.Logger = logger
	engOpts.ShutdownGrace = 100 * time.Millisecond
	engOpts.PollInterval = 10 * time.Millisecond
	eng, err := engine.New(cfg, engOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	o := Options{
		Listen:  "127.0.0.1:0",
		Token:   testToken,
		ServeUI: true,
		UI:      testUI(),
		Logger:  logger,
	}
	for _, f := range opts {
		f(&o)
	}
	srv, err := New(eng, o)
	if err != nil {
		t.Fatal(err)
	}
	srv.statsEvery = 50 * time.Millisecond
	srv.stateEvery = 20 * time.Millisecond
	srv.pingEvery = 50 * time.Millisecond
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{}
	h := &harness{
		t: t, eng: eng, srv: srv, addr: addr, base: "http://" + addr, upstream: up, logs: logs, tr: tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	t.Cleanup(h.shutdown)
	return h
}

func (h *harness) shutdown() {
	h.shutOnce.Do(func() {
		h.tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := h.srv.Shutdown(ctx); err != nil {
			h.t.Errorf("shutdown: %v", err)
		}
		h.tr.CloseIdleConnections()
		if strings.Contains(h.logs.String(), testToken) {
			h.t.Errorf("token appeared in logs")
		}
	})
}

// resp is a captured HTTP response.
type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
}

func (r resp) errBody(t *testing.T) ErrorBody {
	t.Helper()
	var e ErrorBody
	r.json(t, &e)
	return e
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func withHost(h string) reqOpt      { return func(r *http.Request) { r.Host = h } }
func noAuth() reqOpt                { return func(r *http.Request) { r.Header.Del("Authorization") } }

// withCookie authenticates like the dashboard: the session cookie plus,
// for a session cookieLogin issued, its session key header.
func withCookie(c *http.Cookie) reqOpt {
	return func(r *http.Request) {
		r.Header.Del("Authorization")
		r.AddCookie(c)
		if k := loginKey(c.Value); k != "" {
			r.Header.Set(SessionKeyHeader, k)
		}
	}
}

// cookieOnly sends the session cookie alone, as a process that received
// it (any service on another loopback port does) would replay it.
func cookieOnly(c *http.Cookie) reqOpt {
	return func(r *http.Request) { r.Header.Del("Authorization"); r.AddCookie(c) }
}

// loginKeys maps the session ids cookieLogin got to their session keys.
var loginKeys sync.Map

func loginKey(sid string) string {
	k, _ := loginKeys.Load(sid)
	s, _ := k.(string)
	return s
}

// sessionKeyFromLocation returns the session key of an /auth redirect
// target ("/#session_key=<key>"), or "".
func sessionKeyFromLocation(loc string) string {
	_, frag, ok := strings.Cut(loc, "#")
	if !ok {
		return ""
	}
	k, ok := strings.CutPrefix(frag, SessionKeyParam+"=")
	if !ok {
		return ""
	}
	return k
}

// do sends a request authenticated with the bearer token unless an option
// changes that. A string or []byte body is sent as is (JSON content type
// unless overridden); other values are JSON-encoded.
func (h *harness) do(method, path string, body any, opts ...reqOpt) resp {
	h.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, h.base+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	res, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp{status: res.StatusCode, header: res.Header, body: data}
}

// expect checks the status code.
func expect(t *testing.T, r resp, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d; body %s", r.status, status, r.body)
	}
}

// configEvents returns the config events currently in the ring.
func configEvents(h *harness) []events.Event {
	return h.eng.Bus().Recent(events.Query{Kind: events.KindConfig, Limit: 10000})
}

// cookieLogin performs the /auth exchange and returns the session cookie;
// withCookie also sends the session key the redirect carried.
func (h *harness) cookieLogin() *http.Cookie {
	h.t.Helper()
	r := h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth())
	expect(h.t, r, http.StatusSeeOther)
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == SessionCookie {
			loginKeys.Store(c.Value, sessionKeyFromLocation(r.header.Get("Location")))
			return c
		}
	}
	h.t.Fatal("no session cookie")
	return nil
}
