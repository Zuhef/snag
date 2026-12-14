package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

const captureDoc = `proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
  - {name: raw, protocol: tcp, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
captures:
  - {name: all, proxy: "*"}
  - {name: one, proxy: web, redact: {headers: [x-a]}}
`

// recordOne records one entry into every recorder of proxy.
func recordOne(t *testing.T, e *Engine, proxy string) {
	t.Helper()
	recs := e.Captures().Recorders(proxy)
	if len(recs) == 0 {
		t.Fatalf("no recorders for %s", proxy)
	}
	for _, r := range recs {
		r.Record(har.Build(r.Policy(), har.Request{Method: "GET", URL: "http://x.test/", Proto: "HTTP/1.1"},
			har.Response{Status: 200, Proto: "HTTP/1.1"}, har.Meta{Proxy: proxy}))
	}
}

func capStatus(t *testing.T, e *Engine, name string) har.Status {
	t.Helper()
	st, ok := e.Captures().Status(name)
	if !ok {
		t.Fatalf("no capture %s", name)
	}
	return st
}

func recNames(recs []*har.Recorder) []string {
	var out []string
	for _, r := range recs {
		out = append(out, r.Name())
	}
	return out
}

func lastConfigDetail(e *Engine) string {
	evs := configEvents(e)
	return evs[len(evs)-1].Detail
}

func editCapture(name string, f func(s *rules.CaptureSpec)) func(c *rules.Config) error {
	return func(c *rules.Config) error {
		for i := range c.Captures {
			if c.Captures[i].Name == name {
				f(&c.Captures[i])
				return nil
			}
		}
		return fmt.Errorf("no capture %s", name)
	}
}

func TestCaptureReconcileOnApply(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories()})
	if got := recNames(e.Captures().Recorders("web")); !slices.Equal(got, []string{"all", "one"}) {
		t.Fatalf("web recorders %v", got)
	}
	if got := e.Captures().Recorders("raw"); got != nil {
		t.Fatalf("a tcp proxy got recorders %v", recNames(got))
	}
	recordOne(t, e, "web")

	// Loosening keeps the entries and the epoch.
	epoch := capStatus(t, e, "one").Epoch
	v, err := e.Apply(editCapture("one", func(s *rules.CaptureSpec) { s.Redact.Headers = nil }))
	if err != nil {
		t.Fatal(err)
	}
	if st := capStatus(t, e, "one"); st.Entries != 1 || st.Epoch != epoch {
		t.Fatalf("loosened capture: %+v, epoch was %d", st, epoch)
	}
	if d := lastConfigDetail(e); d != fmt.Sprintf("apply v%d: 2 proxies, 0 rules", v) {
		t.Fatalf("loosen detail %q", d)
	}

	// Tightening clears the entries, bumps the epoch and says so.
	epoch = capStatus(t, e, "all").Epoch
	v, err = e.Apply(editCapture("all", func(s *rules.CaptureSpec) { s.Redact.Params = []string{"p"} }))
	if err != nil {
		t.Fatal(err)
	}
	if st := capStatus(t, e, "all"); st.Entries != 0 || st.Epoch <= epoch {
		t.Fatalf("tightened capture: %+v, epoch was %d", st, epoch)
	}
	if st := capStatus(t, e, "one"); st.Entries != 1 {
		t.Fatalf("other capture lost its entries: %+v", st)
	}
	if d, want := lastConfigDetail(e), fmt.Sprintf("apply v%d: 2 proxies, 0 rules; redaction tightened, 1 capture(s) cleared: all", v); d != want {
		t.Fatalf("detail %q, want %q", d, want)
	}
	// Both tightened in one commit: one note, in config order.
	v, err = e.Apply(func(c *rules.Config) error {
		c.Captures[1].Bodies = true
		c.Captures[1].Redact.Params = []string{"q"}
		c.Captures[0].Redact.Params = append(c.Captures[0].Redact.Params, "q")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if d, want := lastConfigDetail(e), fmt.Sprintf("apply v%d: 2 proxies, 0 rules; redaction tightened, 2 capture(s) cleared: all,one", v); d != want {
		t.Fatalf("detail %q, want %q", d, want)
	}

	// Remove one, add two.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Captures = []rules.CaptureSpec{c.Captures[0], {Name: "two", Proxy: "web", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.Captures().Status("one"); ok {
		t.Fatal("removed capture still listed")
	}
	if got := recNames(e.Captures().Recorders("web")); !slices.Equal(got, []string{"all", "two"}) {
		t.Fatalf("web recorders %v", got)
	}

	// A whole config without captures removes them.
	cfg, err := rules.Load([]byte(strings.Split(captureDoc, "captures:")[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(func(c *rules.Config) error {
		*c = *cfg.DeepCopy()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if l := e.Captures().List(); len(l) != 0 || e.Captures().Recorders("web") != nil || e.Config().Captures != nil {
		t.Fatalf("captures left after a replace: %v", l)
	}
}

// listenProbe reports, at the moment a proxy starts serving, the number
// of recorders of the watched proxy.
type listenProbe struct {
	mgr   atomic.Pointer[har.Manager]
	proxy atomic.Pointer[string]
	seen  atomic.Int64
}

func (p *listenProbe) Enabled(context.Context, slog.Level) bool { return true }
func (p *listenProbe) WithAttrs([]slog.Attr) slog.Handler       { return p }
func (p *listenProbe) WithGroup(string) slog.Handler            { return p }
func (p *listenProbe) Handle(_ context.Context, r slog.Record) error {
	if name := p.proxy.Load(); name != nil && r.Message == "proxy listening" {
		p.seen.Store(int64(len(p.mgr.Load().Recorders(*name))))
	}
	return nil
}

func TestCaptureNewProxyRecordedFromFirstRequest(t *testing.T) {
	checkGoroutines(t)
	probe := &listenProbe{}
	probe.seen.Store(-1)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories(), Logger: slog.New(probe)})
	probe.mgr.Store(e.Captures())
	name := "web2"
	probe.proxy.Store(&name)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: name, Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true})
		c.Captures = append(c.Captures, rules.CaptureSpec{Name: "every", Proxy: "*", Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := probe.seen.Load(); n != 2 {
		t.Fatalf("%d recorders when %s started serving, want 2 (all, every)", n, name)
	}
	if got := recNames(e.Captures().Recorders(name)); !slices.Equal(got, []string{"all", "every"}) {
		t.Fatalf("%s recorders %v", name, got)
	}
}

func TestCaptureFailedApplyKeepsState(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories()})
	recordOne(t, e, "web")
	before := e.Captures().Recorders("web")
	epoch := capStatus(t, e, "all").Epoch
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// Fails late, at the bind, after validation and compilation passed.
	_, err = e.Apply(func(c *rules.Config) error {
		c.Captures[0].Redact.Headers = []string{"x-new"}
		c.Captures = append(c.Captures, rules.CaptureSpec{Name: "late", Proxy: "*", Enabled: true})
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "busy", Protocol: rules.ProtocolHTTP, Listen: held.Addr().String(), Upstream: "127.0.0.1:1", Enabled: true})
		return nil
	})
	if err == nil {
		t.Fatal("apply on a busy port succeeded")
	}
	if st := capStatus(t, e, "all"); st.Entries != 1 || st.Epoch != epoch {
		t.Fatalf("failed apply touched the capture: %+v, epoch was %d", st, epoch)
	}
	if _, ok := e.Captures().Status("late"); ok {
		t.Fatal("failed apply added a capture")
	}
	if after := e.Captures().Recorders("web"); !slices.Equal(after, before) {
		t.Fatalf("recorders changed: %v -> %v", recNames(before), recNames(after))
	}
}

func TestCaptureKeptAcrossResetPanicAndExpiry(t *testing.T) {
	checkGoroutines(t)
	e, fc := ttlEngine(t, "seed: 7\n"+captureDoc+"rules:\n"+ttlRuleYAML("r", ", ttl: 1s"), Options{})
	recordOne(t, e, "web")
	recs := e.Captures().Recorders("web")
	check := func(what string) {
		t.Helper()
		for _, name := range []string{"all", "one"} {
			if st := capStatus(t, e, name); st.Entries != 1 || st.Epoch != 1 {
				t.Fatalf("%s: capture %s %+v", what, name, st)
			}
		}
		if got := e.Captures().Recorders("web"); len(got) != 2 {
			t.Fatalf("%s: recorders %v", what, recNames(got))
		}
	}
	e.SetPanic(true)
	if got := e.Captures().Recorders("web"); !slices.Equal(got, recs) {
		t.Fatalf("panic changed the recorders: %v", recNames(got))
	}
	check("panic")
	e.SetPanic(false)

	v := e.Version()
	fc.Advance(time.Second)
	if e.Version() != v+1 {
		t.Fatal("rule did not expire")
	}
	check("expire")

	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	check("reset")
	if d := lastConfigDetail(e); strings.Contains(d, "cleared (redaction") {
		t.Fatalf("reset detail %q", d)
	}
}

func runRecorder(maxBytes int64) *har.CaptureConfig {
	return &har.CaptureConfig{Enabled: true, MaxEntries: 10, MaxBytes: maxBytes}
}

func TestCaptureRunRecorder(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories(), RunRecorder: runRecorder(16 << 20)})
	if got := recNames(e.Captures().Recorders("web")); !slices.Equal(got, []string{"all", "one", har.RunRecorderName}) {
		t.Fatalf("web recorders %v", got)
	}
	if got := e.Captures().Recorders("raw"); got != nil {
		t.Fatalf("tcp proxy recorders %v", recNames(got))
	}
	recordOne(t, e, "web")
	if _, err := e.Apply(func(c *rules.Config) error { c.Captures = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := recNames(e.Captures().Recorders("web")); !slices.Equal(got, []string{har.RunRecorderName}) {
		t.Fatalf("after dropping every capture: %v", got)
	}
	if st := capStatus(t, e, har.RunRecorderName); st.Entries != 1 || !st.Active {
		t.Fatalf("run recorder %+v", st)
	}
	if l := e.Captures().List(); len(l) != 0 {
		t.Fatalf("run recorder listed: %v", l)
	}
}

func TestCaptureRunReserve(t *testing.T) {
	doc := func(a, b int64) string {
		return fmt.Sprintf(`proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
captures:
  - {name: a, proxy: web, max_bytes: %d}
  - {name: b, proxy: "*", enabled: false, max_bytes: %d}
`, a, b)
	}
	const want = "captures: total max_bytes exceeds 268435456 bytes (16777216 reserved by snag run --har)"
	refused := func(t *testing.T, err error) {
		t.Helper()
		var ve rules.ValidationErrors
		if !errors.As(err, &ve) || len(ve) != 1 || ve[0].Field != "captures" || err.Error() != want {
			t.Fatalf("err %v, want %s", err, want)
		}
	}
	newE := func(a, b int64, rr *har.CaptureConfig) (*Engine, error) {
		cfg, err := rules.Load([]byte(doc(a, b)))
		if err != nil {
			t.Fatal(err)
		}
		e, err := New(cfg, Options{RunRecorder: rr})
		if e != nil {
			t.Cleanup(func() { e.Close() })
		}
		return e, err
	}
	// 128 + 112 + 16 MiB is exactly the total; one more byte, even in a
	// disabled capture, is refused.
	_, err := newE(128<<20, 112<<20+1, runRecorder(16<<20))
	refused(t, err)
	if _, err := newE(128<<20, 112<<20+1, nil); err != nil {
		t.Fatalf("without a run recorder: %v", err)
	}
	e, err := newE(128<<20, 112<<20, runRecorder(16<<20))
	if err != nil {
		t.Fatal(err)
	}
	v := e.Version()
	_, err = e.Apply(editCapture("b", func(s *rules.CaptureSpec) { s.MaxBytes++ }))
	refused(t, err)
	if e.Version() != v || e.Config().Captures[1].MaxBytes != 112<<20 {
		t.Fatal("refused apply committed")
	}
	// The pre-commit check (POST /v1/validate) refuses what Apply refuses.
	cfg := e.Config()
	if err := e.CheckCommit(cfg); err != nil {
		t.Fatalf("check of the running config: %v", err)
	}
	cfg.Captures[1].MaxBytes++
	refused(t, e.CheckCommit(cfg))

	for _, rr := range []*har.CaptureConfig{
		{MaxEntries: 10, MaxBytes: 1<<20 - 1}, {MaxEntries: 10, MaxBytes: 128<<20 + 1},
		{MaxEntries: 0, MaxBytes: 1 << 20}, {MaxEntries: 100_001, MaxBytes: 1 << 20},
	} {
		if _, err := newE(1<<20, 1<<20, rr); err == nil || !strings.Contains(err.Error(), "run recorder") {
			t.Fatalf("run recorder %+v: err %v", rr, err)
		}
	}
	for _, rr := range []*har.CaptureConfig{{MaxEntries: 1, MaxBytes: 1 << 20}, {MaxEntries: 100_000, MaxBytes: 128 << 20}} {
		if _, err := newE(1<<20, 1<<20, rr); err != nil {
			t.Fatalf("run recorder %+v: %v", rr, err)
		}
	}
}

func TestCaptureReadableAfterClose(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories()})
	recordOne(t, e, "web")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	m := e.Captures()
	if snap, ok := m.Snapshot("all"); !ok || len(snap.Slots) != 1 {
		t.Fatalf("snapshot after close: %v %d", ok, len(snap.Slots))
	}
	if l := m.List(); len(l) != 2 || l["one"].Entries != 1 {
		t.Fatalf("list after close: %v", l)
	}
	if st, ok := m.Status("one"); !ok || st.Entries != 1 || !st.Active {
		t.Fatalf("status after close: %v %+v", ok, st)
	}
}

func TestCaptureProxyDeleteRefused(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, captureDoc, Options{Factories: httpFactories()})
	drop := func(name string) func(c *rules.Config) error {
		return func(c *rules.Config) error {
			c.Proxies = slices.DeleteFunc(c.Proxies, func(p rules.ProxySpec) bool { return p.Name == name })
			return nil
		}
	}
	_, err := e.Apply(drop("web"))
	var ve rules.ValidationErrors
	if !errors.As(err, &ve) || len(ve) != 1 || ve[0].Error() != `captures[1].proxy: unknown proxy "web"` {
		t.Fatalf("delete of a captured proxy: %v", err)
	}
	// "*" never blocks a delete.
	if _, err := e.Apply(drop("raw")); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureEnvNoAlloc(t *testing.T) {
	checkGoroutines(t)
	var mu sync.Mutex
	envs := map[string]*adapter.Env{}
	factory := func(env *adapter.Env) (adapter.Handler, error) {
		mu.Lock()
		envs[env.Spec.Name] = env
		mu.Unlock()
		return httpx.New(env)
	}
	e := newEngine(t, `proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
  - {name: api, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
`, Options{Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: factory}})
	mu.Lock()
	web, api := envs["web"], envs["api"]
	mu.Unlock()
	allocs := func(what string, env *adapter.Env, want int) {
		t.Helper()
		if n := testing.AllocsPerRun(1000, func() { _ = env.Captures() }); n != 0 {
			t.Fatalf("%s: %v allocations", what, n)
		}
		if got := len(env.Captures()); got != want {
			t.Fatalf("%s: %d recorders, want %d", what, got, want)
		}
	}
	allocs("no captures", web, 0)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Captures = []rules.CaptureSpec{{Name: "a", Proxy: "api", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The Env built at Start sees the capture added later.
	allocs("capture on another proxy", web, 0)
	allocs("captured proxy", api, 1)
}

func TestCaptureConfigMapping(t *testing.T) {
	e, _ := ttlEngine(t, `proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
captures:
  - {name: m, proxy: web, max_entries: 1, bodies: true, max_body_bytes: 7, redact: {headers: [x-a], params: [p]}}
  - {name: "off", proxy: web, enabled: false}
`, Options{})
	recs := e.Captures().Recorders("web")
	if got := recNames(recs); !slices.Equal(got, []string{"m"}) {
		t.Fatalf("recorders %v", got)
	}
	p := recs[0].Policy()
	if !p.Bodies() || p.MaxBodyBytes() != 7 || !p.SensitiveHeader("X-A") || !p.SensitiveParam("p") {
		t.Fatalf("policy bodies=%v max=%d", p.Bodies(), p.MaxBodyBytes())
	}
	recordOne(t, e, "web")
	recordOne(t, e, "web")
	if st := capStatus(t, e, "m"); st.Entries != 1 || st.Evicted != 1 {
		t.Fatalf("max_entries 1: %+v", st)
	}
	if st := capStatus(t, e, "off"); st.Active {
		t.Fatalf("disabled capture active: %+v", st)
	}
}

// The cleared note survives the event bus cutting a long detail: it comes
// right after the head, count first.
func TestCaptureClearedDetailTruncated(t *testing.T) {
	names := func(prefix string) []string {
		var out []string
		for i := range 16 {
			out = append(out, fmt.Sprintf("%s%02d-%s", prefix, i, strings.Repeat("x", 59)))
		}
		return out
	}
	d := events.TruncateDetail(applyDetail(7, &rules.Config{}, names("s"), names("p"), names("c")))
	if !strings.HasPrefix(d, "apply v7: 0 proxies, 0 rules; redaction tightened, 16 capture(s) cleared: c00-") {
		t.Fatalf("detail %q", d)
	}
}

// harOf waits for capture name to hold n entries and returns their
// request URL, status, proxy and applied rules, oldest first.
func harOf(t *testing.T, e *Engine, name string, n int) []harSummary {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d entries in %s", n, name), func() bool { return capStatus(t, e, name).Entries >= n })
	snap, _ := e.Captures().Snapshot(name)
	var buf bytes.Buffer
	if err := har.Encode(&buf, "test", snap, snap.Valid); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Log struct{ Entries []harSummary }
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != n {
		t.Fatalf("%s: %d entries, want %d", name, len(doc.Log.Entries), n)
	}
	return doc.Log.Entries
}

type harSummary struct {
	Request  struct{ URL string }
	Response struct{ Status int }
	Snag     struct {
		Proxy string
		Rules []events.Applied
	} `json:"_snag"`
}

// Requests through real proxies land in the captures: faults as the client
// got them, panic mode traffic unchanged, and a proxy added later in "*".
func TestCaptureRecordsTraffic(t *testing.T) {
	checkGoroutines(t)
	up := upstreamServer(t)
	e := newEngine(t, fmt.Sprintf(`proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "%s"}
captures:
  - {name: all, proxy: "*"}
rules:
  - {name: boom, proxy: web, match: {path: /boom}, actions: [{abort: {status: 503}}]}
`, up), Options{Factories: httpFactories()})
	addr := status(t, e, "web").Addr
	if code, body, _ := get(t, e, addr, "/boom"); code != 503 {
		t.Fatalf("fault: %d %q", code, body)
	}
	e.SetPanic(true)
	if code, body, _ := get(t, e, addr, "/boom"); code != 200 || body != "upstream" {
		t.Fatalf("panic: %d %q", code, body)
	}
	e.SetPanic(false)
	got := harOf(t, e, "all", 2)
	if s := got[0]; s.Request.URL != "http://localhost/boom" || s.Response.Status != 503 || s.Snag.Proxy != "web" || len(s.Snag.Rules) != 1 || s.Snag.Rules[0].Rule != "boom" {
		t.Fatalf("fault entry %+v", s)
	}
	if s := got[1]; s.Response.Status != 200 || len(s.Snag.Rules) != 0 {
		t.Fatalf("panic entry %+v", s)
	}

	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "web2", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: up, Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, status(t, e, "web2").Addr)
	fmt.Fprint(c, "GET /later HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	if code, body := readReply(t, bufio.NewReader(c)); code != 200 || body != "upstream" {
		t.Fatalf("web2: %d %q", code, body)
	}
	if s := harOf(t, e, "all", 3)[2]; s.Snag.Proxy != "web2" || s.Request.URL != "http://localhost/later" || s.Response.Status != 200 {
		t.Fatalf("web2 entry %+v", s)
	}
}
