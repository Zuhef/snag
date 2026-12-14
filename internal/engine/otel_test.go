package engine

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// The trace settings ride on every rule set the engine swaps in, however
// it was rebuilt: scenario start and phase change, rule expiry, panic on
// and off, an Apply under panic, Reset, and the panic a failed scenario rollback turns on.
func TestTraceSurvivesRecompiles(t *testing.T) {
	doc := runDoc("  - {name: a, phases: [{name: x, duration: 1s, enable: [m]}, {name: y, enable: [m, p]}]}\n") +
		"otel: {sampler: always_on, sql_commenter: false}\n"
	want := rules.TraceSettings{Propagate: true, Sampler: "always_on", SQLCommenter: false}
	check := func(e *Engine, step string) {
		t.Helper()
		if ts := e.RuleSet().Trace(); ts == nil || *ts != want {
			t.Fatalf("%s: Trace = %+v", step, ts)
		}
	}

	e, fc := ttlEngine(t, doc, Options{})
	check(e, "new")
	addRule(t, e, `{name: x, proxy: '*', ttl: 500ms, actions: [{latency: {ms: 1}}]}`)
	mustStart(t, e, "a", StartScenarioOptions{})
	check(e, "scenario start")
	fc.Advance(500 * time.Millisecond)
	if _, ok := findRule(e, "x"); ok {
		t.Fatal("x did not expire")
	}
	check(e, "ttl expiry")
	fc.Advance(500 * time.Millisecond)
	if got := summary(t, e, "a").Phase; got != "y" {
		t.Fatalf("phase = %q, want y", got)
	}
	check(e, "phase change")
	e.SetPanic(true)
	check(e, "panic on")
	addRule(t, e, `{name: z, proxy: '*', actions: [{latency: {ms: 1}}]}`)
	if !e.Panic() {
		t.Fatal("apply under panic turned panic off")
	}
	check(e, "apply under panic")
	e.SetPanic(false)
	check(e, "panic off")
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	check(e, "reset")

	// A rollback that fails too turns panic on with the last rule set.
	e, fc = ttlEngine(t, doc, Options{})
	mustStart(t, e, "a", StartScenarioOptions{})
	func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.runTab()["a"].tl.Scenario.Phases[1].Set = map[string]rules.RuleOverride{"p": {Match: &rules.Match{Statement: "[a"}}}
		c := e.cfg.Load().DeepCopy()
		c.Rules[2].Actions[0].Latency.MS = -1
		e.cfg.Store(c)
	}()
	fc.Advance(time.Second)
	if !e.Panic() {
		t.Fatal("rollback did not fail")
	}
	check(e, "failed rollback")
	e.SetPanic(false) // the recompile fails again: panic stays on
	if !e.Panic() {
		t.Fatal("panic turned off with a broken config")
	}
	check(e, "panic stays on")
	// Repair the config; the next SetPanic(false) recompiles under panic.
	if _, err := e.ApplyReport(func(c *rules.Config) error {
		c.Rules[2].Actions[0].Latency.MS = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check(e, "repair under panic")
	e.SetPanic(false)
	if e.Panic() {
		t.Fatal("panic stayed on after the repair")
	}
	check(e, "recompile on panic off")
}

// spanEvent is a terminal http event the exporter turns into a span.
func spanEvent(reqID uint64) events.Event {
	return events.Event{Kind: events.KindPass, Proxy: "web", Protocol: "http", ReqID: reqID, Method: "GET", Path: "/a",
		TraceID: "0af7651916cd43dd8448eb211c80319c", SpanID: "b7ad6b7169203331"}
}

// receiver is an OTLP/HTTP receiver that counts spans' requests.
func receiver(t *testing.T, code int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		n.Add(1)
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func otelDoc(endpoint string) string {
	return ttlBase + ttlRuleYAML("keep", "") + "otel: {endpoint: '" + endpoint + "', batch_timeout: 100ms}\n"
}

func otelFieldErr(t *testing.T, err error, field, msg string) {
	t.Helper()
	var ve rules.ValidationErrors
	if !errors.As(err, &ve) || len(ve) != 1 || ve[0].Field != field || !strings.Contains(ve[0].Message, msg) {
		t.Fatalf("err %v, want %s: %s", err, field, msg)
	}
}

func TestCheckOTelDestination(t *testing.T) {
	cfg, err := rules.Load([]byte(otelDoc("http://192.0.2.10:4318")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(cfg, Options{})
	otelFieldErr(t, err, "otel.endpoint", "non-loopback endpoint refused; start snag with --allow-remote-otel=192.0.2.10:4318")
	allow := []rules.HostPort{{Host: "192.0.2.10", Port: 4318}}
	e, err := New(cfg, Options{OTelRemote: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if st := e.OTelStats(); st.State != "idle" || st.Endpoint != "http://192.0.2.10:4318/v1/traces" {
		t.Fatalf("stats %+v", st)
	}
	// The allowlist names host and port exactly.
	_, err = e.ApplyReport(func(c *rules.Config) error {
		c.OTel.Endpoint = "http://192.0.2.10:4319"
		return nil
	})
	otelFieldErr(t, err, "otel.endpoint", "--allow-remote-otel=192.0.2.10:4319")
	for _, bad := range [][]rules.HostPort{{{Host: "169.254.169.254", Port: 4318}}, {{Host: "COLLECTOR", Port: 4318}},
		make([]rules.HostPort, rules.MaxOTelRemote+1)} {
		if _, err := New(cfg, Options{OTelRemote: bad}); err == nil {
			t.Fatalf("OTelRemote %v accepted", bad)
		}
	}
}

// Two engines on one bus: only the first exports; the second refuses any
// otel block, at New and at Apply, and runs normally without one.
func TestOTelTapInUse(t *testing.T) {
	b, err := events.NewBus(events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	with, err := rules.Load([]byte(otelDoc("http://127.0.0.1:4318")))
	if err != nil {
		t.Fatal(err)
	}
	e1, err := New(with, Options{Bus: b})
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(with, Options{Bus: b})
	otelFieldErr(t, err, "otel", "another engine already exports from this event bus")
	without, err := rules.Load([]byte(ttlBase + ttlRuleYAML("keep", "")))
	if err != nil {
		t.Fatal(err)
	}
	e2, err := New(without, Options{Bus: b})
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	_, err = e2.ApplyReport(func(c *rules.Config) error {
		c.OTel = with.OTel.DeepCopy()
		return nil
	})
	otelFieldErr(t, err, "otel", "another engine already exports")
	// Closing the first frees the tap; the second engine still cannot
	// claim it (it tried at New).
	if err := e1.Close(); err != nil {
		t.Fatal(err)
	}
	e3, err := New(with, Options{Bus: b})
	if err != nil {
		t.Fatalf("after the first engine closed: %v", err)
	}
	e3.Close()
}

// CheckOTel runs only when a commit changes the block: rule expiry, Reset
// and unrelated Applies commit even when it would fail now.
func TestCheckOTelOnlyWhenChanged(t *testing.T) {
	doc := otelDoc("http://127.0.0.1:4318") + ""
	e, fc := ttlEngine(t, strings.Replace(doc, "rules:\n", "rules:\n"+ttlRuleYAML("short", ", ttl: 1s"), 1), Options{})
	e.otelFault = rules.ValidationErrors{{Field: "otel.endpoint", Message: "refused by the test"}}
	addRule(t, e, `{name: x, proxy: '*', actions: [{latency: {ms: 1}}]}`)
	fc.Advance(time.Second)
	if _, ok := findRule(e, "short"); ok {
		t.Fatal("rule expiry did not commit")
	}
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckCommit(e.Config()); err != nil {
		t.Fatalf("CheckCommit with the block unchanged: %v", err)
	}
	_, err := e.ApplyReport(func(c *rules.Config) error {
		c.OTel.BatchTimeout = rules.Duration(2 * time.Second)
		return nil
	})
	otelFieldErr(t, err, "otel.endpoint", "refused by the test")
	c := e.Config()
	c.OTel = nil
	if err := e.CheckCommit(c); err != nil {
		t.Fatalf("removing the block: %v", err)
	}
	c.OTel = &rules.OTelConfig{Endpoint: "http://127.0.0.1:9"}
	c.OTel.ApplyDefaults()
	otelFieldErr(t, e.CheckCommit(c), "otel.endpoint", "refused by the test")
}

// An otel change reaches the exporter on commit without restarting a
// proxy.
func TestOTelApplyRestartsNothing(t *testing.T) {
	up := echoServer(t)
	e := newEngine(t, "version: 1\nproxies:\n  - {name: db, protocol: tcp, listen: 127.0.0.1:0, upstream: "+up+"}\n", Options{})
	addr := status(t, e, "db").Addr
	res, err := e.ApplyReport(func(c *rules.Config) error {
		c.OTel = &rules.OTelConfig{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if status(t, e, "db").Addr != addr || strings.Contains(recent(e, events.KindConfig)[len(recent(e, events.KindConfig))-1].Detail, "started") {
		t.Fatal("the proxy restarted")
	}
	if st := e.OTelStats(); st.State != "idle" || st.QueueCap != 2048 || res.Config.OTel == nil {
		t.Fatalf("stats %+v", st)
	}
	if _, err := e.ApplyReport(func(c *rules.Config) error { c.OTel = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if st := e.OTelStats(); st.State != "off" {
		t.Fatalf("stats %+v", st)
	}
}

// An endpoint that is one of snag's own proxies, bound to an address only
// known after Start, is refused when the exporter dials.
func TestOTelOwnListener(t *testing.T) {
	up := echoServer(t)
	e := newEngine(t, "version: 1\nproxies:\n  - {name: db, protocol: tcp, listen: 127.0.0.1:0, upstream: "+up+"}\n", Options{})
	addr := status(t, e, "db").Addr
	if _, err := e.ApplyReport(func(c *rules.Config) error {
		c.OTel = &rules.OTelConfig{Endpoint: "http://" + addr, BatchTimeout: rules.Duration(100 * time.Millisecond)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.Bus().Publish(spanEvent(1))
	waitFor(t, "refused", func() bool { return e.OTelStats().State == "refused" })
	if st := e.OTelStats(); st.LastError != "own listener" || st.Dropped["refused"] != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// A failing exporter publishes nothing: the bus holds only what others
// published.
func TestOTelExporterPublishesNoEvents(t *testing.T) {
	srv, n := receiver(t, http.StatusInternalServerError)
	e := newEngine(t, otelDoc(srv.URL), Options{})
	before := len(e.Bus().Recent(events.Query{Limit: 10000}))
	e.Bus().Publish(spanEvent(1))
	waitFor(t, "a failed export", func() bool { return e.OTelStats().State == "failing" })
	e.Bus().Publish(spanEvent(2))
	waitFor(t, "a second failed export", func() bool { return e.OTelStats().ExportErrors == 2 })
	if got := len(e.Bus().Recent(events.Query{Limit: 10000})); got != before+2 || n.Load() != 2 {
		t.Fatalf("bus has %d events, want %d; %d requests", got, before+2, n.Load())
	}
}

// Close flushes the queued spans before it returns.
func TestOTelCloseFlushes(t *testing.T) {
	srv, n := receiver(t, http.StatusOK)
	cfg, err := rules.Load([]byte(strings.Replace(otelDoc(srv.URL), "100ms", "60s", 1)))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.Bus().Publish(spanEvent(1))
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if st := e.OTelStats(); n.Load() != 1 || st.Exported != 1 {
		t.Fatalf("%d requests, stats %+v", n.Load(), st)
	}
}

// Publish, Apply, the worker and Close run together without a race, and
// nothing is left running after Close.
func TestOTelConcurrency(t *testing.T) {
	checkGoroutines(t)
	srv, _ := receiver(t, http.StatusOK)
	cfg, err := rules.Load([]byte(otelDoc(srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for p := range 4 {
		wg.Go(func() {
			for i := uint64(1); ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				e.Bus().Publish(spanEvent(i*4 + uint64(p)))
			}
		})
	}
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = e.ApplyReport(func(c *rules.Config) error {
				switch i % 3 {
				case 0:
					c.OTel = nil
				case 1:
					c.OTel = &rules.OTelConfig{Endpoint: srv.URL, MaxQueueSpans: 64, BatchTimeout: rules.Duration(100 * time.Millisecond)}
				default:
					c.OTel = &rules.OTelConfig{Endpoint: srv.URL, MaxQueueSpans: 4096, BatchTimeout: rules.Duration(100 * time.Millisecond)}
				}
				return nil
			})
			_ = e.OTelStats()
		}
	})
	waitFor(t, "an export", func() bool { return e.OTelStats().Exports > 0 })
	closed := make(chan error, 1)
	go func() { closed <- e.Close() }()
	close(stop)
	wg.Wait()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	// Drops by a smaller queue count as queue_full like refused offers,
	// so only the bounds are exact.
	if st := e.OTelStats(); st.QueueSpans != 0 || st.Exported == 0 || st.Exported > st.Queued {
		t.Fatalf("stats after Close %+v", st)
	}
}

// A proxy bound by an apply that has not committed yet already accepts
// connections; the exporter refuses it too.
func TestOTelOwnListenerNotCommitted(t *testing.T) {
	up := echoServer(t)
	e := newEngine(t, "version: 1\nproxies:\n  - {name: db, protocol: tcp, listen: 127.0.0.1:0, upstream: "+up+"}\n", Options{})
	pp, err := e.mgr.Prepare(rules.ProxySpec{Name: "next", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: up, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer pp.Abort()
	if _, err := e.ApplyReport(func(c *rules.Config) error {
		c.OTel = &rules.OTelConfig{Endpoint: "http://" + pp.Addr(), BatchTimeout: rules.Duration(100 * time.Millisecond)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.Bus().Publish(spanEvent(1))
	waitFor(t, "refused", func() bool { return e.OTelStats().State == "refused" })
	if st := e.OTelStats(); st.LastError != "own listener" || st.Dropped["refused"] != 1 {
		t.Fatalf("stats %+v", st)
	}
}
