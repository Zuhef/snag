package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/rules"
)

const waitLimit = 10 * time.Second

// forceL4 makes every harness wrap client connections with l4.WrapConn,
// as the proxy manager does in production.
var forceL4 bool

// forceHAR makes every harness without captures of its own record into a
// "*" capture with bodies (1 KiB cap) and a capture without them, and
// check at cleanup that each recorded one valid entry per terminal event
// and released every body byte. forcedHAR counts the harnesses checked.
var (
	forceHAR  bool
	forcedHAR atomic.Int64
)

// recorder collects emitted events.
type recorder struct {
	mu     sync.Mutex
	evs    []events.Event
	notify chan struct{}
}

func newRecorder() *recorder { return &recorder{notify: make(chan struct{}, 1)} }

func (r *recorder) emit(e events.Event) {
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

func (r *recorder) all() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]events.Event(nil), r.evs...)
}

func isTerminal(e events.Event) bool { return e.Kind == events.KindPass || e.Kind == events.KindFault }

func (r *recorder) terminals() []events.Event {
	var out []events.Event
	for _, e := range r.all() {
		if isTerminal(e) {
			out = append(out, e)
		}
	}
	return out
}

func (r *recorder) errors() []events.Event {
	var out []events.Event
	for _, e := range r.all() {
		if e.Kind == events.KindError {
			out = append(out, e)
		}
	}
	return out
}

// waitTerminals waits until at least n terminal events were emitted.
func (r *recorder) waitTerminals(t testing.TB, n int) []events.Event {
	t.Helper()
	deadline := time.NewTimer(waitLimit)
	defer deadline.Stop()
	for {
		if ts := r.terminals(); len(ts) >= n {
			return ts
		}
		select {
		case <-r.notify:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %d terminal events; have %+v", n, r.all())
		}
	}
}

// harness runs a Handler behind a loopback listener.
type harness struct {
	t      testing.TB
	h      adapter.Handler
	ln     net.Listener
	addr   string
	rec    *recorder
	rs     atomic.Pointer[rules.RuleSet]
	lc     atomic.Pointer[rules.LogConfig]
	conns  atomic.Int64
	served atomic.Int64 // ServeConn calls that returned
	dials  atomic.Int64
	reqIDs atomic.Uint64
	client *http.Client
	scheme string
	// pool trusts the proxy's certificate when clientTLS is set.
	pool   *x509.CertPool
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

type harnessOpts struct {
	wrapL4      bool
	log         rules.LogConfig
	tls         *tls.Config
	allowRemote bool
	// ruleSet, when set, is the handler's live rule set in place of the
	// harness's own (an engine's RuleSet, for example).
	ruleSet func() *rules.RuleSet
	// rs, when set, is the harness's first rule set in place of one
	// compiled from the rules YAML.
	rs *rules.RuleSet
	// captures, when set, records proxy "web" into its captures.
	captures *har.Manager
	// clientTLS makes the proxy terminate client TLS with a throwaway
	// certificate for testCertNames; the harness client trusts it.
	clientTLS bool
	// l4 shapes client connections (implies wrapL4).
	l4 l4.Params
}

// compileRules compiles a rules YAML fragment (list items) for proxy
// "web" with the given upstream.
func compileRules(t testing.TB, upstream, rulesYAML string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: %s\n", upstream)
	if strings.TrimSpace(rulesYAML) == "" {
		doc += "rules: []\n"
	} else {
		doc += "rules:\n" + rulesYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

func newHarness(t testing.TB, upstream, rulesYAML string, opts ...harnessOpts) *harness {
	t.Helper()
	var o harnessOpts
	if len(opts) > 0 {
		o = opts[0]
	}
	if forceL4 || !o.l4.IsZero() {
		o.wrapL4 = true
	}
	forced := forceHAR && o.captures == nil
	if forced {
		o.captures = har.NewManager()
		o.captures.Reconcile([]har.CaptureConfig{
			{Name: "c0", Proxy: "*", Enabled: true, MaxEntries: 100_000, MaxBytes: 128 << 20, Policy: har.NewPolicy(true, 1024, nil, nil)},
			{Name: "c1", Proxy: "*", Enabled: true, MaxEntries: 100_000, MaxBytes: 128 << 20, Policy: har.NewPolicy(false, 0, nil, nil)},
		}, []string{"web"})
	}
	hs := &harness{t: t, rec: newRecorder(), scheme: "http"}
	if o.rs != nil {
		hs.rs.Store(o.rs)
	} else {
		hs.rs.Store(compileRules(t, upstream, rulesYAML))
	}
	lc := o.log
	hs.lc.Store(&lc)
	env := &adapter.Env{
		Spec:    rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:18080", Upstream: upstream, Enabled: true, AllowRemote: o.allowRemote},
		RuleSet: func() *rules.RuleSet { return hs.rs.Load() },
		Log:     func() rules.LogConfig { return *hs.lc.Load() },
		Emit:    hs.rec.emit,
		Dial: func(ctx context.Context) (net.Conn, error) {
			hs.dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream)
		},
		NextReqID:   func() uint64 { return hs.reqIDs.Add(1) },
		Logger:      slog.New(slog.DiscardHandler),
		UpstreamTLS: o.tls,
	}
	if o.ruleSet != nil {
		env.RuleSet = o.ruleSet
	}
	if o.clientTLS {
		env.ClientTLS, hs.pool = serverTLS(t)
		env.Spec.TLS = &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: testCertNames}
		hs.scheme = "https"
	}
	if m := o.captures; m != nil {
		env.Captures = func() []*har.Recorder { return m.Recorders("web") }
	}
	h, err := New(env)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hs.h = h
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	hs.ln = ln
	hs.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	hs.cancel = cancel
	hs.wg.Add(1)
	go func() {
		defer hs.wg.Done()
		var id uint64
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id++
			hs.conns.Add(1)
			var conn net.Conn = c
			if o.wrapL4 {
				conn = l4.WrapConn(ctx, c, l4.Static(o.l4), l4.Up, l4.Down, l4.Options{Seed: id})
			}
			hs.wg.Add(1)
			go func(conn net.Conn, id uint64) {
				defer hs.wg.Done()
				h.ServeConn(ctx, conn, id)
				hs.served.Add(1)
			}(conn, id)
		}
	}()
	hs.client = &http.Client{Transport: &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		TLSClientConfig:     &tls.Config{RootCAs: hs.pool},
	}}
	t.Cleanup(hs.close)
	if forced {
		t.Cleanup(func() { hs.checkHAR(o.captures) })
	}
	return hs
}

// checkHAR closes the harness and checks that each capture of m holds
// one entry per terminal event, all passing harcheck, and that no body
// byte is still reserved.
func (hs *harness) checkHAR(m *har.Manager) {
	hs.t.Helper()
	hs.close()
	// A forced shutdown can leave a handler finishing after close.
	n := len(hs.rec.terminals())
	for deadline := time.Now().Add(waitLimit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s, _ := m.Status("c0")
		if n = len(hs.rec.terminals()); s.LastSeq >= uint64(n) {
			break
		}
	}
	for _, name := range []string{"c0", "c1"} {
		harEntries(hs.t, m, name, n)
		if s, _ := m.Status(name); s.LastSeq != uint64(n) || s.Dropped != (har.Dropped{}) {
			hs.t.Fatalf("capture %s: %+v, %d terminal events", name, s, n)
		}
	}
	forcedHAR.Add(1)
}

func (hs *harness) url(path string) string { return hs.scheme + "://" + hs.addr + path }

// close shuts the handler down and waits for every ServeConn call.
func (hs *harness) close() {
	hs.once.Do(func() {
		hs.client.CloseIdleConnections()
		hs.ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.h.Shutdown(ctx)
		hs.cancel()
		hs.wg.Wait()
	})
}

func (hs *harness) setRules(rulesYAML string, upstream string) {
	hs.rs.Store(compileRules(hs.t, upstream, rulesYAML))
}

// eventsJSON renders events for substring checks.
func eventsJSON(t testing.TB, evs []events.Event) string {
	t.Helper()
	b, err := json.Marshal(evs)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// waitGoroutines waits until the goroutine count drops to base.
func waitGoroutines(t testing.TB, base int) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for {
		n := runtime.NumGoroutine()
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines: %d, baseline %d\n%s", n, base, buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// testEnv is a minimal valid Env for upstream.
func testEnv(upstream string) *adapter.Env {
	rs, _ := rules.Compile(&rules.Config{Version: 1, Seed: 1, Proxies: []rules.ProxySpec{}, Rules: []rules.Rule{}}, 1)
	var id atomic.Uint64
	return &adapter.Env{
		Spec:      rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Upstream: upstream, Enabled: true},
		RuleSet:   func() *rules.RuleSet { return rs },
		Log:       func() rules.LogConfig { return rules.LogConfig{} },
		Emit:      func(events.Event) {},
		Dial:      func(ctx context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		NextReqID: func() uint64 { return id.Add(1) },
	}
}

func rulesLog(capture bool, maxBytes int) rules.LogConfig {
	return rules.LogConfig{CaptureBodies: capture, MaxBodyBytes: maxBytes}
}

func runtimeGoroutines() int { return runtime.NumGoroutine() }
