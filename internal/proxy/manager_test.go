package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func TestTCPEcho(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	up := echoServer(t)
	spec := tcpSpec("echo", up)
	e.setRules([]rules.ProxySpec{spec}, "")
	addr := e.start(spec)

	c := dial(t, addr)
	msg := bytes.Repeat([]byte("hello snag "), 1000)
	go func() { _, _ = c.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo mismatch")
	}
	if st, _ := e.m.ProxyStatus("echo"); st.ActiveConns != 1 {
		t.Fatalf("active conns = %d, want 1", st.ActiveConns)
	}
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(e.rec.kind(events.KindConnClose)) == 1 })
	open := e.rec.kind(events.KindConnOpen)
	cl := e.rec.kind(events.KindConnClose)[0]
	if len(open) != 1 || open[0].ConnID == 0 || cl.ConnID != open[0].ConnID {
		t.Fatalf("conn events: open=%+v close=%+v", open, cl)
	}
	if cl.Proxy != "echo" || cl.Protocol != "tcp" || cl.Bytes != int64(2*len(msg)) || cl.DurMS <= 0 {
		t.Fatalf("conn_close = %+v", cl)
	}
	waitFor(t, "active 0", func() bool { st, _ := e.m.ProxyStatus("echo"); return st.ActiveConns == 0 })
}

func TestConnIDsAreGlobal(t *testing.T) {
	a, b := NextConnID(), NextConnID()
	if a == 0 || b <= a {
		t.Fatalf("conn IDs %d, %d", a, b)
	}
	if r1, r2 := NextReqID(), NextReqID(); r1 == 0 || r2 <= r1 {
		t.Fatalf("req IDs %d, %d", r1, r2)
	}
}

func TestRefuse(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	e.setRules([]rules.ProxySpec{spec}, `  - {name: nope, proxy: p, actions: [refuse]}`+"\n")
	addr := e.start(spec)
	expectClosed(t, dial(t, addr))
	waitFor(t, "refuse event", func() bool { return len(e.rec.kind(events.KindFault)) == 1 })
	f := e.rec.kind(events.KindFault)[0]
	if f.Rule != "nope" || f.Action != "refuse" || len(f.Applied) != 1 {
		t.Fatalf("fault = %+v", f)
	}
	if n := len(e.rec.kind(events.KindConnOpen)) + len(e.rec.kind(events.KindConnClose)); n != 0 {
		t.Fatalf("refused conn emitted %d conn events", n)
	}
}

func TestAcceptDelay(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	e.setRules([]rules.ProxySpec{spec}, `  - {name: slow, proxy: p, actions: [{accept_delay: {ms: 300}}]}`+"\n")
	addr := e.start(spec)
	c := dial(t, addr)
	start := time.Now()
	rtt(t, c)
	if d := time.Since(start); d < 280*time.Millisecond {
		t.Fatalf("first round trip after %v, want >= 300ms accept delay", d)
	}
	if d := rtt(t, c); d > 250*time.Millisecond {
		t.Fatalf("second round trip %v: accept delay applied again", d)
	}
	f := e.rec.kind(events.KindFault)
	if len(f) != 1 || f[0].Action != "accept_delay" || f[0].Rule != "slow" || f[0].DurMS != 300 {
		t.Fatalf("fault events = %+v", f)
	}
}

func TestAcceptDelayInterruptedByStop(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	e.setRules([]rules.ProxySpec{spec}, `  - {name: slow, proxy: p, actions: [{accept_delay: {ms: 60000}}]}`+"\n")
	addr := e.start(spec)
	c := dial(t, addr)
	waitFor(t, "accept_delay", func() bool { return len(e.rec.kind(events.KindFault)) == 1 })
	start := time.Now()
	e.m.Stop("p")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stop took %v", d)
	}
	expectClosed(t, c)
}

func TestMaxConns(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	spec.MaxConns = 2
	e.setRules([]rules.ProxySpec{spec}, "")
	addr := e.start(spec)
	c1, c2 := dial(t, addr), dial(t, addr)
	rtt(t, c1)
	rtt(t, c2)
	c3 := dial(t, addr)
	expectClosed(t, c3)
	waitFor(t, "error event", func() bool { return len(e.rec.kind(events.KindError)) == 1 })
	if d := e.rec.kind(events.KindError)[0].Detail; !strings.Contains(d, "max_conns 2") {
		t.Fatalf("error detail %q", d)
	}
	c1.Close()
	waitFor(t, "slot freed", func() bool { st, _ := e.m.ProxyStatus("p"); return st.ActiveConns == 1 })
	rtt(t, dial(t, addr))
}

// TestLiveLatencyOnOpenConn covers the pooled-connection case: a rule added
// after the connection opened slows it down, a slider move changes it, and
// disable, panic and delete remove it live.
func TestLiveLatencyOnOpenConn(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	specs := []rules.ProxySpec{spec}
	e.setRules(specs, "")
	addr := e.start(spec)
	c := dial(t, addr)
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("baseline rtt %v", d)
	}

	e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 50}}]}`+"\n")
	if d := rtt(t, c); d < 95*time.Millisecond || d > 2*time.Second {
		t.Fatalf("rtt with 50ms each way = %v", d)
	}
	e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 300}}]}`+"\n")
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt after slider to 300ms = %v", d)
	}
	e.setRules(specs, `  - {name: lag, proxy: p, enabled: false, actions: [{latency: {ms: 300}}]}`+"\n")
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt with rule disabled = %v", d)
	}
	e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 300}}]}`+"\n")
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt with rule re-enabled = %v", d)
	}
	e.setPanic(true)
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt in panic mode = %v", d)
	}
	e.setPanic(false)
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt after panic off = %v", d)
	}
	e.setRules(specs, "")
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt with rule deleted = %v", d)
	}
	f := e.rec.kind(events.KindFault)
	if len(f) == 0 || f[0].Rule != "lag" || f[0].Action != "latency" || f[0].ReqID != 0 {
		t.Fatalf("latency fault events = %+v", f)
	}
}

// TestConnDecisionMadeOnce checks that a conn-phase rule's trigger is
// counted once per connection, that parameter edits keep the decision and
// that a trigger edit re-decides.
func TestConnDecisionMadeOnce(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	specs := []rules.ProxySpec{spec}
	e.setRules(specs, `  - {name: first, proxy: p, trigger: {first_n: 1}, actions: [{latency: {ms: 300}}]}`+"\n")
	addr := e.start(spec)
	c1 := dial(t, addr)
	// The trigger counts accepts, so c1 must be accepted before c2 is dialed.
	waitFor(t, "first conn_open", func() bool { return len(e.rec.kind(events.KindConnOpen)) == 1 })
	c2 := dial(t, addr)
	if d := rtt(t, c1); d < 590*time.Millisecond {
		t.Fatalf("first conn rtt %v, want shaped", d)
	}
	if d := rtt(t, c2); d > 400*time.Millisecond {
		t.Fatalf("second conn rtt %v, want unshaped", d)
	}
	// A parameter change keeps both decisions (no recount).
	e.setRules(specs, `  - {name: first, proxy: p, trigger: {first_n: 1}, actions: [{latency: {ms: 250}}]}`+"\n")
	if d := rtt(t, c1); d < 490*time.Millisecond {
		t.Fatalf("first conn rtt %v after slider, want shaped", d)
	}
	if d := rtt(t, c2); d > 400*time.Millisecond {
		t.Fatalf("second conn rtt %v after slider, want unshaped", d)
	}
	// A trigger change re-decides: always applies to both.
	e.setRules(specs, `  - {name: first, proxy: p, actions: [{latency: {ms: 250}}]}`+"\n")
	if d := rtt(t, c2); d < 490*time.Millisecond {
		t.Fatalf("second conn rtt %v after trigger edit, want shaped", d)
	}
}

func TestLimitDataAttribution(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	e.setRules([]rules.ProxySpec{spec}, `
  - {name: lag, proxy: p, actions: [{latency: {ms: 1}}]}
  - {name: cut, proxy: p, actions: [{limit_data: {bytes: 10, direction: up}}]}
`)
	addr := e.start(spec)
	c := dial(t, addr)
	_, _ = c.Write(bytes.Repeat([]byte("a"), 100))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := io.Copy(io.Discard, c)
	if n > 10 {
		t.Fatalf("read %d bytes, want <= 10", n)
	}
	waitFor(t, "conn_close", func() bool { return len(e.rec.kind(events.KindConnClose)) == 1 })
	var limit *events.Event
	for _, f := range e.rec.kind(events.KindFault) {
		if f.Action == "limit_data" {
			limit = &f
		}
	}
	if limit == nil || limit.Rule != "cut" || limit.Applied[0].Rule != "cut" {
		t.Fatalf("limit fault = %+v (all: %+v)", limit, e.rec.kind(events.KindFault))
	}
	if cl := e.rec.kind(events.KindConnClose)[0]; !strings.Contains(cl.Detail, "limit") {
		t.Fatalf("conn_close detail %q", cl.Detail)
	}
}

func TestShaperMapping(t *testing.T) {
	cfg, err := rules.Load([]byte(`
seed: 1
proxies:
  - {name: p, protocol: tcp, listen: "127.0.0.1:1", upstream: "a:1"}
rules:
  - {name: a, proxy: p, actions: [{latency: {ms: 10, jitter_ms: 2, direction: up}}, {bandwidth: {kbps: 0.4}}]}
  - {name: b, proxy: "*", actions: [{latency: {ms: 5, dist: normal}}, {bandwidth: {kbps: 64, direction: down}}]}
  - {name: c, proxy: p, match: {direction: down}, actions: [{stall: {after_ms: 100, close_after_ms: 200}}, {slicer: {avg_bytes: 8, var_bytes: 2, delay_us: 10}}]}
  - {name: d, proxy: p, actions: [{reset_peer: {after_ms: 50}}, {slow_close: {ms: 30}}, {corrupt_bytes: {percent: 5, direction: down}}]}
  - {name: e, proxy: p, actions: [{profile: {name: 3g}}]}
  - {name: f, proxy: p, enabled: false, actions: [{latency: {ms: 1000}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var cur = rs
	sh, plan := newShaper("p", rules.ProtocolTCP, 1, func() *rules.RuleSet { return cur }, func(events.Event) {}, rs)
	if plan.delay != 0 || plan.refuse != "" {
		t.Fatalf("plan = %+v", plan)
	}
	p, _ := sh.Params()
	// e (3g profile) adds RTT/2 to both directions after a and b.
	if p.Up.LatencyMS <= 15 || p.Down.LatencyMS <= 5 || p.Up.LatencyMS-p.Down.LatencyMS != 10 {
		t.Fatalf("latency up=%d down=%d", p.Up.LatencyMS, p.Down.LatencyMS)
	}
	if p.Up.JitterMS != 2 || p.Down.JitterMS != 0 {
		t.Fatalf("jitter up=%d down=%d", p.Up.JitterMS, p.Down.JitterMS)
	}
	if p.Up.Stall.Enabled || !p.Down.Stall.Enabled || p.Down.Stall.AfterMS != 100 || p.Down.Stall.CloseAfterMS != 200 {
		t.Fatalf("stall = %+v / %+v", p.Up.Stall, p.Down.Stall)
	}
	if p.Up.Slicer.AvgBytes != 0 || p.Down.Slicer.AvgBytes != 8 || p.Down.Slicer.DelayUS != 10 {
		t.Fatalf("slicer = %+v / %+v", p.Up.Slicer, p.Down.Slicer)
	}
	if !p.Reset.Enabled || p.Reset.AfterMS != 50 || p.SlowCloseMS != 30 || p.Down.CorruptPercent != 5 || p.Up.CorruptPercent != 0 {
		t.Fatalf("reset/slow/corrupt = %+v %d %v", p.Reset, p.SlowCloseMS, p.Down.CorruptPercent)
	}
	// Bandwidth: later rules win (e's profile sets both directions).
	if p.Up.BandwidthKbps <= 1 || p.Down.BandwidthKbps <= 1 {
		t.Fatalf("bandwidth up=%d down=%d", p.Up.BandwidthKbps, p.Down.BandwidthKbps)
	}
	if got := sh.cur.Load().attr[attrKey{"latency", 0}]; len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "e" {
		t.Fatalf("latency attribution %v", got)
	}
	if got := sh.cur.Load().attr[attrKey{"reset_peer", connLevel}]; len(got) != 1 || got[0] != "d" {
		t.Fatalf("reset attribution %v", got)
	}
	if toKbps(0.4) != 1 || toKbps(0) != 0 || toMS(-3) != 0 {
		t.Fatal("unit conversion")
	}

	// Version changes only when params change.
	_, v1 := sh.Params()
	cur = rs.WithPanic(false)
	_, v2 := sh.Params()
	if v1 != v2 {
		t.Fatal("version changed without a parameter change")
	}
	cur = rs.WithPanic(true)
	p3, v3 := sh.Params()
	if v3 == v2 || !p3.IsZero() {
		t.Fatalf("panic: version %d->%d params %+v", v2, v3, p3)
	}
	if connSeed(1, 2) == connSeed(1, 3) || connSeed(1, 2) != connSeed(1, 2) || connSeed(1, 2) == 0 {
		t.Fatal("connSeed")
	}
}

// fakeFactory returns a Factory recording the Env and building echoHandlers.
func fakeFactory(hs *[]*echoHandler, mu *sync.Mutex) adapter.Factory {
	return func(env *adapter.Env) (adapter.Handler, error) {
		h := &echoHandler{conns: map[net.Conn]struct{}{}, env: env}
		mu.Lock()
		*hs = append(*hs, h)
		mu.Unlock()
		return h, nil
	}
}

func TestHandlerProtocol(t *testing.T) {
	checkGoroutines(t)
	var hs []*echoHandler
	var mu sync.Mutex
	e := newEnv(t, map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: fakeFactory(&hs, &mu)})
	spec := rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true}
	e.setRules([]rules.ProxySpec{spec}, `  - {name: lag, proxy: web, actions: [{latency: {ms: 100, direction: down}}]}`+"\n")
	addr := e.start(spec)
	c := dial(t, addr)
	if d := rtt(t, c); d < 95*time.Millisecond {
		t.Fatalf("shaped rtt %v", d)
	}
	h := hs[0]
	if h.env.Spec.Name != "web" || h.env.NextReqID == nil || h.env.Dial == nil || h.env.UpstreamTLS != nil {
		t.Fatalf("env = %+v", h.env)
	}
	h.env.Emit(events.Event{Kind: events.KindPass, ReqID: h.env.NextReqID()})
	open := e.rec.kind(events.KindConnOpen)
	h.mu.Lock()
	ids := append([]uint64(nil), h.ids...)
	h.mu.Unlock()
	if len(open) != 1 || len(ids) != 1 || ids[0] != open[0].ConnID || open[0].Protocol != "http" {
		t.Fatalf("handler conn IDs %v, conn_open %+v", ids, open)
	}
	if p := e.rec.kind(events.KindPass); len(p) != 1 || p[0].Proxy != "web" || p[0].Protocol != "http" {
		t.Fatalf("env.Emit did not fill proxy/protocol: %+v", p)
	}
	// A graceful stop with an open connection: Shutdown runs, the conn is
	// force-closed after the grace and conn_close is emitted.
	start := time.Now()
	e.m.Stop("web")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stop took %v", d)
	}
	if h.shutdown.Load() != 1 {
		t.Fatal("Shutdown not called")
	}
	expectClosed(t, c)
	if n := len(e.rec.kind(events.KindConnClose)); n != 1 {
		t.Fatalf("%d conn_close events", n)
	}
	if _, ok := e.m.ProxyStatus("web"); ok {
		t.Fatal("stopped proxy still has a status")
	}
}

func TestNoFactory(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	err := e.m.Start(rules.ProxySpec{Name: "g", Protocol: rules.ProtocolGRPC, Listen: "127.0.0.1:0", Upstream: "a:1", Enabled: true})
	if err == nil || !strings.Contains(err.Error(), "no adapter") {
		t.Fatalf("err = %v", err)
	}
}

func TestBindFailureAndDuplicate(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	addr := e.start(spec)
	busy := spec
	busy.Name = "q"
	busy.Listen = addr
	if err := e.m.Start(busy); err == nil {
		t.Fatal("second bind on a used port succeeded")
	}
	if err := e.m.Start(spec); err == nil {
		t.Fatal("duplicate name started")
	}
	pp, err := e.m.Prepare(tcpSpec("r", "a:1"))
	if err != nil {
		t.Fatal(err)
	}
	pp.Abort()
	pp.Abort()
	if err := e.m.Commit(pp); err == nil {
		t.Fatal("commit after abort succeeded")
	}
	if names := e.m.Names(); len(names) != 1 || names[0] != "p" {
		t.Fatalf("names = %v", names)
	}
	e.m.Close()
	e.m.Close()
	if err := e.m.Start(tcpSpec("s", "a:1")); err == nil {
		t.Fatal("start after close succeeded")
	}
}

func TestUpstreamUnavailable(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	spec := tcpSpec("p", dead)
	addr := e.start(spec)
	expectClosed(t, dial(t, addr))
	waitFor(t, "close", func() bool { return len(e.rec.kind(events.KindConnClose)) == 1 })
	if errs := e.rec.kind(events.KindError); len(errs) != 1 || !strings.Contains(errs[0].Detail, "upstream unavailable") {
		t.Fatalf("errors = %+v", errs)
	}
}

// testCert writes a self-signed certificate for 127.0.0.1/localhost and
// returns the TLS server config and the PEM path.
func testCert(t *testing.T) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "snag test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, path
}

func tlsEchoServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			})
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

func TestUpstreamTLSConfig(t *testing.T) {
	_, caPath := testCert(t)
	spec := tcpSpec("p", "127.0.0.1:9")
	if cfg, err := UpstreamTLSConfig(spec, nil); cfg != nil || err != nil {
		t.Fatalf("no tls: %v %v", cfg, err)
	}
	spec.TLS = &rules.TLSSpec{Upstream: true}
	cfg, err := UpstreamTLSConfig(spec, nil)
	if err != nil || cfg.ServerName != "127.0.0.1" || cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify || cfg.RootCAs != nil {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	spec.TLS = &rules.TLSSpec{Upstream: true, ServerName: "db.internal", CAFile: caPath}
	cfg, err = UpstreamTLSConfig(spec, nil)
	if err != nil || cfg.ServerName != "db.internal" || cfg.RootCAs == nil {
		t.Fatalf("ca_file: %+v %v", cfg, err)
	}
	spec.TLS = &rules.TLSSpec{Upstream: true, CAFile: filepath.Join(t.TempDir(), "missing.pem")}
	if _, err := UpstreamTLSConfig(spec, nil); err == nil {
		t.Fatal("missing ca_file accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("not a certificate"), 0o600)
	spec.TLS = &rules.TLSSpec{Upstream: true, CAFile: bad}
	if _, err := UpstreamTLSConfig(spec, nil); err == nil || !strings.Contains(err.Error(), "no PEM") {
		t.Fatalf("invalid PEM: %v", err)
	}
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(lockedWriter{&logBuf, &logMu}, nil))
	spec.TLS = &rules.TLSSpec{Upstream: true, InsecureSkipVerify: true}
	cfg, err = UpstreamTLSConfig(spec, logger)
	if err != nil || !cfg.InsecureSkipVerify {
		t.Fatalf("insecure: %+v %v", cfg, err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(logBuf.String(), "level=WARN") || !strings.Contains(logBuf.String(), "insecure_skip_verify") {
		t.Fatalf("no warning logged: %q", logBuf.String())
	}
}

type lockedWriter struct {
	b  *bytes.Buffer
	mu *sync.Mutex
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// TestUpstreamTLSRelay relays a tcp proxy to a TLS upstream: verification
// fails without the CA, works with ca_file and with insecure_skip_verify.
func TestUpstreamTLSRelay(t *testing.T) {
	checkGoroutines(t)
	srvCfg, caPath := testCert(t)
	up := tlsEchoServer(t, srvCfg)
	e := newEnv(t, nil)

	try := func(name string, ts *rules.TLSSpec) error {
		spec := tcpSpec(name, up)
		spec.TLS = ts
		addr := e.start(spec)
		c := dial(t, addr)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		if string(b) != "ping" {
			t.Fatalf("got %q", b)
		}
		return nil
	}
	if err := try("strict", &rules.TLSSpec{Upstream: true}); err == nil {
		t.Fatal("self-signed upstream accepted without ca_file")
	}
	if err := try("ca", &rules.TLSSpec{Upstream: true, CAFile: caPath}); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
	if err := try("insecure", &rules.TLSSpec{Upstream: true, InsecureSkipVerify: true}); err != nil {
		t.Fatalf("insecure: %v", err)
	}
	var tlsErr bool
	for _, ev := range e.rec.kind(events.KindError) {
		if ev.Proxy == "strict" && strings.Contains(ev.Detail, "certificate") {
			tlsErr = true
		}
	}
	if !tlsErr {
		t.Fatalf("no TLS verification error event: %+v", e.rec.kind(events.KindError))
	}
}

func TestTCPGracefulStopWaitsForConns(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	addr := e.start(spec)
	c := dial(t, addr)
	rtt(t, c)
	done := make(chan struct{})
	start := time.Now()
	go func() {
		e.m.Stop("p")
		close(done)
	}()
	// New connections are refused by the OS once the listener is closed.
	waitFor(t, "listener closed", func() bool {
		cc, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return true
		}
		cc.Close()
		return false
	})
	// The open connection keeps working during the grace period.
	if d := rtt(t, c); d > 250*time.Millisecond {
		t.Fatalf("rtt during grace %v", d)
	}
	<-done
	if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
		t.Fatalf("stop took %v, want about the 300ms grace", d)
	}
	expectClosed(t, c)
}

func TestStopUnknownAndOptions(t *testing.T) {
	e := newEnv(t, nil)
	if e.m.Stop("nope") {
		t.Fatal("stopped an unknown proxy")
	}
	if _, err := NewManager(Options{}); err == nil {
		t.Fatal("NewManager without RuleSet succeeded")
	}
}
