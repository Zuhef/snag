package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func twoProxies(up string) string {
	return fmt.Sprintf(`
seed: 11
proxies:
  - {name: a, protocol: tcp, listen: "127.0.0.1:0", upstream: %q}
  - {name: b, protocol: tcp, listen: "127.0.0.1:0", upstream: %q}
  - {name: off, protocol: tcp, listen: "127.0.0.1:0", upstream: %q, enabled: false}
`, up, up, up)
}

func TestStartStatusAndEcho(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, twoProxies(echoServer(t)), Options{})
	sts := e.Status()
	if len(sts) != 3 || sts[0].Name != "a" || sts[1].Name != "b" || sts[2].Name != "off" {
		t.Fatalf("status = %+v", sts)
	}
	for _, st := range sts[:2] {
		if !st.Listening || st.Addr == "" || strings.HasSuffix(st.Addr, ":0") || st.Error != "" {
			t.Fatalf("status = %+v", st)
		}
	}
	if sts[2].Listening || sts[2].Addr != "" {
		t.Fatalf("disabled proxy status = %+v", sts[2])
	}
	c := dial(t, sts[0].Addr)
	if d := rtt(t, c); d > time.Second {
		t.Fatalf("rtt %v", d)
	}
	waitFor(t, "active conn", func() bool { return status(t, e, "a").ActiveConns == 1 })
	if e.Version() != 1 || e.Panic() || e.Seed() != 11 {
		t.Fatalf("version %d panic %v seed %d", e.Version(), e.Panic(), e.Seed())
	}
	if err := e.Start(context.Background()); err == nil {
		t.Fatal("second Start succeeded")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal("second Close:", err)
	}
	expectClosed(t, c)
	if _, err := e.Apply(func(*rules.Config) error { return nil }); err == nil {
		t.Fatal("Apply after Close succeeded")
	}
}

func TestSeedZeroIsRandomized(t *testing.T) {
	cfg, err := rules.Load([]byte("seed: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	e1, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e1.Close()
	e2, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	if e1.Seed() == 0 || e1.Config().Seed != e1.Seed() || e1.RuleSet().Seed() != e1.Seed() {
		t.Fatalf("seed %d, config seed %d", e1.Seed(), e1.Config().Seed)
	}
	if e1.Seed() == e2.Seed() {
		t.Fatal("two random seeds are equal")
	}
	if cfg.Seed != 0 {
		t.Fatal("New modified the caller's config")
	}
	// An Apply that sets seed 0 keeps the current seed.
	seed := e1.Seed()
	if _, err := e1.Apply(func(c *rules.Config) error { c.Seed = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	if e1.Seed() != seed {
		t.Fatalf("seed changed to %d", e1.Seed())
	}
	y, err := e1.Config().MarshalYAML()
	if err != nil || !strings.Contains(string(y), fmt.Sprintf("seed: %d", seed)) {
		t.Fatalf("export does not carry the seed: %s %v", y, err)
	}
}

func TestNewRejectsInvalid(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Fatal("nil config accepted")
	}
	cfg := &rules.Config{Proxies: []rules.ProxySpec{{Name: "BAD", Protocol: "tcp", Listen: ":1", Upstream: "a:1"}}}
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("invalid config accepted")
	}
}

// TestApplyLiveRulesOnOpenConn covers the pooled-connection case through
// the engine: a latency rule added by Apply slows an already open
// connection, a slider move changes it, and disable and panic remove it.
// Every one of those Applies leaves the listeners (and the connection)
// alone.
func TestApplyLiveRulesOnOpenConn(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, twoProxies(echoServer(t)), Options{})
	addrA := status(t, e, "a").Addr
	addrB := status(t, e, "b").Addr
	c := dial(t, addrA)
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("baseline rtt %v", d)
	}
	v, err := e.Apply(setRule(latencyRule("lag", "a", 50, true)))
	if err != nil || v != 2 {
		t.Fatalf("apply: v=%d err=%v", v, err)
	}
	if d := rtt(t, c); d < 95*time.Millisecond {
		t.Fatalf("rtt after adding 50ms latency %v", d)
	}
	if _, err := e.Apply(setRule(latencyRule("lag", "a", 300, true))); err != nil {
		t.Fatal(err)
	}
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt after slider to 300ms %v", d)
	}
	if _, err := e.Apply(setRule(latencyRule("lag", "a", 300, false))); err != nil {
		t.Fatal(err)
	}
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt with rule disabled %v", d)
	}
	if _, err := e.Apply(setRule(latencyRule("lag", "a", 300, true))); err != nil {
		t.Fatal(err)
	}
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt with rule re-enabled %v", d)
	}
	e.SetPanic(true)
	if !e.Panic() {
		t.Fatal("panic not on")
	}
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt in panic mode %v", d)
	}
	// Panic survives an Apply.
	if _, err := e.Apply(setRule(latencyRule("lag2", "*", 10, true))); err != nil {
		t.Fatal(err)
	}
	if !e.Panic() {
		t.Fatal("Apply turned panic off")
	}
	e.SetPanic(false)
	if d := rtt(t, c); d < 590*time.Millisecond {
		t.Fatalf("rtt after panic off %v", d)
	}
	if status(t, e, "a").Addr != addrA || status(t, e, "b").Addr != addrB {
		t.Fatal("a rules-only Apply restarted a listener")
	}
	faults := e.Bus().Recent(events.Query{Kind: events.KindFault, Rule: "lag"})
	if len(faults) == 0 || faults[0].Action != "latency" || faults[0].Proxy != "a" {
		t.Fatalf("latency fault events %+v", faults)
	}
}

func TestApplyChangedProxyRestarts(t *testing.T) {
	checkGoroutines(t)
	up1, up2 := echoServer(t), echoServer(t)
	e := newEngine(t, twoProxies(up1), Options{})
	addrA := status(t, e, "a").Addr
	addrB := status(t, e, "b").Addr
	ca := dial(t, addrA)
	cb := dial(t, addrB)
	rtt(t, ca)
	rtt(t, cb)

	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Upstream = up2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The changed proxy's open connection was closed after the grace; the
	// unchanged proxy's connection still works.
	expectClosed(t, ca)
	if d := rtt(t, cb); d > time.Second {
		t.Fatalf("unchanged proxy rtt %v", d)
	}
	st := status(t, e, "a")
	if !st.Listening || st.Addr == "" {
		t.Fatalf("restarted proxy status %+v", st)
	}
	if status(t, e, "b").Addr != addrB {
		t.Fatal("unchanged proxy restarted")
	}
	rtt(t, dial(t, st.Addr))
	if e.Config().Proxies[0].Upstream != up2 {
		t.Fatal("config not updated")
	}

	// Disable and remove proxies.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Enabled = false
		c.Proxies = append(c.Proxies[:1], c.Proxies[2:]...) // drop b
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, cb)
	if st := status(t, e, "a"); st.Listening {
		t.Fatalf("disabled proxy still listening: %+v", st)
	}
	if _, err := net.DialTimeout("tcp", addrB, time.Second); err == nil {
		t.Fatal("removed proxy still accepts")
	}
	if len(e.Status()) != 2 {
		t.Fatalf("status %+v", e.Status())
	}
}

func TestApplyBindFailureRollsBack(t *testing.T) {
	checkGoroutines(t)
	up := echoServer(t)
	e := newEngine(t, twoProxies(up), Options{})
	if _, err := e.Apply(setRule(latencyRule("lag", "a", 1, true))); err != nil {
		t.Fatal(err)
	}
	addrA := status(t, e, "a").Addr
	c := dial(t, addrA)
	rtt(t, c)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	before := e.Config()
	v := e.Version()

	_, err = e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Upstream = up // unchanged
		c.Proxies[1].MaxConns = 3  // b changes
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "new", Protocol: rules.ProtocolTCP, Listen: busy.Addr().String(), Upstream: up, Enabled: true})
		c.Rules[0].Enabled = false
		return nil
	})
	if err == nil {
		t.Fatal("Apply binding a busy port succeeded")
	}
	if e.Version() != v || len(e.Config().Proxies) != len(before.Proxies) || !e.Config().Rules[0].Enabled {
		t.Fatal("failed Apply changed the state")
	}
	if e.Config().Proxies[1].MaxConns != 0 {
		t.Fatal("failed Apply changed proxy b")
	}
	if st := status(t, e, "a"); st.Addr != addrA || !st.Listening {
		t.Fatalf("proxy a disturbed: %+v", st)
	}
	if d := rtt(t, c); d > time.Second {
		t.Fatalf("open conn after failed apply: rtt %v", d)
	}
	if n := len(recent(e, events.KindConfig)); n != 1 {
		t.Fatalf("%d config events, want 1 (failed Apply emits none)", n)
	}
}

// TestApplyLateBindFailureRestores covers the rollback after old proxies
// were already stopped: a changed proxy on a fixed port is stopped, then a
// new listener on that port fails, and the old proxy is restored.
func TestApplyLateBindFailureRestores(t *testing.T) {
	checkGoroutines(t)
	up1, up2 := echoServer(t), echoServer(t)
	fixed := freePort(t)
	e := newEngine(t, fmt.Sprintf(`
seed: 3
proxies:
  - {name: a, protocol: tcp, listen: %q, upstream: %q}
`, fixed, up1), Options{})
	rtt(t, dial(t, fixed))
	_, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Upstream = up2
		// A second new proxy on the same port: one of them must fail.
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "dup", Protocol: rules.ProtocolTCP, Listen: fixed, Upstream: up2, Enabled: true})
		return nil
	})
	if err == nil {
		t.Fatal("Apply with two proxies on one port succeeded")
	}
	st := status(t, e, "a")
	if !st.Listening || st.Addr != fixed || st.Error != "" {
		t.Fatalf("proxy a not restored: %+v", st)
	}
	if e.Config().Proxies[0].Upstream != up1 || len(e.Config().Proxies) != 1 {
		t.Fatal("config changed by a failed Apply")
	}
	rtt(t, dial(t, fixed))
}

func TestApplyErrorsKeepState(t *testing.T) {
	e := newEngine(t, twoProxies(echoServer(t)), Options{})
	v := e.Version()
	boom := errors.New("boom")
	if _, err := e.Apply(func(*rules.Config) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules, rules.Rule{Name: "x", Proxy: "nope", Enabled: true,
			Actions: []rules.Action{{Latency: &rules.LatencyAction{MS: 1}}}})
		return nil
	}); err == nil {
		t.Fatal("invalid rule accepted")
	}
	if _, err := e.Apply(nil); err == nil {
		t.Fatal("nil mutation accepted")
	}
	if e.Version() != v || len(e.Config().Rules) != 0 {
		t.Fatal("failed Apply changed the state")
	}
	// A mutation of the copy cannot reach the engine's config.
	var leaked *rules.Config
	if _, err := e.Apply(func(c *rules.Config) error { leaked = c; return nil }); err != nil {
		t.Fatal(err)
	}
	leaked.Seed = 999
	if e.Seed() == 999 {
		t.Fatal("config aliases the mutation copy")
	}
	cp := e.Config()
	cp.Seed = 1234
	if e.Seed() == 1234 {
		t.Fatal("Config() is not a copy")
	}
}

func TestReset(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, twoProxies(echoServer(t))+`rules:
  - {name: lag, proxy: a, actions: [{latency: {ms: 1}}]}
  - {name: cut, proxy: b, actions: [refuse]}
`, Options{})
	rtt(t, dial(t, status(t, e, "a").Addr))
	waitFor(t, "stats", func() bool { return e.Bus().Stats().Proxies["a"].ConnsOpened == 1 })
	e.SetPanic(true)
	v, err := e.Reset()
	if err != nil {
		t.Fatal(err)
	}
	if v != e.Version() || v != 2 {
		t.Fatalf("version %d", v)
	}
	for _, r := range e.Config().Rules {
		if r.Enabled {
			t.Fatalf("rule %s still enabled", r.Name)
		}
	}
	if !e.Panic() {
		t.Fatal("Reset changed panic mode")
	}
	if n := e.Bus().Stats().Proxies["a"].ConnsOpened; n != 0 {
		t.Fatalf("stats not reset: %d", n)
	}
	e.SetPanic(false)
	// cut no longer refuses.
	rtt(t, dial(t, status(t, e, "b").Addr))
	cfgEvents := recent(e, events.KindConfig)
	if len(cfgEvents) != 3 || !contains(cfgEvents[1].Detail, "reset") || !contains(cfgEvents[0].Detail, "panic on") {
		t.Fatalf("config events %+v", cfgEvents)
	}
}

func TestMissingFactory(t *testing.T) {
	checkGoroutines(t)
	cfg, err := rules.Load([]byte(`
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(context.Background()); err == nil || !strings.Contains(err.Error(), `no adapter for protocol "http"`) {
		t.Fatalf("Start: %v", err)
	}

	e2 := newEngine(t, "seed: 1\n", Options{})
	_, err = e2.Apply(func(c *rules.Config) error {
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "rpc", Protocol: rules.ProtocolGRPC, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true})
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "no adapter") {
		t.Fatalf("Apply: %v", err)
	}
	if len(e2.Config().Proxies) != 0 {
		t.Fatal("failed Apply kept the proxy")
	}
}

func TestApplyBeforeStart(t *testing.T) {
	checkGoroutines(t)
	cfg, err := rules.Load([]byte("seed: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{ShutdownGrace: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	up := echoServer(t)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "p", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: up, Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e, "p"); st.Listening {
		t.Fatal("listening before Start")
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	rtt(t, dial(t, status(t, e, "p").Addr))
}

func TestLogFileFromConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	cfg, err := rules.Load([]byte(fmt.Sprintf("seed: 2\nlog: {file: %q}\n", path)))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.SetPanic(true)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"kind":"config"`) {
		t.Fatalf("log file: %q %v", b, err)
	}
}
