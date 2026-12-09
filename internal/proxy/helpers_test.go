package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// checkGoroutines fails the test if goroutines started during it are still
// running shortly after it ends.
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

// echoServer runs a TCP echo server on loopback.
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

// recorder collects published events.
type recorder struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recorder) emit(e events.Event) {
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
}

func (r *recorder) all() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]events.Event(nil), r.evs...)
}

func (r *recorder) kind(k string) []events.Event {
	var out []events.Event
	for _, e := range r.all() {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

// waitFor polls cond until it holds or 5s pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// env is a test fixture: a Manager whose RuleSet the test swaps.
type env struct {
	t       *testing.T
	rs      atomic.Pointer[rules.RuleSet]
	cfg     *rules.Config
	version uint64
	rec     *recorder
	m       *Manager
}

func newEnv(t *testing.T, factories map[rules.Protocol]adapter.Factory) *env {
	t.Helper()
	e := &env{t: t, rec: &recorder{}}
	e.cfg = &rules.Config{Seed: 7}
	e.cfg.ApplyDefaults()
	rs, err := rules.Compile(e.cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.rs.Store(rs)
	m, err := NewManager(Options{
		RuleSet:       e.rs.Load,
		Emit:          e.rec.emit,
		Factories:     factories,
		ShutdownGrace: 300 * time.Millisecond,
		PollInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.m = m
	t.Cleanup(func() { m.Close() })
	return e
}

// setRules replaces the proxies and rules from YAML fragments and swaps in
// a new RuleSet compiled with the current one as prev.
func (e *env) setRules(proxies []rules.ProxySpec, ruleYAML string) {
	e.t.Helper()
	doc := "seed: 7\nproxies: []\nrules: []\n"
	if ruleYAML != "" {
		doc = "seed: 7\nproxies: []\nrules:\n" + ruleYAML
	}
	cfg, err := rules.Parse([]byte(doc))
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.Proxies = proxies
	cfg.ApplyDefaults()
	e.version++
	rs, err := rules.Compile(cfg, e.version, e.rs.Load())
	if err != nil {
		e.t.Fatal(err)
	}
	e.cfg = cfg
	e.rs.Store(rs)
}

func (e *env) setPanic(on bool) { e.rs.Store(e.rs.Load().WithPanic(on)) }

func tcpSpec(name, upstream string) rules.ProxySpec {
	return rules.ProxySpec{Name: name, Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: upstream, Enabled: true}
}

// start starts spec and returns its bound address.
func (e *env) start(spec rules.ProxySpec) string {
	e.t.Helper()
	if err := e.m.Start(spec); err != nil {
		e.t.Fatal(err)
	}
	st, ok := e.m.ProxyStatus(spec.Name)
	if !ok || !st.Listening || strings.HasSuffix(st.Addr, ":0") {
		e.t.Fatalf("status after start: %+v", st)
	}
	return st.Addr
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

// rtt writes one byte through an echo and measures the round trip.
func rtt(t *testing.T, c net.Conn) time.Duration {
	t.Helper()
	start := time.Now()
	if _, err := c.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

// expectClosed checks that the peer closed c without sending data.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 || err == nil {
		t.Fatalf("connection not closed: n=%d err=%v", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection still open")
	}
}

// echoHandler is an adapter.Handler that echoes bytes on the shaped conn.
type echoHandler struct {
	mu       sync.Mutex
	ids      []uint64
	wg       sync.WaitGroup
	conns    map[net.Conn]struct{}
	shutdown atomic.Int32
	env      *adapter.Env
}

func (h *echoHandler) ServeConn(ctx context.Context, c net.Conn, connID uint64) {
	h.mu.Lock()
	h.ids = append(h.ids, connID)
	h.conns[c] = struct{}{}
	h.wg.Add(1)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.conns, c)
		h.mu.Unlock()
		h.wg.Done()
	}()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_, _ = io.Copy(c, c)
	c.Close()
}

func (h *echoHandler) Shutdown(ctx context.Context) error {
	h.shutdown.Add(1)
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
	}
	h.mu.Lock()
	for c := range h.conns {
		c.Close()
	}
	h.mu.Unlock()
	<-done
	return ctx.Err()
}
