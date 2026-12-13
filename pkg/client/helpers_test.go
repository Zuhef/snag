package client_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

const testToken = "client-test-token-0123456789-abcdef"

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

// harness is a running engine + API server and a client for it.
type harness struct {
	t        *testing.T
	eng      *engine.Engine
	srv      *api.Server
	addr     string
	base     string
	upstream string
	c        *client.Client
	shutOnce sync.Once
}

// newHarness starts an engine with one tcp proxy "db" (to an echo
// upstream) and one rule "slow", an API server on 127.0.0.1:0 and a
// client. opts adjust the API options (the token defaults to testToken).
func newHarness(t *testing.T, opts ...func(*api.Options)) *harness {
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
      - latency: { ms: 1 }
`
	return startHarness(t, up, doc, engine.Options{}, opts...)
}

// startHarness starts an engine with doc and eo (logger and timings set
// here), an API server on 127.0.0.1:0 and a client.
func startHarness(t *testing.T, up, doc string, eo engine.Options, opts ...func(*api.Options)) *harness {
	t.Helper()
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	eo.Logger, eo.ShutdownGrace, eo.PollInterval = logger, 100*time.Millisecond, 10*time.Millisecond
	eng, err := engine.New(cfg, eo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	o := api.Options{Listen: "127.0.0.1:0", Token: testToken, Logger: logger}
	for _, f := range opts {
		f(&o)
	}
	srv, err := api.New(eng, o)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, eng: eng, srv: srv, addr: addr, base: "http://" + addr, upstream: up}
	t.Cleanup(h.shutdown)
	c, err := client.New(h.base, srv.Token())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	h.c = c
	return h
}

// shutdown stops the API server (idempotent).
func (h *harness) shutdown() {
	h.shutOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.srv.Shutdown(ctx); err != nil {
			h.t.Errorf("shutdown: %v", err)
		}
	})
}

// ctx returns a context bounded for one test step.
func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// tcpProxy returns an enabled tcp ProxySpec to the harness upstream.
func (h *harness) tcpProxy(name string) client.ProxySpec {
	return client.ProxySpec{
		Name:     name,
		Protocol: client.ProtocolTCP,
		Listen:   "127.0.0.1:0",
		Upstream: h.upstream,
		Enabled:  true,
	}
}

// latencyRule returns an enabled latency rule on proxy.
func latencyRule(name, proxy string, ms float64) client.Rule {
	return client.Rule{
		Name:    name,
		Proxy:   proxy,
		Enabled: true,
		Actions: []client.Action{{Latency: &client.LatencyAction{MS: ms}}},
	}
}

// dialProxy opens and closes one connection through the named proxy, so
// it emits conn_open and conn_close events.
func (h *harness) dialProxy(name string) {
	h.t.Helper()
	var addr string
	for _, st := range h.eng.Status() {
		if st.Name == name {
			addr = st.Addr
		}
	}
	if addr == "" {
		h.t.Fatalf("proxy %s is not listening", name)
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err == nil {
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
	}
	c.Close()
}
