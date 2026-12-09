package proxy_test

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

// TestRuleExpiryReleasesDelayedBytes checks that a conn-phase rule that
// expires releases bytes it already delayed on an open (pooled)
// connection, like a delete: the expiry commit bumps the version and the
// connection re-reads its shaping parameters within the poll interval.
func TestRuleExpiryReleasesDelayedBytes(t *testing.T) {
	upstream := echo(t)
	cfg, err := rules.Parse([]byte(`version: 1
proxies:
  - {name: p, protocol: tcp, listen: "127.0.0.1:0", upstream: "` + upstream + `"}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(cfg, engine.Options{ShutdownGrace: 200 * time.Millisecond, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	var addr string
	for _, st := range e.Status() {
		addr = st.Addr
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The connection is open before the rule exists, as in a pool.
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	ttl := rules.Duration(300 * time.Millisecond)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules, rules.Rule{Name: "lag", Proxy: "p", Enabled: true, TTL: &ttl,
			Actions: []rules.Action{{Latency: &rules.LatencyAction{MS: 10000, Direction: rules.DirectionUp}}}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the connection picks the rule up
	start := time.Now()
	if _, err := c.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || b[0] != 'a' {
		t.Fatalf("read %q, %v", b, err)
	}
	took := time.Since(start)
	if took < 100*time.Millisecond {
		t.Fatalf("byte arrived after %v: the rule did not delay it", took)
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("byte arrived after %v, want shortly after the rule expired", took)
	}
	if len(e.Config().Rules) != 0 {
		t.Fatal("rule still configured after its ttl")
	}
}

func echo(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}
