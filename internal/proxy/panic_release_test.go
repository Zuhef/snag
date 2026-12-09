package proxy

import (
	"io"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// TestPanicReleasesDelayedBytes checks that panic mode and a rule delete
// also release bytes delayed before the change, so that later bytes and
// the client's FIN do not wait behind them and the connection slot frees
// up once the client leaves.
func TestPanicReleasesDelayedBytes(t *testing.T) {
	for _, mode := range []string{"panic", "delete"} {
		t.Run(mode, func(t *testing.T) {
			checkGoroutines(t)
			e := newEnv(t, nil)
			spec := tcpSpec("p", echoServer(t))
			specs := []rules.ProxySpec{spec}
			e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 3000, direction: up}}]}`+"\n")
			addr := e.start(spec)
			c := dial(t, addr)
			if _, err := c.Write([]byte("a")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			if mode == "panic" {
				e.setPanic(true)
			} else {
				e.setRules(specs, "")
			}
			changed := time.Now()
			time.Sleep(50 * time.Millisecond)
			if _, err := c.Write([]byte("b")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 2)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "ab" {
				t.Fatalf("read %q, %v", b, err)
			}
			if d := time.Since(changed); d > time.Second {
				t.Fatalf("echo arrived %v after %s, want within 1s", d, mode)
			}

			// A delayed byte followed by the client leaving: the FIN must
			// not hold the connection slot until the old release time.
			c.Close()
			e.setPanic(false)
			e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 3000, direction: up}}]}`+"\n")
			c2 := dial(t, addr)
			if _, err := c2.Write([]byte("d")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			c2.Close()
			time.Sleep(100 * time.Millisecond)
			if mode == "panic" {
				e.setPanic(true)
			} else {
				e.setRules(specs, "")
			}
			changed = time.Now()
			for {
				st, _ := e.m.ProxyStatus("p")
				if st.ActiveConns == 0 {
					break
				}
				if time.Since(changed) > time.Second {
					t.Fatalf("active_conns = %d %v after %s, want 0", st.ActiveConns, time.Since(changed), mode)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
