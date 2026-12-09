//go:build integration

package integration

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestTCP(t *testing.T) {
	echo := startEcho(t)
	snag := startSnag(t, yamlf(`version: 1
seed: 8
proxies:
  - { name: plain,   protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: lat,     protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: bw,      protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: rst,     protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: limit,   protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: refused, protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
rules:
  - name: lat-100
    proxy: lat
    actions:
      - latency: { ms: 100 }
  - name: bw-800
    proxy: bw
    actions:
      - bandwidth: { kbps: 800, direction: down }
  - name: rst-1000
    proxy: rst
    actions:
      - reset_peer: { after_ms: 1000 }
  - name: limit-1000
    proxy: limit
    actions:
      - limit_data: { bytes: 1000, direction: down }
  - name: refuse
    proxy: refused
    actions:
      - refuse: {}
`, echo.Addr()))

	dial := func(t *testing.T, proxy string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", snag.Addr(proxy))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		return c
	}
	roundTrip := func(t *testing.T, c net.Conn, msg []byte) time.Duration {
		t.Helper()
		start := time.Now()
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch")
		}
		return time.Since(start)
	}

	t.Run("passthrough", func(t *testing.T) {
		c := dial(t, "plain")
		msg := bytes.Repeat([]byte("snag"), 10000)
		if d := roundTrip(t, c, msg); d > time.Second {
			t.Errorf("unfaulted 40 kB echo took %s", d)
		}
	})
	t.Run("latency", func(t *testing.T) {
		c := dial(t, "lat")
		for i := 0; i < 3; i++ {
			// 100ms each way.
			within(t, "echo round trip with latency 100ms", roundTrip(t, c, []byte("ping")), 195*time.Millisecond, 2*time.Second)
		}
	})
	t.Run("bandwidth", func(t *testing.T) {
		c := dial(t, "bw")
		const n = 300_000 // 800 kbps = 100000 B/s down: 3s
		msg := bytes.Repeat([]byte{'x'}, n)
		errc := make(chan error, 1)
		start := time.Now()
		go func() { _, err := c.Write(msg); errc <- err }()
		got := make([]byte, n)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		rate := float64(n) / d.Seconds()
		t.Logf("300 kB through bandwidth 800 kbps (down): %s, %.0f B/s (target 100000 B/s)", d.Round(time.Millisecond), rate)
		if rate > 100000*1.10 || rate < 100000*0.70 {
			t.Errorf("throughput %.0f B/s, want 100000 B/s within -30%%/+10%%", rate)
		}
	})
	t.Run("reset_peer", func(t *testing.T) {
		c := dial(t, "rst")
		roundTrip(t, c, []byte("before reset"))
		start := time.Now()
		_, err := c.Read(make([]byte, 16))
		d := time.Since(start)
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("read after reset_peer: %v, want ECONNRESET", err)
		}
		if d > 3*time.Second {
			t.Errorf("reset arrived after %s, want about 1s after accept", d)
		}
	})
	t.Run("limit_data", func(t *testing.T) {
		c := dial(t, "limit")
		go func() { _, _ = c.Write(make([]byte, 5000)) }()
		got, err := io.ReadAll(c)
		if len(got) != 1000 {
			t.Errorf("received %d bytes before close (err %v), want exactly 1000", len(got), err)
		}
	})
	t.Run("live params on an open connection", func(t *testing.T) {
		// Latency applies per direction, so a round trip costs twice the
		// slider value. The three levels (none, 300ms, 150ms) are 300ms
		// of round trip apart, which keeps the bounds loose.
		c := dial(t, "plain")
		if d := roundTrip(t, c, []byte("fast")); d > 150*time.Millisecond {
			t.Fatalf("baseline round trip took %s", d)
		}
		// A rule added while the connection is open applies to it.
		snag.CLI("rule", "add", "--name", "live-lat", "--proxy", "plain", "--action", "latency.ms=300")
		within(t, "round trip after adding latency 300ms", roundTrip(t, c, []byte("slow")), 590*time.Millisecond, 3*time.Second)
		// A slider move applies too.
		snag.CLI("rule", "set", "live-lat", "actions[0].latency.ms=150")
		within(t, "round trip after latency slider to 150ms", roundTrip(t, c, []byte("less")), 295*time.Millisecond, 585*time.Millisecond)
		// Removing the rule removes the effect.
		snag.CLI("rule", "rm", "live-lat")
		if d := roundTrip(t, c, []byte("fast")); d > 150*time.Millisecond {
			t.Errorf("round trip after rule rm took %s", d)
		}
	})
	t.Run("refuse", func(t *testing.T) {
		c := dial(t, "refused")
		_, _ = c.Write([]byte("hello"))
		n, err := c.Read(make([]byte, 16))
		if err == nil || n != 0 {
			t.Errorf("read on refused connection: n=%d err=%v, want closed", n, err)
		}
	})
}

// TestTCPAbortPropagation checks that a tcp proxy forwards an abort (a TCP
// reset) by either side as a reset, after the bytes sent before it, and
// not as a clean end of stream that would make a truncated stream look
// complete.
func TestTCPAbortPropagation(t *testing.T) {
	const size = 50000
	payload := bytes.Repeat([]byte("snag"), size/4)
	type result struct {
		got []byte
		err error
	}
	upSaw := make(chan result, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				cmd := make([]byte, 1)
				if _, err := io.ReadFull(c, cmd); err != nil {
					return
				}
				switch cmd[0] {
				case 'R': // send the payload, then reset
					if _, err := c.Write(payload); err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
					_ = c.(*net.TCPConn).SetLinger(0)
				case 'C': // report what the client sends until it aborts
					got, err := io.ReadAll(c)
					upSaw <- result{got, err}
				}
			}()
		}
	}()
	snag := startSnag(t, yamlf(`version: 1
proxies:
  - { name: plain, protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: lat,   protocol: tcp, listen: "127.0.0.1:0", upstream: "%[1]s" }
rules:
  - name: lat-200
    proxy: lat
    actions:
      - latency: { ms: 200 }
`, ln.Addr()))

	for _, proxy := range []string{"plain", "lat"} {
		t.Run("upstream reset/"+proxy, func(t *testing.T) {
			c, err := net.Dial("tcp", snag.Addr(proxy))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := c.Write([]byte("R")); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c)
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("client read %d bytes, err %v; want %d bytes and ECONNRESET", len(got), err, size)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("client read %d bytes before the reset, want %d", len(got), size)
			}
		})
		t.Run("client reset/"+proxy, func(t *testing.T) {
			c, err := net.Dial("tcp", snag.Addr(proxy))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(append([]byte("C"), payload[:1000]...)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
			var r result
			select {
			case r = <-upSaw:
			case <-time.After(10 * time.Second):
				t.Fatal("upstream did not see the end of the connection")
			}
			if !errors.Is(r.err, syscall.ECONNRESET) {
				t.Fatalf("upstream read %d bytes, err %v; want 1000 bytes and ECONNRESET", len(r.got), r.err)
			}
			if !bytes.Equal(r.got, payload[:1000]) {
				t.Fatalf("upstream read %d bytes before the reset, want 1000", len(r.got))
			}
		})
	}
}
