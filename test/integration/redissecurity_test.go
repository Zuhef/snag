//go:build integration && !windows

package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// redisIdleConnBytes is what an idle Redis connection may hold in snag:
// the bufio readers and writers, the 4 KiB window and the goroutines.
const redisIdleConnBytes = 76 << 10

// TestRedisHostileClient attacks a redis proxy as a client may: huge
// argument counts and bulk lengths backed by a few bytes, one byte at a
// time, and 10000 connections that stay idle. snag must not allocate from
// a declared length, must keep serving other clients, and must hold no
// more than the idle figure per connection.
func TestRedisHostileClient(t *testing.T) {
	up := startFakeUpstream(t, pongUpstream)
	snag, addr := startRedisFakeSnag(t, up.Addr(), "  []\n")
	pingOK := func(t *testing.T) {
		t.Helper()
		c := dialRESP(t, addr)
		c.expect("+PONG\r\n", "PING")
		c.c.Close()
	}
	// memSample and memLimit check that snag's resident memory and heap grew
	// by at most limit KiB since base: a buffer sized from a declared length
	// shows in the heap even when its pages are never touched.
	type memSample struct {
		proc procSample
		heap float64
	}
	memNow := func(t *testing.T, what string) memSample {
		_, _, h := snagGauges(t, snag)
		return memSample{sampleProc(t, snag.PID, what), h}
	}
	memLimit := func(t *testing.T, base memSample, what string, limit int) {
		t.Helper()
		s := memNow(t, what)
		dh := int(s.heap-base.heap) / 1024
		t.Logf("%s heap grew by %d KiB", s.proc, dh)
		if d := s.proc.RSSKiB - base.proc.RSSKiB; (d > limit || dh > limit) && !raceBuild() {
			t.Errorf("%s: snag's RSS grew by %d KiB and its heap by %d KiB, more than %d KiB", what, d, dh, limit)
		}
	}
	// open dials n connections, each sending first.
	open := func(t *testing.T, n int, first string) []net.Conn {
		t.Helper()
		cs := make([]net.Conn, 0, n)
		t.Cleanup(func() {
			for _, c := range cs {
				c.Close()
			}
		})
		for i := 0; i < n; i++ {
			c, err := net.DialTimeout("tcp", addr, 10*time.Second)
			if err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			cs = append(cs, c)
			if first != "" {
				if _, err := io.WriteString(c, first); err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
			}
		}
		return cs
	}
	closeAll := func(t *testing.T, cs []net.Conn) {
		t.Helper()
		for _, c := range cs {
			c.Close()
		}
		waitActive(t, snag, 0)
	}

	t.Run("refused counts and lengths", func(t *testing.T) {
		for _, req := range []struct{ send, reply string }{
			{"*2147483648\r\n", "-ERR Protocol error: invalid multibulk length\r\n"},
			{"*99999999999999999999999\r\n", "-ERR Protocol error: invalid multibulk length\r\n"},
			{"*2\r\n$4\r\nECHO\r\n$1073741824\r\nabc", "-ERR Protocol error: invalid bulk length\r\n"},
			{"*2\r\n$4\r\nECHO\r\n$536870913\r\nabc", "-ERR Protocol error: invalid bulk length\r\n"},
			{"*2\r\n$4\r\nECHO\r\n$9223372036854775807\r\nabc", "-ERR Protocol error: invalid bulk length\r\n"},
		} {
			c := dialRESP(t, addr)
			c.write(req.send)
			c.endsAfter(t, req.reply)
		}
		pingOK(t)
	})
	t.Run("huge counts and bulk claims", func(t *testing.T) {
		base := memNow(t, "before")
		// 200 connections each declare 2^31-1 arguments, or a 512 MiB
		// argument, and send a few bytes of it.
		cs := open(t, 100, "*2147483647\r\n$4\r\nECHO\r\n$1\r\na\r\n")
		cs = append(cs, open(t, 100, "*2\r\n$4\r\nECHO\r\n$536870912\r\nabcdef")...)
		waitActive(t, snag, 200)
		time.Sleep(500 * time.Millisecond)
		pingOK(t)
		// 200 connections at the idle figure each, with room to spare.
		memLimit(t, base, "claims", 200*redisIdleConnBytes/1024+32<<10)
		closeAll(t, cs)
	})
	t.Run("slowloris", func(t *testing.T) {
		base := memNow(t, "before")
		const n = 200
		cs := open(t, n, "")
		req := []byte(respCmd("ECHO", strings.Repeat("s", 100)))
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for _, c := range cs {
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				for i := 0; i < len(req)-1; i++ {
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Millisecond):
					}
					if _, err := c.Write(req[i : i+1]); err != nil {
						return
					}
				}
			}(c)
		}
		// Other clients are served at once meanwhile.
		for i := 0; i < 20; i++ {
			start := time.Now()
			pingOK(t)
			if d := time.Since(start); d > time.Second {
				t.Errorf("PING took %v during the slowloris", d)
			}
			time.Sleep(50 * time.Millisecond)
		}
		memLimit(t, base, "slowloris", n*redisIdleConnBytes/1024+32<<10)
		close(stop)
		wg.Wait()
		closeAll(t, cs)
	})
	// idle opens n connections that send first (nothing, or a PING whose
	// reply is read) and checks what each costs snag. fdsPer is the file
	// descriptors each connection costs the test process and snag.
	idle := func(t *testing.T, n int, first string, fdsPer int) {
		need := uint64(n*fdsPer + 1024)
		var lim syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			t.Fatal(err)
		}
		if lim.Cur < need {
			raised := syscall.Rlimit{Cur: need, Max: max(lim.Max, need)}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &raised); err != nil {
				t.Skipf("RLIMIT_NOFILE is too low: %d idle connections need %d file descriptors in the test and in snag; the limit is %d (hard %d) and cannot be raised (%v); raise ulimit -n to run this case",
					n, need, lim.Cur, lim.Max, err)
			}
			t.Logf("raised RLIMIT_NOFILE from %d (hard %d) to %d for %d idle connections", lim.Cur, lim.Max, need, n)
			t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) })
		}
		// A snag of its own, started with the limit above.
		p, a := startRedisFakeSnag(t, up.Addr(), "  []\n")
		base := sampleProc(t, p.PID, "before")
		g0, fd0, h0 := snagGauges(t, p)
		cs := make([]net.Conn, 0, n)
		defer func() {
			for _, c := range cs {
				c.Close()
			}
		}()
		for i := 0; i < n; i++ {
			c, err := net.DialTimeout("tcp", a, 10*time.Second)
			if err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			cs = append(cs, c)
			if first != "" {
				_ = c.SetDeadline(time.Now().Add(redisIO))
				if _, err := io.WriteString(c, first); err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
				buf := make([]byte, 7)
				if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "+PONG\r\n" {
					t.Fatalf("connection %d: PING got %q, %v", i, buf, err)
				}
			}
		}
		waitActive(t, p, float64(n))
		time.Sleep(time.Second)
		s := sampleProc(t, p.PID, "idle")
		g1, fd1, h1 := snagGauges(t, p)
		rss := (s.RSSKiB - base.RSSKiB) * 1024 / n
		heap := int(h1-h0) / n
		t.Logf("%d idle connections: snag RSS %d bytes and heap %d bytes per connection, goroutines %g -> %g, fds %g -> %g",
			n, rss, heap, g0, g1, fd0, fd1)
		// The heap in use counts buffer pages never touched and garbage not
		// yet collected; the resident memory is what a connection costs.
		if rss > redisIdleConnBytes && !raceBuild() {
			t.Errorf("snag holds %d bytes of RSS per idle connection, more than %d", rss, redisIdleConnBytes)
		}
		for _, c := range cs {
			c.Close()
		}
		cs = nil
		waitActive(t, p, 0)
		if _, err := p.Client.State(ctxFor(t, 10*time.Second)); err != nil {
			t.Errorf("snag after the idle connections: %v", err)
		}
	}
	// Before its first byte a connection has no upstream: one descriptor
	// in the test and one in snag each.
	t.Run("10000 idle before the first byte", func(t *testing.T) { idle(t, 10000, "", 1) })
	// After a command it also holds an upstream connection: two in snag,
	// and two in this process, which runs the fake upstream. The figure is
	// also measured over 1000 connections, which any limit allows.
	t.Run("10000 idle after a command", func(t *testing.T) { idle(t, 10000, respCmd("PING"), 2) })
	t.Run("1000 idle after a command", func(t *testing.T) { idle(t, 1000, respCmd("PING"), 2) })
	pingOK(t)
}

// TestRedisHostileUpstream puts snag in front of servers that misbehave:
// deeply nested replies, garbage, replies nobody asked for, and replies
// that never come. snag must relay what it cannot frame without inventing
// anything, report each such connection once, never let the substitute's
// nonce reach the client, bound its memory, and close a dropped command's
// connection within the reply wait.
func TestRedisHostileUpstream(t *testing.T) {
	const depth = 1_000_000
	nested := strings.Repeat("*1\r\n", depth) + ":1\r\n"
	// first answers the first request with reply, then every request
	// with +PONG.
	first := func(reply string) func(net.Conn) {
		return func(c net.Conn) {
			r := bufio.NewReader(c)
			for i := 0; ; i++ {
				if _, err := readUpstreamCommand(r); err != nil {
					return
				}
				out := "+PONG\r\n"
				if i == 0 {
					out = reply
				}
				if _, err := io.WriteString(c, out); err != nil {
					return
				}
			}
		}
	}
	silent := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	ups := map[string]*fakeUpstream{
		"nested":      startFakeUpstream(t, first(nested)),
		"garbage":     startFakeUpstream(t, first("garbage\r\n")),
		"unsolicited": startFakeUpstream(t, first("+PONG\r\n+EXTRA\r\n")),
		"silent":      startFakeUpstream(t, silent),
	}
	var proxies strings.Builder
	for name, u := range ups {
		fmt.Fprintf(&proxies, "  - { name: %s, protocol: redis, listen: \"127.0.0.1:0\", upstream: \"%s\" }\n", name, u.Addr())
	}
	snag := startSnag(t, yamlf(`version: 1
seed: 3
proxies:
%srules:
  - { name: get-err, proxy: "*", match: { redis_command: get }, actions: [ { redis_error: { code: ERR, message: injected } } ] }
  - { name: incr-drop, proxy: silent, match: { redis_command: incr }, actions: [ redis_drop ] }
`, proxies.String()))
	g0, fd0, _ := snagGauges(t, snag)
	// connEvents returns the events of proxy's connections after since,
	// once conn_close arrived for each.
	connEvents := func(t *testing.T, proxy string, since uint64) []client.Event {
		t.Helper()
		var evs []client.Event
		waitFor(t, "the connection to close", func() bool {
			var err error
			evs, err = snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: proxy, SinceSeq: since, Limit: 10000})
			if err != nil {
				t.Fatal(err)
			}
			opened, closed := 0, 0
			for _, ev := range evs {
				switch ev.Kind {
				case client.KindConnOpen:
					opened++
				case client.KindConnClose:
					closed++
				}
			}
			return opened > 0 && opened == closed
		})
		return evs
	}
	errorEvents := func(evs []client.Event) []string {
		var out []string
		for _, ev := range evs {
			if ev.Kind == client.KindError {
				out = append(out, ev.Detail)
			}
		}
		return out
	}
	lastSeq := func(t *testing.T) uint64 {
		e := &redisEnv{snag: snag}
		return e.lastSeq(t)
	}

	t.Run("deep nesting", func(t *testing.T) {
		_, _, h0 := snagGauges(t, snag)
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("nested"))
		c.send("PING")
		_ = c.c.SetReadDeadline(time.Now().Add(30 * time.Second))
		got := make([]byte, len(nested))
		if _, err := io.ReadFull(c.r, got); err != nil || string(got) != nested {
			t.Fatalf("nested reply relayed wrong (%v)", err)
		}
		c.expect("+PONG\r\n", "PING")
		_, _, h1 := snagGauges(t, snag)
		if d := (h1 - h0) / (1 << 20); d > 32 && !raceBuild() {
			t.Errorf("a %d-deep reply grew snag's heap by %.0f MiB", depth, d)
		}
		c.c.Close()
		evs := connEvents(t, "nested", since)
		if errs := errorEvents(evs); len(errs) != 0 {
			t.Errorf("error events %q for a well-formed reply", errs)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("garbage"))
		c.send("PING")
		if l, err := c.readLine(redisIO); err != nil || l != "garbage\r\n" {
			t.Fatalf("got %q, %v; want the garbage relayed as it came", l, err)
		}
		// The connection is relayed unread from here: the GET rule no
		// longer applies.
		c.expect("+PONG\r\n", "GET", "k")
		c.c.Close()
		if errs := errorEvents(connEvents(t, "garbage", since)); len(errs) != 1 {
			t.Errorf("error events %q, want one", errs)
		}
	})
	t.Run("garbage behind a fault", func(t *testing.T) {
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("garbage"))
		// The garbage answers the PING while the GET's substitute waits for
		// its reply: the connection closes rather than guess.
		c.write(respCmd("PING") + respCmd("GET", "k"))
		got := c.ends(t, redisIO)
		if strings.Contains(strings.Join(got, ""), "snag.") {
			t.Errorf("the client received the substitute's name: %q", got)
		}
		if errs := errorEvents(connEvents(t, "garbage", since)); len(errs) != 1 {
			t.Errorf("error events %q, want one", errs)
		}
	})
	t.Run("unsolicited", func(t *testing.T) {
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("unsolicited"))
		c.expect("+PONG\r\n", "PING")
		c.expectRead("+EXTRA\r\n")
		c.expect("+PONG\r\n", "GET", "k")
		c.c.Close()
		if errs := errorEvents(connEvents(t, "unsolicited", since)); len(errs) != 1 {
			t.Errorf("error events %q, want one", errs)
		}
	})
	t.Run("no reply, client leaves", func(t *testing.T) {
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("silent"))
		c.send("PING")
		waitFor(t, "the upstream connection", func() bool { return ups["silent"].Open() == 1 })
		time.Sleep(200 * time.Millisecond)
		c.c.Close()
		waitFor(t, "snag to close the upstream connection", func() bool { return ups["silent"].Open() == 0 })
		evs := connEvents(t, "silent", since)
		if errs := errorEvents(evs); len(errs) != 0 {
			t.Errorf("error events %q for a client that left", errs)
		}
	})
	t.Run("no reply after a drop", func(t *testing.T) {
		since := lastSeq(t)
		c := dialRESP(t, snag.Addr("silent"))
		start := time.Now()
		c.send("INCR", "k")
		c.ends(t, redisReplyWait+10*time.Second)
		within(t, "drop without a reply", time.Since(start), redisReplyWait-time.Second, redisReplyWait+5*time.Second)
		evs := connEvents(t, "silent", since)
		if errs := errorEvents(evs); len(errs) != 0 {
			t.Errorf("error events %q after a drop", errs)
		}
		n := 0
		for _, ev := range evs {
			if ev.Method == "incr" {
				n++
				if ev.Kind != client.KindFault || ev.Redis == nil || ev.Redis.Reply != "dropped" {
					t.Errorf("dropped INCR: %s", evJSON(ev))
				}
			}
		}
		if n != 1 {
			t.Errorf("%d INCR events, want 1", n)
		}
	})

	// Every connection is gone: goroutines and descriptors are back.
	waitActive(t, snag, 0)
	var g1, fd1 float64
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		g1, fd1, _ = snagGauges(t, snag)
		if (g1 <= g0+2 && fd1 <= fd0+2) || time.Now().After(deadline) {
			break
		}
	}
	t.Logf("goroutines %g -> %g, fds %g -> %g", g0, g1, fd0, fd1)
	if g1 > g0+2 || fd1 > fd0+2 {
		t.Errorf("goroutines %g -> %g, fds %g -> %g after every connection closed", g0, g1, fd0, fd1)
	}
}
