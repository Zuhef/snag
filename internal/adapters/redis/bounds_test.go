package redis

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// startSession runs a session on a fresh client connection, so a test can
// look at its FIFO. It returns the client end and HandleConn's result.
func startSession(t *testing.T, upstream string, inj *testInjector, opts Options) (*session, net.Conn, chan error) {
	t.Helper()
	r := New(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream)
	}, inj, opts)
	cs, ss := tcpPair(t)
	up, err := r.connectUpstream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	in := &stampReader{flushReader: flushReader{r: ss}}
	s := newSession(context.Background(), r, 1, ss, in, resp.NewCommandReader(in), up)
	res := make(chan error, 1)
	go func() { res <- s.run() }()
	t.Cleanup(func() {
		cs.Close()
		s.cancel()
		<-res
		inj.checkDone(t)
	})
	return s, cs, res
}

// TestBoundsFIFODepth drives the schedule that grows the FIFO most: with
// the cap reached, each reply lets one more command in, and the next one
// opens a new run entry behind it. The FIFO stays within 1024 inspected
// commands and 2*1024+2 entries, and its backing array within twice that.
func TestBoundsFIFODepth(t *testing.T) {
	checkLeaks(t)
	recv := make(chan struct{}, 4*maxPending)
	answer := make(chan struct{}, 4*maxPending)
	up := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		go func() {
			for range answer {
				if _, err := io.WriteString(c, "+PONG\r\n"); err != nil {
					return
				}
			}
		}()
		for {
			if _, err := readCmd(cr); err != nil {
				return
			}
			recv <- struct{}{}
		}
	})
	t.Cleanup(func() { close(answer) })
	inj := &testInjector{}
	s, cs, _ := startSession(t, up, inj, Options{})
	rr := resp.NewReplyReader(cs)
	sent := 0
	send := func(n int) {
		t.Helper()
		if _, err := io.WriteString(cs, strings.Repeat(cmd("PING"), n)); err != nil {
			t.Fatal(err)
		}
		for range n {
			select {
			case <-recv:
			case <-time.After(10 * time.Second):
				t.Fatal("the server did not get the command")
			}
		}
		sent += n
	}
	maxLen, maxCmds, maxCap := 0, 0, 0
	sample := func() {
		s.mu.Lock()
		maxLen, maxCmds, maxCap = max(maxLen, len(s.fifo)), max(maxCmds, s.cmds), max(maxCap, cap(s.fifo))
		s.mu.Unlock()
	}
	send(maxPending + 1)
	sample()
	for range maxPending + 50 {
		answer <- struct{}{}
		_ = cs.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := rr.Next(); err != nil {
			t.Fatal(err)
		}
		if err := rr.Copy(io.Discard); err != nil {
			t.Fatal(err)
		}
		send(2)
		sample()
	}
	t.Logf("fifo: %d entries (backing %d), %d inspected", maxLen, maxCap, maxCmds)
	if maxCmds > maxPending || maxLen > 2*maxPending+2 || maxCap > 2*(2*maxPending+2) {
		t.Fatalf("fifo grew to %d entries (backing %d), %d inspected", maxLen, maxCap, maxCmds)
	}
	if maxLen < 2*maxPending {
		t.Fatalf("the schedule reached only %d entries", maxLen)
	}
}

// TestBoundsWindow: arguments past the inspect window are streamed, not
// held, and a key past it is not examined, so redis_miss does not apply
// and the command goes upstream as sent.
func TestBoundsWindow(t *testing.T) {
	checkLeaks(t)
	t.Run("streamed", func(t *testing.T) {
		const size = 32 << 20
		var got atomic.Int64
		up := fakeServer(t, func(c net.Conn) {
			buf := make([]byte, 64<<10)
			want := int64(len(cmd("SET", "k", "")) + size)
			for got.Load() < want {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				got.Add(int64(n))
			}
			_, _ = io.WriteString(c, "+OK\r\n")
			_, _ = io.Copy(io.Discard, c)
		})
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		chunk := bytes.Repeat([]byte("v"), 64<<10)
		h.send("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$33554432\r\n")
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		for range size / len(chunk) {
			if _, err := h.client.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		h.send("\r\n")
		if r := h.reply(); r != "+OK\r\n" {
			t.Fatalf("SET: %q", r)
		}
		runtime.ReadMemStats(&m1)
		if a := m1.TotalAlloc - m0.TotalAlloc; a > 4<<20 {
			t.Fatalf("relaying 32 MiB allocated %d bytes", a)
		}
	})
	t.Run("key-past-window", func(t *testing.T) {
		var mu sync.Mutex
		var recv bytes.Buffer
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(io.TeeReader(c, writerFunc(func(p []byte) {
				mu.Lock()
				recv.Write(p)
				mu.Unlock()
			})))
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "*2\r\n$-1\r\n$-1\r\n")
			_, _ = io.Copy(io.Discard, cr.Reader())
		})
		inj := &testInjector{command: faultOn("mget", kindFault(rules.KindRedisMiss))}
		h := newHarness(t, up, inj, Options{})
		req := cmd("MGET", strings.Repeat("a", resp.MaxWindow+10), "b")
		h.send(req)
		_ = h.reply()
		if o := inj.outcome(0); o.Kind != OutcomeReplied || !o.NotApplied {
			t.Fatalf("outcome %+v", o)
		}
		mu.Lock()
		defer mu.Unlock()
		if recv.String() != req {
			t.Fatal("MGET was changed")
		}
	})
}

type writerFunc func(p []byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

// TestBoundsNonce: each connection draws its own 8 random bytes, and every
// substitute on a connection uses the same name.
func TestBoundsNonce(t *testing.T) {
	checkLeaks(t)
	var mu sync.Mutex
	names := map[int]map[string]bool{}
	conn := 0
	up := fakeServer(t, func(c net.Conn) {
		mu.Lock()
		conn++
		id := conn
		names[id] = map[string]bool{}
		mu.Unlock()
		cr := resp.NewCommandReader(c)
		for {
			args, err := readCmd(cr)
			if err != nil {
				return
			}
			mu.Lock()
			names[id][string(args[0])] = true
			mu.Unlock()
			_, _ = io.WriteString(c, "-ERR unknown command '"+string(args[0])+"'\r\n")
		}
	})
	for range 2 {
		inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault { return errFault("ERR", "x") }}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("GET", "a") + cmd("SET", "b", "c"))
		_, _ = h.reply(), h.reply()
		h.client.Close()
		_ = h.wait()
	}
	mu.Lock()
	defer mu.Unlock()
	valid := regexp.MustCompile(`^snag\.[0-9a-f]{16}$`)
	seen := map[string]bool{}
	for id, ns := range names {
		if len(ns) != 1 {
			t.Fatalf("connection %d used %d names", id, len(ns))
		}
		for n := range ns {
			if !valid.MatchString(n) || seen[n] {
				t.Fatalf("name %q", n)
			}
			seen[n] = true
		}
	}
	if len(seen) != 2 {
		t.Fatalf("%d connections seen", len(seen))
	}
}

// TestBoundsNonceScan: an error reply that names the substitute at a
// position that answers no substitute closes the connection. Within the
// first 4 KiB of its text, the part the reply reader keeps, nothing of it
// is relayed; past that the reply streams up to the name, which never
// reaches the client.
func TestBoundsNonceScan(t *testing.T) {
	checkLeaks(t)
	for _, c := range []struct {
		name    string
		at      int
		partial bool
	}{
		{"start", 0, false},
		{"in-window", resp.MaxErrorText - 30, false},
		{"straddle", resp.MaxErrorText - 14, true},
		{"past-window", resp.MaxErrorText, true},
		{"far", 1 << 20, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var name atomic.Value
			up := fakeServer(t, func(conn net.Conn) {
				cr := resp.NewCommandReader(conn)
				for {
					args, err := readCmd(cr)
					if err != nil {
						return
					}
					if bytes.HasPrefix(args[0], []byte("snag.")) {
						name.Store(string(args[0]))
						_, _ = io.WriteString(conn, "-ERR unknown command '"+string(args[0])+"'\r\n")
						continue
					}
					if n, ok := name.Load().(string); ok {
						// The substitute's error, repeated at a moved position.
						_, _ = io.WriteString(conn, "-ERR "+strings.Repeat("x", c.at)+n+strings.Repeat("y", 64<<10)+"\r\n")
						continue
					}
					_, _ = io.WriteString(conn, "+PONG\r\n")
				}
			})
			inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
			h := newHarness(t, up, inj, Options{})
			h.send(cmd("GET", "a"))
			if r := h.reply(); r != "-ERR x\r\n" {
				t.Fatalf("GET: %q", r)
			}
			h.send(cmd("PING"))
			rest := h.expectEOF()
			if strings.Contains(rest, "snag.") || !c.partial && rest != "" {
				t.Fatalf("client got %q", trim([]byte(rest)))
			}
			if err := h.wait(); !errors.Is(err, errOrderLost) {
				t.Fatalf("HandleConn: %v", err)
			}
			if o := inj.outcome(1); o.Kind != OutcomeClosed {
				t.Fatalf("PING outcome %+v", o)
			}
		})
	}
}

// TestBoundsDefaults: the waits default to 30 seconds.
func TestBoundsDefaults(t *testing.T) {
	o := (&Options{}).withDefaults()
	if o.ReplyWait != 30*time.Second || o.ConnectTimeout != 30*time.Second {
		t.Fatalf("defaults %+v", o)
	}
}

// TestBoundsReplyWaitFromPush: the wait for the replies up to a drop runs
// from the moment the drop is queued, not from earlier commands.
func TestBoundsReplyWaitFromPush(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
	h := newHarness(t, up, inj, Options{ReplyWait: 400 * time.Millisecond})
	h.send(cmd("BLPOP", "q", "0"))
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	h.send(cmd("INCR", "n"))
	_ = h.expectEOF()
	if d := time.Since(start); d < 350*time.Millisecond || d > 3*time.Second {
		t.Fatalf("closed %v after the drop", d)
	}
	_ = h.wait()
	if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeClosed || b.Kind != OutcomeDropped {
		t.Fatalf("outcomes %+v %+v", a, b)
	}
}

// TestBoundsDelayRecheck: a delay asks whether its rules still hold about
// every 50ms.
func TestBoundsDelayRecheck(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	var calls atomic.Int64
	inj := &testInjector{
		command: faultOn("ping", &Fault{Delay: 300 * time.Millisecond}),
		delayActive: func(tok *testTok) time.Duration {
			calls.Add(1)
			return tok.fault.Delay
		},
	}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("PING"))
	_ = h.reply()
	if n := calls.Load(); n < 4 || n > 12 {
		t.Fatalf("%d checks over a 300ms delay", n)
	}
}

// heapPerConn returns the heap each of n connections holds once ready
// reports it has reached the state under test.
func heapPerConn(t *testing.T, n int, open func(i int)) int64 {
	t.Helper()
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for i := range n {
		open(i)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m1)
	return (int64(m1.HeapAlloc) - int64(m0.HeapAlloc)) / int64(n)
}

// TestBoundsMemory measures what a connection holds: before its first
// byte, idle after a command, and with the most commands outstanding,
// where an injected error costs no more than a forwarded command.
func TestBoundsMemory(t *testing.T) {
	checkLeaks(t)
	silent := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	pong := fakeServer(t, func(c net.Conn) {
		buf := make([]byte, 64)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
			if _, err := io.WriteString(c, "+PONG\r\n"); err != nil {
				return
			}
		}
	})
	const conns = 40
	t.Run("before-first-byte", func(t *testing.T) {
		per := heapPerConn(t, conns, func(int) {
			newHarness(t, silent, &testInjector{}, Options{})
		})
		// 16 KiB of it is the test client's reply reader.
		t.Logf("%d bytes per connection", per)
		if per > 48<<10 {
			t.Fatalf("%d bytes per connection before the first byte", per)
		}
	})
	t.Run("idle", func(t *testing.T) {
		per := heapPerConn(t, conns, func(int) {
			h := newHarness(t, pong, &testInjector{}, Options{})
			h.send(cmd("PING"))
			_ = h.reply()
		})
		t.Logf("%d bytes per connection", per)
		if per > 128<<10 {
			t.Fatalf("%d bytes per idle connection", per)
		}
	})
	pending := func(f *Fault) int64 {
		return heapPerConn(t, 4, func(int) {
			inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault { return f }}
			h := newHarness(t, silent, inj, Options{})
			h.send(strings.Repeat(cmd("GET", "k"), maxPending))
			waitFor(t, func() bool { return len(inj.tokens()) == maxPending })
		})
	}
	fwd := pending(nil)
	swp := pending(errFault("ERR", strings.Repeat("m", 512)))
	t.Logf("%d bytes per connection forwarding, %d swapping", fwd, swp)
	if swp-fwd > 64<<10 {
		t.Fatalf("1024 pending errors cost %d more bytes than forwards", swp-fwd)
	}
}
