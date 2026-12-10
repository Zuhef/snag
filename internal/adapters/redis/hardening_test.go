package redis

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// TestFlushBeforeBlocking: a complete request or reply followed by part of
// the next one is passed on before the relay waits for the rest.
func TestFlushBeforeBlocking(t *testing.T) {
	checkLeaks(t)
	t.Run("request", func(t *testing.T) {
		srv := &redisLike{}
		inj := &testInjector{}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("PING") + "*2\r\n$3\r\nGE")
		if got := h.reply(); got != "+PONG\r\n" {
			t.Fatalf("PING: %q", got)
		}
		h.send("T\r\n$1\r\nk\r\n")
		if got := h.reply(); got != "$3\r\nv:k\r\n" {
			t.Fatalf("GET: %q", got)
		}
	})
	t.Run("reply", func(t *testing.T) {
		more := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(more) }) }
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			if _, err := readCmd(cr); err != nil {
				return
			}
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "+PONG\r\n$5\r\nhel")
			<-more
			_, _ = io.WriteString(c, "lo\r\n")
			_, _ = io.Copy(io.Discard, c)
		})
		t.Cleanup(release)
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING") + cmd("ECHO", "hello"))
		got := h.reply()
		release()
		if got != "+PONG\r\n" {
			t.Fatalf("PING: %q", got)
		}
		if got := h.reply(); got != "$5\r\nhello\r\n" {
			t.Fatalf("ECHO: %q", got)
		}
	})
}

// TestUnsolicitedRaceActions races an unsolicited reply against a decision
// of each kind. An entry is pushed before its bytes are written, the
// connection turns uninspected only with no substitute, drop or close
// outstanding, and terminate and the guard push nothing: whichever wins,
// every token is settled once, the nonce never reaches the client, and the
// outcome is one the ordering allows.
func TestUnsolicitedRaceActions(t *testing.T) {
	checkLeaks(t)
	type result struct {
		o      Outcome
		hasTok bool
		err    error
		out    string   // what the client received
		got    []string // what the server received
	}
	cases := []struct {
		name  string
		req   string
		fault *Fault
		check func(r result) bool
	}{
		{"terminate", cmd("PING"), kindFault(rules.KindRedisTerminate), func(r result) bool {
			switch r.o.Kind {
			case OutcomeTerminated:
				return len(r.got) == 0 && !strings.Contains(r.out, "PONG")
			case OutcomePassthrough:
				return r.o.NotApplied && len(r.got) == 1 && r.got[0] == "PING"
			}
			return false
		}},
		{"drop", cmd("PING"), kindFault(rules.KindRedisDrop), func(r result) bool {
			switch r.o.Kind {
			case OutcomeDropped:
				// The unsolicited reply or PONG took the dropped place.
				return r.err == nil
			case OutcomePassthrough:
				return r.o.NotApplied && strings.Contains(r.out, "+PONG\r\n")
			}
			return false
		}},
		{"watch-abort", cmd("EXEC"), kindFault(rules.KindRedisWatchAbort), func(r result) bool {
			switch r.o.Kind {
			case OutcomeSwapped:
				return strings.HasPrefix(r.out, resp.NullArray) && !r.o.NotApplied
			case OutcomeClosed:
				return errors.Is(r.err, errMismatch) && r.o.NotApplied
			case OutcomePassthrough:
				return r.o.NotApplied && len(r.got) == 1 && r.got[0] == "EXEC"
			}
			return false
		}},
		{"miss", cmd("GET", "k"), kindFault(rules.KindRedisMiss), func(r result) bool {
			switch r.o.Kind {
			case OutcomeReplied:
				return len(r.got) == 1 && strings.HasPrefix(r.got[0], "GET k\x00snag-miss:")
			case OutcomePassthrough:
				return r.o.NotApplied && len(r.got) == 1 && r.got[0] == "GET k"
			}
			return false
		}},
		{"guard", cmd("POST", "/"), nil, func(r result) bool {
			if r.hasTok {
				return false
			}
			// Turned uninspected first: relayed raw, as Redis sees it.
			return errors.Is(r.err, errGuard) && len(r.got) == 0 || r.err == nil && len(r.got) == 1 && r.got[0] == "POST /"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seen := map[OutcomeKind]int{}
			defer func() { t.Logf("outcomes: %v", seen) }()
			for i := range 150 {
				gotCh := make(chan []string, 1)
				delay := time.Duration(mrand.IntN(400)) * time.Microsecond
				up := fakeServer(t, func(conn net.Conn) {
					cr := resp.NewCommandReader(conn)
					sent := make(chan struct{})
					go func() {
						defer close(sent)
						time.Sleep(delay)
						_, _ = io.WriteString(conn, "-DENIED unsolicited\r\n")
					}()
					var got []string
					defer func() { <-sent; gotCh <- got }()
					for {
						args, err := readCmd(cr)
						if err != nil {
							return
						}
						got = append(got, string(bytes.Join(args, []byte(" "))))
						switch {
						case bytes.HasPrefix(args[0], []byte("snag.")):
							_, _ = io.WriteString(conn, "-ERR unknown command '"+string(args[0])+"'\r\n")
						case string(args[0]) == "DISCARD":
							_, _ = io.WriteString(conn, "+OK\r\n")
						default:
							_, _ = io.WriteString(conn, "+PONG\r\n")
						}
					}
				})
				decide := time.Duration(mrand.IntN(300)) * time.Microsecond
				inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault {
					time.Sleep(decide)
					return c.fault
				}}
				h := newHarness(t, up, inj, Options{ReplyWait: time.Second})
				h.send(c.req)
				h.client.(*net.TCPConn).CloseWrite()
				_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
				var b bytes.Buffer
				_, _ = io.Copy(&b, h.client)
				h.client.Close()
				r := result{err: h.wait(), out: b.String(), got: <-gotCh}
				h.cancel()
				inj.checkDone(t)
				if strings.Contains(r.out, "snag.") {
					t.Fatalf("run %d: nonce reached the client: %q", i, r.out)
				}
				if errs := inj.errors(); len(errs) > 1 || len(errs) == 1 && r.err != nil {
					t.Fatalf("run %d: two errors: %q and %v", i, errs, r.err)
				}
				if toks := inj.tokens(); len(toks) > 0 {
					r.o, r.hasTok = toks[0].out, true
				} else if c.fault != nil {
					// Uninspected before the decision: forwarded as is.
					if len(r.got) == 0 {
						t.Fatalf("run %d: undecided but the server got nothing", i)
					}
					continue
				}
				seen[r.o.Kind]++
				if !c.check(r) {
					t.Fatalf("run %d: %+v", i, r)
				}
			}
		})
	}
}

// TestTerminateAfterUninspected: a redis_terminate decided before the
// connection turned uninspected, and due after it, is abandoned: the
// command is forwarded and the connection relayed as Redis answers it.
func TestTerminateAfterUninspected(t *testing.T) {
	checkLeaks(t)
	got := make(chan string, 1)
	up := fakeServer(t, func(c net.Conn) {
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(c, "-DENIED unsolicited\r\n")
		args, err := readCmd(resp.NewCommandReader(c))
		if err != nil {
			got <- ""
			return
		}
		got <- string(bytes.Join(args, []byte(" ")))
		_, _ = io.WriteString(c, "$1\r\nv\r\n")
		_, _ = io.Copy(io.Discard, c)
	})
	inj := &testInjector{command: faultOn("get", &Fault{Delay: 300 * time.Millisecond, Kind: rules.KindRedisTerminate})}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("GET", "k"))
	if r := h.reply(); r != "-DENIED unsolicited\r\n" {
		t.Fatalf("first reply %q", r)
	}
	if r := h.reply(); r != "$1\r\nv\r\n" {
		t.Fatalf("GET reply %q", r)
	}
	if g := <-got; g != "GET k" {
		t.Fatalf("server got %q", g)
	}
	h.client.Close()
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if o := inj.outcome(0); o.Kind != OutcomePassthrough || !o.NotApplied || o.Passthrough != passUnsolicited {
		t.Fatalf("outcome %+v", o)
	}
	if errs := inj.errors(); len(errs) != 1 || errs[0] != unsolicitedDetail {
		t.Fatalf("errors %q", errs)
	}
}

// endOnWake is an upstream whose pending read ends with EOF when the
// relay cuts it short with a read deadline: the upstream's end won the
// race against the wake.
type endOnWake struct {
	net.Conn
	once sync.Once
	end  chan struct{}
}

func (c *endOnWake) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && time.Until(t) < 0 {
		c.once.Do(func() { close(c.end) })
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *endOnWake) Read([]byte) (int, error) {
	<-c.end
	return 0, io.EOF
}

func (c *endOnWake) Close() error {
	c.once.Do(func() { close(c.end) })
	return c.Conn.Close()
}

// TestWakeLosesToUpstreamEnd: when the server's end of stream reaches the
// waiting reply reader before the wake for a protocol error's close, the
// error line is still written.
func TestWakeLosesToUpstreamEnd(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", up)
		if err != nil {
			return nil, err
		}
		return &endOnWake{Conn: c, end: make(chan struct{})}, nil
	}
	inj := &testInjector{}
	r := New(dial, inj, Options{})
	cs, ss := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- r.HandleConn(context.Background(), ss, 1) }()
	// The first byte starts the session; the rest arrives once the reply
	// reader waits.
	_, _ = io.WriteString(cs, "*")
	time.Sleep(50 * time.Millisecond)
	_, _ = io.WriteString(cs, "-\r\n")
	_ = cs.(*net.TCPConn).CloseWrite()
	_ = cs.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(cs)
	if string(got) != "-ERR Protocol error: invalid multibulk length\r\n" {
		t.Fatalf("client got %q", got)
	}
	if err := <-done; err == nil {
		t.Fatal("HandleConn: no error")
	}
}

// TestSilentPeersNoLeak: with an upstream that never answers, or a client
// or upstream that stops reading, every wait ends at its bound or at
// cancellation, settles every token and leaves no goroutine or socket.
func TestSilentPeersNoLeak(t *testing.T) {
	checkLeaks(t)
	quit := make(chan struct{})
	// silent reads and drops everything and ignores the half-close.
	silent := fakeServer(t, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		<-quit
	})
	stuck := fakeServer(t, func(net.Conn) { <-quit })
	t.Cleanup(func() { close(quit) })
	const wait = 300 * time.Millisecond
	closesWithin := func(t *testing.T, h *harness, lo, hi time.Duration, start time.Time) {
		t.Helper()
		_ = h.expectEOF()
		_ = h.wait()
		if d := time.Since(start); d < lo || d > hi {
			t.Fatalf("closed after %v, want %v..%v", d, lo, hi)
		}
	}
	t.Run("client-eof-pending", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, silent, inj, Options{ReplyWait: wait})
		h.send(cmd("GET", "a") + cmd("GET", "b"))
		waitFor(t, func() bool { return len(inj.tokens()) == 2 })
		start := time.Now()
		h.client.(*net.TCPConn).CloseWrite()
		closesWithin(t, h, wait-50*time.Millisecond, 3*time.Second, start)
		for i := range 2 {
			if o := inj.outcome(i); o.Kind != OutcomeClosed {
				t.Fatalf("outcome %d %+v", i, o)
			}
		}
	})
	// A client that stops sending after a drop or a bad request still
	// waits for the replies due, up to ReplyWait; one that resets ends
	// the wait at once.
	for _, end := range []string{"eof", "reset"} {
		lo, hi, rw := wait-50*time.Millisecond, 3*time.Second, wait
		if end == "reset" {
			lo, hi, rw = 0, 2*time.Second, 10*time.Second
		}
		stop := func(h *harness) {
			c := h.client.(*net.TCPConn)
			if end == "eof" {
				_ = c.CloseWrite()
				return
			}
			_ = c.SetLinger(0)
			_ = c.Close()
		}
		t.Run("client-"+end+"-during-drop", func(t *testing.T) {
			inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
			h := newHarness(t, silent, inj, Options{ReplyWait: rw})
			h.send(cmd("GET", "a") + cmd("INCR", "n"))
			waitFor(t, func() bool { return len(inj.tokens()) == 2 })
			start := time.Now()
			stop(h)
			if end == "eof" {
				closesWithin(t, h, lo, hi, start)
			} else if _ = h.wait(); time.Since(start) > hi {
				t.Fatalf("closed after %v", time.Since(start))
			}
			if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeClosed || b.Kind != OutcomeDropped {
				t.Fatalf("outcomes %+v %+v", a, b)
			}
		})
		t.Run("client-"+end+"-during-protocol-error", func(t *testing.T) {
			inj := &testInjector{}
			h := newHarness(t, silent, inj, Options{ReplyWait: rw})
			h.send(cmd("GET", "a") + "*1\r\n+PING\r\n")
			waitFor(t, func() bool { return len(inj.tokens()) == 1 })
			time.Sleep(20 * time.Millisecond)
			start := time.Now()
			stop(h)
			if end == "eof" {
				closesWithin(t, h, lo, hi, start)
			} else if _ = h.wait(); time.Since(start) > hi {
				t.Fatalf("closed after %v", time.Since(start))
			}
			if o := inj.outcome(0); o.Kind != OutcomeClosed {
				t.Fatalf("outcome %+v", o)
			}
		})
	}
	// flood answers each command with a 1 MiB reply.
	flood := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		big := "$1048576\r\n" + strings.Repeat("x", 1<<20) + "\r\n"
		for {
			if _, err := readCmd(cr); err != nil {
				return
			}
			if _, err := io.WriteString(c, big); err != nil {
				return
			}
		}
	})
	for _, end := range []string{"cancel", "client-close"} {
		t.Run("client-never-reads-"+end, func(t *testing.T) {
			inj := &testInjector{}
			h := newHarness(t, flood, inj, Options{})
			h.send(strings.Repeat(cmd("GET", "big"), 64))
			waitFor(t, func() bool { return len(inj.tokens()) == 64 })
			time.Sleep(100 * time.Millisecond)
			start := time.Now()
			if end == "cancel" {
				h.cancel()
			} else {
				h.client.Close()
			}
			_ = h.wait()
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("returned after %v", d)
			}
		})
	}
	t.Run("upstream-never-reads-cancel", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, stuck, inj, Options{})
		go func() {
			_, _ = io.WriteString(h.client, strings.Repeat(cmd("SET", "k", strings.Repeat("v", 1024)), 16<<10))
		}()
		time.Sleep(200 * time.Millisecond)
		start := time.Now()
		h.cancel()
		_ = h.wait()
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("returned after %v", d)
		}
	})
}

// TestLongErrorFraming: a long error reply that breaks off where its tail
// could begin the substitute's name still reaches the client byte for
// byte when the connection turns uninspected.
func TestLongErrorFraming(t *testing.T) {
	checkLeaks(t)
	bad := "-ERR " + strings.Repeat("x", 5000) + "snag" + "\rZ rest\r\n"
	up := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		if _, err := readCmd(cr); err != nil {
			return
		}
		_, _ = io.WriteString(c, bad)
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("GET", "a"))
	if got := h.expectEOF(); got != bad {
		t.Fatalf("client got %q", trim([]byte(got)))
	}
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if errs := inj.errors(); len(errs) != 1 || !strings.HasPrefix(errs[0], "upstream reply not understood") {
		t.Fatalf("errors %q", errs)
	}
}

// TestBadRequestAfterRawSwitch: when the connection goes uninspected while
// a request is still arriving and that request then proves malformed, its
// bytes and everything after them reach the server unchanged, as without
// the relay.
func TestBadRequestAfterRawSwitch(t *testing.T) {
	checkLeaks(t)
	head := "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$70000\r\n"
	val := strings.Repeat("v", 70000)
	cases := []struct {
		name         string
		first, after string // sent before and after the switch
		unsolicited  string // what the server sends to cause the switch
		at           int    // once it has received this many more bytes
		detail       string
	}{
		// The unfinished request is held, so the switch comes first.
		{"request", "*1\r\n$4\r\nPI", "NGxx" + cmd("GET", "k"),
			"-DENIED unsolicited\r\n", 0, unsolicitedDetail},
		// The stream ends inside the request: in an argument, its header
		// or the count line.
		{"cut", "*2\r\n$4\r\nMG", "E",
			"-DENIED unsolicited\r\n", 0, unsolicitedDetail},
		{"cut-header", "*2\r\n$", "4",
			"-DENIED unsolicited\r\n", 0, unsolicitedDetail},
		{"cut-count", "*", "2\r",
			"-DENIED unsolicited\r\n", 0, unsolicitedDetail},
		// The command is forwarded as its argument streams in.
		{"argument", head + val[:100], val[100:] + "xx" + cmd("GET", "k"),
			"+P\rX\r\n", len(head) + 100, framingDetail("expected CRLF", false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan string, 1)
			up := fakeServer(t, func(c net.Conn) {
				cr := resp.NewCommandReader(c)
				if _, err := readCmd(cr); err != nil {
					got <- err.Error()
					return
				}
				_, _ = io.WriteString(c, "+PONG\r\n")
				var recv bytes.Buffer
				buf := make([]byte, 32<<10)
				sent := false
				for {
					if !sent && recv.Len() >= tc.at {
						sent = true
						_, _ = io.WriteString(c, tc.unsolicited)
					}
					n, err := cr.Reader().Read(buf)
					recv.Write(buf[:n])
					if err != nil {
						break
					}
				}
				got <- recv.String()
			})
			inj := &testInjector{}
			h := newHarness(t, up, inj, Options{})
			h.send(cmd("PING"))
			if r := h.reply(); r != "+PONG\r\n" {
				t.Fatalf("PING: %q", r)
			}
			h.send(tc.first)
			waitFor(t, func() bool { return len(inj.errors()) == 1 })
			if e := inj.errors()[0]; e != tc.detail {
				t.Fatalf("error %q", e)
			}
			h.send(tc.after)
			if err := h.client.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-got:
				if want := tc.first + tc.after; r != want {
					t.Fatalf("server received %d bytes %q..., want %d bytes", len(r), trim([]byte(r)), len(want))
				}
			case <-time.After(10 * time.Second):
				t.Fatal("server never saw the end of the stream")
			}
			if err := h.wait(); err != nil {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// TestRepliesBeforeServerStopsReading: a server that answers what it read,
// then closes without reading the rest of the client's stream (as Redis
// does after a protocol error in an inline or uninspected stream), has its
// replies delivered, though the relay's next write to it fails.
func TestRepliesBeforeServerStopsReading(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		_, _ = io.WriteString(c, "+PONG\r\n-ERR Protocol error: invalid multibulk length\r\n")
		// Unread input makes the close a reset.
		_ = c.(*net.TCPConn).SetLinger(0)
	})
	junk := "*P" + strings.Repeat("x", 256<<10)
	for i := range 100 {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send("PING\r\n" + junk)
		if got, want := h.expectEOF(), "+PONG\r\n-ERR Protocol error: invalid multibulk length\r\n"; got != want {
			t.Fatalf("run %d: client got %q, want %q", i, got, want)
		}
	}
}

// TestClientResetClosesUpstreamAtOnce: a client that resets an idle
// connection, inspected or relayed uninspected, has its server connection
// closed at once.
func TestClientResetClosesUpstreamAtOnce(t *testing.T) {
	checkLeaks(t)
	for _, req := range []string{cmd("PING"), "PING\r\n"} {
		t.Run(strconv.Quote(req), func(t *testing.T) {
			gone := make(chan time.Time, 1)
			up := fakeServer(t, func(c net.Conn) {
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if req[0] == '*' {
					_, _ = br.ReadString('\n')
					_, _ = br.ReadString('\n')
				}
				_, _ = io.WriteString(c, "+PONG\r\n")
				_, _ = io.Copy(io.Discard, br)
				gone <- time.Now()
			})
			h := newHarness(t, up, &testInjector{}, Options{})
			h.send(req)
			if got := h.reply(); got != "+PONG\r\n" {
				t.Fatalf("client got %q", got)
			}
			time.Sleep(50 * time.Millisecond)
			_ = h.client.(*net.TCPConn).SetLinger(0)
			start := time.Now()
			h.client.Close()
			_ = h.wait()
			if d := time.Since(start); d > 200*time.Millisecond {
				t.Fatalf("HandleConn returned %v after the reset", d)
			}
			select {
			case at := <-gone:
				if d := at.Sub(start); d > 200*time.Millisecond {
					t.Fatalf("the server saw the close %v after the reset", d)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the server connection stayed open")
			}
		})
	}
}
