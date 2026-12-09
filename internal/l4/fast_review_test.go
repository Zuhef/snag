package l4

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// waitIdle waits until the fast path has forwarded at least min bytes in
// direction d and then nothing more for quiet, and returns the total.
func waitIdle(t *testing.T, fc *fastCounter, d Direction, minBytes int64, quiet time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	last, since := int64(-1), time.Now()
	for {
		cur := fc.total(d)
		if cur != last {
			last, since = cur, time.Now()
		} else if cur >= minBytes && time.Since(since) >= quiet {
			return cur
		}
		if time.Now().After(deadline) {
			t.Fatalf("fast path did not settle: %d bytes forwarded", cur)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPipeFastPathClientResetAfterBulk is the client-side mirror of
// TestPipeFastPathUpstreamResetAfterBulk: a client that resets after bulk
// uploads ends the relay with the reset error.
func TestPipeFastPathClientResetAfterBulk(t *testing.T) {
	const piece = 64 << 10
	const pieces = 32
	for i := range 5 {
		gotAll := make(chan struct{})
		h := newHarness(t, Static{}, Options{}, func(c net.Conn) {
			if _, err := io.ReadFull(c, make([]byte, piece*pieces)); err == nil {
				close(gotAll)
			}
			_, _ = io.Copy(io.Discard, c)
		})
		c := h.dial()
		buf := make([]byte, piece)
		for range pieces {
			if _, err := c.Write(buf); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Millisecond)
		}
		select {
		case <-gotAll:
		case <-time.After(20 * time.Second):
			t.Fatal("upstream did not receive the upload")
		}
		time.Sleep(20 * time.Millisecond) // the proxy is waiting for more
		_ = c.SetLinger(0)
		_ = c.Close()
		r := h.result()
		if r.stats.End != EndError || !errors.Is(r.err, syscall.ECONNRESET) {
			t.Fatalf("run %d: client reset ended the relay with %q, err %v; want %q with ECONNRESET", i, r.stats.End, r.err, EndError)
		}
	}
}

// TestPipeFastPathCancelWhileBlocked cancels the context while the fast
// path is blocked writing messages to a client that does not read (as
// proxy removal and shutdown do): Pipe returns promptly with EndCanceled.
func TestPipeFastPathCancelWhileBlocked(t *testing.T) {
	fc := watchFast(t)
	msg := make([]byte, 8<<10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pl, ul := listen(t), listen(t)
	defer pl.Close()
	defer ul.Close()
	go func() {
		c, err := ul.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Paced messages: each is a read of its own, written directly.
		for {
			if _, err := c.Write(msg); err != nil {
				return
			}
			time.Sleep(500 * time.Microsecond)
		}
	}()
	res := make(chan pipeResult, 1)
	go func() {
		c, err := pl.Accept()
		if err != nil {
			res <- pipeResult{err: err}
			return
		}
		u, err := net.Dial("tcp", ul.Addr().String())
		if err != nil {
			c.Close()
			res <- pipeResult{err: err}
			return
		}
		st, err := Pipe(ctx, c, u, Static{}, Options{})
		res <- pipeResult{stats: st, err: err}
	}()
	c, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitIdle(t, fc, Down, 1, 200*time.Millisecond) // blocked: the client reads nothing
	start := time.Now()
	cancel()
	select {
	case r := <-res:
		if r.stats.End != EndCanceled || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("Pipe = %q, %v; want %q, context.Canceled", r.stats.End, r.err, EndCanceled)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Pipe returned %v after the cancel", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Pipe did not return after the cancel while blocked in the fast path")
	}
}

// fastIdle sends 8 MiB of bulk data through an echo connection, then
// messages that take the fast path, so that the connection is idle in the
// fast path when it returns.
func fastIdle(t *testing.T, fc *fastCounter, c *net.TCPConn) {
	t.Helper()
	payload := randomPayload(51, 8<<20)
	go func() { _, _ = c.Write(payload) }()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	before := fc.total(Down)
	exchange(t, c, 20, 52)
	if fc.total(Down) == before {
		t.Fatal("messages did not take the fast path")
	}
}

// TestPipeFastPathStallAfterBulk enables a stall on a direction that is
// idle in the fast path after bulk traffic: the next byte is held while
// the stall lasts and the stall is counted.
func TestPipeFastPathStallAfterBulk(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	var stalls atomic.Int64
	h := newHarness(t, live, Options{PollInterval: 5 * time.Millisecond, OnFault: func(e FaultEvent) {
		if e.Kind == FaultStall {
			stalls.Add(1)
		}
	}}, echo)
	c := h.dial()
	fastIdle(t, fc, c)
	live.Set(Params{Down: DirParams{Stall: StallParams{Enabled: true}}})
	if _, err := c.Write([]byte{0x5A}); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		_, err := io.ReadFull(c, b)
		if err == nil && b[0] != 0x5A {
			err = errors.New("wrong marker")
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("byte arrived through a stalled direction (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if stalls.Load() == 0 {
		t.Fatal("stall not reported")
	}
	live.Set(Params{})
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("byte not delivered after the stall was removed")
	}
}

// TestPipeFastPathResetAfterBulk enables reset_peer on a connection that is
// idle in the fast path after bulk traffic: the client is reset promptly.
func TestPipeFastPathResetAfterBulk(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	h := newHarness(t, live, Options{PollInterval: 5 * time.Millisecond}, echo)
	c := h.dial()
	fastIdle(t, fc, c)
	live.Set(Params{Reset: ResetParams{Enabled: true}})
	r := h.result()
	if r.err != nil || r.stats.End != EndReset || r.stats.Faults.Resets != 1 {
		t.Fatalf("result = %v, %+v; want a reset", r.err, r.stats)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client read after reset_peer: %v, want ECONNRESET", err)
	}
}

// TestPipeFastPathLimitWhileClientSlow adds a data limit while the fast
// path is blocked writing messages to a client that does not read. The
// bytes past the limit are at most what the queued path has in one write
// (one chunk). TestPipeLimitWhileClientSlowBulk checks the same for bulk
// data. The bytes forwarded before the limit are taken from the fast-path
// counter, which is exact only when no message queued up behind another
// (a loaded machine can delay the proxy that long); such attempts are
// repeated.
func TestPipeFastPathLimitWhileClientSlow(t *testing.T) {
	fc := watchFast(t)
	for attempt := 1; attempt <= 5; attempt++ {
		live := NewLive(Params{})
		msg := make([]byte, 8<<10)
		h := newHarness(t, live, Options{}, func(c net.Conn) {
			// Paced messages: each is a read of its own, written directly
			// until the client's buffers are full.
			for {
				if _, err := c.Write(msg); err != nil {
					return
				}
				time.Sleep(500 * time.Microsecond)
			}
		})
		base := fc.total(Down)
		c := h.dial()
		_ = c.SetReadBuffer(64 << 10)
		sent := waitIdle(t, fc, Down, base+1, 300*time.Millisecond) - base
		limit := sent + 1
		live.Set(Params{Down: DirParams{LimitBytes: limit}})
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		r := h.result()
		if r.stats.End != EndLimit {
			t.Fatalf("result = %v, %+v; want the data limit", r.err, r.stats)
		}
		if direct := fc.total(Down) - base; direct != n {
			t.Logf("attempt %d: %d of %d bytes were queued, the count before the limit is not exact; again", attempt, n-direct, n)
			continue
		}
		if over := n - limit; over > chunkSize {
			t.Fatalf("client received %d bytes past the limit (the write in progress may pass, at most %d)", over, chunkSize)
		}
		t.Logf("limit %d, client read %d", limit, n)
		return
	}
	t.Skip("messages kept queuing up behind each other; the machine is too busy for this check")
}
