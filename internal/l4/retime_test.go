package l4

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Tests for parameter changes that must reach bytes already delayed:
// clearing (panic mode, rule delete) or lowering latency releases chunks
// that are queued or being waited on, and the end of stream behind them.

const (
	retimeLatency = 3000            // ms; long enough to tell "held" from "released"
	retimeBound   = 1 * time.Second // generous release bound for -race runs
)

func writeByte(t *testing.T, c net.Conn, b byte) {
	t.Helper()
	if _, err := c.Write([]byte{b}); err != nil {
		t.Fatalf("write %q: %v", b, err)
	}
}

// readWithin reads exactly want from c and fails unless it arrives within
// bound of since.
func readWithin(t *testing.T, c net.Conn, want string, since time.Time, bound time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(retimeLatency * time.Millisecond * 2))
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %q: %v (after %v)", want, err, time.Since(since))
	}
	if string(buf) != want {
		t.Fatalf("read %q, want %q", buf, want)
	}
	if d := time.Since(since); d > bound {
		t.Fatalf("%q arrived %v after the change, want within %v", want, d, bound)
	}
}

// writeHeld writes "a", then "b" as a separate chunk queued behind it, under
// the current (long) latency.
func writeHeld(t *testing.T, c net.Conn) {
	t.Helper()
	writeByte(t, c, 'a')
	time.Sleep(150 * time.Millisecond)
	writeByte(t, c, 'b')
	time.Sleep(100 * time.Millisecond)
}

func TestLiveChangeReleasesQueuedLatency(t *testing.T) {
	cases := []struct {
		name string
		next Params
	}{
		{"clear", Params{}},
		{"lower", Params{Up: DirParams{LatencyMS: 20}}},
		{"jitter-only", Params{Up: DirParams{JitterMS: 10}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			live := NewLive(Params{Up: DirParams{LatencyMS: retimeLatency}})
			h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
			c := h.dial()
			writeHeld(t, c)
			live.Set(tc.next)
			changed := time.Now()
			time.Sleep(50 * time.Millisecond)
			// A byte written after the change must not wait behind the
			// release time of the bytes delayed before it.
			writeByte(t, c, 'c')
			readWithin(t, c, "abc", changed, retimeBound)
		})
	}
}

func TestLiveClearReleasesQueuedFIN(t *testing.T) {
	live := NewLive(Params{Up: DirParams{LatencyMS: retimeLatency}})
	h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
	c := h.dial()
	writeByte(t, c, 'a')
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	live.Set(Params{})
	changed := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(2 * retimeLatency * time.Millisecond))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "a" {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
	if d := time.Since(changed); d > retimeBound {
		t.Fatalf("FIN arrived %v after clearing latency, want within %v", d, retimeBound)
	}
	h.result()
}

func TestLiveClearReleasesSlicerPause(t *testing.T) {
	live := NewLive(Params{Down: DirParams{Slicer: SlicerParams{AvgBytes: 1, DelayUS: retimeLatency * 1000}}})
	h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
	c := h.dial()
	if _, err := c.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	// The first slice is released at once, the second after the pause.
	readWithin(t, c, "a", time.Now(), retimeBound)
	time.Sleep(100 * time.Millisecond)
	live.Set(Params{})
	readWithin(t, c, "b", time.Now(), retimeBound)
}

func TestLiveLowerShortensSlicerPause(t *testing.T) {
	slice := func(us int64) Params {
		return Params{Down: DirParams{Slicer: SlicerParams{AvgBytes: 1, DelayUS: us}}}
	}
	live := NewLive(slice(retimeLatency * 1000))
	h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
	c := h.dial()
	if _, err := c.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	readWithin(t, c, "a", time.Now(), retimeBound)
	time.Sleep(100 * time.Millisecond)
	live.Set(slice(20_000))
	readWithin(t, c, "b", time.Now(), retimeBound)
}

// TestLiveUnrelatedChangeKeepsQueuedLatency checks that a change that does
// not touch a direction's latency leaves its delayed bytes alone, and that
// raising latency does not extend bytes already delayed.
func TestLiveUnrelatedChangeKeepsQueuedLatency(t *testing.T) {
	cases := []struct {
		name string
		next Params
		min  time.Duration
		max  time.Duration
	}{
		{"other-direction", Params{Up: DirParams{LatencyMS: 600}, Down: DirParams{LatencyMS: 1}}, 550 * time.Millisecond, 1500 * time.Millisecond},
		{"raise", Params{Up: DirParams{LatencyMS: 5000}}, 550 * time.Millisecond, 1500 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			live := NewLive(Params{Up: DirParams{LatencyMS: 600}})
			h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
			c := h.dial()
			start := time.Now()
			writeByte(t, c, 'a')
			time.Sleep(100 * time.Millisecond)
			live.Set(tc.next)
			readWithin(t, c, "a", start, tc.max)
			if d := time.Since(start); d < tc.min {
				t.Fatalf("'a' arrived after %v, want at least %v", d, tc.min)
			}
		})
	}
}

// TestWrapConnChangeReleasesQueuedLatency covers both consumers of a
// wrapped Conn: Read (dirRead) and the write pump (dirWrite).
func TestWrapConnChangeReleasesQueuedLatency(t *testing.T) {
	for _, dir := range []Direction{Up, Down} {
		t.Run(dir.String(), func(t *testing.T) {
			var p Params
			p.Dir(dir).LatencyMS = retimeLatency
			live := NewLive(p)
			ln := listen(t)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wc := WrapConn(t.Context(), c, live, Up, Down, Options{PollInterval: 10 * time.Millisecond})
				_, _ = io.Copy(wc, wc)
				_ = wc.Close()
				<-wc.Done()
			}()
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				c.Close()
				ln.Close()
				wg.Wait()
			})
			writeHeld(t, c)
			live.Set(Params{})
			changed := time.Now()
			time.Sleep(50 * time.Millisecond)
			writeByte(t, c, 'c')
			readWithin(t, c, "abc", changed, retimeBound)
		})
	}
}

func TestLiveClearReleasesSlowClose(t *testing.T) {
	live := NewLive(Params{SlowCloseMS: retimeLatency})
	h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
	c := h.dial()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	live.Set(Params{})
	changed := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(2 * retimeLatency * time.Millisecond))
	if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
	if d := time.Since(changed); d > retimeBound {
		t.Fatalf("close arrived %v after clearing slow_close, want within %v", d, retimeBound)
	}
	h.result()
}
