package l4

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

// roundTrip writes payload in random-sized pieces, half-closes and returns
// everything read back.
func roundTrip(t *testing.T, c *net.TCPConn, payload []byte, seed uint64) []byte {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 7))
	werr := make(chan error, 1)
	go func() {
		p := payload
		for len(p) > 0 {
			n := min(len(p), 1+rng.IntN(64<<10))
			if _, err := c.Write(p[:n]); err != nil {
				werr <- err
				return
			}
			p = p[n:]
		}
		werr <- c.CloseWrite()
	}()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	return got
}

func randomPayload(seed uint64, n int) []byte {
	rng := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		v := rng.Uint64()
		for j := 0; j < 8 && i+j < n; j++ {
			b[i+j] = byte(v >> (8 * j))
		}
	}
	return b
}

func TestPipeZeroParamsByteIdentical(t *testing.T) {
	h := newHarness(t, Static{}, Options{}, echo)
	for _, seed := range []uint64{1, 2, 3} {
		payload := randomPayload(seed, 5<<20)
		got := roundTrip(t, h.dial(), payload, seed)
		if !bytes.Equal(got, payload) {
			t.Fatalf("seed %d: echoed payload differs (got %d bytes, want %d)", seed, len(got), len(payload))
		}
		r := h.result()
		if r.err != nil {
			t.Fatalf("seed %d: Pipe error: %v", seed, r.err)
		}
		if r.stats.End != EndEOF {
			t.Fatalf("seed %d: end = %q, want eof", seed, r.stats.End)
		}
		if r.stats.BytesUp != int64(len(payload)) || r.stats.BytesDown != int64(len(payload)) {
			t.Fatalf("seed %d: bytes up/down = %d/%d, want %d", seed, r.stats.BytesUp, r.stats.BytesDown, len(payload))
		}
		if r.stats.Faults != (FaultCounts{}) {
			t.Fatalf("seed %d: unexpected faults %+v", seed, r.stats.Faults)
		}
	}
}

// Shaping that must not alter content: jittered latency, slicing and a
// generous bandwidth cap, in both directions.
func TestPipeShapedByteIdentical(t *testing.T) {
	dp := DirParams{
		LatencyMS:     2,
		JitterMS:      5,
		Dist:          DistNormal,
		BandwidthKbps: 400_000,
		Slicer:        SlicerParams{AvgBytes: 4096, VarBytes: 4000},
	}
	h := newHarness(t, Static{Up: dp, Down: dp}, Options{Seed: 9}, echo)
	for _, seed := range []uint64{4, 5} {
		payload := randomPayload(seed, 512<<10)
		got := roundTrip(t, h.dial(), payload, seed)
		if !bytes.Equal(got, payload) {
			t.Fatalf("seed %d: shaped echo differs", seed)
		}
		r := h.result()
		if r.err != nil || r.stats.End != EndEOF {
			t.Fatalf("seed %d: Pipe = %v, %q", seed, r.err, r.stats.End)
		}
		if r.stats.Faults.Sliced == 0 || r.stats.Faults.Delayed == 0 {
			t.Fatalf("seed %d: expected slicing and latency, got %+v", seed, r.stats.Faults)
		}
	}
}

func TestPipeLatency(t *testing.T) {
	h := newHarness(t, Static{Up: DirParams{LatencyMS: 60}, Down: DirParams{LatencyMS: 40}}, Options{}, echo)
	c := h.dial()
	for range 3 {
		d := rtt(t, c)
		if d < 100*time.Millisecond || d >= 250*time.Millisecond {
			t.Fatalf("rtt = %v, want [100ms, 250ms)", d)
		}
	}
}

// Latency must delay each chunk, not serialise them: ten messages sent
// 20ms apart through a 200ms delay arrive about 200ms after each was sent.
func TestPipeLatencyPreservesThroughput(t *testing.T) {
	const lat = 200 * time.Millisecond
	h := newHarness(t, Static{Up: DirParams{LatencyMS: 200}}, Options{}, echo)
	c := h.dial()
	const n = 10
	sent := make([]time.Time, n)
	go func() {
		for i := range n {
			sent[i] = time.Now()
			if _, err := c.Write([]byte{byte(i)}); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	buf := make([]byte, 1)
	for i := range n {
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if buf[0] != byte(i) {
			t.Fatalf("message %d arrived out of order: %d", i, buf[0])
		}
	}
	total := time.Since(start)
	if total < lat+9*20*time.Millisecond-10*time.Millisecond || total > lat+9*20*time.Millisecond+150*time.Millisecond {
		t.Fatalf("total = %v, want about %v", total, lat+180*time.Millisecond)
	}
}

// Many tiny writes in one latency window must each keep their own delay;
// small chunks must not exhaust the queue.
func TestPipeLatencyChattyTraffic(t *testing.T) {
	const lat = 300 * time.Millisecond
	h := newHarness(t, Static{Up: DirParams{LatencyMS: 300}}, Options{}, echo)
	c := h.dial()
	const n = 80
	var mu sync.Mutex
	sent := make([]time.Time, n)
	go func() {
		for i := range n {
			mu.Lock()
			sent[i] = time.Now()
			mu.Unlock()
			if _, err := c.Write([]byte{byte(i)}); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1)
	for i := range n {
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		// Reads may coalesce, so check every byte's delay individually.
		got := int(buf[0])
		mu.Lock()
		d := time.Since(sent[got])
		mu.Unlock()
		if got != i {
			t.Fatalf("message %d arrived out of order: %d", i, got)
		}
		if d < lat-5*time.Millisecond || d >= lat+150*time.Millisecond {
			t.Fatalf("message %d delayed %v, want [%v, %v)", i, d, lat, lat+150*time.Millisecond)
		}
	}
}

func TestPipeBandwidth(t *testing.T) {
	const size = 64 << 10
	const kbps = 256
	want := time.Duration(float64(size*8) / (kbps * 1000) * float64(time.Second))
	lo, hi := want*3/4, want*5/4

	upDur := make(chan time.Duration, 1)
	h := newHarness(t, Static{Up: DirParams{BandwidthKbps: kbps}, Down: DirParams{BandwidthKbps: kbps}}, Options{}, func(c net.Conn) {
		go func() { _, _ = c.Write(make([]byte, size)) }()
		start := time.Now()
		n, _ := io.CopyN(io.Discard, c, size)
		if n == size {
			upDur <- time.Since(start)
		} else {
			upDur <- 0
		}
		_, _ = io.Copy(io.Discard, c)
	})
	c := h.dial()
	start := time.Now()
	go func() { _, _ = c.Write(make([]byte, size)) }()
	if _, err := io.CopyN(io.Discard, c, size); err != nil {
		t.Fatalf("read down: %v", err)
	}
	down := time.Since(start)
	up := <-upDur
	if down < lo || down > hi {
		t.Errorf("down: 64KiB at 256kbps took %v, want %v..%v", down, lo, hi)
	}
	if up < lo || up > hi {
		t.Errorf("up: 64KiB at 256kbps took %v, want %v..%v", up, lo, hi)
	}
	c.Close()
	r := h.result()
	if r.stats.Faults.Throttled == 0 {
		t.Errorf("throttled count is zero")
	}
}

func TestPipeLiveParamChange(t *testing.T) {
	live := NewLive(Params{})
	h := newHarness(t, live, Options{}, echo)
	c := h.dial()
	if d := rtt(t, c); d > 50*time.Millisecond {
		t.Fatalf("baseline rtt = %v", d)
	}
	live.Set(Params{Up: DirParams{LatencyMS: 150}})
	if d := rtt(t, c); d < 150*time.Millisecond || d > 300*time.Millisecond {
		t.Fatalf("rtt after raising latency = %v, want [150ms, 300ms]", d)
	}
	live.Set(Params{})
	if d := rtt(t, c); d > 50*time.Millisecond {
		t.Fatalf("rtt after clearing latency = %v", d)
	}
	// Bandwidth applies mid-stream as well.
	live.Set(Params{Down: DirParams{BandwidthKbps: 80}}) // 10,000 B/s
	start := time.Now()
	if _, err := c.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 375*time.Millisecond || d > 700*time.Millisecond {
		t.Fatalf("5000 bytes at 80kbps took %v, want about 500ms", d)
	}
}

func TestPipeStall(t *testing.T) {
	live := NewLive(Params{Up: DirParams{Stall: StallParams{Enabled: true, AfterMS: 200}}})
	h := newHarness(t, live, Options{PollInterval: 20 * time.Millisecond}, echo)
	c := h.dial()
	if d := rtt(t, c); d > 100*time.Millisecond {
		t.Fatalf("rtt before stall = %v", d)
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := c.Write([]byte("p")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); !isTimeout(err) {
		t.Fatalf("read during stall: err = %v, want timeout", err)
	}
	// Lifting the stall delivers the held data on the same connection.
	live.Set(Params{})
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 'p' {
		t.Fatalf("read after stall: %q, %v", buf, err)
	}
	c.Close()
	r := h.result()
	if r.stats.Faults.Stalls != 1 {
		t.Fatalf("stalls = %d, want 1", r.stats.Faults.Stalls)
	}
}

func TestPipeStallCloseAfter(t *testing.T) {
	p := Params{Down: DirParams{Stall: StallParams{Enabled: true, CloseAfterMS: 300}}}
	h := newHarness(t, Static(p), Options{}, echo)
	c := h.dial()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	d := time.Since(start)
	if err == nil || isTimeout(err) {
		t.Fatalf("read: err = %v, want connection closed", err)
	}
	if d < 290*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("closed after %v, want about 300ms", d)
	}
	r := h.result()
	if r.err != nil || r.stats.End != EndStallTimeout || r.stats.Faults.StallTimeouts != 1 {
		t.Fatalf("result = %v, %+v", r.err, r.stats)
	}
}

func TestPipeResetPeer(t *testing.T) {
	h := newHarness(t, Static{Reset: ResetParams{Enabled: true, AfterMS: 200}}, Options{}, echo)
	c := h.dial()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	d := time.Since(start)
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read: err = %v, want ECONNRESET", err)
	}
	if d < 190*time.Millisecond || d > 450*time.Millisecond {
		t.Fatalf("reset after %v, want about 200ms", d)
	}
	r := h.result()
	if r.err != nil || r.stats.End != EndReset || r.stats.Faults.Resets != 1 {
		t.Fatalf("result = %v, %+v", r.err, r.stats)
	}
}

func TestPipeLimitData(t *testing.T) {
	t.Run("up", func(t *testing.T) {
		got := make(chan int, 1)
		h := newHarness(t, Static{Up: DirParams{LimitBytes: 1000}}, Options{}, func(c net.Conn) {
			n, _ := io.Copy(io.Discard, c)
			got <- int(n)
		})
		c := h.dial()
		if _, err := c.Write(make([]byte, 5000)); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
			t.Fatalf("client read: err = %v, want closed connection", err)
		}
		if n := <-got; n != 1000 {
			t.Fatalf("upstream received %d bytes, want 1000", n)
		}
		r := h.result()
		if r.err != nil || r.stats.End != EndLimit || r.stats.BytesUp != 1000 || r.stats.Faults.Limits != 1 {
			t.Fatalf("result = %v, %+v", r.err, r.stats)
		}
	})
	t.Run("down", func(t *testing.T) {
		h := newHarness(t, Static{Down: DirParams{LimitBytes: 1000}}, Options{}, func(c net.Conn) {
			_, _ = c.Write(make([]byte, 5000))
			_, _ = io.Copy(io.Discard, c)
		})
		c := h.dial()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		if err != nil || len(b) != 1000 {
			t.Fatalf("client read %d bytes, err %v; want 1000, nil", len(b), err)
		}
		r := h.result()
		if r.err != nil || r.stats.End != EndLimit || r.stats.BytesDown != 1000 {
			t.Fatalf("result = %v, %+v", r.err, r.stats)
		}
	})
}

func TestPipeSlowClose(t *testing.T) {
	h := newHarness(t, Static{SlowCloseMS: 300}, Options{}, func(c net.Conn) {
		_, _ = c.Write([]byte("hello"))
	})
	c := h.dial()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	got := time.Now()
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("read after data: %v, want EOF", err)
	}
	if d := time.Since(got); d < 280*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("EOF after %v, want about 300ms", d)
	}
	c.Close()
	r := h.result()
	if r.stats.Faults.SlowCloses != 1 {
		t.Fatalf("slow closes = %d, want 1", r.stats.Faults.SlowCloses)
	}
}

func TestPipeCorrupt(t *testing.T) {
	recv := make(chan []byte, 1)
	h := newHarness(t, Static{Up: DirParams{CorruptPercent: 100}}, Options{Seed: 3}, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		recv <- b
	})
	payload := randomPayload(11, 200<<10)
	c := h.dial()
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	got := <-recv
	_, _ = io.Copy(io.Discard, c)
	r := h.result()
	if len(got) != len(payload) {
		t.Fatalf("received %d bytes, want %d", len(got), len(payload))
	}
	diff := 0
	for i := range got {
		if got[i] != payload[i] {
			diff++
		}
	}
	if diff == 0 || int64(diff) != r.stats.Faults.Corrupted {
		t.Fatalf("differing bytes = %d, corrupted chunks = %d", diff, r.stats.Faults.Corrupted)
	}
}

func TestPipeSlicer(t *testing.T) {
	h := newHarness(t, Static{Down: DirParams{Slicer: SlicerParams{AvgBytes: 100, DelayUS: 2000}}}, Options{}, func(c net.Conn) {
		_, _ = c.Write(make([]byte, 3000))
	})
	c := h.dial()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	buf := make([]byte, 64<<10)
	total, reads := 0, 0
	for {
		n, err := c.Read(buf)
		total += n
		if n > 0 {
			reads++
		}
		if err != nil {
			break
		}
	}
	if total != 3000 {
		t.Fatalf("received %d bytes, want 3000", total)
	}
	if d := time.Since(start); d < 55*time.Millisecond {
		t.Fatalf("30 slices with 2ms gaps took only %v", d)
	}
	if reads < 5 {
		t.Fatalf("only %d reads; data was not sliced", reads)
	}
	c.Close()
	r := h.result()
	if r.stats.Faults.Sliced == 0 {
		t.Fatalf("sliced count is zero")
	}
}

func TestPipeContextCancel(t *testing.T) {
	h := newHarness(t, Static{}, Options{}, echo)
	c := h.dial()
	_ = rtt(t, c)
	start := time.Now()
	h.cancel()
	r := h.result()
	if !errors.Is(r.err, context.Canceled) || r.stats.End != EndCanceled {
		t.Fatalf("result = %v, %q", r.err, r.stats.End)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("client read after cancel: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("cancel took %v", d)
	}
}

func TestPipeHalfClose(t *testing.T) {
	h := newHarness(t, Static{Down: DirParams{LatencyMS: 20}}, Options{}, func(c net.Conn) {
		req, _ := io.ReadAll(c) // returns at the client's half-close
		_, _ = c.Write(append([]byte("re:"), req...))
	})
	c := h.dial()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "re:ping" {
		t.Fatalf("got %q, %v", b, err)
	}
	r := h.result()
	if r.err != nil || r.stats.End != EndEOF {
		t.Fatalf("result = %v, %q", r.err, r.stats.End)
	}
}

func TestPipeNilConn(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	if _, err := Pipe(context.Background(), a, nil, nil, Options{}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("client conn was not closed")
	}
}

func waitGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines: %d, baseline %d\n%s", n, baseline, buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	baseline := runtime.NumGoroutine()
	func() {
		live := NewLive(Params{Up: DirParams{LatencyMS: 1}, Down: DirParams{BandwidthKbps: 1_000_000}})
		h := newHarness(t, live, Options{PollInterval: 10 * time.Millisecond}, echo)
		defer h.close()

		// WrapConn server: echoes through a shaped conn.
		wln := listen(t)
		var wwg sync.WaitGroup
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			for {
				c, err := wln.Accept()
				if err != nil {
					return
				}
				wwg.Add(1)
				go func() {
					defer wwg.Done()
					wc := WrapConn(h.ctx, c, live, Up, Down, Options{PollInterval: 10 * time.Millisecond})
					_, _ = io.Copy(wc, wc)
					_ = wc.Close()
					<-wc.Done()
				}()
			}
		}()
		defer func() {
			wln.Close()
			wwg.Wait()
		}()

		payload := randomPayload(1, 4096)
		var cwg sync.WaitGroup
		sem := make(chan struct{}, 25)
		for i := range 200 {
			cwg.Add(1)
			sem <- struct{}{}
			go func() {
				defer cwg.Done()
				defer func() { <-sem }()
				addr := h.proxyLn.Addr().String()
				if i%4 == 3 {
					addr = wln.Addr().String()
				}
				c, err := net.Dial("tcp", addr)
				if err != nil {
					t.Errorf("dial: %v", err)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if i%5 == 4 {
					// Abrupt close mid-stream.
					_, _ = c.Write(payload)
					return
				}
				if _, err := c.Write(payload); err != nil {
					t.Errorf("write: %v", err)
					return
				}
				_ = c.(*net.TCPConn).CloseWrite()
				b, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(b, payload) {
					t.Errorf("conn %d: echo mismatch (%d bytes, %v)", i, len(b), err)
				}
			}()
		}
		cwg.Wait()
		// Collect Pipe results for proxied conns (150 of 200).
		for range 150 {
			_ = h.result()
		}

		// Fault-driven exits: reset, limit, stall timeout and cancel.
		for _, p := range []Params{
			{Reset: ResetParams{Enabled: true}},
			{Up: DirParams{LimitBytes: 10}},
			{Down: DirParams{Stall: StallParams{Enabled: true, CloseAfterMS: 1}}},
			{SlowCloseMS: 1, Down: DirParams{LatencyMS: 1}},
		} {
			fh := newHarness(t, Static(p), Options{}, echo)
			// Faults may reset a connection before connect returns, so
			// dial errors are tolerated; every accepted conn yields a result.
			for range 5 {
				c, err := net.Dial("tcp", fh.proxyLn.Addr().String())
				if err == nil {
					_, _ = c.Write(payload)
					_ = c.(*net.TCPConn).CloseWrite()
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					_, _ = io.Copy(io.Discard, c)
					c.Close()
				}
				_ = fh.result()
			}
			for range 5 {
				if c, err := net.Dial("tcp", fh.proxyLn.Addr().String()); err == nil {
					defer c.Close()
				}
			}
			time.Sleep(20 * time.Millisecond)
			fh.close() // cancels the remaining Pipes
			for range 5 {
				_ = fh.result()
			}
		}
	}()
	waitGoroutines(t, baseline)
}

func BenchmarkPipeZeroParams(b *testing.B) {
	proxyLn, upLn := listen(b), listen(b)
	defer proxyLn.Close()
	defer upLn.Close()
	done := make(chan struct{})
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			close(done)
			return
		}
		_, _ = io.Copy(io.Discard, c)
		c.Close()
		close(done)
	}()
	piped := make(chan struct{})
	go func() {
		defer close(piped)
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		u, err := net.Dial("tcp", upLn.Addr().String())
		if err != nil {
			c.Close()
			return
		}
		_, _ = Pipe(context.Background(), c, u, Static{}, Options{})
	}()
	c, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, chunkSize)
	b.SetBytes(chunkSize)
	for b.Loop() {
		if _, err := c.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	_ = c.(*net.TCPConn).CloseWrite()
	<-done
	b.StopTimer()
	_, _ = io.Copy(io.Discard, c)
	<-piped
}
