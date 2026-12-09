package l4

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A FIN must travel through the latency like data does: a client that
// half-closes without sending anything is seen by the upstream only after
// the configured delay.
func TestPipeLatencyDelaysEOF(t *testing.T) {
	eofAfter := make(chan time.Duration, 1)
	accepted := make(chan time.Time, 1)
	h := newHarness(t, Static{Up: DirParams{LatencyMS: 300}}, Options{}, func(c net.Conn) {
		start := <-accepted
		_, _ = io.Copy(io.Discard, c)
		eofAfter <- time.Since(start)
	})
	c := h.dial()
	accepted <- time.Now()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	d := <-eofAfter
	if d < 290*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("upstream saw EOF after %v, want about 300ms", d)
	}
	_, _ = io.Copy(io.Discard, c)
	if r := h.result(); r.err != nil {
		t.Fatalf("Pipe: %v", r.err)
	}
}

// The FIN after data must keep its own spacing: data at t=0 and FIN at
// t=200ms through 300ms latency arrive at about 300ms and 500ms.
func TestPipeLatencyKeepsEOFSpacing(t *testing.T) {
	type res struct{ data, eof time.Duration }
	out := make(chan res, 1)
	sent := make(chan time.Time, 1)
	h := newHarness(t, Static{Up: DirParams{LatencyMS: 300}}, Options{}, func(c net.Conn) {
		start := <-sent
		var r res
		if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
			r.data = time.Since(start)
		}
		_, _ = io.Copy(io.Discard, c)
		r.eof = time.Since(start)
		out <- r
	})
	c := h.dial()
	sent <- time.Now()
	if _, err := c.Write([]byte("d")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	r := <-out
	if r.data < 290*time.Millisecond || r.data > 450*time.Millisecond {
		t.Fatalf("data after %v, want about 300ms", r.data)
	}
	if r.eof < 490*time.Millisecond || r.eof > 700*time.Millisecond {
		t.Fatalf("EOF after %v, want about 500ms", r.eof)
	}
	_, _ = io.Copy(io.Discard, c)
	_ = h.result()
}

func TestConnLatencyDelaysEOF(t *testing.T) {
	res := make(chan time.Duration, 1)
	sent := make(chan time.Time, 1)
	c, _ := wrapServer(t, Static{Up: DirParams{LatencyMS: 300}}, Options{}, func(wc *Conn) {
		start := <-sent
		_, _ = io.Copy(io.Discard, wc)
		res <- time.Since(start)
	})
	sent <- time.Now()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if d := <-res; d < 290*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("wrapped Read saw EOF after %v, want about 300ms", d)
	}
}

// corruptOnce sends payload through a wrapped conn's write lane with the
// given seed and returns what the peer received. One Write of at most one
// chunk is one chunk, so the RNG draws do not depend on read boundaries.
func corruptOnce(t *testing.T, seed uint64, payload []byte) []byte {
	t.Helper()
	p := Static{Down: DirParams{CorruptPercent: 50}}
	c, finished := wrapServer(t, p, Options{Seed: seed}, func(wc *Conn) {
		for off := 0; off < len(payload); off += 1000 {
			if _, err := wc.Write(payload[off:min(off+1000, len(payload))]); err != nil {
				t.Errorf("write: %v", err)
				return
			}
		}
	})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	<-finished
	return got
}

func TestCorruptSeedReproducible(t *testing.T) {
	payload := randomPayload(5, 100_000)
	a := corruptOnce(t, 77, payload)
	b := corruptOnce(t, 77, payload)
	c := corruptOnce(t, 78, payload)
	if len(a) != len(payload) || len(b) != len(payload) || len(c) != len(payload) {
		t.Fatalf("lengths %d %d %d, want %d", len(a), len(b), len(c), len(payload))
	}
	if bytes.Equal(a, payload) {
		t.Fatal("nothing was corrupted")
	}
	if !bytes.Equal(a, b) {
		t.Fatal("same seed produced different corruption")
	}
	if bytes.Equal(a, c) {
		t.Fatal("different seeds produced identical corruption")
	}
	diff := 0
	for i := range a {
		if a[i] != payload[i] {
			diff++
		}
	}
	// 100 chunks at 50%: far outside [20, 80] means the percentage is wrong.
	if diff < 20 || diff > 80 {
		t.Fatalf("%d of 100 chunks corrupted at 50%%", diff)
	}
}

// Conns without CloseWrite (net.Pipe) end the relay once one direction has
// drained instead of hanging.
func TestPipeWithoutCloseWrite(t *testing.T) {
	clientApp, client := net.Pipe()
	upstream, upstreamApp := net.Pipe()
	defer clientApp.Close()
	defer upstreamApp.Close()
	go func() {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(upstreamApp, buf); err == nil {
			_, _ = upstreamApp.Write(append([]byte("re:"), buf...))
		}
		_ = upstreamApp.Close()
	}()
	type res struct {
		st  Stats
		err error
	}
	done := make(chan res, 1)
	go func() {
		st, err := Pipe(context.Background(), client, upstream, Static{Down: DirParams{LatencyMS: 20}}, Options{})
		done <- res{st, err}
	}()
	if _, err := clientApp.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = clientApp.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(clientApp)
	if err != nil || string(got) != "re:hello" {
		t.Fatalf("got %q, %v", got, err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.st.End != EndEOF {
			t.Fatalf("Pipe = %v, %q", r.err, r.st.End)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Pipe did not return")
	}
}

// reset_peer reaches the TCP socket through wrappers exposing NetConn.
func TestPipeResetThroughWrapper(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	upLn := listen(t)
	defer upLn.Close()
	go func() {
		c, err := upLn.Accept()
		if err == nil {
			_, _ = io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	done := make(chan Stats, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- Stats{}
			return
		}
		u, err := net.Dial("tcp", upLn.Addr().String())
		if err != nil {
			c.Close()
			done <- Stats{}
			return
		}
		wc := WrapConn(context.Background(), c, Static{}, Up, Down, Options{})
		st, _ := Pipe(context.Background(), wc, u, Static{Reset: ResetParams{Enabled: true, AfterMS: 50}}, Options{})
		<-wc.Done()
		done <- st
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client read: %v, want ECONNRESET", err)
	}
	if st := <-done; st.End != EndReset {
		t.Fatalf("end = %q, want reset", st.End)
	}
}

// Canceling ctx interrupts a slow close and a stall promptly and closes
// the upstream connection too.
func TestPipeCancelInterruptsWaits(t *testing.T) {
	for name, p := range map[string]Params{
		"slow_close": {SlowCloseMS: 60_000},
		"stall":      {Up: DirParams{Stall: StallParams{Enabled: true}}, Down: DirParams{Stall: StallParams{Enabled: true}}},
		"latency":    {Up: DirParams{LatencyMS: 60_000}},
	} {
		t.Run(name, func(t *testing.T) {
			upClosed := make(chan struct{})
			h := newHarness(t, Static(p), Options{}, func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
				close(upClosed)
			})
			c := h.dial()
			_, _ = c.Write([]byte("x"))
			_ = c.CloseWrite()
			time.Sleep(50 * time.Millisecond)
			start := time.Now()
			h.cancel()
			r := h.result()
			if !errors.Is(r.err, context.Canceled) {
				t.Fatalf("Pipe err = %v", r.err)
			}
			select {
			case <-upClosed:
			case <-time.After(2 * time.Second):
				t.Fatal("upstream was not closed")
			}
			if d := time.Since(start); d > time.Second {
				t.Fatalf("cancel took %v", d)
			}
		})
	}
}

// CloseWrite on a wrapped conn sends FIN after the queued data while the
// read side keeps working.
func TestConnCloseWriteKeepsReading(t *testing.T) {
	got := make(chan string, 1)
	c, _ := wrapServer(t, Static{Down: DirParams{LatencyMS: 30}}, Options{}, func(wc *Conn) {
		if _, err := wc.Write([]byte("hi")); err != nil {
			t.Errorf("write: %v", err)
		}
		if err := wc.CloseWrite(); err != nil {
			t.Errorf("close write: %v", err)
		}
		if _, err := wc.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("write after CloseWrite: %v", err)
		}
		b, err := io.ReadAll(wc)
		if err != nil {
			t.Errorf("read: %v", err)
		}
		got <- string(b)
	})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "hi" {
		t.Fatalf("client got %q, %v", b, err)
	}
	if _, err := c.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	if s := <-got; s != "after" {
		t.Fatalf("wrapped read %q", s)
	}
}

func TestConnWriteLimit(t *testing.T) {
	errc := make(chan error, 1)
	c, _ := wrapServer(t, Static{Down: DirParams{LimitBytes: 10}}, Options{}, func(wc *Conn) {
		if _, err := wc.Write(make([]byte, 100)); err != nil {
			errc <- err
			return
		}
		<-wc.Done()
		_, err := wc.Write([]byte("x"))
		errc <- err
	})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	if len(b) != 10 {
		t.Fatalf("client got %d bytes, want 10", len(b))
	}
	if err := <-errc; !errors.Is(err, ErrLimit) {
		t.Fatalf("write after limit: %v, want ErrLimit", err)
	}
}

func TestConnStallTimeout(t *testing.T) {
	errc := make(chan error, 1)
	p := Static{Up: DirParams{Stall: StallParams{Enabled: true, CloseAfterMS: 100}}}
	c, _ := wrapServer(t, p, Options{}, func(wc *Conn) {
		_, err := wc.Read(make([]byte, 1))
		errc <- err
	})
	_, _ = c.Write([]byte("held"))
	select {
	case err := <-errc:
		if !errors.Is(err, ErrStallTimeout) {
			t.Fatalf("read: %v, want ErrStallTimeout", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stall timeout did not fire")
	}
}

func TestOnFaultEvents(t *testing.T) {
	var mu sync.Mutex
	seen := map[FaultKind]int{}
	opts := Options{OnFault: func(e FaultEvent) {
		mu.Lock()
		seen[e.Kind]++
		mu.Unlock()
	}}
	p := Params{
		Down: DirParams{
			LatencyMS:      5,
			BandwidthKbps:  100_000,
			Slicer:         SlicerParams{AvgBytes: 500},
			CorruptPercent: 100,
			LimitBytes:     20_000,
		},
		SlowCloseMS: 10,
	}
	h := newHarness(t, Static(p), opts, func(c net.Conn) {
		_, _ = c.Write(make([]byte, 50_000))
		_, _ = io.Copy(io.Discard, c)
	})
	c := h.dial()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	if len(b) != 20_000 {
		t.Fatalf("client got %d bytes, want 20000", len(b))
	}
	r := h.result()
	if r.stats.End != EndLimit {
		t.Fatalf("end = %q", r.stats.End)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, k := range []FaultKind{FaultLatency, FaultBandwidth, FaultSlicer, FaultLimit, FaultSlowClose} {
		if seen[k] != 1 {
			t.Errorf("%s reported %d times, want 1 (all: %v)", k, seen[k], seen)
		}
	}
	if int64(seen[FaultCorrupt]) != r.stats.Faults.Corrupted || seen[FaultCorrupt] == 0 {
		t.Errorf("corrupt events %d, counter %d", seen[FaultCorrupt], r.stats.Faults.Corrupted)
	}
}

// Arbitrary, hostile parameters changed live while data flows must never
// panic or wedge the relay; canceling still ends it.
func TestPipeHostileLiveParams(t *testing.T) {
	live := NewLive(Params{})
	h := newHarness(t, live, Options{PollInterval: time.Nanosecond}, echo)
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(vals ...int64) int64 { return vals[rng.IntN(len(vals))] }
	dir := func() DirParams {
		return DirParams{
			LatencyMS:      pick(0, -1, 1, 3, math.MinInt64),
			JitterMS:       pick(0, -5, 2, math.MaxInt64),
			Dist:           Dist(rng.IntN(4)),
			BandwidthKbps:  pick(0, -1, 1, 50_000, math.MaxInt64),
			Slicer:         SlicerParams{AvgBytes: int(pick(0, -3, 1, 100, math.MaxInt32)), VarBytes: int(pick(0, -1, 50, math.MaxInt32)), DelayUS: pick(0, -1, 100, math.MaxInt64)},
			LimitBytes:     pick(0, 0, 0, -1, math.MaxInt64),
			CorruptPercent: []float64{0, -1, 1e9, math.NaN(), math.Inf(1), 30}[rng.IntN(6)],
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
			}
			p := Params{Up: dir(), Down: dir(), SlowCloseMS: pick(0, -1, math.MaxInt64)}
			// Huge latency or bandwidth of a few bytes would legitimately
			// hold data for a long time; keep the stream moving by
			// resetting to zero half of the time.
			if rng.IntN(2) == 0 {
				p = Params{}
			}
			live.Set(p)
		}
	}()
	for i := range 4 {
		c := h.dial()
		go func() {
			p := randomPayload(uint64(i), 256<<10)
			_, _ = c.Write(p)
			_ = c.CloseWrite()
		}()
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = io.Copy(io.Discard, c)
	}
	close(stop)
	wg.Wait()
	h.cancel()
	for range 4 {
		_ = h.result()
	}
}

// FuzzLaneParams drives one lane in memory with arbitrary parameters. It
// must never panic, never deliver more bytes than were sent, and deliver
// them unchanged when corruption is off. Waits are cut short by a deadline.
func FuzzLaneParams(f *testing.F) {
	f.Add(int64(0), int64(0), uint8(0), int64(0), 0, 0, int64(0), int64(0), 0.0, false, int64(0), uint64(1), 5000)
	f.Add(int64(1), int64(5), uint8(1), int64(8), 10, 20, int64(1), int64(100), 50.0, false, int64(0), uint64(2), 70000)
	f.Add(int64(-1), int64(math.MaxInt64), uint8(9), int64(math.MaxInt64), -5, math.MaxInt32, int64(-1), int64(-1), math.NaN(), true, int64(math.MinInt64), uint64(0), 1)
	f.Fuzz(func(t *testing.T, lat, jit int64, dist uint8, kbps int64, avg, vari int, delayUS, limit int64, corrupt float64, stall bool, stallAfter int64, seed uint64, size int) {
		size = min(max(size, 1), 4*chunkSize)
		dp := DirParams{
			LatencyMS: lat, JitterMS: jit, Dist: Dist(dist), BandwidthKbps: kbps,
			Slicer:     SlicerParams{AvgBytes: avg, VarBytes: vari, DelayUS: delayUS},
			LimitBytes: limit, CorruptPercent: corrupt,
			Stall: StallParams{Enabled: stall, AfterMS: stallAfter},
		}
		s := newSession(context.Background(), nil, nil, Static{Up: dp}, Options{Seed: seed})
		l := s.addLane(Up)
		payload := randomPayload(seed, size)
		for off := 0; off < size; off += chunkSize {
			n := min(chunkSize, size-off)
			buf := getBuf(n)
			copy(*buf, payload[off:off+n])
			if err := l.enqueue(buf, n, stops{}); err != nil {
				t.Fatalf("enqueue: %v", err)
			}
		}
		l.closeProducer()

		dl := make(chan struct{})
		timer := time.AfterFunc(5*time.Millisecond, func() { close(dl) })
		defer timer.Stop()
		st := stops{done: s.done, dl: dl}
		var got []byte
		for {
			piece, err := l.next(st)
			if err != nil {
				break
			}
			got = append(got, piece...)
			if l.consumed(len(piece)) != nil {
				break
			}
		}
		l.release()
		if len(got) > size {
			t.Fatalf("delivered %d bytes of %d", len(got), size)
		}
		if limit > 0 && int64(len(got)) > limit {
			t.Fatalf("delivered %d bytes past limit %d", len(got), limit)
		}
		if corruptProb(corrupt) == 0 && !bytes.Equal(got, payload[:len(got)]) {
			t.Fatal("bytes changed without corruption")
		}
	})
}
