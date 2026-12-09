package l4

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fastCounter records what the fast path forwarded, per direction.
type fastCounter struct {
	direct [2]atomic.Int64
}

func (fc *fastCounter) total(d Direction) int64 { return fc.direct[d].Load() }

// watchFast installs testHookFast for the test.
func watchFast(t *testing.T) *fastCounter {
	t.Helper()
	fc := &fastCounter{}
	testHookFast = func(d Direction, n int64) { fc.direct[d].Add(n) }
	t.Cleanup(func() { testHookFast = nil })
	return fc
}

// exchange sends count messages of random sizes below one chunk through
// an echo connection, each after the echo of the previous one arrived, so
// that every message is a read of its own (the fast path's case), and
// checks the echoes. It returns the number of bytes sent (and echoed).
func exchange(t *testing.T, c net.Conn, count int, seed uint64) int64 {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 3))
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	got := make([]byte, chunkSize)
	var total int64
	for i := range count {
		msg := randomPayload(seed+uint64(i), 1+rng.IntN(chunkSize/2))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("message %d: write: %v", i, err)
		}
		if _, err := io.ReadFull(c, got[:len(msg)]); err != nil {
			t.Fatalf("message %d: read echo: %v", i, err)
		}
		if !bytes.Equal(got[:len(msg)], msg) {
			t.Fatalf("message %d: echo differs", i)
		}
		total += int64(len(msg))
	}
	return total
}

// TestPipeFastPathUnshaped checks that messages in a direction without
// shaping bypass the lane, that bulk data keeps it, and that every byte is
// delivered unchanged and counted in Stats.
func TestPipeFastPathUnshaped(t *testing.T) {
	fc := watchFast(t)
	h := newHarness(t, Static{}, Options{}, echo)
	c := h.dial()
	exchange(t, c, 500, 11)
	if fc.total(Down) == 0 || fc.total(Up) == 0 {
		t.Fatalf("fast path not taken by messages: up %d, down %d bytes", fc.total(Up), fc.total(Down))
	}
	msgUp, msgDown := fc.total(Up), fc.total(Down)
	payload := randomPayload(12, 8<<20)
	got := roundTrip(t, c, payload, 12)
	if !bytes.Equal(got, payload) {
		t.Fatalf("bulk echo: %d bytes (want %d), identical %v", len(got), len(payload), bytes.Equal(got, payload))
	}
	r := h.result()
	if r.err != nil || r.stats.End != EndEOF || r.stats.BytesUp != r.stats.BytesDown || r.stats.BytesUp != msgUp+int64(len(payload)) {
		t.Fatalf("result = %v, %+v (messages %d bytes, bulk %d)", r.err, r.stats, msgUp, len(payload))
	}
	if bulk := fc.total(Down) - msgDown; bulk >= int64(len(payload)) {
		t.Fatalf("bulk data bypassed the lane: %d of %d bytes", bulk, len(payload))
	}
	t.Logf("messages: up %d, down %d bytes direct; bulk: up %d, down %d of %d bytes direct",
		msgUp, msgDown, fc.total(Up)-msgUp, fc.total(Down)-msgDown, len(payload))
}

// TestPipeFastPathLimitAddedWhileBusy adds a data limit to a connection
// whose earlier traffic took the fast path, while a stream is flowing: the
// limit counts from the start of the connection, so exactly that many
// bytes arrive in total.
func TestPipeFastPathLimitAddedWhileBusy(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	chunk := randomPayload(22, 64<<10)
	h := newHarness(t, live, Options{}, func(c net.Conn) {
		// Echo the messages; once the client half-closed, stream. (A
		// client still writing would be reset when the limit closes the
		// connection, losing bytes it had not read yet.)
		_, _ = io.Copy(c, c)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
	c := h.dial()
	sent := exchange(t, c, 200, 21)
	if fc.total(Down) == 0 {
		t.Fatal("messages did not take the fast path")
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var read atomic.Int64
	read.Store(sent)
	done := make(chan error, 1)
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		buf := make([]byte, 256<<10)
		for {
			n, err := c.Read(buf)
			read.Add(int64(n))
			if err != nil {
				done <- err
				return
			}
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for read.Load() < 4<<20 {
		if time.Now().After(deadline) {
			t.Fatalf("stream delivered only %d bytes", read.Load())
		}
		time.Sleep(time.Millisecond)
	}
	// Whatever is in flight in the kernel, 64 MiB more is far ahead.
	limit := read.Load() + 64<<20
	live.Set(Params{Down: DirParams{LimitBytes: limit}})
	if err := <-done; err == nil || isTimeout(err) {
		t.Fatalf("client read ended with %v, want a closed connection", err)
	}
	r := h.result()
	if r.err != nil || r.stats.End != EndLimit || r.stats.BytesDown != limit || r.stats.Faults.Limits != 1 {
		t.Fatalf("result = %v, %+v (limit %d)", r.err, r.stats, limit)
	}
	if got := read.Load(); got != limit {
		t.Fatalf("client read %d bytes, want exactly the limit %d", got, limit)
	}
}

// TestPipeFastPathLatencyAddedWhileBusy adds latency to a direction whose
// messages take the fast path, after bulk traffic; the bytes read after
// the change are delayed.
func TestPipeFastPathLatencyAddedWhileBusy(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	h := newHarness(t, live, Options{}, echo)
	c := h.dial()
	payload := randomPayload(23, 8<<20)
	go func() { _, _ = c.Write(payload) }()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	before := fc.total(Down)
	exchange(t, c, 20, 24)
	if fc.total(Down) == before {
		t.Fatal("messages did not take the fast path")
	}
	live.Set(Params{Down: DirParams{LatencyMS: 200}})
	if d := rtt(t, c); d < 200*time.Millisecond {
		t.Fatalf("byte after adding 200ms latency arrived after %v", d)
	}
}

// roundTripPaced is roundTrip with pieces below one chunk and a short pause
// after each, so that reads are a mix of single pieces (the fast path's
// case) and pieces that queued up behind each other.
func roundTripPaced(t *testing.T, c *net.TCPConn, payload []byte, seed uint64) []byte {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 9))
	werr := make(chan error, 1)
	go func() {
		p := payload
		for len(p) > 0 {
			n := min(len(p), 1+rng.IntN(chunkSize/2))
			if _, err := c.Write(p[:n]); err != nil {
				werr <- err
				return
			}
			p = p[n:]
			time.Sleep(time.Duration(rng.IntN(100)) * time.Microsecond)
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

// TestPipeFastPathToggleIntegrity switches shaping on and off continuously
// while data flows both ways, so chunks keep moving between the fast path
// and the lane: every byte must arrive once and in order.
func TestPipeFastPathToggleIntegrity(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	h := newHarness(t, live, Options{PollInterval: time.Millisecond}, echo)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		shaped := []Params{
			{Up: DirParams{LatencyMS: 1}},
			{Down: DirParams{Slicer: SlicerParams{AvgBytes: 3000, VarBytes: 1000}}},
			{Up: DirParams{CorruptPercent: 0}, Down: DirParams{JitterMS: 1}},
			{Up: DirParams{BandwidthKbps: 2_000_000}, Down: DirParams{LatencyMS: 2}},
		}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(1+i%3) * time.Millisecond):
			}
			if i%2 == 0 {
				live.Set(Params{})
			} else {
				live.Set(shaped[(i/2)%len(shaped)])
			}
		}
	})
	defer func() { close(stop); wg.Wait() }()
	for _, seed := range []uint64{31, 32, 33} {
		payload := randomPayload(seed, 6<<20)
		c := h.dial()
		got := roundTripPaced(t, c, payload, seed)
		if !bytes.Equal(got, payload) {
			t.Fatalf("seed %d: echoed %d bytes (want %d), identical %v", seed, len(got), len(payload), bytes.Equal(got, payload))
		}
		r := h.result()
		if r.err != nil || r.stats.BytesUp != int64(len(payload)) || r.stats.BytesDown != int64(len(payload)) {
			t.Fatalf("seed %d: result = %v, %+v", seed, r.err, r.stats)
		}
	}
	if fc.total(Up) == 0 || fc.total(Down) == 0 {
		t.Fatalf("fast path never taken: up %d, down %d", fc.total(Up), fc.total(Down))
	}
	if all := int64(2 * 3 * 6 << 20); fc.total(Up)+fc.total(Down) >= all {
		t.Fatalf("the queued path was never taken")
	}
	t.Logf("fast path: up %d, down %d of %d bytes each way", fc.total(Up), fc.total(Down), 3*6<<20)
}

// TestPipeFastPathBandwidthAfterFast checks that a bandwidth cap set after
// fast-path traffic starts from an empty bucket, as it does after
// unshaped traffic on the queued path.
func TestPipeFastPathBandwidthAfterFast(t *testing.T) {
	fc := watchFast(t)
	live := NewLive(Params{})
	h := newHarness(t, live, Options{}, echo)
	c := h.dial()
	payload := randomPayload(41, 2<<20)
	go func() { _, _ = c.Write(payload) }()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	exchange(t, c, 20, 42)
	if fc.total(Down) == 0 {
		t.Fatal("echo did not take the fast path")
	}
	live.Set(Params{Down: DirParams{BandwidthKbps: 80}}) // 10,000 B/s
	start := time.Now()
	if _, err := c.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 375*time.Millisecond || d > 900*time.Millisecond {
		t.Fatalf("5000 bytes at 80kbps took %v, want about 500ms", d)
	}
}

// TestPipeFastPathNotForWrappedConns checks that connections other than
// plain TCP keep the queued path.
func TestPipeFastPathNotForWrappedConns(t *testing.T) {
	fc := watchFast(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s := newSession(nil, a, b, Static{}, Options{})
	l := s.addLane(Up)
	l.enableFast(a, b, "upstream")
	if l.fast != nil {
		t.Fatal("fast path enabled for net.Pipe connections")
	}
	if fc.total(Up) != 0 {
		t.Fatal("unexpected fast-path bytes")
	}
}
