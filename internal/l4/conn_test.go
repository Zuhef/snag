package l4

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// wrapServer accepts one loopback connection, wraps it and hands it to fn.
// It returns the client side.
func wrapServer(t *testing.T, src ParamsSource, opts Options, fn func(*Conn)) (*net.TCPConn, <-chan struct{}) {
	t.Helper()
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wc := WrapConn(ctx, c, src, Up, Down, opts)
		fn(wc)
		_ = wc.Close()
		<-wc.Done()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("wrapped conn handler did not finish")
		}
	})
	return c.(*net.TCPConn), finished
}

func TestConnEchoByteIdentical(t *testing.T) {
	c, _ := wrapServer(t, Static{}, Options{}, func(wc *Conn) {
		_, _ = io.Copy(wc, wc)
		_ = wc.CloseWrite()
	})
	payload := randomPayload(21, 1<<20)
	got := roundTrip(t, c, payload, 21)
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo differs: got %d bytes", len(got))
	}
}

func TestConnWriteLatencyFlushOnClose(t *testing.T) {
	statsc := make(chan Stats, 1)
	c, finished := wrapServer(t, Static{Down: DirParams{LatencyMS: 150}}, Options{}, func(wc *Conn) {
		if _, err := wc.Write([]byte("hello")); err != nil {
			t.Errorf("write: %v", err)
		}
		_ = wc.Close()
		if _, err := wc.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("write after close: %v", err)
		}
		<-wc.Done()
		statsc <- wc.Stats()
	})
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "hello" {
		t.Fatalf("got %q, %v", b, err)
	}
	if d := time.Since(start); d < 140*time.Millisecond || d > 400*time.Millisecond {
		t.Fatalf("data arrived after %v, want about 150ms", d)
	}
	<-finished
	st := <-statsc
	if st.End != EndClosed || st.BytesDown != 5 || st.Faults.Delayed != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestConnReadDeadline(t *testing.T) {
	type res struct {
		first, second error
		data          byte
		at            time.Duration
	}
	out := make(chan res, 1)
	written := make(chan time.Time, 1)
	c, _ := wrapServer(t, Static{Up: DirParams{LatencyMS: 300}}, Options{}, func(wc *Conn) {
		var r res
		w := <-written
		_ = wc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		buf := make([]byte, 1)
		_, r.first = wc.Read(buf)
		_ = wc.SetReadDeadline(time.Time{})
		_, r.second = wc.Read(buf)
		r.data = buf[0]
		r.at = time.Since(w)
		out <- r
	})
	written <- time.Now()
	if _, err := c.Write([]byte("z")); err != nil {
		t.Fatal(err)
	}
	r := <-out
	if !errors.Is(r.first, os.ErrDeadlineExceeded) || !isTimeout(r.first) {
		t.Fatalf("first read: %v, want deadline exceeded", r.first)
	}
	if r.second != nil || r.data != 'z' {
		t.Fatalf("second read: %q, %v", r.data, r.second)
	}
	if r.at < 290*time.Millisecond || r.at > 600*time.Millisecond {
		t.Fatalf("data read after %v, want about 300ms", r.at)
	}
}

func TestConnCloseUnblocksRead(t *testing.T) {
	errc := make(chan error, 1)
	c, _ := wrapServer(t, Static{}, Options{}, func(wc *Conn) {
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = wc.Close()
		}()
		_, err := wc.Read(make([]byte, 1))
		errc <- err
	})
	_ = c
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read: %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read was not unblocked by Close")
	}
}

func TestConnReset(t *testing.T) {
	errc := make(chan error, 1)
	c, _ := wrapServer(t, Static{Reset: ResetParams{Enabled: true, AfterMS: 100}}, Options{}, func(wc *Conn) {
		_, err := wc.Read(make([]byte, 1))
		errc <- err
	})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client read: %v, want ECONNRESET", err)
	}
	if err := <-errc; !errors.Is(err, ErrReset) {
		t.Fatalf("wrapped read: %v, want ErrReset", err)
	}
}

func TestConnReadLimit(t *testing.T) {
	type res struct {
		n   int
		err error
	}
	out := make(chan res, 1)
	c, _ := wrapServer(t, Static{Up: DirParams{LimitBytes: 10}}, Options{}, func(wc *Conn) {
		b, err := io.ReadAll(wc)
		out <- res{len(b), err}
	})
	if _, err := c.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	r := <-out
	if r.n != 10 || !errors.Is(r.err, ErrLimit) {
		t.Fatalf("read %d bytes, err %v; want 10, ErrLimit", r.n, r.err)
	}
}

func TestConnContextCancel(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- WrapConn(ctx, c, nil, Up, Down, Options{})
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	wc := <-accepted
	if wc == nil {
		t.Fatal("accept failed")
	}
	cancel()
	select {
	case <-wc.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("context cancel did not close the conn")
	}
	if _, err := wc.Write([]byte("x")); err == nil {
		t.Fatal("write after cancel succeeded")
	}
	if st := wc.Stats(); st.End != EndCanceled {
		t.Fatalf("end = %q", st.End)
	}
	_ = wc.Close()
}

func TestLaneDelayDistribution(t *testing.T) {
	s := &session{}
	l := newLane(s, Up, 1, 42)
	for range 10000 {
		d := l.delay(&DirParams{LatencyMS: 10, JitterMS: 50, Dist: DistNormal})
		if d < 0 {
			t.Fatalf("negative delay %v", d)
		}
		u := l.delay(&DirParams{LatencyMS: 100, JitterMS: 20})
		if u < 80*time.Millisecond || u > 120*time.Millisecond {
			t.Fatalf("uniform delay %v outside [80ms, 120ms]", u)
		}
	}
	if d := l.delay(&DirParams{LatencyMS: math.MaxInt64}); d != msDur(maxMS) {
		t.Fatalf("huge latency = %v", d)
	}
	if d := l.delay(&DirParams{LatencyMS: -5, JitterMS: -5}); d != 0 {
		t.Fatalf("negative params gave %v", d)
	}
}

func TestBucketRate(t *testing.T) {
	var b bucket
	const rate = 32000.0
	now := time.Unix(0, 0)
	sent := 0
	for sent < 64000 {
		n := bucketPiece(rate)
		now = now.Add(b.reserve(n, now, rate))
		sent += n
	}
	if el := now.Sub(time.Unix(0, 0)); el < 1950*time.Millisecond || el > 2050*time.Millisecond {
		t.Fatalf("64000 bytes at 32000 B/s took %v of simulated time", el)
	}
	if p := bucketPiece(1); p != 1 {
		t.Fatalf("piece at 1 B/s = %d", p)
	}
	if p := bucketPiece(1e12); p != chunkSize {
		t.Fatalf("piece at huge rate = %d", p)
	}
}

func TestLiveVersioning(t *testing.T) {
	var l Live
	if p, v := l.Params(); !p.IsZero() || v != 0 {
		t.Fatalf("zero Live = %+v, %d", p, v)
	}
	l.Set(Params{SlowCloseMS: 1})
	_, v1 := l.Params()
	l.Set(Params{SlowCloseMS: 2})
	p, v2 := l.Params()
	if v2 <= v1 || p.SlowCloseMS != 2 {
		t.Fatalf("versions %d -> %d, params %+v", v1, v2, p)
	}
	if corruptProb(math.NaN()) != 0 || corruptProb(250) != 1 || corruptProb(-1) != 0 {
		t.Fatal("corruptProb clamping")
	}
}
