package client_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// nextFrame returns the next frame for which match is true, failing the
// test if the stream ends or nothing matches before the deadline.
func nextFrame(t *testing.T, s *client.Stream, d time.Duration, match func(client.Frame) bool) client.Frame {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case f, ok := <-s.Frames():
			if !ok {
				t.Fatalf("stream ended: %v", s.Err())
			}
			if match(f) {
				return f
			}
		case <-timer.C:
			t.Fatal("no matching frame before the deadline")
		}
	}
}

func TestEventsStream(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	s, err := h.c.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	first := nextFrame(t, s, 5*time.Second, func(client.Frame) bool { return true })
	if first.Type != client.FrameState || first.Version != h.eng.Version() || first.Panic {
		t.Fatalf("first frame %+v", first)
	}
	st := nextFrame(t, s, 5*time.Second, func(f client.Frame) bool { return f.Type == client.FrameStats })
	if st.Stats == nil || st.Stats.Proxies == nil {
		t.Fatalf("stats frame %+v", st)
	}

	// A mutation produces a config event and a state frame.
	if _, err := h.c.SetPanic(ctx, true); err != nil {
		t.Fatal(err)
	}
	ev := nextFrame(t, s, 5*time.Second, func(f client.Frame) bool { return f.Type == client.FrameEvent })
	if ev.Event == nil || ev.Event.Kind != client.KindConfig {
		t.Fatalf("event frame %+v", ev)
	}
	sf := nextFrame(t, s, 5*time.Second, func(f client.Frame) bool { return f.Type == client.FrameState })
	if !sf.Panic {
		t.Fatalf("state frame %+v", sf)
	}

	// Close is quick, closes Frames and leaves no error.
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v", d)
	}
	for range s.Frames() {
	}
	if err := s.Err(); err != nil {
		t.Fatalf("Err after Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := s.SetFilter(ctx, client.Filter{}); err == nil {
		t.Fatal("SetFilter on a closed stream succeeded")
	}
}

func TestEventsFilter(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	s, err := h.c.Events(ctx, client.Filter{Proxy: "db", Kind: client.KindConnOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if f := s.Filter(); f.Kind != client.KindConnOpen {
		t.Fatalf("filter %+v", f)
	}

	// Generate both config events (filtered out) and connections until a
	// conn_open arrives; nothing else may be delivered as an event.
	deadline := time.Now().Add(10 * time.Second)
	got := false
	for !got && time.Now().Before(deadline) {
		if _, err := h.c.SetPanic(ctx, true); err != nil {
			t.Fatal(err)
		}
		h.dialProxy("db")
		timer := time.NewTimer(200 * time.Millisecond)
	drain:
		for {
			select {
			case f, ok := <-s.Frames():
				if !ok {
					t.Fatalf("stream ended: %v", s.Err())
				}
				if f.Type != client.FrameEvent {
					continue
				}
				if f.Event.Kind != client.KindConnOpen || f.Event.Proxy != "db" {
					t.Fatalf("filtered stream delivered %+v", f.Event)
				}
				got = true
				break drain
			case <-timer.C:
				break drain
			}
		}
		timer.Stop()
	}
	if !got {
		t.Fatal("no conn_open event")
	}

	// Switch to config events.
	if err := s.SetFilter(ctx, client.Filter{Kind: client.KindConfig}); err != nil {
		t.Fatal(err)
	}
	got = false
	on := false
	for !got && time.Now().Before(deadline.Add(10*time.Second)) {
		h.dialProxy("db")
		on = !on
		if _, err := h.c.SetPanic(ctx, on); err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(200 * time.Millisecond)
	drain2:
		for {
			select {
			case f, ok := <-s.Frames():
				if !ok {
					t.Fatalf("stream ended: %v", s.Err())
				}
				if f.Type != client.FrameEvent {
					continue
				}
				// Frames queued before SetFilter may still match the
				// old filter (documented); anything else is a bug.
				if f.Event.Kind == client.KindConnOpen && f.Event.Proxy == "db" {
					continue
				}
				if f.Event.Kind != client.KindConfig {
					t.Fatalf("config stream delivered %+v", f.Event)
				}
				got = true
				break drain2
			case <-timer.C:
				break drain2
			}
		}
		timer.Stop()
	}
	if !got {
		t.Fatal("no config event after SetFilter")
	}
}

func TestEventsContextCancel(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	s, err := h.c.Events(ctx, client.Filter{})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case _, ok := <-s.Frames():
			if ok {
				continue
			}
		case <-timer.C:
			t.Fatal("stream not closed after context cancel")
		}
		break
	}
	if err := s.Err(); err != nil {
		t.Fatalf("Err after cancel: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// A canceled context fails at once.
	if _, err := h.c.Events(ctx, client.Filter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Events with canceled ctx: %v", err)
	}
}

func TestEventsServerShutdown(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	s, err := h.c.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h.shutdown()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case _, ok := <-s.Frames():
			if ok {
				continue
			}
		case <-timer.C:
			t.Fatal("stream not closed after server shutdown")
		}
		break
	}
	if err := s.Err(); !errors.Is(err, client.ErrServerClosed) {
		t.Fatalf("Err after shutdown: %v", err)
	}
}

func TestEventsErrors(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	bad, err := client.New(h.base, "wrong-token-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	_, err = bad.Events(ctx, client.Filter{})
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != 401 {
		t.Fatalf("bad token: %#v", err)
	}

	// Over-long filter values are refused locally, before and after
	// connecting (the server would close the stream).
	long := strings.Repeat("a", client.MaxFilterValueBytes+1)
	if _, err := h.c.Events(ctx, client.Filter{Proxy: long}); err == nil {
		t.Fatal("over-long filter accepted")
	}
	s, err := h.c.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetFilter(ctx, client.Filter{Rule: long}); err == nil {
		t.Fatal("over-long SetFilter accepted")
	}
	if f := s.Filter(); f.Rule != "" {
		t.Fatalf("filter changed to %+v", f)
	}
	// The stream still works.
	if _, err := h.c.SetPanic(ctx, true); err != nil {
		t.Fatal(err)
	}
	nextFrame(t, s, 5*time.Second, func(f client.Frame) bool { return f.Type == client.FrameEvent })
}

func TestEventsSlowConsumerClose(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	s, err := h.c.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	// Fill the buffer without reading, then Close must still return.
	for range 300 {
		h.dialProxy("db")
	}
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("Close took %v", d)
	}
}

// SetFilter, Close and a consumer racing must not deadlock, panic or
// race, and Close must leave no goroutine behind.
func TestEventsConcurrentSetFilterClose(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	for range 5 {
		s, err := h.c.Events(ctx, client.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		consumed := make(chan struct{})
		go func() {
			defer close(consumed)
			for range s.Frames() {
			}
		}()
		setters := make(chan struct{})
		go func() {
			defer close(setters)
			kinds := []string{client.KindConfig, client.KindPass, ""}
			for i := 0; ; i++ {
				if err := s.SetFilter(ctx, client.Filter{Kind: kinds[i%len(kinds)]}); err != nil {
					return // closed
				}
			}
		}()
		if _, err := h.c.SetPanic(ctx, true); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_ = s.Close()
		}()
		_ = s.Close()
		for _, ch := range []chan struct{}{closed, consumed, setters} {
			select {
			case <-ch:
			case <-time.After(10 * time.Second):
				t.Fatal("stream did not shut down")
			}
		}
		if err := s.Err(); err != nil {
			t.Fatalf("Err after Close: %v", err)
		}
	}
}
