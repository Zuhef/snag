package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/events"
)

// dialWSQuery dials /v1/events with a raw query string.
func (h *harness) dialWSQuery(ctx context.Context, rawQuery string) (*websocket.Conn, *http.Response, error) {
	return websocket.Dial(ctx, "ws://"+h.addr+"/v1/events?"+rawQuery, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + testToken}},
		HTTPClient: &http.Client{Transport: h.tr},
	})
}

// readEventsUntil reads frames until an event whose Detail is sentinel
// arrives and returns every event received, sentinel included. A dropped
// frame fails the test.
func readEventsUntil(t *testing.T, ctx context.Context, c *websocket.Conn, sentinel string) []events.Event {
	t.Helper()
	var out []events.Event
	for {
		f := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "event" || f.Type == "dropped" })
		if f.Type == "dropped" {
			t.Fatalf("dropped frame: %d events lost", f.N)
		}
		out = append(out, *f.Event)
		if f.Event.Detail == sentinel {
			return out
		}
	}
}

// The filter given as query parameters is in effect from the first event
// after the upgrade: nothing is lost and nothing unfiltered leaks.
func TestWebSocketInitialFilterNoGap(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	for i := range 50 {
		c, _, err := h.dialWSQuery(ctx, "proxy=wanted&kind=probe")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		// Publish the instant the upgrade completed, before reading
		// anything (not even the first state frame).
		bus.Publish(events.Event{Kind: "probe", Proxy: "other", Detail: "noise"})
		bus.Publish(events.Event{Kind: "probe", Proxy: "wanted", Detail: "first"})
		bus.Publish(events.Event{Kind: "other", Proxy: "wanted", Detail: "noise"})
		sentinel := fmt.Sprintf("end-%d", i)
		bus.Publish(events.Event{Kind: "probe", Proxy: "wanted", Detail: sentinel})
		got := readEventsUntil(t, ctx, c, sentinel)
		if len(got) != 2 || got[0].Detail != "first" {
			t.Fatalf("iteration %d: got %+v, want [first %s]", i, got, sentinel)
		}
		c.Close(websocket.StatusNormalClosure, "")
	}
}

// Filter changes neither lose nor duplicate events that match the new
// filter, and keep events in Seq order.
func TestWebSocketFilterSwapNoLossNoDup(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	for round := range 5 {
		c, _, err := h.dialWSQuery(ctx, "kind=probe")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
		// Both filters match every probe event, so every probe event
		// published after the dial must arrive exactly once whatever
		// moment the server swaps subscriptions.
		filters := []string{
			`{"type":"filter","rule":"r"}`,
			`{"type":"filter","kind":"probe"}`,
			`{"type":"filter","proxy":"p"}`,
		}
		var want []uint64
		for i := range 300 {
			if err := c.Write(ctx, websocket.MessageText, []byte(filters[i%len(filters)])); err != nil {
				t.Fatal(err)
			}
			bus.Publish(events.Event{Kind: "probe", Proxy: "p", Rule: "r", Detail: "probe"})
			want = append(want, lastSeq(bus))
		}
		sentinel := fmt.Sprintf("end-%d", round)
		bus.Publish(events.Event{Kind: "probe", Proxy: "p", Rule: "r", Detail: sentinel})
		want = append(want, lastSeq(bus))
		got := readEventsUntil(t, ctx, c, sentinel)
		var seqs []uint64
		for _, e := range got {
			seqs = append(seqs, e.Seq)
		}
		if !slices.Equal(seqs, want) {
			t.Fatalf("round %d: received seqs %v\nwant %v", round, seqs, want)
		}
		c.Close(websocket.StatusNormalClosure, "")
	}
}

func lastSeq(b *events.Bus) uint64 {
	r := b.Recent(events.Query{Limit: 1})
	return r[len(r)-1].Seq
}

// Invalid query filters are refused with 400 before the upgrade.
func TestWebSocketQueryFilterValidation(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	long := strings.Repeat("a", maxFilterLen+1)
	for _, q := range []string{
		"proxy=" + long, "rule=" + long, "kind=" + long,
		"proxy=a&proxy=b", "bogus=1", "proxy=%zz", "kind=x;y",
	} {
		_, res, err := h.dialWSQuery(ctx, q)
		if err == nil {
			t.Fatalf("%s accepted", q)
		}
		if res == nil || res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %v %v", q, res, err)
		}
		var body ErrorBody
		_ = json.NewDecoder(res.Body).Decode(&body)
		if strings.Contains(body.Error, long) || strings.Contains(body.Field, long) {
			t.Errorf("%s: error echoes the value: %+v", q, body)
		}
		if res.Header.Get("Content-Security-Policy") != ContentSecurityPolicy {
			t.Errorf("%s: 400 without CSP", q)
		}
	}
	// Refused before a WebSocket slot is taken.
	if n := len(h.srv.wsSlots); n != 0 {
		t.Errorf("%d WebSocket slots held", n)
	}
	// Exactly MaxLen and empty values are fine.
	ok := "proxy=" + url.QueryEscape(strings.Repeat("b", maxFilterLen)) + "&rule=&kind=fault"
	c, _, err := h.dialWSQuery(ctx, ok)
	if err != nil {
		t.Fatal(err)
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// mergeSwap merges the events left in the old subscription with those
// already in the new one.
func TestMergeSwap(t *testing.T) {
	ev := func(seq uint64) events.Event { return events.Event{Seq: seq} }
	// Old (proxy a) holds 1 2 5 6 8; new (proxy b, subscribed between 2
	// and 3) holds 3 4 5 7: 5 matched both, 3, 4 and 7 only the new one.
	old := []events.Event{ev(1), ev(2), ev(5), ev(6), ev(8)}
	nw := []events.Event{ev(3), ev(4), ev(5), ev(7)}
	got := mergeSwap(old, nw)
	var seqs []uint64
	for _, e := range got {
		seqs = append(seqs, e.Seq)
	}
	if want := []uint64{1, 2, 3, 4, 5, 6, 7, 8}; !slices.Equal(seqs, want) {
		t.Fatalf("merged %v, want %v", seqs, want)
	}
	if got := mergeSwap(nil, nil); len(got) != 0 {
		t.Fatalf("empty merge %v", got)
	}
	if got := mergeSwap(nil, nw); len(got) != len(nw) {
		t.Fatalf("one-sided merge %v", got)
	}
}

// swapSubscription keeps everything that matches the new filter from the
// moment it subscribes, bounds what it holds and survives a closed bus.
func TestSwapSubscription(t *testing.T) {
	bus, err := events.NewBus(events.Options{SubscriberBuffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	old := bus.Subscribe(events.Filter{Proxy: "a"})
	bus.Publish(events.Event{Proxy: "a", Kind: "x"}) // seq 1: old only
	bus.Publish(events.Event{Proxy: "b", Kind: "x"}) // seq 2: nobody
	sub, got, dropped := swapSubscription(bus, old, nil, events.Filter{Kind: "x"})
	if dropped != 0 || len(got) != 1 || got[0].Seq != 1 { // seq 2 matched neither
		t.Fatalf("got %+v dropped %d", got, dropped)
	}
	bus.Publish(events.Event{Proxy: "b", Kind: "x"}) // seq 3
	if ev := <-sub.C(); ev.Seq != 3 {
		t.Fatalf("next %+v", ev)
	}
	// Old's overflow is reported.
	for range 20 {
		bus.Publish(events.Event{Proxy: "b", Kind: "x"})
	}
	sub2, got, dropped := swapSubscription(bus, sub, nil, events.Filter{})
	if len(got) != 8 || dropped != 12 {
		t.Fatalf("len %d dropped %d", len(got), dropped)
	}
	// The pending bound: the oldest events beyond it are dropped.
	big := make([]events.Event, 0, wsMaxPending+10)
	for i := range wsMaxPending + 10 {
		big = append(big, events.Event{Seq: uint64(i) + 100, Kind: "x"})
	}
	sub3, got, dropped := swapSubscription(bus, sub2, big, events.Filter{Kind: "x"})
	if len(got) != wsMaxPending || dropped != 10 || got[0].Seq != 110 {
		t.Fatalf("len %d dropped %d first %d", len(got), dropped, got[0].Seq)
	}
	// A closed bus yields a closed subscription and no hang.
	bus.Close()
	sub4, got, _ := swapSubscription(bus, sub3, nil, events.Filter{Kind: "y"})
	if len(got) != 0 {
		t.Fatalf("after close: %+v", got)
	}
	if _, ok := <-sub4.C(); ok {
		t.Fatal("subscription on a closed bus is open")
	}
}

// Switching between disjoint filters: events of the old filter stop at
// some point and events of the new one start at some point, with no gaps
// on either side, in Seq order and without duplicates. The server does not
// acknowledge filter changes, so the test publishes a pair and reads up to
// the next stats frame (the harness sends one every 50ms), repeatedly,
// until the first new-filter event shows up; the assertions do not depend
// on that pacing.
func TestWebSocketFilterSwapDisjoint(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	for round := range 20 {
		c, _, err := h.dialWSQuery(ctx, "proxy=a")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		evc := make(chan wsFrame, 4096)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			defer close(evc)
			for {
				_, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				var f wsFrame
				if json.Unmarshal(data, &f) == nil && f.Type != "state" {
					evc <- f
				}
			}
		}()
		var as, bs []uint64
		var got []events.Event
		take := func(f wsFrame) {
			switch f.Type {
			case "dropped":
				t.Fatalf("round %d: %d events dropped", round, f.N)
			case "event":
				got = append(got, *f.Event)
			}
		}
		pair := func() {
			bus.Publish(events.Event{Kind: "probe", Proxy: "a"})
			as = append(as, lastSeq(bus))
			bus.Publish(events.Event{Kind: "probe", Proxy: "b"})
			bs = append(bs, lastSeq(bus))
		}
		for range 50 {
			pair()
		}
		if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"filter","proxy":"b"}`)); err != nil {
			t.Fatal(err)
		}
		sawB := false
		for i := 0; !sawB; i++ {
			if i == 150 {
				t.Fatal("filter change never took effect")
			}
			pair()
			for {
				f, ok := <-evc
				if !ok {
					t.Fatal("stream ended")
				}
				take(f)
				if f.Type == "event" && f.Event.Proxy == "b" {
					sawB = true
				}
				if f.Type == "stats" {
					break
				}
			}
		}
		sentinel := fmt.Sprintf("end-%d", round)
		bus.Publish(events.Event{Kind: "probe", Proxy: "b", Detail: sentinel})
		bs = append(bs, lastSeq(bus))
		for done := false; !done; {
			select {
			case f, ok := <-evc:
				if !ok {
					t.Fatal("stream ended")
				}
				take(f)
				done = f.Type == "event" && f.Event.Detail == sentinel
			case <-ctx.Done():
				t.Fatal("sentinel never arrived")
			}
		}
		c.Close(websocket.StatusNormalClosure, "")
		<-readDone

		var gotA, gotB []uint64
		var prev uint64
		for _, e := range got {
			if e.Seq <= prev {
				t.Fatalf("round %d: seq %d after %d", round, e.Seq, prev)
			}
			prev = e.Seq
			switch e.Proxy {
			case "a":
				gotA = append(gotA, e.Seq)
			case "b":
				gotB = append(gotB, e.Seq)
			}
		}
		// The 50 "a" events published before the filter message are
		// delivered, as is every "a" event up to the switch.
		if len(gotA) < 50 || !slices.Equal(gotA, as[:len(gotA)]) {
			t.Fatalf("round %d: old-filter events %v are not a prefix of %v", round, gotA, as)
		}
		if len(gotB) == 0 || !slices.Equal(gotB, bs[len(bs)-len(gotB):]) {
			t.Fatalf("round %d: new-filter events %v are not a suffix of %v", round, gotB, bs)
		}
	}
}

// The events a filter change holds are bounded in captured body bytes as
// well as in number: repeated changes cannot pile up bodies.
func TestSwapSubscriptionBoundsBodyBytes(t *testing.T) {
	bus, err := events.NewBus(events.Options{SubscriberBuffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	side := strings.Repeat("b", 1<<20) // shared: no real allocation per event
	pending := make([]events.Event, 200)
	for i := range pending {
		pending[i] = events.Event{Seq: uint64(i + 1), Kind: "x", Body: &events.BodyDiff{Before: side, After: side}}
	}
	old := bus.Subscribe(events.Filter{})
	sub, got, _ := swapSubscription(bus, old, pending, events.Filter{Kind: "x"})
	defer sub.Close()
	var n int64
	for _, ev := range got {
		if ev.Body != nil {
			n += int64(len(ev.Body.Before) + len(ev.Body.After))
		}
	}
	if limit := int64(2 * events.MaxSubscriberBodyBytes); n > limit {
		t.Fatalf("pending holds %d body bytes, limit %d", n, limit)
	}
	if last := got[len(got)-1]; last.Body == nil || last.Body.Before != side {
		t.Fatal("newest pending body dropped")
	}
}
