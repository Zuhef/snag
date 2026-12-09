package client_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// eventsUntil collects event frames until one whose Detail is sentinel. A
// dropped frame fails the test.
func eventsUntil(t *testing.T, s *client.Stream, sentinel string) []client.Event {
	t.Helper()
	var out []client.Event
	for {
		f := nextFrame(t, s, 10*time.Second, func(f client.Frame) bool {
			return f.Type == client.FrameEvent || f.Type == client.FrameDropped
		})
		if f.Type == client.FrameDropped {
			t.Fatalf("%d events dropped", f.N)
		}
		out = append(out, *f.Event)
		if f.Event.Detail == sentinel {
			return out
		}
	}
}

func lastSeq(b *events.Bus) uint64 {
	r := b.Recent(events.Query{Limit: 1})
	return r[len(r)-1].Seq
}

// The initial filter is in effect on the server from the first event: an
// event published right after Events returns arrives.
func TestEventsInitialFilterNoGap(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	bus := h.eng.Bus()
	for i := range 30 {
		s, err := h.c.Events(ctx, client.Filter{Proxy: "wanted", Kind: "probe"})
		if err != nil {
			t.Fatal(err)
		}
		bus.Publish(events.Event{Kind: "probe", Proxy: "other", Detail: "noise"})
		bus.Publish(events.Event{Kind: "probe", Proxy: "wanted", Detail: "first"})
		sentinel := fmt.Sprintf("end-%d", i)
		bus.Publish(events.Event{Kind: "probe", Proxy: "wanted", Detail: sentinel})
		got := eventsUntil(t, s, sentinel)
		if len(got) != 2 || got[0].Detail != "first" {
			t.Fatalf("iteration %d: got %+v", i, got)
		}
		s.Close()
	}
}

// SetFilter swaps filters on the server without losing or duplicating
// events that match both the old and the new filter.
func TestEventsSetFilterNoLossNoDup(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	bus := h.eng.Bus()
	s, err := h.c.Events(ctx, client.Filter{Kind: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	filters := []client.Filter{{Rule: "r"}, {Proxy: "p"}, {Kind: "probe"}, {Proxy: "p", Rule: "r"}}
	var want []uint64
	for i := range 200 {
		if err := s.SetFilter(ctx, filters[i%len(filters)]); err != nil {
			t.Fatal(err)
		}
		bus.Publish(events.Event{Kind: "probe", Proxy: "p", Rule: "r"})
		want = append(want, lastSeq(bus))
	}
	bus.Publish(events.Event{Kind: "probe", Proxy: "p", Rule: "r", Detail: "end"})
	want = append(want, lastSeq(bus))
	var got []uint64
	for _, e := range eventsUntil(t, s, "end") {
		got = append(got, e.Seq)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("received %v\nwant %v", got, want)
	}
}
