package events

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	testTraceID = "0af7651916cd43dd8448eb211c80319c"
	testSpanID  = "b7ad6b7169203331"
	testParent  = "00f067aa0ba902b7"
)

// recTap keeps a copy of every event offered, and what a subscriber had
// received by then.
type recTap struct {
	got     []Event
	subSeen []int
	sub     *Subscription
}

func (r *recTap) Offer(e *Event) {
	r.got = append(r.got, *e)
	if r.sub != nil {
		r.subSeen = append(r.subSeen, len(r.sub.C()))
	}
}

func TestSetTap(t *testing.T) {
	b := newTestBus(t, Options{})
	a, c := &recTap{}, &recTap{}
	if err := b.SetTap(a); err != nil {
		t.Fatal(err)
	}
	if err := b.SetTap(a); err != nil {
		t.Fatalf("same tap again: %v", err)
	}
	if err := b.SetTap(c); !errors.Is(err, ErrTapInUse) {
		t.Fatalf("second tap: %v", err)
	}
	b.ClearTap(c) // not installed: nothing happens
	b.Publish(Event{Kind: KindPass})
	if len(a.got) != 1 || len(c.got) != 0 {
		t.Fatalf("after a foreign ClearTap: a=%d c=%d", len(a.got), len(c.got))
	}
	b.ClearTap(a)
	b.Publish(Event{Kind: KindPass})
	if len(a.got) != 1 {
		t.Fatalf("cleared tap still offered: %d", len(a.got))
	}
	if err := b.SetTap(c); err != nil {
		t.Fatalf("after ClearTap: %v", err)
	}
	b.Publish(Event{Kind: KindPass})
	if len(c.got) != 1 || c.got[0].Seq != 3 {
		t.Fatalf("new tap: %+v", c.got)
	}
}

func TestTapSeesPublishedEvent(t *testing.T) {
	b := newTestBus(t, Options{})
	sub := b.Subscribe(Filter{})
	tap := &recTap{sub: sub}
	if err := b.SetTap(tap); err != nil {
		t.Fatal(err)
	}
	applied := make([]Applied, MaxApplied+6)
	for i := range applied {
		applied[i] = Applied{Rule: "r", Action: "drop"}
	}
	b.Publish(Event{Kind: KindPass})
	b.Publish(Event{Kind: KindFault, Path: "/" + strings.Repeat("p", 3*MaxPathBytes), Detail: "bad\xff\x01",
		Method: strings.Repeat("M", 1000), DurMS: -3, Applied: applied,
		TraceID: testTraceID, SpanID: testSpanID, ParentSpanID: testParent})
	if len(tap.got) != 2 {
		t.Fatalf("offered %d events", len(tap.got))
	}
	e := tap.got[1]
	switch {
	case e.Seq != 2 || e.Time.IsZero():
		t.Errorf("Seq %d Time %v", e.Seq, e.Time)
	case len(e.Path) > MaxPathBytes || len(e.Method) > MaxFieldBytes || !utf8.ValidString(e.Detail) || strings.ContainsRune(e.Detail, 1):
		t.Errorf("not capped or cleaned: path %d method %d detail %q", len(e.Path), len(e.Method), e.Detail)
	case len(e.Applied) != MaxApplied || e.AppliedOmitted != 6 || e.DurMS != 0:
		t.Errorf("applied %d omitted %d dur %v", len(e.Applied), e.AppliedOmitted, e.DurMS)
	case e.TraceID != testTraceID || e.SpanID != testSpanID || e.ParentSpanID != testParent:
		t.Errorf("trace IDs %q %q %q", e.TraceID, e.SpanID, e.ParentSpanID)
	}
	// Offer runs before the subscriber fan-out.
	if len(tap.subSeen) != 2 || tap.subSeen[0] != 0 || tap.subSeen[1] != 1 {
		t.Errorf("subscriber had %v events at Offer time", tap.subSeen)
	}
}

func TestPublishTraceIDs(t *testing.T) {
	up := strings.ToUpper(testTraceID)
	for _, tc := range []struct {
		in, want [3]string
	}{
		{[3]string{testTraceID, testSpanID, testParent}, [3]string{testTraceID, testSpanID, testParent}},
		{[3]string{testTraceID, testSpanID, ""}, [3]string{testTraceID, testSpanID, ""}},
		{[3]string{up, testSpanID, testParent}, [3]string{}},
		{[3]string{testTraceID, strings.ToUpper(testSpanID), testParent}, [3]string{}},
		{[3]string{testTraceID[1:], testSpanID, testParent}, [3]string{}},
		{[3]string{testTraceID + "0", testSpanID, testParent}, [3]string{}},
		{[3]string{testTraceID, "", testParent}, [3]string{}},
		{[3]string{"", testSpanID, testParent}, [3]string{}},
		{[3]string{"g" + testTraceID[1:], testSpanID, ""}, [3]string{}},
		{[3]string{testTraceID, testSpanID, "B7AD6B7169203331"}, [3]string{testTraceID, testSpanID, ""}},
		{[3]string{testTraceID, testSpanID, testParent + "\xff"}, [3]string{testTraceID, testSpanID, ""}},
		// All-zero IDs are invalid.
		{[3]string{strings.Repeat("0", 32), testSpanID, testParent}, [3]string{}},
		{[3]string{testTraceID, strings.Repeat("0", 16), testParent}, [3]string{}},
		{[3]string{testTraceID, testSpanID, strings.Repeat("0", 16)}, [3]string{testTraceID, testSpanID, ""}},
	} {
		b := newTestBus(t, Options{})
		b.Publish(Event{Kind: KindPass, TraceID: tc.in[0], SpanID: tc.in[1], ParentSpanID: tc.in[2]})
		e := b.Recent(Query{})[0]
		if got := [3]string{e.TraceID, e.SpanID, e.ParentSpanID}; got != tc.want {
			t.Errorf("%q -> %q, want %q", tc.in, got, tc.want)
		}
	}
	if !ValidTraceID(testTraceID) || ValidTraceID(up) || ValidTraceID(testTraceID[2:]) || ValidTraceID("") ||
		ValidTraceID(strings.Repeat("0", 32)) {
		t.Error("ValidTraceID")
	}
}

func TestTraceIDFilter(t *testing.T) {
	b := newTestBus(t, Options{})
	other := strings.Repeat("1", 32)
	sub := b.Subscribe(Filter{TraceID: testTraceID})
	b.Publish(Event{Kind: KindPass, TraceID: testTraceID, SpanID: testSpanID})
	b.Publish(Event{Kind: KindError, TraceID: testTraceID, SpanID: testSpanID})
	b.Publish(Event{Kind: KindPass, TraceID: other, SpanID: testSpanID})
	b.Publish(Event{Kind: KindPass})
	got := b.Recent(Query{TraceID: testTraceID})
	if len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 {
		t.Fatalf("Recent = %+v", got)
	}
	if n := len(b.Recent(Query{TraceID: other, SinceSeq: 1})); n != 1 {
		t.Fatalf("Recent since = %d", n)
	}
	if n := len(sub.C()); n != 2 {
		t.Fatalf("subscriber got %d", n)
	}
}

type nopTap struct{}

func (*nopTap) Offer(*Event) {}

// A tap costs Publish no allocation.
func TestPublishTapAllocs(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 16})
	if err := b.SetTap(&nopTap{}); err != nil {
		t.Fatal(err)
	}
	e := Event{Kind: KindPass, Proxy: "web", Path: "/a", Detail: "x", TraceID: testTraceID, SpanID: testSpanID}
	if n := testing.AllocsPerRun(1000, func() { b.Publish(e) }); n != 0 {
		t.Fatalf("Publish allocates %v times", n)
	}
}
