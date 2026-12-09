package events

import (
	"os"
	"strings"
	"testing"
)

// bodyBytes sums the captured body bytes held by es.
func bodyBytes(es []Event) int64 {
	var n int64
	for i := range es {
		n += bodySize(es[i].Body)
	}
	return n
}

// stripped reports whether e carries the placeholder of a dropped body.
func stripped(e *Event) bool {
	return e.Body != nil && e.Body.Before == "" && e.Body.After == "" && e.Body.Truncated
}

var side100 = strings.Repeat("b", 100)

func bodyEvent() Event {
	return Event{Kind: KindFault, Proxy: "p", Action: "corrupt_body",
		Body: &BodyDiff{Before: side100, After: side100}} // 200 bytes
}

// The ring keeps the newest bodies within its byte budget and replaces
// older ones by a truncated placeholder; the newest body is always kept.
func TestRingBodyBudget(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 100})
	b.ringBodyMax = 1000
	for range 10 {
		b.Publish(bodyEvent())
	}
	b.Publish(Event{Kind: KindPass, Proxy: "p"}) // no body: untouched
	got := b.Recent(Query{Limit: 100})
	if len(got) != 11 {
		t.Fatalf("%d events", len(got))
	}
	if n := bodyBytes(got); n != 1000 {
		t.Fatalf("ring holds %d body bytes, want 1000", n)
	}
	for i := range 5 {
		if !stripped(&got[i]) {
			t.Fatalf("event %d: body %+v, want placeholder", got[i].Seq, got[i].Body)
		}
	}
	for i := 5; i < 10; i++ {
		if got[i].Body == nil || got[i].Body.Before != side100 {
			t.Fatalf("event %d lost its body", got[i].Seq)
		}
	}
	if got[10].Body != nil {
		t.Fatalf("pass event got a body: %+v", got[10].Body)
	}

	// One body larger than the whole budget is kept while it is the
	// newest, and evicts every older one.
	huge := strings.Repeat("h", 3000)
	b.Publish(Event{Kind: KindFault, Body: &BodyDiff{Before: huge}})
	got = b.Recent(Query{Limit: 100})
	if last := got[len(got)-1]; last.Body == nil || last.Body.Before != huge {
		t.Fatal("newest oversized body not kept")
	}
	if n := bodyBytes(got); n != 3000 {
		t.Fatalf("ring holds %d body bytes, want 3000", n)
	}
	b.Publish(bodyEvent())
	if n := bodyBytes(b.Recent(Query{Limit: 100})); n != 200 {
		t.Fatalf("after a newer body the ring holds %d body bytes, want 200", n)
	}

	// Bodies leaving the ring are released from the budget.
	small := newTestBus(t, Options{RingSize: 4})
	small.ringBodyMax = 1000
	for range 50 {
		small.Publish(bodyEvent())
	}
	got = small.Recent(Query{})
	if n := bodyBytes(got); n != 800 || small.ringBody != 800 {
		t.Fatalf("ring holds %d body bytes (accounted %d), want 800", n, small.ringBody)
	}
}

// A subscriber that does not read holds at most its byte budget of
// bodies; once it drains, bodies flow again.
func TestSubscriberBodyBudget(t *testing.T) {
	b := newTestBus(t, Options{SubscriberBuffer: 64})
	b.subBodyMax = 1000
	s := b.Subscribe(Filter{})
	defer s.Close()
	drain := func() []Event {
		var out []Event
		for {
			select {
			case e := <-s.C():
				out = append(out, e)
			default:
				return out
			}
		}
	}
	for range 10 {
		b.Publish(bodyEvent())
	}
	got := drain()
	if len(got) != 10 {
		t.Fatalf("%d events delivered", len(got))
	}
	if n := bodyBytes(got); n != 1000 {
		t.Fatalf("subscriber buffered %d body bytes, want 1000", n)
	}
	for i := 5; i < 10; i++ {
		if !stripped(&got[i]) {
			t.Fatalf("event %d: body %+v, want placeholder", got[i].Seq, got[i].Body)
		}
	}
	// Drained: the budget is free again.
	for range 3 {
		b.Publish(bodyEvent())
	}
	if n := bodyBytes(drain()); n != 600 {
		t.Fatalf("after draining, %d body bytes delivered, want 600", n)
	}
	// An oversized body reaches an idle subscriber.
	huge := strings.Repeat("h", 3000)
	b.Publish(Event{Kind: KindFault, Body: &BodyDiff{After: huge}})
	if got := drain(); len(got) != 1 || got[0].Body == nil || got[0].Body.After != huge {
		t.Fatalf("oversized body not delivered to an idle subscriber: %+v", got)
	}
}

// The file sink queue holds at most its byte budget of bodies while the
// writer is behind.
func TestSinkBodyBudget(t *testing.T) {
	check := goroutineBaseline(t)
	f, err := os.CreateTemp(t.TempDir(), "sink")
	if err != nil {
		t.Fatal(err)
	}
	s := &fileSink{f: f, q: make(chan Event, 64), done: make(chan struct{})}
	s.bodyMax = 1000
	for i := range 10 {
		e := bodyEvent()
		e.Seq = uint64(i + 1)
		s.enqueue(e)
	}
	if q := s.bodyQueued.Load(); q != 1000 {
		t.Fatalf("queued %d body bytes, want 1000", q)
	}
	go s.run()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	check()
	got := readJSONL(t, f.Name())
	if len(got) != 10 {
		t.Fatalf("%d lines", len(got))
	}
	if n := bodyBytes(got); n != 1000 {
		t.Fatalf("file has %d body bytes, want 1000", n)
	}
	if !stripped(&got[9]) {
		t.Fatalf("last event body %+v, want placeholder", got[9].Body)
	}
	if q := s.bodyQueued.Load(); q != 0 {
		t.Fatalf("%d body bytes still accounted after the writer drained", q)
	}
}

// LimitBodies keeps the newest bodies within max and replaces older ones.
func TestLimitBodies(t *testing.T) {
	es := make([]Event, 10)
	for i := range es {
		es[i] = bodyEvent()
		es[i].Seq = uint64(i + 1)
	}
	orig := es[0].Body
	LimitBodies(es, 1000)
	if n := bodyBytes(es); n != 1000 {
		t.Fatalf("%d body bytes, want 1000", n)
	}
	if !stripped(&es[0]) || stripped(&es[9]) {
		t.Fatalf("oldest %+v newest %+v", es[0].Body, es[9].Body)
	}
	if orig.Before != side100 {
		t.Fatal("LimitBodies modified a shared BodyDiff")
	}
}

// A consumer can take an event between syncBodies and the send that
// follows it, so a send can succeed while every size slot is in use. The
// accounting must stay exact then.
func TestSubscriberBodyAccountingRace(t *testing.T) {
	b := newTestBus(t, Options{SubscriberBuffer: 2})
	s := b.Subscribe(Filter{})
	defer s.Close()
	b.Publish(bodyEvent())
	b.Publish(Event{Kind: KindPass})
	// Replay Publish's delivery step with the consumer receiving in the
	// window between the sync and the send.
	b.mu.Lock()
	s.syncBodies()
	<-s.ch
	s.ch <- Event{Kind: KindPass}
	s.pushBody(0)
	b.mu.Unlock()
	for len(s.ch) > 0 {
		<-s.ch
	}
	b.mu.Lock()
	s.syncBodies()
	got := s.bodyBytes
	b.mu.Unlock()
	if got != 0 {
		t.Fatalf("empty subscriber accounts %d body bytes", got)
	}
}
