package events

import (
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// fakeClock is a manually advanced clock for Options.Now.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestBus(t testing.TB, opts Options) *Bus {
	t.Helper()
	b, err := NewBus(opts)
	if err != nil {
		t.Fatalf("NewBus: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// goroutineBaseline returns a check that fails the test if goroutines
// started after the call are still running a few seconds later.
func goroutineBaseline(t *testing.T) func() {
	t.Helper()
	base := runtime.NumGoroutine()
	return func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			n := runtime.NumGoroutine()
			if n <= base {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Fatalf("goroutine leak: %d running, baseline %d\n%s", n, base, buf)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestPublishAssignsSeqTimeAndCleans(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	given := time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	applied := []Applied{{Rule: "r", Action: "abort"}}
	body := &BodyDiff{Before: "a", After: "b"}
	b.Publish(Event{Kind: KindPass, Seq: 999, Detail: "x\ny"})
	b.Publish(Event{Kind: KindFault, Time: given, Proxy: "p", Protocol: "http", Detail: strings.Repeat("z", 2000), Applied: applied, Body: body})
	b.Publish(Event{Kind: KindPass, DurMS: -3})
	applied[0].Rule = "mutated"
	body.After = "mutated"

	got := b.Recent(Query{})
	if len(got) != 3 {
		t.Fatalf("Recent len %d", len(got))
	}
	for i, e := range got {
		if e.Seq != uint64(i+1) {
			t.Fatalf("event %d Seq %d", i, e.Seq)
		}
	}
	if !got[0].Time.Equal(clk.Now()) || got[0].Detail != "x y" {
		t.Fatalf("event 0: %+v", got[0])
	}
	if !got[1].Time.Equal(given) || got[1].Proxy != "p" || got[1].Protocol != "http" {
		t.Fatalf("event 1 metadata: %+v", got[1])
	}
	if len(got[1].Detail) > MaxDetailBytes {
		t.Fatalf("Detail not truncated: %d", len(got[1].Detail))
	}
	if got[1].Applied[0].Rule != "r" || got[1].Body.After != "b" {
		t.Fatal("Publish did not copy Applied/Body")
	}
	if got[2].DurMS != 0 {
		t.Fatalf("negative DurMS kept: %v", got[2].DurMS)
	}
}

func TestPublishSanitizesNonFiniteDuration(t *testing.T) {
	b := newTestBus(t, Options{})
	var zero float64
	in := []float64{zero / zero, 1 / zero, -1 / zero}
	want := []float64{0, MaxDurMS, 0}
	for _, d := range in {
		b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 1, DurMS: d})
	}
	for i, e := range b.Recent(Query{}) {
		if e.DurMS != want[i] {
			t.Fatalf("DurMS(%v) = %v, want %v", in[i], e.DurMS, want[i])
		}
		if _, err := json.Marshal(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := json.Marshal(b.Stats()); err != nil {
		t.Fatal(err)
	}
}

func TestRingWrapsAndOrdering(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 10})
	for i := 1; i <= 25; i++ {
		b.Publish(Event{Kind: KindPass, ReqID: uint64(i)})
	}
	got := b.Recent(Query{Limit: 100})
	if len(got) != 10 {
		t.Fatalf("len %d, want ring size 10", len(got))
	}
	for i, e := range got {
		if want := uint64(16 + i); e.Seq != want || e.ReqID != want {
			t.Fatalf("index %d: seq %d req %d, want %d", i, e.Seq, e.ReqID, want)
		}
	}
	if got := b.Recent(Query{Limit: 3}); len(got) != 3 || got[0].Seq != 23 || got[2].Seq != 25 {
		t.Fatalf("limit 3: %v", seqs(got))
	}
}

func seqs(es []Event) []uint64 {
	out := make([]uint64, len(es))
	for i, e := range es {
		out[i] = e.Seq
	}
	return out
}

func TestRecentFilters(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 100})
	b.Publish(Event{Kind: KindPass, Proxy: "a"})                                                                                                // 1
	b.Publish(Event{Kind: KindFault, Proxy: "a", Rule: "r1", Action: "abort"})                                                                  // 2
	b.Publish(Event{Kind: KindFault, Proxy: "b", Rule: "r2", Applied: []Applied{{Rule: "r2", Action: "delay"}, {Rule: "r3", Action: "abort"}}}) // 3
	b.Publish(Event{Kind: KindError, Proxy: "b"})                                                                                               // 4
	b.Publish(Event{Kind: KindConfig, Rule: "r1"})                                                                                              // 5
	b.Publish(Event{Kind: KindPass, Proxy: "a"})                                                                                                // 6

	check := func(q Query, want ...uint64) {
		t.Helper()
		got := seqs(b.Recent(q))
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("Recent(%+v) = %v, want %v", q, got, want)
		}
	}
	check(Query{}, 1, 2, 3, 4, 5, 6)
	check(Query{Proxy: "a"}, 1, 2, 6)
	check(Query{Kind: KindFault}, 2, 3)
	check(Query{Rule: "r1"}, 2, 5)
	check(Query{Rule: "r3"}, 3) // matched through Applied
	check(Query{Proxy: "b", Kind: KindError}, 4)
	check(Query{Proxy: "a", Limit: 2}, 2, 6)
	check(Query{SinceSeq: 3}, 4, 5, 6)
	check(Query{SinceSeq: 3, Proxy: "a"}, 6)
	check(Query{SinceSeq: 1, Limit: 2}, 2, 3) // oldest first after SinceSeq: no gaps for pollers
	check(Query{SinceSeq: 6})
	check(Query{SinceSeq: 1000})
	check(Query{Proxy: "nope"})
}

func TestRecentSinceSeqAfterWrap(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 5})
	for i := 0; i < 12; i++ {
		b.Publish(Event{Kind: KindPass})
	}
	// Ring holds 8..12. SinceSeq older than the ring returns from the oldest kept.
	if got := seqs(b.Recent(Query{SinceSeq: 2})); fmt.Sprint(got) != "[8 9 10 11 12]" {
		t.Fatalf("got %v", got)
	}
	if got := seqs(b.Recent(Query{SinceSeq: 9})); fmt.Sprint(got) != "[10 11 12]" {
		t.Fatalf("got %v", got)
	}
	if got := b.Recent(Query{}); got == nil {
		t.Fatal("Recent must not return nil")
	}
	empty := newTestBus(t, Options{})
	if got := empty.Recent(Query{}); got == nil || len(got) != 0 {
		t.Fatalf("empty bus Recent = %v", got)
	}
}

func TestSubscribeFilterAndOrder(t *testing.T) {
	b := newTestBus(t, Options{})
	all := b.Subscribe(Filter{})
	faults := b.Subscribe(Filter{Kind: KindFault})
	ruleSub := b.Subscribe(Filter{Rule: "r9"})
	proxySub := b.Subscribe(Filter{Proxy: "b"})
	for i := 0; i < 100; i++ {
		kind := KindPass
		if i%3 == 0 {
			kind = KindFault
		}
		e := Event{Kind: kind, Proxy: []string{"a", "b"}[i%2], ReqID: uint64(i + 1)}
		if i == 50 {
			e.Applied = []Applied{{Rule: "r9", Action: "drop"}}
		}
		b.Publish(e)
	}
	var last uint64
	for i := 0; i < 100; i++ {
		e := <-all.C()
		if e.Seq <= last {
			t.Fatalf("out of order: %d after %d", e.Seq, last)
		}
		last = e.Seq
	}
	if n := len(faults.C()); n != 34 {
		t.Fatalf("fault subscriber got %d", n)
	}
	for len(faults.C()) > 0 {
		if e := <-faults.C(); e.Kind != KindFault {
			t.Fatalf("filter leaked %s", e.Kind)
		}
	}
	if n := len(ruleSub.C()); n != 1 {
		t.Fatalf("rule subscriber got %d", n)
	}
	if n := len(proxySub.C()); n != 50 {
		t.Fatalf("proxy subscriber got %d", n)
	}
	for _, s := range []*Subscription{all, faults, ruleSub, proxySub} {
		if d := s.Dropped(); d != 0 {
			t.Fatalf("unexpected drops %d", d)
		}
	}
}

func TestSlowSubscriberDropsAndResets(t *testing.T) {
	b := newTestBus(t, Options{SubscriberBuffer: 8})
	s := b.Subscribe(Filter{})
	for i := 0; i < 20; i++ {
		b.Publish(Event{Kind: KindPass})
	}
	if d := s.Dropped(); d != 12 {
		t.Fatalf("Dropped = %d, want 12", d)
	}
	if d := s.Dropped(); d != 0 {
		t.Fatalf("Dropped not reset: %d", d)
	}
	// The buffered events are the first eight, in order.
	for i := 1; i <= 8; i++ {
		if e := <-s.C(); e.Seq != uint64(i) {
			t.Fatalf("got seq %d want %d", e.Seq, i)
		}
	}
	b.Publish(Event{Kind: KindPass})
	if e := <-s.C(); e.Seq != 21 {
		t.Fatalf("after drain got %d", e.Seq)
	}
}

func TestMillionEventsNeverReadingSubscriber(t *testing.T) {
	check := goroutineBaseline(t)
	const n = 1_000_000
	b, err := NewBus(Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := b.Subscribe(Filter{})
	start := time.Now()
	for i := 0; i < n; i++ {
		b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: uint64(i + 1), DurMS: float64(i % 100)})
	}
	elapsed := time.Since(start)
	t.Logf("published %d events in %v (%.0f ns/op)", n, elapsed, float64(elapsed.Nanoseconds())/n)
	if elapsed > 60*time.Second {
		t.Fatalf("publishing took %v", elapsed)
	}
	if d := s.Dropped(); d != n-DefaultSubscriberBuffer {
		t.Fatalf("Dropped = %d, want %d", d, n-DefaultSubscriberBuffer)
	}
	st := b.Stats()
	if st.Seq != n || st.Proxies["p"].Requests != n {
		t.Fatalf("stats seq %d requests %d", st.Seq, st.Proxies["p"].Requests)
	}
	if got := len(b.Recent(Query{Limit: 1 << 30})); got != DefaultRingSize {
		t.Fatalf("ring holds %d", got)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestCloseSemantics(t *testing.T) {
	check := goroutineBaseline(t)
	dir := t.TempDir()
	b, err := NewBus(Options{File: dir + "/events.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	s1 := b.Subscribe(Filter{})
	s2 := b.Subscribe(Filter{Kind: KindFault})
	b.Publish(Event{Kind: KindPass})
	s2.Close()
	s2.Close() // idempotent

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	b.Publish(Event{Kind: KindPass}) // no-op, no panic
	if got := b.Recent(Query{}); len(got) != 1 {
		t.Fatalf("Publish after Close recorded: %d", len(got))
	}
	// Buffered events can still be drained, then the channel is closed.
	if e, ok := <-s1.C(); !ok || e.Seq != 1 {
		t.Fatalf("drain: %v %v", e, ok)
	}
	if _, ok := <-s1.C(); ok {
		t.Fatal("s1 channel not closed")
	}
	if _, ok := <-s2.C(); ok {
		t.Fatal("s2 channel not closed")
	}
	s1.Close() // after bus close: no panic

	late := b.Subscribe(Filter{})
	if _, ok := <-late.C(); ok {
		t.Fatal("subscription after Close must be closed")
	}
	late.Close()
	_ = b.Stats()
	b.ResetStats()
	check()
}

func TestConcurrentPublishSubscribeClose(t *testing.T) {
	check := goroutineBaseline(t)
	b, err := NewBus(Options{RingSize: 256, SubscriberBuffer: 16, File: t.TempDir() + "/e.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				b.Publish(Event{Kind: []string{KindPass, KindFault, KindError, KindConnOpen, KindConnClose}[i%5],
					Proxy: fmt.Sprintf("p%d", p), ReqID: uint64(i), Rule: "r", Action: "abort", DurMS: float64(i % 50)})
			}
		}()
	}
	for c := 0; c < 4; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := b.Subscribe(Filter{Proxy: fmt.Sprintf("p%d", c)})
				var last uint64
				for i := 0; i < 20; i++ {
					e, ok := <-s.C()
					if !ok {
						return // bus closed
					}
					if e.Seq <= last {
						t.Errorf("subscriber saw seq %d after %d", e.Seq, last)
						return
					}
					last = e.Seq
				}
				_ = s.Dropped()
				s.Close()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = b.Recent(Query{Limit: 50, Kind: KindFault})
			_ = b.Stats()
			_ = b.WritePrometheus(discard{})
			b.ResetStats()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	b.Publish(Event{Kind: KindPass})
	check()
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkPublish(b *testing.B) {
	for _, nsubs := range []int{0, 4} {
		b.Run(fmt.Sprintf("subs=%d", nsubs), func(b *testing.B) {
			bus, err := NewBus(Options{})
			if err != nil {
				b.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < nsubs; i++ {
				s := bus.Subscribe(Filter{})
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range s.C() {
					}
				}()
			}
			e := Event{Kind: KindFault, Proxy: "bench", Protocol: "http", ReqID: 1, Rule: "r", Action: "abort",
				Detail: "status 503", Method: "GET", Path: "/x", Status: 503, DurMS: 12.5,
				Applied: []Applied{{Rule: "r", Action: "abort"}}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				bus.Publish(e)
			}
			b.StopTimer()
			_ = bus.Close()
			wg.Wait()
		})
	}
}

// Huge but finite durations must not overflow the histogram sum to +Inf,
// which would make the Stats snapshot unmarshalable as JSON.
func TestHugeDurationKeepsStatsJSON(t *testing.T) {
	b := newTestBus(t, Options{})
	for i := 0; i < 4; i++ {
		b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: uint64(i + 1), DurMS: math.MaxFloat64})
	}
	s := b.Stats()
	if _, err := json.Marshal(s); err != nil {
		t.Fatalf("Stats not JSON-encodable: %v", err)
	}
	h := s.Proxies["p"].Latency
	if math.IsInf(h.SumMS, 0) || math.IsNaN(h.SumMS) {
		t.Fatalf("SumMS %v", h.SumMS)
	}
	if h.Counts[len(h.Counts)-1] != 4 {
		t.Fatalf("huge durations not in +Inf bucket: %v", h.Counts)
	}
	for _, e := range b.Recent(Query{}) {
		if e.DurMS > MaxDurMS {
			t.Fatalf("DurMS %v not clamped", e.DurMS)
		}
	}
}

// Client-controlled request fields are capped and cleaned so the ring,
// subscriber buffers and sink queue stay bounded and terminals are safe.
func TestPublishCapsClientFields(t *testing.T) {
	b := newTestBus(t, Options{})
	s := b.Subscribe(Filter{})
	longPath := "/" + strings.Repeat("a", 1<<20)
	b.Publish(Event{
		Kind:     KindPass,
		Proxy:    "p",
		ReqID:    1,
		Method:   strings.Repeat("M", 1<<16),
		Path:     longPath,
		SQLState: strings.Repeat("9", 1<<16),
	})
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 2, Method: "GET", Path: "/a\x1b[2J\nb\xff"})
	got := b.Recent(Query{})
	if len(got) != 2 {
		t.Fatalf("len %d", len(got))
	}
	e := got[0]
	if len(e.Path) > MaxPathBytes || len(e.Method) > MaxFieldBytes || len(e.SQLState) > MaxFieldBytes {
		t.Fatalf("not capped: path %d method %d sqlstate %d", len(e.Path), len(e.Method), len(e.SQLState))
	}
	if !strings.HasPrefix(e.Path, "/aaa") || !strings.HasSuffix(e.Path, "…") {
		t.Fatalf("path cut badly: %q...", e.Path[:16])
	}
	if p := got[1].Path; p != "/a [2J b�" || !utf8.ValidString(p) {
		t.Fatalf("path not cleaned: %q", p)
	}
	if got[1].Method != "GET" {
		t.Fatalf("clean method changed: %q", got[1].Method)
	}
	if ev := <-s.C(); len(ev.Path) > MaxPathBytes {
		t.Fatalf("subscriber got uncapped path: %d", len(ev.Path))
	}
}

// A hostile config can make one request apply thousands of actions
// (1024 rules x 8 actions). Every holder of the event must keep at most
// MaxApplied entries, while statistics still count every action.
func TestPublishCapsApplied(t *testing.T) {
	path := t.TempDir() + "/events.jsonl"
	b := newTestBus(t, Options{File: path})
	sub := b.Subscribe(Filter{})
	defer sub.Close()

	const n = 8192
	applied := make([]Applied, n)
	for i := range applied {
		applied[i] = Applied{Rule: fmt.Sprintf("r%d", i/8), Action: "set_headers"}
	}
	applied[n-1].Action = "abort"
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 1, Rule: "r0", Action: "set_headers", Applied: applied})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 2, Rule: "x", Action: "abort",
		Applied: applied[:MaxApplied]})

	check := func(where string, e Event, wantOmitted int) {
		t.Helper()
		// A decoded file line has its own backing array.
		if len(e.Applied) != MaxApplied || !strings.HasPrefix(where, "file") && cap(e.Applied) != MaxApplied {
			t.Fatalf("%s: len %d cap %d, want %d", where, len(e.Applied), cap(e.Applied), MaxApplied)
		}
		if e.AppliedOmitted != wantOmitted {
			t.Fatalf("%s: AppliedOmitted %d, want %d", where, e.AppliedOmitted, wantOmitted)
		}
		if e.Applied[0] != applied[0] || e.Applied[MaxApplied-1] != applied[MaxApplied-1] {
			t.Fatalf("%s: kept entries are not the first ones: %v", where, e.Applied)
		}
	}
	got := b.Recent(Query{})
	check("ring", got[0], n-MaxApplied)
	check("ring (at cap)", got[1], 0)
	if got[0].Rule != "r0" || got[0].Action != "set_headers" {
		t.Fatalf("Rule/Action changed: %q %q", got[0].Rule, got[0].Action)
	}
	// Filters only see the kept entries.
	if r := b.Recent(Query{Rule: "r1023"}); len(r) != 0 {
		t.Fatalf("filter matched an omitted entry: %d events", len(r))
	}
	if r := b.Recent(Query{Rule: "r7"}); len(r) != 2 {
		t.Fatalf("filter on a kept entry: %d events", len(r))
	}
	check("subscriber", <-sub.C(), n-MaxApplied)
	check("subscriber (at cap)", <-sub.C(), 0)

	s := b.Stats()
	if r := s.Rules["r1023"]; r.Fired != 8 || r.ByAction["abort"] != 1 {
		t.Fatalf("rule stats lost omitted entries: %+v", r)
	}
	if a := s.Proxies["p"].FaultsByAction; a["set_headers"] != n-1+MaxApplied || a["abort"] != 1 {
		t.Fatalf("faults_by_action %v", a)
	}

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	lines := readJSONL(t, path)
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	check("file", lines[0], n-MaxApplied)
	check("file (at cap)", lines[1], 0)
}
