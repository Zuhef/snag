package events

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestStatsCounting(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	pub := func(e Event) { e.Proxy = "p"; b.Publish(e) }

	pub(Event{Kind: KindConnOpen, ConnID: 1})
	pub(Event{Kind: KindConnOpen, ConnID: 2})
	pub(Event{Kind: KindPass, ReqID: 1, DurMS: 3})
	pub(Event{Kind: KindPass, ReqID: 2, DurMS: 7})
	pub(Event{Kind: KindFault, ReqID: 3, DurMS: 30, Rule: "r1", Action: "abort",
		Applied: []Applied{{Rule: "r1", Action: "abort"}, {Rule: "r2", Action: "delay"}}})
	pub(Event{Kind: KindFault, ReqID: 4, Rule: "r1", Action: "abort"}) // fallback, no Applied
	pub(Event{Kind: KindFault, ReqID: 0, Rule: "r3", Action: "latency"})
	pub(Event{Kind: KindError, Detail: "upstream unreachable"})
	pub(Event{Kind: KindPass, ReqID: 0}) // not a request
	pub(Event{Kind: KindConnClose, ConnID: 1, Bytes: 1000, DurMS: 5000})
	pub(Event{Kind: KindConfig, Rule: "r1"})                                // never counted
	b.Publish(Event{Kind: KindFault, ReqID: 9, Rule: "r4", Action: "drop"}) // no proxy: rule stats only

	s := b.Stats()
	if len(s.Proxies) != 1 {
		t.Fatalf("proxies: %v", s.Proxies)
	}
	p := s.Proxies["p"]
	want := ProxyStats{Requests: 4, Passes: 2, Faults: 3, ConnFaults: 1, Errors: 1,
		ConnsOpened: 2, ConnsClosed: 1, ConnsActive: 1, Bytes: 1000}
	got := p
	got.FaultsByAction, got.Latency, got.Rates = nil, Histogram{}, Rates{}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("proxy stats\n got %+v\nwant %+v", got, want)
	}
	if fmt.Sprint(p.FaultsByAction) != "map[abort:2 delay:1 latency:1]" {
		t.Fatalf("faults_by_action %v", p.FaultsByAction)
	}
	if p.Latency.Count != 4 || p.Latency.SumMS != 40 {
		t.Fatalf("latency %+v", p.Latency)
	}
	if p.Requests != p.Passes+p.Faults-p.ConnFaults {
		t.Fatal("requests != passes + request faults")
	}

	if r := s.Rules["r1"]; r.Fired != 2 || r.ByAction["abort"] != 2 || !r.LastFired.Equal(clk.Now()) {
		t.Fatalf("r1 %+v", r)
	}
	if r := s.Rules["r2"]; r.Fired != 1 || r.ByAction["delay"] != 1 {
		t.Fatalf("r2 %+v", r)
	}
	if r := s.Rules["r3"]; r.Fired != 1 || r.ByAction["latency"] != 1 {
		t.Fatalf("r3 %+v", r)
	}
	if r := s.Rules["r4"]; r.Fired != 1 {
		t.Fatalf("r4 %+v", r)
	}
	if len(s.Rules) != 4 {
		t.Fatalf("rules %v", s.Rules)
	}
	if s.Seq != 12 || !s.Time.Equal(clk.Now()) {
		t.Fatalf("seq %d time %v", s.Seq, s.Time)
	}

	// Conn close without a matching open never drives active negative.
	pub(Event{Kind: KindConnClose})
	pub(Event{Kind: KindConnClose})
	if a := b.Stats().Proxies["p"].ConnsActive; a != 0 {
		t.Fatalf("active %d", a)
	}
}

func TestStatsLastFiredUsesEventTime(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	later := clk.Now().Add(time.Hour)
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 1, Rule: "r", Action: "abort", Time: later})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 2, Rule: "r", Action: "abort"}) // older bus time
	if got := b.Stats().Rules["r"].LastFired; !got.Equal(later) {
		t.Fatalf("LastFired %v, want %v", got, later)
	}
}

func TestHistogramBuckets(t *testing.T) {
	b := newTestBus(t, Options{})
	bounds := LatencyBoundsMS()
	if fmt.Sprint(bounds) != "[1 5 10 25 50 100 250 500 1000 2500 5000 10000]" {
		t.Fatalf("bounds %v", bounds)
	}
	bounds[0] = 99 // copy: must not affect the bus
	obs := []float64{0, 1, 1.0001, 5, 9.99, 10, 10000, 10000.5, 1e9}
	for i, d := range obs {
		b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: uint64(i + 1), DurMS: d})
	}
	h := b.Stats().Proxies["p"].Latency
	if len(h.Counts) != len(h.BoundsMS)+1 {
		t.Fatalf("counts len %d", len(h.Counts))
	}
	if h.BoundsMS[0] != 1 {
		t.Fatal("bounds aliased")
	}
	// Cumulative: le=1 {0,1}=2; le=5 +{1.0001,5}=4; le=10 +{9.99,10}=6;
	// ... le=10000 +{10000}=7; +Inf +{10000.5,1e9}=9.
	want := []uint64{2, 4, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 9}
	if fmt.Sprint(h.Counts) != fmt.Sprint(want) {
		t.Fatalf("counts %v, want %v", h.Counts, want)
	}
	if h.Count != uint64(len(obs)) || h.Counts[len(h.Counts)-1] != h.Count {
		t.Fatalf("count %d", h.Count)
	}
	var sum float64
	for _, d := range obs {
		sum += d
	}
	if math.Abs(h.SumMS-sum) > 1e-6 {
		t.Fatalf("sum %v want %v", h.SumMS, sum)
	}
}

func TestRateWindowRolling(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	pub := func(kind string, n int) {
		for i := 0; i < n; i++ {
			b.Publish(Event{Kind: kind, Proxy: "p", ReqID: 1})
		}
	}
	rates := func() Rates { return b.Stats().Proxies["p"].Rates }
	approx := func(got, want float64) bool { return math.Abs(got-want) < 1e-9 }

	pub(KindPass, 60)  // t=0: 60 requests
	pub(KindFault, 30) // 30 requests that are faults
	pub(KindError, 6)
	if r := rates(); !approx(r.Requests, 90.0/60) || !approx(r.Faults, 0.5) || !approx(r.Errors, 0.1) {
		t.Fatalf("t=0 %+v", r)
	}

	clk.Advance(30 * time.Second)
	pub(KindPass, 120) // t=30
	if r := rates(); !approx(r.Requests, 210.0/60) {
		t.Fatalf("t=30 %+v", r)
	}

	clk.Advance(29 * time.Second) // t=59: the t=0 slot is still inside the window
	if r := rates(); !approx(r.Requests, 210.0/60) {
		t.Fatalf("t=59 %+v", r)
	}

	clk.Advance(1 * time.Second) // t=60: t=0 slot falls out
	if r := rates(); !approx(r.Requests, 2) || r.Faults != 0 || r.Errors != 0 {
		t.Fatalf("t=60 %+v", r)
	}

	clk.Advance(30 * time.Second) // t=90: t=30 slot falls out
	if r := rates(); r.Requests != 0 {
		t.Fatalf("t=90 %+v", r)
	}

	// Slot reuse: t=120 maps to the same slot as t=0 and t=60 and must not
	// inherit old counts.
	clk.Advance(30 * time.Second)
	pub(KindPass, 6)
	if r := rates(); !approx(r.Requests, 0.1) {
		t.Fatalf("t=120 %+v", r)
	}

	// Long idle gap.
	clk.Advance(24 * time.Hour)
	if r := rates(); r.Requests != 0 {
		t.Fatalf("after idle %+v", r)
	}
}

func TestResetStats(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	b.Publish(Event{Kind: KindConnOpen, Proxy: "p"})
	b.Publish(Event{Kind: KindConnOpen, Proxy: "p"})
	b.Publish(Event{Kind: KindConnOpen, Proxy: "q"})
	b.Publish(Event{Kind: KindConnClose, Proxy: "q"})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 1, DurMS: 3, Rule: "r", Action: "abort"})
	clk.Advance(time.Minute + 5*time.Second)
	b.ResetStats()

	s := b.Stats()
	if !s.Since.Equal(clk.Now()) || s.Seq != 5 {
		t.Fatalf("since %v seq %d", s.Since, s.Seq)
	}
	if len(s.Rules) != 0 {
		t.Fatalf("rules not reset: %v", s.Rules)
	}
	p := s.Proxies["p"]
	if p.Requests != 0 || p.Faults != 0 || p.ConnsOpened != 0 || p.Latency.Count != 0 || len(p.FaultsByAction) != 0 {
		t.Fatalf("p not reset: %+v", p)
	}
	if p.ConnsActive != 2 {
		t.Fatalf("active gauge lost: %d", p.ConnsActive)
	}
	if _, ok := s.Proxies["q"]; ok {
		t.Fatal("proxy without active conns should be dropped")
	}
	b.Publish(Event{Kind: KindConnClose, Proxy: "p"})
	if p := b.Stats().Proxies["p"]; p.ConnsActive != 1 || p.ConnsClosed != 1 {
		t.Fatalf("after reset close: %+v", p)
	}
	if len(b.Recent(Query{})) != 6 {
		t.Fatal("ResetStats must not clear the ring")
	}
}

func TestSnapshotJSON(t *testing.T) {
	b := newTestBus(t, Options{})
	check := func(name string) map[string]any {
		t.Helper()
		raw, err := json.Marshal(b.Stats())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(raw), "null") {
			t.Fatalf("%s: null in %s", name, raw)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := check("empty")
	for _, k := range []string{"time", "since", "seq", "sink_dropped", "sink_errors", "proxies", "rules"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing key %q in %v", k, m)
		}
	}
	b.Publish(Event{Kind: KindConnOpen, Proxy: "p"})
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 1, DurMS: 2})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 2, Rule: "r", Action: "abort"})
	m = check("populated")
	p := m["proxies"].(map[string]any)["p"].(map[string]any)
	for _, k := range []string{"requests", "passes", "faults", "conn_faults", "errors", "conns_opened",
		"conns_closed", "conns_active", "bytes", "faults_by_action", "latency", "rates"} {
		if _, ok := p[k]; !ok {
			t.Fatalf("missing proxy key %q", k)
		}
	}
	lat := p["latency"].(map[string]any)
	for _, k := range []string{"bounds_ms", "counts", "sum_ms", "count"} {
		if _, ok := lat[k]; !ok {
			t.Fatalf("missing latency key %q", k)
		}
	}
	r := m["rules"].(map[string]any)["r"].(map[string]any)
	for _, k := range []string{"fired", "by_action", "last_fired"} {
		if _, ok := r[k]; !ok {
			t.Fatalf("missing rule key %q", k)
		}
	}
	b.ResetStats()
	check("after reset")
}

func TestStatsMapsBounded(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 16})
	const extra = 100
	for i := 0; i < MaxStatsKeys+extra; i++ {
		name := fmt.Sprintf("p%d", i)
		b.Publish(Event{Kind: KindFault, Proxy: name, ReqID: 1, Rule: "r" + name, Action: "a" + name})
	}
	// Existing keys keep counting after the cap.
	b.Publish(Event{Kind: KindPass, Proxy: "p0", ReqID: 1})
	s := b.Stats()
	if len(s.Proxies) != MaxStatsKeys+1 {
		t.Fatalf("proxies %d", len(s.Proxies))
	}
	if got := s.Proxies[OtherKey].Requests; got != extra {
		t.Fatalf("_other requests %d", got)
	}
	if got := s.Proxies["p0"].Requests; got != 2 {
		t.Fatalf("p0 requests %d", got)
	}
	if _, ok := s.Proxies[fmt.Sprintf("p%d", MaxStatsKeys)]; ok {
		t.Fatal("proxy beyond cap got its own key")
	}
	if len(s.Rules) != MaxStatsKeys+1 || s.Rules[OtherKey].Fired != extra {
		t.Fatalf("rules %d other %+v", len(s.Rules), s.Rules[OtherKey])
	}
	if got := len(s.Proxies[OtherKey].FaultsByAction); got != extra {
		t.Fatalf("_other actions %d", got)
	}

	// Actions within one proxy are capped too.
	for i := 0; i < MaxStatsKeys+extra; i++ {
		b.Publish(Event{Kind: KindFault, Proxy: "p1", ReqID: 1, Rule: "rp1", Action: fmt.Sprintf("x%d", i)})
	}
	s = b.Stats()
	fa := s.Proxies["p1"].FaultsByAction
	if len(fa) != MaxStatsKeys+1 || fa[OtherKey] != extra+1 {
		t.Fatalf("actions %d other %d", len(fa), fa[OtherKey])
	}
	ra := s.Rules["rp1"].ByAction
	if len(ra) != MaxStatsKeys+1 || ra[OtherKey] != extra+1 {
		t.Fatalf("rule actions %d other %d", len(ra), ra[OtherKey])
	}
}
