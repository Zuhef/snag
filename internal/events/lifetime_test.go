package events

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLifetimeSurvivesReset(t *testing.T) {
	clk := newFakeClock()
	created := clk.Now()
	b := newTestBus(t, Options{Now: clk.Now})
	pub := func(e Event) { e.Proxy = "p"; b.Publish(e) }

	pub(Event{Kind: KindConnOpen, ConnID: 1})
	pub(Event{Kind: KindConnOpen, ConnID: 2})
	pub(Event{Kind: KindPass, ReqID: 1, DurMS: 3})
	pub(Event{Kind: KindPass, ReqID: 2, DurMS: 700, UpstreamError: true})
	pub(Event{Kind: KindFault, ReqID: 3, DurMS: 30, Applied: []Applied{{Rule: "r1", Action: "abort"}, {Rule: "r2", Action: "delay"}}})
	pub(Event{Kind: KindFault, ReqID: 0, Rule: "r3", Action: "latency"})
	pub(Event{Kind: KindError, ReqID: 2, Detail: "upstream: connection refused"})
	pub(Event{Kind: KindConnClose, ConnID: 1, Bytes: 100})
	clk.Advance(time.Second)
	firstFire := clk.Now()
	pub(Event{Kind: KindFault, ReqID: 4, DurMS: 2, Rule: "r1", Action: "abort"})

	clk.Advance(time.Minute)
	b.ResetStats()
	clk.Advance(time.Second)
	pub(Event{Kind: KindPass, ReqID: 5, DurMS: 4, UpstreamError: true})
	pub(Event{Kind: KindFault, ReqID: 6, DurMS: 20000, Rule: "r1", Action: "drop"})
	pub(Event{Kind: KindConnClose, ConnID: 2, Bytes: 50})
	lastFire := clk.Now()
	b.ResetStats()
	pub(Event{Kind: KindConnOpen, ConnID: 3})

	st := b.Stats()
	if st.Resets != 2 {
		t.Fatalf("Stats().Resets = %d, want 2", st.Resets)
	}
	if p := st.Proxies["p"]; p.Requests != 0 || p.ConnsActive != 1 {
		t.Fatalf("since-reset proxy stats: %+v", p)
	}

	lt := b.Lifetime()
	if lt.Resets != 2 || !lt.Since.Equal(created) {
		t.Fatalf("lifetime resets %d since %v, want 2 and %v", lt.Resets, lt.Since, created)
	}
	p := lt.Proxies["p"]
	want := ProxyStats{Requests: 6, Passes: 3, Faults: 4, ConnFaults: 1, Errors: 1, RequestsWithErrors: 2,
		ConnsOpened: 3, ConnsClosed: 2, ConnsActive: 1, Bytes: 150}
	got := p
	got.FaultsByAction, got.Latency, got.Rates = nil, Histogram{}, Rates{}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("lifetime proxy\n got %+v\nwant %+v", got, want)
	}
	if fmt.Sprint(p.FaultsByAction) != "map[abort:2 delay:1 drop:1 latency:1]" {
		t.Fatalf("faults_by_action %v", p.FaultsByAction)
	}
	if p.Rates != (Rates{}) {
		t.Fatalf("lifetime rates must be zero: %+v", p.Rates)
	}
	if p.Latency.Count != 6 || p.Latency.SumMS != 3+700+30+2+4+20000 {
		t.Fatalf("latency %+v", p.Latency)
	}
	// Cumulative buckets: <=1:0 <=5:3 (3,2,4) <=10:3 <=25:3 <=50:4 ... <=1000:5 ... +Inf:6
	wantCounts := []uint64{0, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6}
	if fmt.Sprint(p.Latency.Counts) != fmt.Sprint(wantCounts) {
		t.Fatalf("counts %v, want %v", p.Latency.Counts, wantCounts)
	}
	r1 := lt.Rules["r1"]
	if r1.Fired != 3 || r1.ByAction["abort"] != 2 || r1.ByAction["drop"] != 1 || !r1.LastFired.Equal(lastFire) {
		t.Fatalf("r1 %+v (first fire %v)", r1, firstFire)
	}
	if lt.Rules["r2"].Fired != 1 || lt.Rules["r3"].Fired != 1 {
		t.Fatalf("rules %v", lt.Rules)
	}
	// Lifetime does not disturb the since-reset view.
	if s := b.Stats(); len(s.Rules) != 0 {
		t.Fatalf("Stats after Lifetime: %v", s.Rules)
	}
}

func TestLifetimeWithoutReset(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 1, Rule: "r", Action: "abort"})
	lt, st := b.Lifetime(), b.Stats()
	if lt.Resets != 0 || lt.Proxies["p"].Requests != 1 || lt.Rules["r"].Fired != 1 {
		t.Fatalf("lifetime %+v", lt)
	}
	if st.Proxies["p"].Requests != lt.Proxies["p"].Requests {
		t.Fatal("lifetime and stats differ before any reset")
	}
}

func TestLifetimeBounded(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 16})
	const extra = 50
	// First period: MaxStatsKeys-10 keys. Second period: other names, so
	// the merged maps overflow into _other.
	for i := 0; i < MaxStatsKeys-10; i++ {
		b.Publish(Event{Kind: KindFault, Proxy: fmt.Sprintf("a%d", i), ReqID: 1, Rule: fmt.Sprintf("ra%d", i), Action: "abort"})
	}
	b.ResetStats()
	for i := 0; i < 10+extra; i++ {
		b.Publish(Event{Kind: KindFault, Proxy: fmt.Sprintf("b%d", i), ReqID: 1, Rule: fmt.Sprintf("rb%d", i), Action: "abort"})
	}
	lt := b.Lifetime()
	if len(lt.Proxies) != MaxStatsKeys+1 || lt.Proxies[OtherKey].Requests != extra {
		t.Fatalf("proxies %d, _other %+v", len(lt.Proxies), lt.Proxies[OtherKey])
	}
	if len(lt.Rules) != MaxStatsKeys+1 || lt.Rules[OtherKey].Fired != extra {
		t.Fatalf("rules %d, _other %+v", len(lt.Rules), lt.Rules[OtherKey])
	}
	// A reset folds the same way: still bounded.
	b.ResetStats()
	lt = b.Lifetime()
	if len(lt.Proxies) != MaxStatsKeys+1 || len(lt.Rules) != MaxStatsKeys+1 {
		t.Fatalf("after fold: proxies %d rules %d", len(lt.Proxies), len(lt.Rules))
	}
	if lt.Proxies[OtherKey].Requests != extra || lt.Rules[OtherKey].Fired != extra {
		t.Fatalf("after fold: _other %+v %+v", lt.Proxies[OtherKey], lt.Rules[OtherKey])
	}
}

func TestRequestsWithErrorsCountsTerminalEventsOnly(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 1, UpstreamError: true})
	b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: 2, Rule: "r", Action: "delay", UpstreamError: true})
	b.Publish(Event{Kind: KindError, Proxy: "p", ReqID: 1, UpstreamError: true, Detail: "upstream: timeout"})
	b.Publish(Event{Kind: KindError, Proxy: "p", ReqID: 1, Detail: "upstream: timeout"})
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 0, UpstreamError: true}) // not a request
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 3})
	p := b.Stats().Proxies["p"]
	if p.RequestsWithErrors != 2 || p.Requests != 3 || p.Errors != 2 {
		t.Fatalf("stats %+v", p)
	}
}

func TestSnapshotNewFieldsJSON(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 1})
	for _, s := range []Snapshot{b.Stats(), b.Lifetime()} {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"resets":0`) || !strings.Contains(string(raw), `"requests_with_errors":0`) {
			t.Fatalf("resets/requests_with_errors must always be present: %s", raw)
		}
	}
	raw, err := json.Marshal(Event{Kind: KindPass})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "upstream_error") {
		t.Fatalf("upstream_error must be omitted when false: %s", raw)
	}
	raw, _ = json.Marshal(Event{Kind: KindPass, UpstreamError: true})
	if !strings.Contains(string(raw), `"upstream_error":true`) {
		t.Fatalf("upstream_error missing: %s", raw)
	}
}

func TestLifetimeRace(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 64})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	const publishers = 4
	const perPublisher = 2000
	for i := 0; i < publishers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < perPublisher; j++ {
				b.Publish(Event{Kind: KindFault, Proxy: fmt.Sprintf("p%d", i%2), ReqID: uint64(j + 1), DurMS: float64(j % 30),
					Rule: "r", Action: "abort", UpstreamError: j%3 == 0})
			}
		}(i)
	}
	var side sync.WaitGroup
	side.Add(2)
	go func() {
		defer side.Done()
		for {
			select {
			case <-stop:
				return
			default:
				b.ResetStats()
			}
		}
	}()
	go func() {
		defer side.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = b.Lifetime()
			}
		}
	}()
	wg.Wait()
	close(stop)
	side.Wait()
	lt := b.Lifetime()
	var req uint64
	for _, p := range lt.Proxies {
		req += p.Requests
	}
	if req != publishers*perPublisher || lt.Rules["r"].Fired != publishers*perPublisher {
		t.Fatalf("lifetime lost events: requests %d fired %d", req, lt.Rules["r"].Fired)
	}
}
