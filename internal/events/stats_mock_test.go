package events

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestMockStatsCounting: a mocked request counts as a request with its
// own status and latency, never as an upstream error; Mocked is the sum
// of MockRoutes, misses count apart, and only terminal request events
// count.
func TestMockStatsCounting(t *testing.T) {
	b := newTestBus(t, Options{})
	pub := func(e Event) { e.Proxy = "web"; e.Protocol = "http"; b.Publish(e) }

	pub(Event{Kind: KindPass, ReqID: 1, DurMS: 2, Status: 503, Mock: "a"})
	pub(Event{Kind: KindPass, ReqID: 2, DurMS: 2, Status: 200, Mock: "a"})
	// A body action on a mocked reply makes the event a fault.
	pub(Event{Kind: KindFault, ReqID: 3, DurMS: 2, Status: 200, Mock: "b", Rule: "r", Action: "truncate"})
	pub(Event{Kind: KindPass, ReqID: 4, DurMS: 2, Status: 404, MockMiss: true})
	pub(Event{Kind: KindPass, ReqID: 5, DurMS: 2, Status: 502, UpstreamError: true})
	// Not terminal request events: never counted as mocked.
	pub(Event{Kind: KindError, ReqID: 6, Mock: "a"})
	pub(Event{Kind: KindPass, ReqID: 0, Mock: "a"})
	pub(Event{Kind: KindFault, ReqID: 0, Mock: "a", MockMiss: true, Rule: "l4", Action: "latency"})

	ps := b.Stats().Proxies["web"]
	if ps.Mocked != 3 || ps.MockMisses != 1 || fmt.Sprint(ps.MockRoutes) != "map[a:2 b:1]" {
		t.Fatalf("mocked %d, misses %d, routes %v", ps.Mocked, ps.MockMisses, ps.MockRoutes)
	}
	var sum uint64
	for _, n := range ps.MockRoutes {
		sum += n
	}
	if sum != ps.Mocked {
		t.Fatalf("routes sum %d, mocked %d", sum, ps.Mocked)
	}
	// The snapshot owns its route map.
	pub(Event{Kind: KindPass, ReqID: 7, Mock: "a"})
	if ps.MockRoutes["a"] != 2 || b.Stats().Proxies["web"].MockRoutes["a"] != 3 {
		t.Fatalf("snapshot shares the live route map: %v", ps.MockRoutes)
	}
	if ps.Requests != 5 || ps.Passes != 4 || ps.Faults != 2 || ps.Latency.Count != 5 || ps.RequestsWithErrors != 1 || ps.Errors != 1 {
		t.Fatalf("requests %d passes %d faults %d latency %d with errors %d errors %d",
			ps.Requests, ps.Passes, ps.Faults, ps.Latency.Count, ps.RequestsWithErrors, ps.Errors)
	}
}

// TestMockStatsJSON: the mock keys are omitted while zero.
func TestMockStatsJSON(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 1})
	js, _ := json.Marshal(b.Stats())
	if strings.Contains(string(js), `"mock`) {
		t.Fatalf("zero counters must be omitted: %s", js)
	}
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 2, Mock: "a"})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 3, MockMiss: true})
	js, _ = json.Marshal(b.Stats())
	if !strings.Contains(string(js), `"mocked":1,"mock_misses":1,"mock_routes":{"a":1}`) {
		t.Fatalf("stats JSON: %s", js)
	}
}

// TestMockStatsLifetime: Lifetime adds the periods ResetStats closed, and
// a route map that overflows, live or when periods are folded, keeps
// MaxStatsKeys named routes plus OtherKey and loses no count.
func TestMockStatsLifetime(t *testing.T) {
	b := newTestBus(t, Options{RingSize: 16})
	pub := func(route string, miss bool) {
		b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 1, Mock: route, MockMiss: miss})
	}
	const extra = 10
	for i := range MaxStatsKeys + extra {
		pub(fmt.Sprintf("r%d", i), false)
	}
	pub("", true)
	ps := b.Stats().Proxies["web"]
	if len(ps.MockRoutes) != MaxStatsKeys+1 || ps.MockRoutes[OtherKey] != extra || ps.Mocked != MaxStatsKeys+extra {
		t.Fatalf("live: %d routes, other %d, mocked %d", len(ps.MockRoutes), ps.MockRoutes[OtherKey], ps.Mocked)
	}

	b.ResetStats()
	for i := range extra {
		pub(fmt.Sprintf("x%d", i), false)
	}
	pub("r0", false)
	pub("", true)
	if ps := b.Stats().Proxies["web"]; ps.Mocked != extra+1 || ps.MockMisses != 1 || len(ps.MockRoutes) != extra+1 {
		t.Fatalf("after reset: %+v", ps)
	}
	lt := b.Lifetime().Proxies["web"]
	var sum uint64
	for _, n := range lt.MockRoutes {
		sum += n
	}
	if lt.Mocked != MaxStatsKeys+2*extra+1 || sum != lt.Mocked || lt.MockMisses != 2 {
		t.Fatalf("lifetime: mocked %d, routes sum %d, misses %d", lt.Mocked, sum, lt.MockMisses)
	}
	if len(lt.MockRoutes) != MaxStatsKeys+1 || lt.MockRoutes["r0"] != 2 || lt.MockRoutes[OtherKey] != 2*extra {
		t.Fatalf("lifetime: %d routes, r0 %d, other %d", len(lt.MockRoutes), lt.MockRoutes["r0"], lt.MockRoutes[OtherKey])
	}
}

// TestMockStatsPrometheus: mock responses by proxy and route, escaped,
// and mock misses by proxy (0 for a proxy without any).
func TestMockStatsPrometheus(t *testing.T) {
	b := newTestBus(t, Options{})
	weird := "ro\"u\\te"
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 1, Mock: "a"})
	b.Publish(Event{Kind: KindFault, Proxy: "web", ReqID: 2, Mock: weird, Rule: "r", Action: "truncate"})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 3, Mock: weird})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 4, MockMiss: true})
	b.Publish(Event{Kind: KindPass, Proxy: "other", ReqID: 5})
	var sb strings.Builder
	if err := b.WritePrometheus(&sb); err != nil {
		t.Fatal(err)
	}
	types, samples, err := parsePrometheus(sb.String())
	if err != nil {
		t.Fatalf("%v\n%s", err, sb.String())
	}
	for _, name := range []string{"snag_mock_responses_total", "snag_mock_misses_total"} {
		if types[name] != "counter" {
			t.Errorf("%s type %q", name, types[name])
		}
	}
	if !strings.Contains(sb.String(), `snag_mock_responses_total{proxy="web",route="ro\"u\\te"} 2`) {
		t.Errorf("escaped route sample missing:\n%s", sb.String())
	}
	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"snag_mock_responses_total", map[string]string{"proxy": "web", "route": "a"}, 1},
		{"snag_mock_responses_total", map[string]string{"proxy": "web", "route": weird}, 2},
		{"snag_mock_misses_total", map[string]string{"proxy": "web"}, 1},
		{"snag_mock_misses_total", map[string]string{"proxy": "other"}, 0},
	} {
		if got, ok := findSample(samples, tc.name, tc.labels); !ok || got != tc.want {
			t.Errorf("%s%v = %v (found %v), want %v", tc.name, tc.labels, got, ok, tc.want)
		}
	}
	if strings.Contains(sb.String(), `snag_mock_responses_total{proxy="other"`) {
		t.Errorf("route samples for a proxy without mocks:\n%s", sb.String())
	}
}
