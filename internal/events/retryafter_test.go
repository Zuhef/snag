package events

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRetryAfterCounters(t *testing.T) {
	b := newTestBus(t, Options{})
	pub := func(e Event) { e.Proxy = "web"; e.Protocol = "http"; b.Publish(e) }

	pub(Event{Kind: KindFault, ReqID: 1, Rule: "r", Action: "abort", RetryAfter: &RetryAfterInfo{ArmedMS: 2000}})
	pub(Event{Kind: KindPass, ReqID: 2, RetryAfter: &RetryAfterInfo{Violation: true, EarlyMS: 1500, ArmedReqID: 1}})
	pub(Event{Kind: KindFault, ReqID: 3, RetryAfter: &RetryAfterInfo{Violation: true, EarlyMS: 1200, ArmedReqID: 1, Refaulted: true},
		Applied: []Applied{{Rule: "_retry_after", Action: "retry_after_refault"}}})
	pub(Event{Kind: KindPass, ReqID: 4, RetryAfter: &RetryAfterInfo{Honored: true, WaitedMS: 2100, ArmedReqID: 1, ArmedMS: 1}})
	// Only terminal request events count.
	pub(Event{Kind: KindError, ReqID: 4, RetryAfter: &RetryAfterInfo{Violation: true}})
	pub(Event{Kind: KindFault, ReqID: 0, RetryAfter: &RetryAfterInfo{Violation: true}})
	pub(Event{Kind: KindPass, ReqID: 5})

	ps := b.Stats().Proxies["web"]
	want := RetryAfterStats{Armed: 2, Honored: 1, Violations: 2, Refaulted: 1}
	if ps.RetryAfter != want {
		t.Fatalf("retry_after = %+v, want %+v", ps.RetryAfter, want)
	}
	if ps.FaultsByAction["retry_after_refault"] != 1 {
		t.Fatalf("faults_by_action = %v", ps.FaultsByAction)
	}
	if rs := b.Stats().Rules["_retry_after"]; rs.Fired != 1 || rs.ByAction["retry_after_refault"] != 1 {
		t.Fatalf("rule stats = %+v", rs)
	}

	// Lifetime keeps the counters across resets.
	b.ResetStats()
	pub(Event{Kind: KindPass, ReqID: 6, RetryAfter: &RetryAfterInfo{Violation: true, ArmedReqID: 4}})
	if got := b.Stats().Proxies["web"].RetryAfter; got != (RetryAfterStats{Violations: 1}) {
		t.Fatalf("after reset = %+v", got)
	}
	want.Violations++
	if got := b.Lifetime().Proxies["web"].RetryAfter; got != want {
		t.Fatalf("lifetime = %+v, want %+v", got, want)
	}

	// JSON: omitted when zero, present otherwise.
	js, _ := json.Marshal(b.Stats())
	if !strings.Contains(string(js), `"retry_after":{"armed":0,"honored":0,"violations":1,"refaulted":0}`) {
		t.Fatalf("stats JSON: %s", js)
	}
	b.ResetStats()
	pub(Event{Kind: KindPass, ReqID: 7})
	js, _ = json.Marshal(b.Stats())
	if strings.Contains(string(js), "retry_after") {
		t.Fatalf("zero counters must be omitted: %s", js)
	}
}

func TestRetryAfterEventJSON(t *testing.T) {
	js, _ := json.Marshal(Event{Kind: KindPass})
	if strings.Contains(string(js), "retry_after") {
		t.Fatalf("nil field present: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindFault, RetryAfter: &RetryAfterInfo{Violation: true, EarlyMS: 1200.5, ArmedReqID: 3, Refaulted: true}})
	if !strings.Contains(string(js), `"retry_after":{"violation":true,"early_ms":1200.5,"armed_req_id":3,"refaulted":true}`) {
		t.Fatalf("event JSON: %s", js)
	}
	// Publish keeps the pointer (it is treated as immutable).
	b := newTestBus(t, Options{})
	info := &RetryAfterInfo{ArmedMS: 5}
	b.Publish(Event{Kind: KindPass, Proxy: "p", ReqID: 1, RetryAfter: info})
	got := b.Recent(Query{Limit: 1})
	if len(got) != 1 || got[0].RetryAfter == nil || got[0].RetryAfter.ArmedMS != 5 {
		t.Fatalf("recent = %+v", got)
	}
}

func TestRetryAfterPrometheus(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindFault, Proxy: "web", ReqID: 1, RetryAfter: &RetryAfterInfo{ArmedMS: 1000}, Rule: "r", Action: "abort"})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 2, RetryAfter: &RetryAfterInfo{Violation: true}})
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 3, RetryAfter: &RetryAfterInfo{Honored: true}})
	b.Publish(Event{Kind: KindFault, Proxy: "web", ReqID: 4, RetryAfter: &RetryAfterInfo{Violation: true, Refaulted: true},
		Applied: []Applied{{Rule: "_retry_after", Action: "retry_after_refault"}}})
	b.Publish(Event{Kind: KindPass, Proxy: "other", ReqID: 5})
	var sb strings.Builder
	if err := b.WritePrometheus(&sb); err != nil {
		t.Fatal(err)
	}
	types, samples, err := parsePrometheus(sb.String())
	if err != nil {
		t.Fatalf("%v\n%s", err, sb.String())
	}
	for name, want := range map[string]float64{
		"snag_retry_after_armed_total":      1,
		"snag_retry_after_honored_total":    1,
		"snag_retry_after_violations_total": 2,
		"snag_retry_after_refaults_total":   1,
	} {
		if types[name] != "counter" {
			t.Errorf("%s type %q", name, types[name])
		}
		if got, ok := findSample(samples, name, map[string]string{"proxy": "web"}); !ok || got != want {
			t.Errorf("%s{proxy=web} = %v (found %v), want %v", name, got, ok, want)
		}
		if got, ok := findSample(samples, name, map[string]string{"proxy": "other"}); !ok || got != 0 {
			t.Errorf("%s{proxy=other} = %v (found %v), want 0", name, got, ok)
		}
	}
	if got, ok := findSample(samples, "snag_faults_by_action_total", map[string]string{"proxy": "web", "action": "retry_after_refault"}); !ok || got != 1 {
		t.Errorf("faults_by_action retry_after_refault = %v", got)
	}
}

func TestFormatEarlyMS(t *testing.T) {
	for _, tc := range []struct {
		ms   float64
		want string
	}{
		{0, "0ms"},
		{0.0004, "0.001ms"},
		{0.001, "0.001ms"},
		{0.4, "0.4ms"},
		{14, "14ms"},
		{14.6, "15ms"},
		{999.4, "999ms"},
		{999.7, "1.0s"},
		{1234, "1.2s"},
		{86_400_000, "86400.0s"},
	} {
		if got := FormatEarlyMS(tc.ms); got != tc.want {
			t.Errorf("FormatEarlyMS(%v) = %q, want %q", tc.ms, got, tc.want)
		}
	}
}
