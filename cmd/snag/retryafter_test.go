package main

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestEvaluateRetryAfterViolations(t *testing.T) {
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{
		"clean":  {Requests: 3, RetryAfter: events.RetryAfterStats{Armed: 2, Honored: 2}},
		"early":  {Requests: 3, RetryAfter: events.RetryAfterStats{Armed: 2, Violations: 2, Refaulted: 1}},
		"none":   {Requests: 50, RetryAfter: events.RetryAfterStats{Armed: 3}},
		"onlyv":  {Requests: 1, RetryAfter: events.RetryAfterStats{Violations: 1}},
		"silent": {Requests: 0},
	}}
	exp := &rules.Expect{MinSamples: u64(1000), Proxies: []rules.ProxyExpect{
		{Name: "clean", MaxRetryAfterViolations: u64(0)},
		{Name: "early", MaxRetryAfterViolations: u64(1)},
		{Name: "early2", MaxRetryAfterViolations: u64(5)},
		{Name: "none", MaxRetryAfterViolations: u64(0)},
		{Name: "onlyv", MaxRetryAfterViolations: u64(1)},
		{Name: "silent", MaxRetryAfterViolations: u64(0)},
	}}
	life.Proxies["early2"] = life.Proxies["early"]
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: map[string]rules.Protocol{
		"clean": rules.ProtocolHTTP, "early": rules.ProtocolHTTP, "none": rules.ProtocolHTTP,
	}})
	for _, tc := range []struct {
		id, verdict string
		observed    any
	}{
		// FAIL needs no sample floor; PASS needs a checked retry.
		{"proxy:clean:max_retry_after_violations", verdictPass, uint64(0)},
		{"proxy:early:max_retry_after_violations", verdictFail, uint64(2)},
		{"proxy:early2:max_retry_after_violations", verdictPass, uint64(2)},
		{"proxy:none:max_retry_after_violations", verdictInconclusive, uint64(0)},
		{"proxy:onlyv:max_retry_after_violations", verdictPass, uint64(1)},
		{"proxy:silent:max_retry_after_violations", verdictInconclusive, uint64(0)},
	} {
		c := checkByID(t, res, tc.id)
		if c.Verdict != tc.verdict || c.Observed != tc.observed || c.Kind != "retry_after_violations" || c.Target == "" {
			t.Errorf("%s: %+v, want %s observed %v", tc.id, c, tc.verdict, tc.observed)
		}
	}
	c := checkByID(t, res, "proxy:early:max_retry_after_violations")
	if c.Limit != uint64(1) || c.Threshold != "retry-after violations <= 1" || !strings.Contains(c.Detail, "2 early retries") {
		t.Fatalf("fail check %+v", c)
	}
	if c := checkByID(t, res, "proxy:none:max_retry_after_violations"); !strings.Contains(c.Detail, "no retry was checked") {
		t.Fatalf("inconclusive detail %+v", c)
	}
	if res.Verdict != verdictFail {
		t.Fatalf("verdict %s", res.Verdict)
	}

	// Stats overflow: unknown traffic is INCONCLUSIVE.
	over := events.Snapshot{Proxies: map[string]events.ProxyStats{events.OtherKey: {Requests: 1}}}
	res = evaluateExpect(expectInput{expect: &rules.Expect{Proxies: []rules.ProxyExpect{{Name: "gone", MaxRetryAfterViolations: u64(0)}}}, lifetime: over})
	if c := checkByID(t, res, "proxy:gone:max_retry_after_violations"); c.Verdict != verdictInconclusive || !strings.Contains(c.Detail, "overflowed") {
		t.Fatalf("overflow %+v", c)
	}
	// A proxy that turned out not to be http cannot have the check.
	res = evaluateExpect(expectInput{expect: &rules.Expect{Proxies: []rules.ProxyExpect{{Name: "g", MaxRetryAfterViolations: u64(0)}}},
		lifetime: events.Snapshot{Proxies: map[string]events.ProxyStats{"g": {Requests: 9}}}, protocols: map[string]rules.Protocol{"g": rules.ProtocolGRPC}})
	if c := checkByID(t, res, "proxy:g:max_retry_after_violations"); c.Verdict != verdictInconclusive || !strings.Contains(c.Detail, "only http") {
		t.Fatalf("grpc %+v", c)
	}
}

func TestReportLeavesOutRetryAfterRule(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	st := events.Snapshot{
		Proxies: map[string]events.ProxyStats{"web": {Requests: 2, Faults: 1, FaultsByAction: map[string]uint64{"retry_after_refault": 1},
			RetryAfter: events.RetryAfterStats{Armed: 1, Violations: 1, Refaulted: 1}}},
		Rules: map[string]events.RuleStats{
			"_retry_after": {Fired: 1, ByAction: map[string]uint64{"retry_after_refault": 1}},
			"lim":          {Fired: 1, ByAction: map[string]uint64{"abort": 1}},
		},
	}
	cfg := &rules.Config{Rules: []rules.Rule{{Name: "lim", Proxy: "web", Enabled: true}}}
	exp := &rules.Expect{FailUnfired: true, Proxies: []rules.ProxyExpect{{Name: "web", MaxRetryAfterViolations: u64(0)}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: st, enabled: []string{"lim", "_retry_after"},
		protocols: map[string]rules.Protocol{"web": rules.ProtocolHTTP}})
	rep := buildReport(reportInput{started: start, finished: start, command: []string{"x"}, exitCode: runExitCode(0, res),
		commandExit: intp(0), snapshot: st, lifetime: st, enabled: []string{"lim"}, config: cfg, expectations: res})
	raw, err := rep.marshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		ExitCode int `json:"exit_code"`
		Rules    []struct {
			Name string `json:"name"`
		} `json:"rules"`
		Lifetime struct {
			Rules map[string]any `json:"rules"`
		} `json:"lifetime"`
		Proxies map[string]struct {
			RetryAfter map[string]uint64 `json:"retry_after"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Rules) != 1 || m.Rules[0].Name != "lim" || len(m.Lifetime.Rules) != 1 || m.Lifetime.Rules["lim"] == nil {
		t.Fatalf("_retry_after in rules: %s", raw)
	}
	if m.Proxies["web"].RetryAfter["violations"] != 1 || m.ExitCode != codeExpectFailed {
		t.Fatalf("report %s", raw)
	}
	for _, c := range res.Checks {
		if c.Target == "_retry_after" {
			t.Fatalf("fail_unfired checked _retry_after: %+v", c)
		}
	}
	x, err := rep.marshalJUnit()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(x), `name="_retry_after"`) {
		t.Fatalf("junit names _retry_after:\n%s", x)
	}
	var j junitFull
	if err := xml.Unmarshal(x, &j); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range j.Cases {
		if c.Name == "proxy:web:max_retry_after_violations" {
			found = c.Failure != nil && c.Failure.Type == "expectation"
		}
	}
	if !found {
		t.Fatalf("junit check case:\n%s", x)
	}
}

func TestFormatEventRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		info *client.RetryAfterInfo
		want string
	}{
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 1234, ArmedReqID: 1}, " retry_after=early:1.2s"},
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 60, Refaulted: true}, " retry_after=early:60ms,refaulted"},
		// An early retry under a second never reads as zero.
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 14}, " retry_after=early:14ms"},
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 0.4}, " retry_after=early:0.4ms"},
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 0.001}, " retry_after=early:0.001ms"},
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 999.7}, " retry_after=early:1.0s"},
		{&client.RetryAfterInfo{Honored: true, WaitedMS: 2100}, " retry_after=honored"},
		{&client.RetryAfterInfo{ArmedMS: 2000}, " retry_after=armed:2s"},
		{&client.RetryAfterInfo{ArmedMS: 1500, Honored: true}, " retry_after=honored retry_after=armed:1.5s"},
		{&client.RetryAfterInfo{ArmedMS: 1, Violation: true, EarlyMS: 900}, " retry_after=early:900ms retry_after=armed:0.001s"},
	} {
		e := &client.Event{Kind: "pass", Proxy: "web", ReqID: 2, Status: 429, RetryAfter: tc.info, Detail: "note"}
		got := formatEvent(e)
		if !strings.Contains(got, tc.want) || !strings.HasSuffix(got, " note") {
			t.Errorf("formatEvent(%+v) = %q, want %q", tc.info, got, tc.want)
		}
	}
	if got := formatEvent(&client.Event{Kind: "pass", Proxy: "web", ReqID: 2}); strings.Contains(got, "retry_after") {
		t.Fatalf("no field: %q", got)
	}
}

func TestValidateRetryAfterRefs(t *testing.T) {
	const base = "version: 1\nproxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:0', upstream: 'a:1'}\n  - {name: rpc, protocol: grpc, listen: '127.0.0.1:0', upstream: 'a:1'}\n"
	r := runCLIInput(t, base+"retry_after: {}\nexpect: {proxies: [{name: web, max_retry_after_violations: 0}]}\n", "validate", "-c", "-")
	if r.code != 0 {
		t.Fatalf("covered proxy: exit %d %s", r.code, r.stderr)
	}
	for _, tc := range []struct{ doc, want string }{
		{base + "expect: {proxies: [{name: web, max_retry_after_violations: 0}]}\n", "not covered by retry_after"},
		{base + "retry_after: {}\nexpect: {proxies: [{name: rpc, max_retry_after_violations: 0}]}\n", "only http proxies"},
		{base + "  - {name: cache, protocol: redis, listen: '127.0.0.1:0', upstream: 'a:1'}\nretry_after: {}\nexpect: {proxies: [{name: cache, max_retry_after_violations: 0}]}\n", `only http proxies have Retry-After (proxy "cache" is redis)`},
		{base + "  - {name: sql, protocol: mysql, listen: '127.0.0.1:0', upstream: 'a:1'}\nretry_after: {}\nexpect: {proxies: [{name: sql, max_retry_after_violations: 0}]}\n", `only http proxies have Retry-After (proxy "sql" is mysql)`},
		{base + "retry_after: {refault: true}\n", "retry_after.refault: requires source: injected"},
	} {
		r := runCLIInput(t, tc.doc, "validate", "-c", "-")
		if r.code != 1 || !strings.Contains(r.stdout+r.stderr, tc.want) {
			t.Errorf("%q: exit %d\n%s%s", tc.doc, r.code, r.stdout, r.stderr)
		}
	}
}
