package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func u64(v uint64) *uint64   { return &v }
func f64(v float64) *float64 { return &v }
func intp(v int) *int        { return &v }
func histo(counts ...uint64) events.Histogram {
	// counts are non-cumulative per bucket; the result is cumulative.
	h := events.Histogram{BoundsMS: events.LatencyBoundsMS(), Counts: make([]uint64, len(events.LatencyBoundsMS())+1)}
	var cum uint64
	for i := range h.Counts {
		if i < len(counts) {
			cum += counts[i]
		}
		h.Counts[i] = cum
	}
	h.Count = cum
	return h
}

// junitFull is the JUnit report as these tests read it.
type junitFull struct {
	Properties []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"properties>property"`
	Cases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string `xml:"name,attr"`
	Classname string `xml:"classname,attr"`
	Time      string `xml:"time,attr"`
	SystemOut string `xml:"system-out"`
	Failure   *struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
	} `xml:"failure"`
	Skipped *struct {
		Message string `xml:"message,attr"`
	} `xml:"skipped"`
}

// checkByID returns the check with id, failing the test when absent.
func checkByID(t *testing.T, res *expectResult, id string) expectCheck {
	t.Helper()
	if res == nil {
		t.Fatalf("no result, want check %s", id)
	}
	for _, c := range res.Checks {
		if c.ID == id {
			return c
		}
	}
	var ids []string
	for _, c := range res.Checks {
		ids = append(ids, c.ID)
	}
	t.Fatalf("no check %s in %v", id, ids)
	return expectCheck{}
}

func TestEvaluateRuleFired(t *testing.T) {
	life := events.Snapshot{Rules: map[string]events.RuleStats{
		"r":    {Fired: 5, ByAction: map[string]uint64{"abort": 3, "delay": 2}},
		"zero": {Fired: 0, ByAction: map[string]uint64{}},
	}}
	exp := &rules.Expect{Rules: []rules.RuleExpect{
		{Name: "r"}, // default min 1
		{Name: "r", Action: "abort", MinFired: u64(3), MaxFired: u64(3)},
		{Name: "r", Action: "delay", MinFired: u64(3)},
		{Name: "r", Action: "drop", MaxFired: u64(0)},
		{Name: "missing"},
		{Name: "zero", MinFired: u64(0)},
		{Name: "r", Action: "set_headers", MaxFired: u64(4)},
		{Name: "missing", Action: "abort", MinFired: u64(0), MaxFired: u64(10)},
	}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life})
	want := map[string]struct {
		verdict  string
		observed any
		limit    any
	}{
		"rule:r:fired":             {verdictPass, uint64(5), uint64(1)},
		"rule:r:abort:fired":       {verdictPass, uint64(3), uint64(3)},
		"rule:r:delay:fired":       {verdictFail, uint64(2), uint64(3)},
		"rule:r:drop:fired":        {verdictPass, uint64(0), uint64(0)},
		"rule:missing:fired":       {verdictFail, uint64(0), uint64(1)},
		"rule:zero:fired":          {verdictPass, uint64(0), uint64(0)},
		"rule:r:set_headers:fired": {verdictPass, uint64(0), uint64(4)},
		"rule:missing:abort:fired": {verdictPass, uint64(0), uint64(0)},
	}
	if len(res.Checks) != len(want) {
		t.Fatalf("%d checks: %+v", len(res.Checks), res.Checks)
	}
	for id, w := range want {
		c := checkByID(t, res, id)
		if c.Verdict != w.verdict || c.Observed != w.observed || c.Limit != w.limit || c.Kind != "rule_fired" {
			t.Errorf("%s: %+v, want %+v", id, c, w)
		}
	}
	if c := checkByID(t, res, "rule:r:abort:fired"); c.Action != "abort" || c.Target != "r" || c.Threshold != "3 <= fired <= 3" {
		t.Errorf("abort check %+v", c)
	}
	if c := checkByID(t, res, "rule:missing:fired"); c.Detail != "rule never fired" || c.Threshold != "fired >= 1" {
		t.Errorf("missing check %+v", c)
	}
	// Exceeding the maximum: the violated bound is the limit.
	res = evaluateExpect(expectInput{expect: &rules.Expect{Rules: []rules.RuleExpect{{Name: "r", MinFired: u64(1), MaxFired: u64(4)}}}, lifetime: life})
	if c := checkByID(t, res, "rule:r:fired"); c.Verdict != verdictFail || c.Limit != uint64(4) || c.Threshold != "1 <= fired <= 4" {
		t.Errorf("over max %+v", c)
	}
	if res.Verdict != verdictFail {
		t.Errorf("verdict %s", res.Verdict)
	}
}

func TestEvaluateRuleStatsOverflow(t *testing.T) {
	life := events.Snapshot{Rules: map[string]events.RuleStats{
		"known":         {Fired: 0},
		events.OtherKey: {Fired: 7},
	}}
	exp := &rules.Expect{FailUnfired: true, Rules: []rules.RuleExpect{{Name: "lost"}, {Name: "known"}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, enabled: []string{"known", "lost"}})
	if c := checkByID(t, res, "rule:lost:fired"); c.Verdict != verdictInconclusive || c.Observed != nil {
		t.Errorf("lost: %+v", c)
	}
	if c := checkByID(t, res, "rule:known:fired"); c.Verdict != verdictFail {
		t.Errorf("known: %+v", c)
	}
	if c := checkByID(t, res, "unfired:lost"); c.Verdict != verdictInconclusive {
		t.Errorf("unfired lost: %+v", c)
	}
	if c := checkByID(t, res, "unfired:known"); c.Verdict != verdictFail || c.Kind != "unfired" {
		t.Errorf("unfired known: %+v", c)
	}
}

func TestEvaluateUnfired(t *testing.T) {
	life := events.Snapshot{Rules: map[string]events.RuleStats{"a": {Fired: 1}, "b": {}}}
	res := evaluateExpect(expectInput{
		expect:   &rules.Expect{FailUnfired: true},
		lifetime: life,
		enabled:  []string{"b", "a", "c", "_internal"},
	})
	if len(res.Checks) != 3 {
		t.Fatalf("checks %+v", res.Checks)
	}
	// Sorted by name.
	if res.Checks[0].ID != "unfired:a" || res.Checks[1].ID != "unfired:b" || res.Checks[2].ID != "unfired:c" {
		t.Fatalf("order %+v", res.Checks)
	}
	if res.Checks[0].Verdict != verdictPass || res.Checks[1].Verdict != verdictFail || res.Checks[2].Verdict != verdictFail {
		t.Fatalf("verdicts %+v", res.Checks)
	}
	// Without fail_unfired no unfired checks; nothing at all → nil.
	if res := evaluateExpect(expectInput{expect: &rules.Expect{}, lifetime: life, enabled: []string{"b"}}); res != nil {
		t.Fatalf("no checks: %+v", res)
	}
	if res := evaluateExpect(expectInput{lifetime: life, enabled: []string{"b"}}); res != nil {
		t.Fatalf("no block: %+v", res)
	}
	// Set overflow.
	res = evaluateExpect(expectInput{expect: &rules.Expect{FailUnfired: true}, lifetime: life, enabled: []string{"a"}, overflow: true})
	c := checkByID(t, res, "unfired:_overflow")
	if c.Verdict != verdictInconclusive || !strings.Contains(c.Detail, "more than 4096 rules were enabled") {
		t.Fatalf("overflow %+v", c)
	}
	if res.Verdict != verdictInconclusive {
		t.Fatalf("verdict %s", res.Verdict)
	}
}

func TestEverEnabledSet(t *testing.T) {
	s := newEnabledSet()
	s.add(&rules.Config{Rules: []rules.Rule{{Name: "a", Enabled: true}, {Name: "off"}, {Name: "_x", Enabled: true}}})
	s.add(&rules.Config{Rules: []rules.Rule{{Name: "b", Enabled: true}}})
	s.add(&rules.Config{Rules: []rules.Rule{{Name: "a", Enabled: true}}})
	names, over := s.list()
	if fmt.Sprint(names) != "[a b]" || over {
		t.Fatalf("names %v overflow %v", names, over)
	}
	big := &rules.Config{}
	for i := 0; i < maxEverEnabled+5; i++ {
		big.Rules = append(big.Rules, rules.Rule{Name: fmt.Sprintf("r%d", i), Enabled: true})
	}
	s.add(big)
	names, over = s.list()
	if len(names) != maxEverEnabled || !over {
		t.Fatalf("len %d overflow %v", len(names), over)
	}
}

func TestEvaluateProxyChecks(t *testing.T) {
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{
		"api":   {Requests: 100, Faults: 12, ConnFaults: 2, RequestsWithErrors: 1, Latency: histo(0, 50, 30, 10, 5, 4, 1)},
		"few":   {Requests: 3, Faults: 3, RequestsWithErrors: 3, Latency: histo(0, 3)},
		"db":    {Requests: 40, Faults: 4},
		"odd":   {Requests: 10, Faults: 1, ConnFaults: 5}, // conn faults above request faults: saturate
		"cache": {Requests: 20, Faults: 5, ConnFaults: 1, Latency: histo(10, 9, 1)},
	}}
	protos := map[string]rules.Protocol{"api": rules.ProtocolHTTP, "few": rules.ProtocolGRPC, "db": rules.ProtocolPG, "odd": rules.ProtocolHTTP, "cache": rules.ProtocolRedis}
	exp := &rules.Expect{Proxies: []rules.ProxyExpect{
		{Name: "api", MinRequests: u64(100), MaxErrorRate: f64(0.01), MinFaultRate: f64(0.1), MaxFaultRate: f64(0.1),
			MaxLatency: []rules.LatencyExpect{{Quantile: 0.5, MaxMS: 5}, {Quantile: 0.99, MaxMS: 100}, {Quantile: 0.999, MaxMS: 50}}},
		{Name: "few", MinRequests: u64(4), MaxErrorRate: f64(0), MaxFaultRate: f64(0), MaxLatency: []rules.LatencyExpect{{Quantile: 0.9, MaxMS: 1}}},
		{Name: "db", MinSamples: u64(50), MinFaultRate: f64(0.05), MaxErrorRate: f64(0.5), MaxLatency: []rules.LatencyExpect{{Quantile: 0.5, MaxMS: 1}}},
		{Name: "gone", MinRequests: u64(0), MaxErrorRate: f64(1), MaxLatency: []rules.LatencyExpect{{Quantile: 0.75, MaxMS: 1}}},
		{Name: "odd", MinSamples: u64(1), MinFaultRate: f64(0)},
		{Name: "cache", MinRequests: u64(21), MaxErrorRate: f64(0.5), MinFaultRate: f64(0.2), MaxFaultRate: f64(0.1),
			MaxLatency: []rules.LatencyExpect{{Quantile: 0.9, MaxMS: 5}, {Quantile: 0.99, MaxMS: 5}}},
	}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: protos})
	type w struct {
		verdict  string
		observed any
		limit    any
		kind     string
	}
	want := map[string]w{
		"proxy:api:min_requests":      {verdictPass, uint64(100), uint64(100), "min_requests"},
		"proxy:api:max_error_rate":    {verdictPass, 0.01, 0.01, "error_rate"},
		"proxy:api:min_fault_rate":    {verdictPass, 0.1, 0.1, "fault_rate"},
		"proxy:api:max_fault_rate":    {verdictPass, 0.1, 0.1, "fault_rate"},
		"proxy:api:max_latency:p50":   {verdictPass, 5.0, 5, "latency"},
		"proxy:api:max_latency:p99":   {verdictPass, 100.0, 100, "latency"},
		"proxy:api:max_latency:p99.9": {verdictFail, 250.0, 50, "latency"},
		"proxy:few:min_requests":      {verdictFail, uint64(3), uint64(4), "min_requests"},
		"proxy:few:max_error_rate":    {verdictInconclusive, 1.0, 0.0, "error_rate"},
		"proxy:few:max_fault_rate":    {verdictInconclusive, 1.0, 0.0, "fault_rate"},
		"proxy:few:max_latency:p90":   {verdictInconclusive, nil, 1, "latency"},
		"proxy:db:min_fault_rate":     {verdictInconclusive, 0.1, 0.05, "fault_rate"},
		"proxy:db:max_error_rate":     {verdictInconclusive, nil, 0.5, "error_rate"},
		"proxy:db:max_latency:p50":    {verdictInconclusive, nil, 1, "latency"},
		"proxy:gone:min_requests":     {verdictPass, uint64(0), uint64(0), "min_requests"},
		"proxy:gone:max_error_rate":   {verdictInconclusive, nil, 1.0, "error_rate"},
		"proxy:gone:max_latency:p75":  {verdictInconclusive, nil, 1, "latency"},
		"proxy:odd:min_fault_rate":    {verdictPass, 0.0, 0.0, "fault_rate"},
		"proxy:cache:min_requests":    {verdictFail, uint64(20), uint64(21), "min_requests"},
		"proxy:cache:max_error_rate":  {verdictInconclusive, nil, 0.5, "error_rate"},
		"proxy:cache:min_fault_rate":  {verdictPass, 0.2, 0.2, "fault_rate"},
		"proxy:cache:max_fault_rate":  {verdictFail, 0.2, 0.1, "fault_rate"},
		"proxy:cache:max_latency:p90": {verdictPass, 5.0, 5, "latency"},
		"proxy:cache:max_latency:p99": {verdictFail, 10.0, 5, "latency"},
	}
	if len(res.Checks) != len(want) {
		var ids []string
		for _, c := range res.Checks {
			ids = append(ids, c.ID)
		}
		t.Fatalf("%d checks %v", len(res.Checks), ids)
	}
	for id, w := range want {
		c := checkByID(t, res, id)
		if c.Verdict != w.verdict || c.Observed != w.observed || c.Limit != w.limit || c.Kind != w.kind {
			t.Errorf("%s: %+v\n   want %+v", id, c, w)
		}
	}
	if c := checkByID(t, res, "proxy:api:max_latency:p99"); c.Threshold != "p99 <= 100ms" || c.Target != "api" {
		t.Errorf("threshold %+v", c)
	}
	if c := checkByID(t, res, "proxy:gone:max_latency:p75"); !strings.Contains(c.Detail, "neither") {
		t.Errorf("gone detail %q", c.Detail)
	}
	if c := checkByID(t, res, "proxy:db:max_latency:p50"); !strings.Contains(c.Detail, "pg") {
		t.Errorf("db detail %q", c.Detail)
	}
	if c := checkByID(t, res, "proxy:cache:max_error_rate"); c.Detail != "not measured for redis proxies (only http and grpc report upstream errors)" {
		t.Errorf("cache detail %q", c.Detail)
	}
	if c := checkByID(t, res, "proxy:few:max_error_rate"); !strings.Contains(c.Detail, "3 requests") || !strings.Contains(c.Detail, "20") {
		t.Errorf("few detail %q", c.Detail)
	}
	if res.Verdict != verdictFail {
		t.Errorf("verdict %s", res.Verdict)
	}
}

// TestEvaluateTCPProxyChecks: a tcp proxy has no requests, so every
// proxy check on one (a proxy the command added, which the start-time
// reference checks cannot see) is INCONCLUSIVE, never FAIL.
func TestEvaluateTCPProxyChecks(t *testing.T) {
	exp := &rules.Expect{Proxies: []rules.ProxyExpect{{
		Name: "raw", MinRequests: u64(1), MaxErrorRate: f64(0.5), MinFaultRate: f64(0), MaxFaultRate: f64(0.5),
		MaxLatency: []rules.LatencyExpect{{Quantile: 0.5, MaxMS: 10}},
	}}}
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{"raw": {Faults: 7, ConnFaults: 7}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: map[string]rules.Protocol{"raw": rules.ProtocolTCP}})
	if len(res.Checks) != 5 {
		t.Fatalf("checks %+v", res.Checks)
	}
	for _, c := range res.Checks {
		if c.Verdict != verdictInconclusive || c.Observed != nil || !strings.Contains(c.Detail, "tcp") {
			t.Errorf("%s: %+v, want INCONCLUSIVE for tcp", c.ID, c)
		}
	}
	if res.Verdict != verdictInconclusive {
		t.Errorf("verdict %s", res.Verdict)
	}
}

// TestEvaluateRedisProxyChecks: a redis proxy counts requests, faults and
// latency, but never reports upstream errors, so max_error_rate on one (a
// proxy the command added) is INCONCLUSIVE and every other check is decided.
func TestEvaluateRedisProxyChecks(t *testing.T) {
	exp := &rules.Expect{Proxies: []rules.ProxyExpect{{
		Name: "cache", MinSamples: u64(5), MinRequests: u64(5), MaxErrorRate: f64(0.5), MinFaultRate: f64(0.4), MaxFaultRate: f64(0.4),
		MaxLatency: []rules.LatencyExpect{{Quantile: 0.5, MaxMS: 10}},
	}}}
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{"cache": {Requests: 5, Faults: 3, ConnFaults: 1, Latency: histo(0, 5)}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: map[string]rules.Protocol{"cache": rules.ProtocolRedis}})
	if len(res.Checks) != 5 {
		t.Fatalf("checks %+v", res.Checks)
	}
	for _, c := range res.Checks {
		want := verdictPass
		if c.Kind == checkErrorRate {
			want = verdictInconclusive
			if c.Observed != nil || !strings.Contains(c.Detail, "redis") {
				t.Errorf("%s: %+v", c.ID, c)
			}
		}
		if c.Verdict != want {
			t.Errorf("%s: %+v, want %s", c.ID, c, want)
		}
	}
	if res.Verdict != verdictInconclusive {
		t.Errorf("verdict %s", res.Verdict)
	}
}

func TestLatencyMath(t *testing.T) {
	// 10 observations: 9 within 1ms, 1 above 10000ms.
	h := histo(9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	cases := []struct {
		q        float64
		maxMS    int
		verdict  string
		observed any
	}{
		{0.5, 1, verdictPass, 1.0},
		{0.9, 1, verdictPass, 1.0},  // need ceil(9) = 9
		{0.91, 1, verdictFail, nil}, // need ceil(9.1) = 10 → +Inf
		{0.91, 10000, verdictFail, nil},
		{0.999, 10000, verdictFail, nil},
	}
	for _, tc := range cases {
		res := evaluateExpect(expectInput{
			expect:    &rules.Expect{MinSamples: u64(1), Proxies: []rules.ProxyExpect{{Name: "p", MaxLatency: []rules.LatencyExpect{{Quantile: tc.q, MaxMS: tc.maxMS}}}}},
			lifetime:  events.Snapshot{Proxies: map[string]events.ProxyStats{"p": {Requests: 10, Latency: h}}},
			protocols: map[string]rules.Protocol{"p": rules.ProtocolHTTP},
		})
		c := res.Checks[0]
		if c.Verdict != tc.verdict || c.Observed != tc.observed {
			t.Errorf("q=%v max=%d: %+v", tc.q, tc.maxMS, c)
		}
	}
	// 0.55 of 20 = 11 exactly (no float round-up to 12).
	h = histo(11, 9)
	res := evaluateExpect(expectInput{
		expect:    &rules.Expect{Proxies: []rules.ProxyExpect{{Name: "p", MaxLatency: []rules.LatencyExpect{{Quantile: 0.55, MaxMS: 1}}}}},
		lifetime:  events.Snapshot{Proxies: map[string]events.ProxyStats{"p": {Requests: 20, Latency: h}}},
		protocols: map[string]rules.Protocol{"p": rules.ProtocolGRPC},
	})
	if c := res.Checks[0]; c.Verdict != verdictPass || c.ID != "proxy:p:max_latency:p55" {
		t.Errorf("0.55: %+v", c)
	}
	if got := ceilPerMille(990, 1<<62); got != (1<<62)/1000*990+((1<<62)%1000*990+999)/1000 {
		t.Errorf("ceilPerMille large = %d", got)
	}
	for _, tc := range []struct{ pm, n, want uint64 }{{500, 1, 1}, {999, 1, 1}, {500, 3, 2}, {990, 100, 99}, {999, 1000, 999}, {999, 1001, 1000}} {
		if got := ceilPerMille(tc.pm, tc.n); got != tc.want {
			t.Errorf("ceilPerMille(%d, %d) = %d, want %d", tc.pm, tc.n, got, tc.want)
		}
	}
}

func TestQuantileID(t *testing.T) {
	for pm, want := range map[int]string{500: "p50", 990: "p99", 999: "p99.9", 550: "p55", 875: "p87.5", 501: "p50.1"} {
		if got := quantileID(pm); got != want {
			t.Errorf("%d: %s, want %s", pm, got, want)
		}
	}
}

func TestRunExitPrecedence(t *testing.T) {
	results := map[string]*expectResult{
		"none":              nil,
		"PASS":              {Verdict: verdictPass, Inconclusive: "fail"},
		"FAIL":              {Verdict: verdictFail, Inconclusive: "fail"},
		"INCONCLUSIVE/fail": {Verdict: verdictInconclusive, Inconclusive: "fail"},
		"INCONCLUSIVE/pass": {Verdict: verdictInconclusive, Inconclusive: "pass"},
	}
	want := map[string]map[int]int{
		"none":              {0: 0, 1: 1, 137: 137},
		"PASS":              {0: 0, 1: 1, 137: 137},
		"FAIL":              {0: codeExpectFailed, 1: 1, 137: 137},
		"INCONCLUSIVE/fail": {0: codeExpectInconclusive, 1: 1, 137: 137},
		"INCONCLUSIVE/pass": {0: 0, 1: 1, 137: 137},
	}
	for name, res := range results {
		for child, code := range want[name] {
			if got := runExitCode(child, res); got != code {
				t.Errorf("%s child %d: exit %d, want %d", name, child, got, code)
			}
		}
	}
	if codeExpectFailed != 122 || codeExpectInconclusive != 121 {
		t.Fatal("exit code values changed")
	}
}

func TestExpectSummary(t *testing.T) {
	var b strings.Builder
	writeExpectSummary(&b, nil)
	writeExpectSummary(&b, &expectResult{Verdict: verdictPass, Checks: []expectCheck{{ID: "x", Verdict: verdictPass}}})
	if b.Len() != 0 {
		t.Fatalf("PASS printed %q", b.String())
	}
	res := &expectResult{Verdict: verdictFail, Inconclusive: "fail", Checks: []expectCheck{
		{ID: "rule:a:fired", Verdict: verdictFail, Threshold: "fired >= 1", Observed: uint64(0), Detail: "rule never fired"},
		{ID: "proxy:p:max_error_rate", Verdict: verdictInconclusive, Threshold: "error rate <= 0.01", Detail: "only 3 requests\x1b[31m"},
		{ID: "rule:b:fired", Verdict: verdictPass},
	}}
	writeExpectSummary(&b, res)
	out := b.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || lines[0] != "snag: expectations FAILED (1 of 3 checks)" {
		t.Fatalf("summary:\n%s", out)
	}
	if !strings.Contains(lines[1], "FAIL rule:a:fired") || !strings.Contains(lines[1], "rule never fired") || !strings.Contains(lines[2], "INCONCLUSIVE proxy:p:max_error_rate") {
		t.Fatalf("summary:\n%s", out)
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Fatalf("control character printed: %q", out)
	}
	b.Reset()
	writeExpectSummary(&b, &expectResult{Verdict: verdictInconclusive, Inconclusive: "pass", Checks: []expectCheck{{ID: "x", Verdict: verdictInconclusive}, {ID: "y", Verdict: verdictPass}}})
	if !strings.HasPrefix(b.String(), "snag: expectations INCONCLUSIVE (1 of 2 checks)") {
		t.Fatalf("inconclusive summary %q", b.String())
	}
}

// TestReportExpectations covers the additive report fields and their
// JUnit mapping.
func TestReportExpectations(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	life := events.Snapshot{Resets: 2, Rules: map[string]events.RuleStats{
		"fired":      {Fired: 2, ByAction: map[string]uint64{"abort": 2}, LastFired: start.Add(time.Second)},
		"gone-fired": {Fired: 1, ByAction: map[string]uint64{"drop": 1}},
		"_internal":  {Fired: 4},
	}}
	cfg := &rules.Config{Rules: []rules.Rule{{Name: "fired", Proxy: "p", Enabled: true}, {Name: "never", Proxy: "p", Enabled: true}}}
	enabled := []string{"expired", "fired", "never"}
	for _, policy := range []string{"fail", "pass"} {
		exp := &rules.Expect{FailUnfired: true, Inconclusive: policy, Proxies: []rules.ProxyExpect{{Name: "p", MaxErrorRate: f64(0.1)}}}
		res := evaluateExpect(expectInput{expect: exp, lifetime: life, enabled: enabled, protocols: map[string]rules.Protocol{"p": rules.ProtocolHTTP}})
		code := runExitCode(0, res)
		rep := buildReport(reportInput{
			seed: 1, started: start, finished: start.Add(time.Second), command: []string{"true"},
			exitCode: code, commandExit: intp(0), snapshot: events.Snapshot{}, lifetime: life, enabled: enabled,
			config: cfg, expectations: res,
		})
		raw, err := rep.marshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m["exit_code"] != float64(codeExpectFailed) || m["command_exit_code"] != float64(0) {
			t.Fatalf("%s: exit codes in %s", policy, raw)
		}
		lt := m["lifetime"].(map[string]any)
		lr := lt["rules"].(map[string]any)
		if lt["resets"] != float64(2) || len(lr) != 4 || lr["expired"] == nil || lr["never"] == nil || lr["gone-fired"] == nil || lr["_internal"] != nil {
			t.Fatalf("%s: lifetime %v", policy, lt)
		}
		if _, ok := lr["never"].(map[string]any)["last_fired"]; ok {
			t.Fatalf("zero last_fired encoded: %v", lr["never"])
		}
		ex := m["expectations"].(map[string]any)
		if ex["verdict"] != "FAIL" || ex["inconclusive"] != policy {
			t.Fatalf("%s: expectations %v", policy, ex)
		}

		x, err := rep.marshalJUnit()
		if err != nil {
			t.Fatal(err)
		}
		var j junitFull
		if err := xml.Unmarshal(x, &j); err != nil {
			t.Fatalf("junit: %v\n%s", err, x)
		}
		cases := map[string]junitTestCase{}
		var names []string
		for _, c := range j.Cases {
			cases[c.Classname+"/"+c.Name] = c
			names = append(names, c.Classname+"/"+c.Name)
		}
		// command, rules fired, never, expired, gone-fired, one proxy check.
		wantNames := "[snag/command snag.rules/fired snag.rules/never snag.rules/expired snag.rules/gone-fired snag.expect/proxy:p:max_error_rate]"
		if fmt.Sprint(names) != wantNames {
			t.Fatalf("%s: cases %v\nwant %s", policy, names, wantNames)
		}
		if c := cases["snag/command"]; c.Failure != nil {
			t.Fatalf("command case fails although the command exited 0:\n%s", x)
		}
		for _, n := range []string{"never", "expired"} {
			if c := cases["snag.rules/"+n]; c.Failure == nil || c.Failure.Type != "unfired" {
				t.Fatalf("%s: rule %s:\n%s", policy, n, x)
			}
		}
		pc := cases["snag.expect/proxy:p:max_error_rate"]
		switch policy {
		case "fail":
			if pc.Failure == nil || pc.Failure.Type != "inconclusive" {
				t.Fatalf("inconclusive under fail:\n%s", x)
			}
		case "pass":
			if pc.Skipped == nil || !strings.HasPrefix(pc.Skipped.Message, "inconclusive: ") {
				t.Fatalf("inconclusive under pass:\n%s", x)
			}
		}
		prop := ""
		for _, p := range j.Properties {
			if p.Name == "expectations" {
				prop = p.Value
			}
		}
		if prop != "FAIL" {
			t.Fatalf("expectations property %q", prop)
		}
	}
}

func TestReportWithoutExpectations(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	life := events.Snapshot{Rules: map[string]events.RuleStats{"a": {Fired: 1, ByAction: map[string]uint64{"abort": 1}}}}
	for _, tc := range []struct {
		cmdExit  *int
		exitCode int
		fails    bool
	}{
		{intp(0), 0, false},
		{intp(3), 3, true},
		{nil, codeRunFailure, true},
	} {
		rep := buildReport(reportInput{started: start, finished: start, command: []string{"x"}, exitCode: tc.exitCode,
			commandExit: tc.cmdExit, lifetime: life, enabled: []string{"a", "b"}})
		raw, _ := rep.marshalJSON()
		s := string(raw)
		if strings.Contains(s, "expectations") {
			t.Fatalf("expectations without checks: %s", s)
		}
		if (tc.cmdExit == nil) == strings.Contains(s, "command_exit_code") {
			t.Fatalf("command_exit_code presence wrong for %v: %s", tc.cmdExit, s)
		}
		if !strings.Contains(s, `"lifetime"`) || !strings.Contains(s, `"b"`) {
			t.Fatalf("lifetime missing: %s", s)
		}
		x, _ := rep.marshalJUnit()
		var j junitFull
		if err := xml.Unmarshal(x, &j); err != nil {
			t.Fatal(err)
		}
		if (j.Cases[0].Failure != nil) != tc.fails {
			t.Fatalf("command case for %v:\n%s", tc.cmdExit, x)
		}
		for _, c := range j.Cases {
			if c.Name == "b" && c.Skipped == nil {
				t.Fatalf("unfired rule without fail_unfired must be skipped:\n%s", x)
			}
		}
	}
}

// TestEvaluateMySQLProxyChecks: a mysql proxy counts statements, faults
// and latency like a redis proxy and never reports upstream errors.
func TestEvaluateMySQLProxyChecks(t *testing.T) {
	exp := &rules.Expect{Proxies: []rules.ProxyExpect{{
		Name: "sql", MinSamples: u64(5), MinRequests: u64(5), MaxErrorRate: f64(0.5), MinFaultRate: f64(0.4), MaxFaultRate: f64(0.4),
		MaxLatency: []rules.LatencyExpect{{Quantile: 0.5, MaxMS: 10}},
	}}}
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{"sql": {Requests: 5, Faults: 3, ConnFaults: 1, Latency: histo(0, 5)}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: map[string]rules.Protocol{"sql": rules.ProtocolMySQL}})
	if len(res.Checks) != 5 {
		t.Fatalf("checks %+v", res.Checks)
	}
	for _, c := range res.Checks {
		want := verdictPass
		if c.Kind == checkErrorRate {
			want = verdictInconclusive
			if c.Observed != nil || c.Detail != "not measured for mysql proxies (only http and grpc report upstream errors)" {
				t.Errorf("%s: %+v", c.ID, c)
			}
		}
		if c.Verdict != want {
			t.Errorf("%s: %+v, want %s", c.ID, c, want)
		}
	}
	if res.Verdict != verdictInconclusive {
		t.Errorf("verdict %s", res.Verdict)
	}
}
