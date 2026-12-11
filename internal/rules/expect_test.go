package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// expectDoc is a config with one proxy of each protocol and the given
// expect block (YAML lines indented by two spaces under "expect:").
func expectDoc(block string) string {
	return "version: 1\n" + evalProxies + "  - {name: r1, proxy: web, actions: [{delay: {ms: 1}}]}\nexpect:\n" + block
}

const fullExpect = `  fail_unfired: true
  inconclusive: pass
  min_samples: 30
  rules:
    - {name: r1, min_fired: 0}
    - {name: r1, action: delay, min_fired: 1, max_fired: 1000}
    - {name: added-later, max_fired: 5}
    - {name: pg-deadlock, action: pg_error}
  proxies:
    - name: web
      min_requests: 1
      min_samples: 50
      max_error_rate: 0.01
      min_fault_rate: 0
      max_fault_rate: 0.1
      max_latency:
        - {quantile: 0.99, max_ms: 1000}
        - {quantile: 0.5, max_ms: 25}
        - {quantile: 0.999, max_ms: 10000}
    - {name: db, min_fault_rate: 0.02, max_fault_rate: 1}
    - {name: later, max_latency: [{quantile: 0.95, max_ms: 1}]}
`

func TestExpectRoundTrip(t *testing.T) {
	doc := expectDoc(fullExpect)
	c, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	e := c.Expect
	if e == nil || !e.FailUnfired || e.Inconclusive != "pass" || e.MinSamples == nil || *e.MinSamples != 30 {
		t.Fatalf("expect = %+v", e)
	}
	if len(e.Rules) != 4 || e.Rules[0].MinFired == nil || *e.Rules[0].MinFired != 0 || e.Rules[0].MaxFired != nil {
		t.Fatalf("rules = %+v", e.Rules)
	}
	if e.Rules[1].Action != KindDelay || e.Rules[2].MinFired != nil || *e.Rules[2].MaxFired != 5 {
		t.Fatalf("rules = %+v", e.Rules)
	}
	web := e.Proxies[0]
	if *web.MinFaultRate != 0 || *web.MaxErrorRate != 0.01 || len(web.MaxLatency) != 3 || web.MaxLatency[0].MaxMS != 1000 {
		t.Fatalf("web = %+v", web)
	}
	if e.Proxies[1].MaxErrorRate != nil || e.Proxies[1].MinRequests != nil {
		t.Fatalf("db = %+v", e.Proxies[1])
	}

	// YAML round trip.
	out, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(out)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, c2) {
		t.Fatalf("YAML round trip mismatch:\n%s", out)
	}
	if !strings.Contains(string(out), "min_fired: 0") || !strings.Contains(string(out), "min_fault_rate: 0") {
		t.Fatalf("zero values lost:\n%s", out)
	}
	// JSON round trip, twice, byte-identical the second time.
	j1, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := LoadJSON(j1)
	if err != nil {
		t.Fatalf("LoadJSON: %v\n%s", err, j1)
	}
	if !reflect.DeepEqual(c, c3) {
		t.Fatalf("JSON round trip mismatch:\n%s", j1)
	}
	j2, _ := json.Marshal(c3)
	if string(j1) != string(j2) {
		t.Fatalf("JSON not stable:\n%s\n%s", j1, j2)
	}
	if !strings.Contains(string(j1), `"min_fired":0`) {
		t.Fatalf("JSON lost min_fired 0: %s", j1)
	}
	// encoding/json decoding (the client path) agrees.
	var c4 Config
	if err := json.Unmarshal(j1, &c4); err != nil {
		t.Fatal(err)
	}
	c4.ApplyDefaults()
	if !reflect.DeepEqual(c.Expect, c4.Expect) {
		t.Fatalf("json.Unmarshal expect = %+v", c4.Expect)
	}
}

func TestExpectEmptyAndAbsent(t *testing.T) {
	c, err := Load([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Expect != nil {
		t.Fatalf("absent block decoded as %+v", c.Expect)
	}
	j, _ := json.Marshal(c)
	if strings.Contains(string(j), "expect") {
		t.Fatalf("absent block encoded: %s", j)
	}
	for _, doc := range []string{"version: 1\nexpect: {}\n", "version: 1\nexpect: {rules: [], proxies: []}\n", `{"version": 1, "expect": {}}`} {
		c, err := Load([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		if c.Expect == nil || c.Expect.Rules != nil || c.Expect.Proxies != nil {
			t.Fatalf("%s: expect = %+v", doc, c.Expect)
		}
		out, _ := c.MarshalYAML()
		c2, err := Load(out)
		if err != nil || !reflect.DeepEqual(c, c2) {
			t.Fatalf("%s: round trip %v\n%s", doc, err, out)
		}
	}
	// No defaults are stored.
	c, _ = Load([]byte("version: 1\nexpect: {rules: [{name: a}]}\n"))
	if c.Expect.Inconclusive != "" || c.Expect.MinSamples != nil || c.Expect.Rules[0].MinFired != nil {
		t.Fatalf("defaults stored: %+v", c.Expect)
	}
	if c.Expect.InconclusivePolicy() != ExpectInconclusiveFail {
		t.Fatalf("default policy %q", c.Expect.InconclusivePolicy())
	}
	if got := c.Expect.MinSamplesFor(nil); got != DefaultExpectMinSamples {
		t.Fatalf("default min_samples %d", got)
	}
}

func TestExpectMinSamplesFor(t *testing.T) {
	c, err := Load([]byte(expectDoc(fullExpect)))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Expect.MinSamplesFor(&c.Expect.Proxies[0]); got != 50 {
		t.Fatalf("web: %d", got)
	}
	if got := c.Expect.MinSamplesFor(&c.Expect.Proxies[1]); got != 30 {
		t.Fatalf("db: %d", got)
	}
	var nilExpect *Expect
	if nilExpect.InconclusivePolicy() != ExpectInconclusiveFail || nilExpect.MinSamplesFor(nil) != DefaultExpectMinSamples {
		t.Fatal("nil expect defaults")
	}
}

func TestExpectValidation(t *testing.T) {
	rep := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(f(i))
		}
		return b.String()
	}
	cases := []struct {
		block, field, msg string
	}{
		{"  inconclusive: maybe\n", "expect.inconclusive", "fail or pass"},
		{"  min_samples: 0\n", "expect.min_samples", "1..1000000000"},
		{"  min_samples: 1000000001\n", "expect.min_samples", "1..1000000000"},
		{"  min_samples: -1\n", "expect.min_samples", ""},
		{"  rules: [{min_fired: 1}]\n", "expect.rules[0].name", "required"},
		{"  rules: [{name: Bad_Name}]\n", "expect.rules[0].name", "invalid"},
		{"  rules: [{name: _other}]\n", "expect.rules[0].name", "invalid"},
		{"  rules: [{name: a, action: explode}]\n", "expect.rules[0].action", "unknown action"},
		{"  rules: [{name: a, action: profile}]\n", "expect.rules[0].action", "applies as latency and bandwidth"},
		{"  rules: [{name: a, min_fired: 9007199254740993}]\n", "expect.rules[0].min_fired", "0..9007199254740992"},
		{"  rules: [{name: a, max_fired: 9007199254740993}]\n", "expect.rules[0].max_fired", "0..9007199254740992"},
		{"  rules: [{name: a, min_fired: 5, max_fired: 4}]\n", "expect.rules[0].max_fired", ">= min_fired"},
		{"  rules: [{name: a}, {name: a}]\n", "expect.rules[1]", "duplicate"},
		{"  rules: [{name: a, action: abort}, {name: a, action: abort}]\n", "expect.rules[1]", "duplicate"},
		{"  rules:\n" + rep(257, func(i int) string { return fmt.Sprintf("    - {name: r%d}\n", i) }), "expect.rules", "at most 256"},
		{"  proxies: [{min_requests: 1}]\n", "expect.proxies[0].name", "required"},
		{"  proxies: [{name: web}, {name: web}]\n", "expect.proxies[1].name", "duplicate"},
		{"  proxies:\n" + rep(65, func(i int) string { return fmt.Sprintf("    - {name: p%d}\n", i) }), "expect.proxies", "at most 64"},
		{"  proxies: [{name: web, min_samples: 0}]\n", "expect.proxies[0].min_samples", "1..1000000000"},
		{"  proxies: [{name: web, min_requests: 9007199254740993}]\n", "expect.proxies[0].min_requests", "0..9007199254740992"},
		{"  proxies: [{name: web, max_error_rate: 1.5}]\n", "expect.proxies[0].max_error_rate", "0..1"},
		{"  proxies: [{name: web, max_error_rate: -0.1}]\n", "expect.proxies[0].max_error_rate", "0..1"},
		{"  proxies: [{name: web, min_fault_rate: 2}]\n", "expect.proxies[0].min_fault_rate", "0..1"},
		{"  proxies: [{name: web, max_fault_rate: .nan}]\n", "expect.proxies[0].max_fault_rate", ""},
		{"  proxies: [{name: web, min_fault_rate: 0.5, max_fault_rate: 0.4}]\n", "expect.proxies[0].max_fault_rate", ">= min_fault_rate"},
		{"  proxies: [{name: web, max_latency: [{quantile: 0.99, max_ms: 999}]}]\n", "expect.proxies[0].max_latency[0].max_ms", "must be one of 1,5,10,25,50,100,250,500,1000,2500,5000,10000"},
		{"  proxies: [{name: web, max_latency: [{quantile: 0.4, max_ms: 1}]}]\n", "expect.proxies[0].max_latency[0].quantile", "0.5..0.999"},
		{"  proxies: [{name: web, max_latency: [{quantile: 1, max_ms: 1}]}]\n", "expect.proxies[0].max_latency[0].quantile", "0.5..0.999"},
		{"  proxies: [{name: web, max_latency: [{quantile: 0.5555, max_ms: 1}]}]\n", "expect.proxies[0].max_latency[0].quantile", "3 decimals"},
		{"  proxies: [{name: web, max_latency: [{max_ms: 1}]}]\n", "expect.proxies[0].max_latency[0].quantile", "0.5..0.999"},
		{"  proxies: [{name: web, max_latency: [{quantile: 0.9, max_ms: 1}, {quantile: 0.90, max_ms: 5}]}]\n", "expect.proxies[0].max_latency[1].quantile", "duplicate"},
		{"  proxies: [{name: web, max_latency: [{quantile: 0.5, max_ms: 1}, {quantile: 0.6, max_ms: 1}, {quantile: 0.7, max_ms: 1}, {quantile: 0.8, max_ms: 1}, {quantile: 0.9, max_ms: 1}]}]\n", "expect.proxies[0].max_latency", "at most 4"},
		{"  bogus: 1\n", "expect.bogus", "unknown field"},
		{"  proxies: [{name: web, max_retry: 1}]\n", "expect.proxies[0].max_retry", "unknown field"},
	}
	for _, tc := range cases {
		_, err := Load([]byte(expectDoc(tc.block)))
		var ve ValidationErrors
		if !errors.As(err, &ve) {
			t.Errorf("%q: err = %v, want ValidationErrors", tc.block, err)
			continue
		}
		found := false
		for _, fe := range ve {
			if fe.Field == tc.field && strings.Contains(fe.Message, tc.msg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: errors %v, want %s: ...%s...", tc.block[:min(len(tc.block), 80)], ve, tc.field, tc.msg)
		}
	}
	// Edges that are fine.
	for _, block := range []string{
		"  min_samples: 1000000000\n",
		"  rules: [{name: a, min_fired: 9007199254740992, max_fired: 9007199254740992}]\n",
		"  rules: [{name: a}, {name: a, action: abort}, {name: a, action: delay}]\n",
		"  rules: [{name: a, max_fired: 0}]\n",
		"  proxies: [{name: web, max_error_rate: 0, min_fault_rate: 1, max_fault_rate: 1}]\n",
		"  proxies: [{name: nowhere, max_latency: [{quantile: 0.5, max_ms: 1}, {quantile: 0.999, max_ms: 10000}, {quantile: 0.75, max_ms: 250}, {quantile: 0.875, max_ms: 2500}]}]\n",
		"  inconclusive: fail\n",
	} {
		if _, err := Load([]byte(expectDoc(block))); err != nil {
			t.Errorf("%q: %v", block, err)
		}
	}
}

func TestLatencyExpectPerMille(t *testing.T) {
	for q, want := range map[float64]int{0.5: 500, 0.55: 550, 0.99: 990, 0.999: 999, 0.875: 875, 0.123: 123} {
		got, ok := (LatencyExpect{Quantile: q}).PerMille()
		if !ok || got != want {
			t.Errorf("%v: %d %v, want %d", q, got, ok, want)
		}
	}
	for _, q := range []float64{0.9995, 0.12345} {
		if _, ok := (LatencyExpect{Quantile: q}).PerMille(); ok {
			t.Errorf("%v accepted", q)
		}
	}
}

func TestCheckExpectRefs(t *testing.T) {
	cases := []struct {
		block string
		want  []string // "field: substring"
	}{
		{"  proxies: [{name: web, max_latency: [{quantile: 0.9, max_ms: 1}], max_error_rate: 0, min_requests: 1, min_fault_rate: 0}]\n", nil},
		{"  proxies: [{name: rpc, max_latency: [{quantile: 0.9, max_ms: 1}], max_error_rate: 0, min_requests: 1}]\n", nil},
		{"  proxies: [{name: db, min_requests: 1, min_fault_rate: 0.1, max_fault_rate: 0.2}]\n", nil},
		{"  proxies: [{name: db, max_latency: [{quantile: 0.9, max_ms: 1}]}]\n", []string{`expect.proxies[0].max_latency: only http, grpc, redis and mysql proxies have this check (proxy "db" is pg)`}},
		{"  proxies: [{name: db, max_error_rate: 0.1}]\n", []string{`expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "db" is pg)`}},
		{"  proxies: [{name: cache, max_latency: [{quantile: 0.9, max_ms: 1}], min_requests: 1, min_fault_rate: 0.1, max_fault_rate: 0.2}]\n", nil},
		{"  proxies: [{name: cache, max_error_rate: 0.1}]\n", []string{`expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "cache" is redis)`}},
		{"  proxies: [{name: raw, max_latency: [{quantile: 0.9, max_ms: 1}], max_error_rate: 0.1, min_requests: 1, min_fault_rate: 0, max_fault_rate: 1}]\n", []string{
			`expect.proxies[0].max_latency: only http, grpc, redis and mysql proxies have this check (proxy "raw" is tcp)`,
			`expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "raw" is tcp)`,
			`expect.proxies[0].min_requests: only http, grpc, pg, redis and mysql proxies count requests (proxy "raw" is tcp)`,
			`expect.proxies[0].min_fault_rate: only http, grpc, pg, redis and mysql proxies count requests (proxy "raw" is tcp)`,
			`expect.proxies[0].max_fault_rate: only http, grpc, pg, redis and mysql proxies count requests (proxy "raw" is tcp)`,
		}},
		{"  proxies: [{name: sql, max_latency: [{quantile: 0.9, max_ms: 1}], min_requests: 1, min_fault_rate: 0.1, max_fault_rate: 0.2}]\n", nil},
		{"  proxies: [{name: sql, max_error_rate: 0.1}]\n", []string{`expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "sql" is mysql)`}},
		{"  rules: [{name: a, action: mysql_error}, {name: a, action: mysql_delay}, {name: a, action: mysql_terminate}]\n", nil},
		// Rule checks accept the redis actions.
		{"  rules: [{name: a, action: redis_error}, {name: a, action: redis_delay}, {name: a, action: redis_miss}, {name: a, action: redis_watch_abort}, {name: a, action: redis_drop}, {name: a, action: redis_terminate}]\n", nil},
		// Proxies that are not in the file may be added later: not checked.
		{"  proxies: [{name: later, max_latency: [{quantile: 0.9, max_ms: 1}]}]\n", nil},
		{"  rules: [{name: not-yet}]\n", nil},
	}
	for _, tc := range cases {
		c, err := Load([]byte(expectDoc(tc.block)))
		if err != nil {
			t.Fatalf("%q: %v", tc.block, err)
		}
		ve := CheckExpectRefs(c)
		var got []string
		for _, fe := range ve {
			got = append(got, fe.Field+": "+fe.Message)
		}
		if len(got) != len(tc.want) {
			t.Errorf("%q: got %q, want %q", tc.block, got, tc.want)
			continue
		}
		for i := range got {
			if !strings.HasPrefix(got[i], tc.want[i]) {
				t.Errorf("%q: got %q, want prefix %q", tc.block, got[i], tc.want[i])
			}
		}
	}
	if ve := CheckExpectRefs(&Config{Version: 1}); ve != nil {
		t.Fatalf("no block: %v", ve)
	}
}

func TestExpectDeepCopy(t *testing.T) {
	c, err := Load([]byte(expectDoc(fullExpect)))
	if err != nil {
		t.Fatal(err)
	}
	d := c.DeepCopy()
	if !reflect.DeepEqual(c, d) {
		t.Fatal("copy differs")
	}
	*d.Expect.MinSamples = 1
	*d.Expect.Rules[0].MinFired = 7
	*d.Expect.Proxies[0].MaxErrorRate = 0.5
	*d.Expect.Proxies[0].MinRequests = 9
	d.Expect.Proxies[0].MaxLatency[0].MaxMS = 1
	d.Expect.Rules[1].Name = "changed"
	d.Expect.FailUnfired = false
	e := c.Expect
	if *e.MinSamples != 30 || *e.Rules[0].MinFired != 0 || *e.Proxies[0].MaxErrorRate != 0.01 ||
		*e.Proxies[0].MinRequests != 1 || e.Proxies[0].MaxLatency[0].MaxMS != 1000 || e.Rules[1].Name != "r1" || !e.FailUnfired {
		t.Fatalf("copy aliases the original: %+v", e)
	}
}
