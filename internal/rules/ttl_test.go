package rules

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func ttlRule(extra string) string {
	return withRules("  - {name: r, proxy: web, actions: [{delay: {ms: 1}}]" + extra + "}\n")
}

func TestTimestampJSONRoundTrip(t *testing.T) {
	cases := map[string]string{
		`"2026-12-09T17:30:00Z"`:              "2026-12-09T17:30:00.000Z",
		`"2026-12-09T17:30:00.123456789Z"`:    "2026-12-09T17:30:00.123Z",
		`"2026-12-09T18:30:00.5+01:00"`:       "2026-12-09T17:30:00.500Z",
		`"2026-12-09T12:00:00.9999-05:30"`:    "2026-12-09T17:30:00.999Z",
		`"2026-12-09T17:30:00.000000001Z"`:    "2026-12-09T17:30:00.000Z",
		`"2026-12-31T23:59:59.9999999-02:00"`: "2027-01-01T01:59:59.999Z",
	}
	for in, want := range cases {
		var ts Timestamp
		if err := json.Unmarshal([]byte(in), &ts); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		out, err := json.Marshal(ts)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != `"`+want+`"` {
			t.Errorf("%s -> %s, want %q", in, out, want)
		}
		if ts.Time().Location() != time.UTC {
			t.Errorf("%s: location %v, want UTC", in, ts.Time().Location())
		}
	}
	for _, bad := range []string{`1765301400`, `true`, `{}`, `"tomorrow"`, `"2026-12-09"`, `"2026-12-09 17:30:00Z"`} {
		var ts Timestamp
		if err := json.Unmarshal([]byte(bad), &ts); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestTimestampMarshalYAMLIsQuoted(t *testing.T) {
	ts := Timestamp(time.Date(2026, 12, 9, 17, 30, 0, 123456789, time.FixedZone("x", 3600)))
	out, err := yaml.Marshal(struct {
		At *Timestamp `yaml:"at"`
	}{&ts})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != `at: "2026-12-09T16:30:00.123Z"` {
		t.Fatalf("yaml = %s", got)
	}
}

func TestTTLAndExpiresAtLoad(t *testing.T) {
	for name, src := range map[string]string{
		"unquoted": ttlRule(", ttl: 10m, expires_at: 2026-12-09T18:30:00.5+01:00"),
		"quoted":   ttlRule(`, ttl: "10m", expires_at: "2026-12-09T17:30:00.500Z"`),
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Load([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			r := c.Rules[0]
			if r.TTL == nil || r.TTL.D() != 10*time.Minute {
				t.Fatalf("ttl = %v", r.TTL)
			}
			want := time.Date(2026, 12, 9, 17, 30, 0, 500e6, time.UTC)
			if r.ExpiresAt == nil || !r.ExpiresAt.Time().Equal(want) {
				t.Fatalf("expires_at = %v", r.ExpiresAt)
			}
			// YAML export round-trips through Load.
			out, err := c.MarshalYAML()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), `expires_at: "2026-12-09T17:30:00.500Z"`) {
				t.Fatalf("export lacks the quoted timestamp:\n%s", out)
			}
			c2, err := Load(out)
			if err != nil {
				t.Fatalf("reload: %v\n%s", err, out)
			}
			if !reflect.DeepEqual(c, c2) {
				t.Fatalf("round trip mismatch:\n%s", out)
			}
			// JSON round trip through LoadJSON.
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			c3, err := LoadJSON(b)
			if err != nil {
				t.Fatalf("LoadJSON: %v\n%s", err, b)
			}
			if !reflect.DeepEqual(c, c3) {
				t.Fatalf("json round trip mismatch:\n%s", b)
			}
		})
	}
}

func TestTimestampConformRejects(t *testing.T) {
	cases := map[string]string{
		"number":       ttlRule(", expires_at: 1765301400"),
		"bool":         ttlRule(", expires_at: true"),
		"object":       ttlRule(", expires_at: {a: 1}"),
		"list":         ttlRule(", expires_at: [1]"),
		"garbage":      ttlRule(", expires_at: tomorrow"),
		"date only":    ttlRule(", expires_at: 2026-12-09"),
		"tagged":       ttlRule(", expires_at: !!timestamp 2026-12-09T17:30:00Z"),
		"ttl number":   ttlRule(", ttl: 10"),
		"ttl bad text": ttlRule(", ttl: soon"),
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]byte(src))
			var ve ValidationErrors
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want ValidationErrors", err)
			}
			if !strings.Contains(err.Error(), "rules[0].") {
				t.Fatalf("error does not name the field: %v", err)
			}
		})
	}
	// JSON: non-strings are errors too.
	for _, doc := range []string{
		`{"name":"r","proxy":"*","actions":["refuse"],"expires_at":5}`,
		`{"name":"r","proxy":"*","actions":["refuse"],"expires_at":"x"}`,
	} {
		var r Rule
		if err := DecodeJSON([]byte(doc), &r); err == nil || !strings.Contains(err.Error(), "expires_at") {
			t.Errorf("%s: err = %v", doc, err)
		}
	}
	// Null means absent.
	var r Rule
	if err := DecodeJSON([]byte(`{"name":"r","proxy":"*","actions":["refuse"],"expires_at":null,"ttl":null}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.ExpiresAt != nil || r.TTL != nil {
		t.Fatalf("null decoded to %v / %v", r.ExpiresAt, r.TTL)
	}
}

func TestValidateTTLAndExpiresAt(t *testing.T) {
	good := []string{
		ttlRule(", ttl: 10ms"),
		ttlRule(", ttl: 168h"),
		ttlRule(", expires_at: 2000-01-01T00:00:00Z"),
		ttlRule(", expires_at: 9999-12-31T23:59:59.999Z"),
		ttlRule(", ttl: 1m, expires_at: 2001-01-01T00:00:00Z"),
	}
	for _, src := range good {
		if _, err := Load([]byte(src)); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
	bad := map[string]string{
		ttlRule(", ttl: 9ms"):                              "rules[0].ttl: must be 10ms..168h",
		ttlRule(", ttl: 168h0m1s"):                         "rules[0].ttl: must be 10ms..168h",
		ttlRule(", ttl: -1s"):                              "rules[0].ttl: must be 10ms..168h",
		ttlRule(", ttl: 0s"):                               "rules[0].ttl: must be 10ms..168h",
		ttlRule(", expires_at: 1999-12-31T23:59:59.999Z"):  "rules[0].expires_at: out of range",
		ttlRule(", expires_at: 1970-01-01T00:00:00Z"):      "rules[0].expires_at: out of range",
		ttlRule(", expires_at: 10000-01-01T00:00:00Z"):     "rules[0].expires_at",
		ttlRule(", expires_at: 9999-12-31T23:30:00-01:00"): "rules[0].expires_at: out of range",
	}
	for src, want := range bad {
		_, err := Load([]byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\n err = %v, want %q", src, err, want)
		}
	}
}

func TestDeepCopyTTLFields(t *testing.T) {
	d := Duration(time.Minute)
	ts := Timestamp(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	r := Rule{Name: "r", TTL: &d, ExpiresAt: &ts}
	c := r.DeepCopy()
	if c.TTL == r.TTL || c.ExpiresAt == r.ExpiresAt {
		t.Fatal("DeepCopy shares TTL/ExpiresAt pointers")
	}
	if *c.TTL != d || !c.ExpiresAt.Time().Equal(ts.Time()) {
		t.Fatal("DeepCopy changed the values")
	}
}

// Changing or setting a deadline must not reset trigger state, buckets or
// conn-phase decisions.
func TestDeadlineChangeKeepsCarryOver(t *testing.T) {
	cfg, err := Load([]byte(withRules(`  - {name: r, proxy: web, trigger: {every_nth: 3}, actions: [{delay: {ms: 1}}]}
  - {name: c, proxy: raw, actions: [{latency: {ms: 5}}]}
`)))
	if err != nil {
		t.Fatal(err)
	}
	rs1, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	f := &Facts{Proxy: "web", Protocol: ProtocolHTTP, Phase: PhaseRequest, Method: "GET", Path: "/"}
	rs1.Evaluate(f)
	rs1.Evaluate(f)
	ts := Timestamp(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	cfg2 := cfg.DeepCopy()
	cfg2.Rules[0].ExpiresAt = &ts
	cfg2.Rules[1].ExpiresAt = &ts
	rs2, err := Compile(cfg2, 2, rs1)
	if err != nil {
		t.Fatal(err)
	}
	if got := rs2.Evaluate(f); len(got) != 1 {
		t.Fatalf("third request after a deadline change fired %d rules, want 1 (counter reset?)", len(got))
	}
	if rs1.byName["r"].st != rs2.byName["r"].st {
		t.Fatal("rule state did not carry over")
	}
	if rs1.byName["c"].dkey != rs2.byName["c"].dkey {
		t.Fatal("conn-phase decision key changed with the deadline")
	}
}

func TestTopLevelKey(t *testing.T) {
	type res struct{ present, null bool }
	cases := []struct {
		doc    string
		yaml   bool
		key    string
		want   res
		hasErr bool
	}{
		{`{"name":"r","expires_at":"2026-12-09T00:00:00Z"}`, false, "expires_at", res{true, false}, false},
		{`{"name":"r","expires_at":null}`, false, "expires_at", res{true, true}, false},
		{`{"name":"r","expires_at" : null }`, false, "expires_at", res{true, true}, false},
		{`{"name":"r"}`, false, "expires_at", res{false, false}, false},
		{`{"name":"r","match":{"expires_at":null}}`, false, "expires_at", res{false, false}, false},
		{`[1]`, false, "expires_at", res{}, true},
		{`{"a":`, false, "expires_at", res{}, true},
		{"name: r\nexpires_at: 2026-12-09T00:00:00Z\n", true, "expires_at", res{true, false}, false},
		{"name: r\nexpires_at: null\n", true, "expires_at", res{true, true}, false},
		{"name: r\nexpires_at: ~\n", true, "expires_at", res{true, true}, false},
		{"name: r\nexpires_at:\n", true, "expires_at", res{true, true}, false},
		{"name: r\nexpires_at: !!null\n", true, "expires_at", res{true, true}, false},
		{"name: r\n", true, "expires_at", res{false, false}, false},
		{"name: r\nmatch: {expires_at: x}\n", true, "expires_at", res{false, false}, false},
		{"- a\n", true, "expires_at", res{}, true},
		{"a: [\n", true, "expires_at", res{}, true},
		{"a: &x 1\nb: *x\nttl: 10m\n", true, "ttl", res{true, false}, false},
	}
	for _, c := range cases {
		p, n, err := TopLevelKey([]byte(c.doc), c.yaml, c.key)
		if (err != nil) != c.hasErr {
			t.Errorf("%q: err = %v, want error %v", c.doc, err, c.hasErr)
			continue
		}
		if err == nil && (res{p, n}) != c.want {
			t.Errorf("%q: got present=%v null=%v, want %+v", c.doc, p, n, c.want)
		}
	}
	// Refused before yaml.v3 builds a tree for huge documents.
	huge := "a: [" + strings.Repeat("1,", maxTreeNodes+10) + "1]\n"
	if _, _, err := TopLevelKey([]byte(huge), true, "a"); err == nil {
		t.Fatal("oversized YAML accepted")
	}
}
