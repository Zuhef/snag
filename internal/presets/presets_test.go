package presets

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestNetworkTableExact(t *testing.T) {
	// Values copied verbatim from the documented network profile table.
	want := []struct {
		name           string
		rtt, down, up  float64
		lighthouseFrom bool
	}{
		{"2g", 400, 280, 256, false},
		{"edge", 420, 240, 200, false},
		{"3gslow", 200, 400, 400, false},
		{"3g", 150, 1600, 768, false},
		{"3gfast", 75, 1600, 768, false},
		{"slow-4g", 150, 1638.4, 750, true},
		{"4g", 85, 9000, 9000, false},
		{"lte", 35, 12000, 12000, false},
		{"dsl", 25, 1500, 384, false},
		{"cable", 14, 5000, 1000, false},
	}
	got := NetworkProfiles()
	if len(got) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.RTTMS != w.rtt || g.DownKbps != w.down || g.UpKbps != w.up {
			t.Errorf("profile %d = %+v, want %+v", i, g, w)
		}
		if w.lighthouseFrom != (g.Source == srcLighthouse) {
			t.Errorf("profile %s source = %q", g.Name, g.Source)
		}
		p, ok := Network(w.name)
		if !ok || p != g {
			t.Errorf("Network(%q) = %+v, %v", w.name, p, ok)
		}
	}
	for _, unsourced := range []string{"satellite", "flaky-wifi"} {
		if _, ok := Network(unsourced); ok {
			t.Errorf("unsourced profile %q must not exist", unsourced)
		}
	}
}

func TestPGTableExact(t *testing.T) {
	// SQLSTATE / phase / severity copied verbatim from the documented Postgres presets.
	want := []struct{ name, code, phase, sev string }{
		{"serialization_failure", "40001", "statement", "ERROR"},
		{"deadlock_detected", "40P01", "statement", "ERROR"},
		{"query_canceled", "57014", "statement", "ERROR"},
		{"lock_not_available", "55P03", "statement", "ERROR"},
		{"read_only_sql_transaction", "25006", "statement", "ERROR"},
		{"unique_violation", "23505", "statement", "ERROR"},
		{"disk_full", "53100", "statement", "ERROR"},
		{"too_many_connections", "53300", "startup", "FATAL"},
		{"cannot_connect_now", "57P03", "startup", "FATAL"},
		{"admin_shutdown", "57P01", "session", "FATAL"},
		{"idle_in_transaction_session_timeout", "25P03", "session", "FATAL"},
		{"connection_failure", "08006", "session", "FATAL"},
	}
	got := PGPresets()
	if len(got) != len(want) {
		t.Fatalf("got %d pg presets, want %d", len(got), len(want))
	}
	code := regexp.MustCompile(`^[0-9A-Z]{5}$`)
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.SQLState != w.code || g.Phase != w.phase || g.Severity != w.sev {
			t.Errorf("pg preset %d = %+v, want %+v", i, g, w)
		}
		if !code.MatchString(g.SQLState) {
			t.Errorf("%s: bad sqlstate %q", g.Name, g.SQLState)
		}
		if g.Message == "" {
			t.Errorf("%s: empty default message", g.Name)
		}
		if p, ok := PG(w.name); !ok || p != g {
			t.Errorf("PG(%q) = %+v, %v", w.name, p, ok)
		}
	}
}

func TestHTTPPresets(t *testing.T) {
	required := []string{
		"http-503-burst", "http-429-retry-after", "openai-429",
		"anthropic-529-overloaded", "github-403-secondary-rate-limit",
	}
	for _, name := range required {
		p, ok := HTTP(name)
		if !ok {
			t.Fatalf("missing HTTP preset %q", name)
		}
		if p.Actions == "" || p.Description == "" {
			t.Errorf("%s: empty actions or description", name)
		}
	}
	for _, p := range HTTPPresets() {
		if strings.Contains(p.Actions, "abort") && !strings.Contains(p.Actions, "X-Snag-Simulated") {
			t.Errorf("%s: abort preset is not marked simulated", p.Name)
		}
	}
	a, _ := HTTP("anthropic-529-overloaded")
	const body = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	if !strings.Contains(a.Actions, "body: '"+body+"'") || !strings.Contains(a.Actions, "status: 529") {
		t.Errorf("anthropic preset body/status mismatch:\n%s", a.Actions)
	}
	if !json.Valid([]byte(body)) {
		t.Fatal("anthropic body is not valid JSON")
	}
}

func TestNamesUniqueAndLookup(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range Names() {
		if seen[n] {
			t.Errorf("duplicate preset name %q", n)
		}
		seen[n] = true
	}
	cases := map[string]Kind{"3g": KindNetwork, "openai-429": KindHTTP, "deadlock_detected": KindPG}
	for n, k := range cases {
		if got, ok := Lookup(n); !ok || got != k {
			t.Errorf("Lookup(%q) = %v, %v; want %v", n, got, ok, k)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup(nope) succeeded")
	}
	c := List()
	if len(c.Network) != len(networkProfiles) || len(c.HTTP) != len(httpPresets) || len(c.PG) != len(pgPresets) {
		t.Error("List() is incomplete")
	}
	// Returned slices are copies.
	c.Network[0].RTTMS = -1
	if p, _ := Network(c.Network[0].Name); p.RTTMS == -1 {
		t.Error("List() leaked internal storage")
	}
}
