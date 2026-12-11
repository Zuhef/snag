package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/presets"
)

func TestEveryPresetBuildsAValidRule(t *testing.T) {
	proxyFor := map[presets.Kind]string{presets.KindNetwork: "raw", presets.KindHTTP: "web", presets.KindPG: "db", presets.KindRedis: "cache", presets.KindMySQL: "sql"}
	for _, name := range presets.Names() {
		kind, ok := presets.Lookup(name)
		if !ok {
			t.Fatalf("Lookup(%q) failed", name)
		}
		if proxyFor[kind] == "" {
			t.Fatalf("no test proxy for preset family %q", kind)
		}
		r, err := PresetRule(name, proxyFor[kind], "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m, ok := PresetMatch(name); ok {
			r.Match = m
		}
		if !ValidName(r.Name) || !r.Enabled {
			t.Fatalf("%s: rule %+v", name, r)
		}
		c, err := Parse([]byte(evalProxies))
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = append(c.Rules, r)
		if err := c.Validate(); err != nil {
			t.Fatalf("preset %s does not validate: %v", name, err)
		}
		if _, err := Compile(c, 1); err != nil {
			t.Fatalf("preset %s does not compile: %v", name, err)
		}
	}
	if _, err := PresetRule("nope", "web", ""); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestPresetContents(t *testing.T) {
	_, acts, err := PresetActions("anthropic-529-overloaded")
	if err != nil {
		t.Fatal(err)
	}
	ab := acts[0].Abort
	const body = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	if ab.Status != 529 || ab.Body != body || ab.ContentType != "application/json" || ab.Headers["X-Snag-Simulated"] != "true" {
		t.Fatalf("anthropic preset = %+v", ab)
	}
	trig, _, err := PresetActions("http-503-burst")
	if err != nil || trig.Window == nil || trig.Window.On.D().Seconds() != 10 || trig.Window.Off.D().Seconds() != 50 {
		t.Fatalf("burst trigger = %+v, %v", trig, err)
	}
	_, acts, _ = PresetActions("deadlock_detected")
	if acts[0].PGError == nil || acts[0].PGError.Preset != "deadlock_detected" {
		t.Fatalf("pg preset actions = %+v", acts)
	}
	_, acts, _ = PresetActions("lte")
	if acts[0].Profile == nil || acts[0].Profile.Name != "lte" {
		t.Fatalf("network preset actions = %+v", acts)
	}
	cat := ListPresets()
	if len(cat.HTTP) != len(presets.HTTPPresets()) || len(cat.Network) == 0 || len(cat.PG) == 0 {
		t.Fatalf("catalog incomplete: %d http", len(cat.HTTP))
	}
	b, err := json.Marshal(cat)
	if err != nil || !strings.Contains(string(b), `"overloaded_error`) {
		t.Fatalf("catalog json: %v", err)
	}
	r, _ := PresetRule("deadlock_detected", "db", "")
	if r.Name != "deadlock-detected" {
		t.Fatalf("default rule name %q", r.Name)
	}
	trig, acts, err = PresetActions("redis_readonly")
	if err != nil || len(acts) != 1 || acts[0].RedisError == nil || *acts[0].RedisError != (RedisErrorAction{Preset: "redis_readonly"}) ||
		!reflect.DeepEqual(trig, Trigger{}) {
		t.Fatalf("redis preset = %+v, %+v, %v", trig, acts, err)
	}
	if !reflect.DeepEqual(cat.Redis, presets.RedisPresets()) {
		t.Fatalf("catalog redis = %+v", cat.Redis)
	}
	if !strings.Contains(string(b), `"redis":[{"name":"redis_readonly","code":"READONLY"`) {
		t.Fatalf("catalog json lacks redis: %s", b)
	}
	r, _ = PresetRule("redis_max_clients", "cache", "")
	if r.Name != "redis-max-clients" || !reflect.DeepEqual(r.Match, Match{}) {
		t.Fatalf("redis rule %+v", r)
	}
}

func TestPresetMatch(t *testing.T) {
	want := map[string]Match{
		"redis_readonly":   {RedisCategory: "write"},
		"redis_oom":        {RedisCategory: "write"},
		"redis_misconf":    {RedisCategory: "write"},
		"redis_noreplicas": {RedisCategory: "write"},
		"redis_noscript":   {RedisCommand: "evalsha*"},
	}
	for _, name := range presets.Names() {
		m, ok := PresetMatch(name)
		w, suggested := want[name]
		if ok != suggested || !reflect.DeepEqual(m, w) {
			t.Errorf("PresetMatch(%q) = %+v, %v; want %+v, %v", name, m, ok, w, suggested)
		}
	}
	if m, ok := PresetMatch("nope"); ok || !reflect.DeepEqual(m, Match{}) {
		t.Errorf("PresetMatch(nope) = %+v, %v", m, ok)
	}
	// The suggested command glob matches both evalsha forms.
	rs := mustRuleSet(t, "  - {name: r, proxy: cache, match: {redis_command: \"evalsha*\"}, actions: [{redis_error: {preset: redis_noscript}}]}\n")
	for _, cmd := range []string{"EVALSHA", "evalsha_ro"} {
		if got := fired(rs, redisFacts(t, cmd, "0123", "0")); len(got) != 1 {
			t.Errorf("%s: fired %v", cmd, got)
		}
	}
	if got := fired(rs, redisFacts(t, "EVAL", "return 1", "0")); len(got) != 0 {
		t.Errorf("EVAL: fired %v", got)
	}
}

// redisPresetRule is the rule "snag preset apply" builds for a Redis preset.
func redisPresetRule(t *testing.T, name, proxy string, withMatch bool) Rule {
	t.Helper()
	r, err := PresetRule(name, proxy, "")
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := PresetMatch(name); ok && withMatch {
		r.Match = m
	}
	return r
}

func TestRedisPresetsRoundTrip(t *testing.T) {
	for _, p := range presets.RedisPresets() {
		c, err := Parse([]byte(evalProxies))
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = append(c.Rules, redisPresetRule(t, p.Name, "cache", true))
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if _, err := Compile(c, 1); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		// The stored action names only the preset; Compile does not expand it in place.
		if a := c.Rules[0].Actions[0].RedisError; *a != (RedisErrorAction{Preset: p.Name}) {
			t.Fatalf("%s: stored action %+v", p.Name, *a)
		}
		y, err := c.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		cy, err := Load(y)
		if err != nil || !reflect.DeepEqual(c, cy) {
			t.Fatalf("%s: YAML round trip: %v\n%s", p.Name, err, y)
		}
		j, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		cj, err := LoadJSON(j)
		if err != nil || !reflect.DeepEqual(c, cj) {
			t.Fatalf("%s: JSON round trip: %v\n%s", p.Name, err, j)
		}
		if !strings.Contains(string(j), `"actions":[{"redis_error":{"preset":"`+p.Name+`"}}]`) {
			t.Fatalf("%s: JSON %s", p.Name, j)
		}
	}
}

func TestRedisPresetsRefusedOnOtherProxies(t *testing.T) {
	others := map[string]string{"web": "http", "rpc": "grpc", "db": "pg", "raw": "tcp"}
	for _, p := range presets.RedisPresets() {
		for proxy, proto := range others {
			for _, withMatch := range []bool{false, true} {
				c, err := Parse([]byte(evalProxies))
				if err != nil {
					t.Fatal(err)
				}
				c.Rules = append(c.Rules, redisPresetRule(t, p.Name, proxy, withMatch))
				ve := fieldErrs(t, c.Validate())
				msg := fmt.Sprintf("not supported for protocol %s (proxy %q); supported: redis", proto, proxy)
				if !hasFieldErr(ve, "rules[0].actions[0].redis_error", msg) {
					t.Errorf("%s on %s (match %v): %v", p.Name, proxy, withMatch, ve)
				}
				field := map[bool]string{true: "rules[0].match.redis_category", false: "rules[0].match.redis_command"}[p.Category != ""]
				if suggested := p.Category != "" || p.Command != ""; withMatch && suggested && !hasFieldErr(ve, field, msg) {
					t.Errorf("%s on %s: no %s error: %v", p.Name, proxy, field, ve)
				}
			}
		}
	}
}
