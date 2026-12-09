package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/presets"
)

func TestEveryPresetBuildsAValidRule(t *testing.T) {
	proxyFor := map[presets.Kind]string{presets.KindNetwork: "raw", presets.KindHTTP: "web", presets.KindPG: "db"}
	for _, name := range presets.Names() {
		kind, ok := presets.Lookup(name)
		if !ok {
			t.Fatalf("Lookup(%q) failed", name)
		}
		r, err := PresetRule(name, proxyFor[kind], "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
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
}
