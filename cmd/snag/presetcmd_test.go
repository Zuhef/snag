package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/rules"
)

// Redis presets list and apply through the generic preset commands.
func TestRedisPresetsCLI(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)

	var cat struct {
		Redis []presets.RedisPreset `json:"redis"`
	}
	if err := json.Unmarshal([]byte(mustCLI(t, "preset", "ls", "--json")), &cat); err != nil ||
		!reflect.DeepEqual(cat.Redis, presets.RedisPresets()) {
		t.Fatalf("preset ls --json redis: %v %+v", err, cat.Redis)
	}

	out := mustCLI(t, "preset", "apply", "redis_readonly", "--proxy", "*")
	if !strings.Contains(out, "added rule redis-readonly on *: on, trigger always, actions redis_error") {
		t.Fatalf("preset apply: %q", out)
	}
	mustCLI(t, "rule", "add", "--preset", "redis_noscript", "--proxy", "*", "--match", "redis_command=evalsha*")
	rule := func(name string) rules.Rule {
		for _, r := range in.eng.Config().Rules {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("no rule %s", name)
		return rules.Rule{}
	}
	if a := rule("redis-readonly").Actions; len(a) != 1 || a[0].RedisError == nil || *a[0].RedisError != (rules.RedisErrorAction{Preset: "redis_readonly"}) {
		t.Fatalf("redis-readonly actions %+v", a)
	}
	if m := rule("redis-readonly").Match; !reflect.DeepEqual(m, rules.Match{RedisCategory: "write"}) {
		t.Fatalf("redis-readonly match %+v, want the preset's suggested category", m)
	}
	ns := rule("redis-noscript")
	if !reflect.DeepEqual(ns.Match, rules.Match{RedisCommand: "evalsha*"}) || len(ns.Actions) != 1 || ns.Actions[0].RedisError == nil ||
		ns.Actions[0].RedisError.Preset != "redis_noscript" {
		t.Fatalf("redis-noscript %+v", ns)
	}

	// Without --match, rule add --preset takes the preset's suggested match.
	mustCLI(t, "rule", "add", "--preset", "redis_noreplicas", "--proxy", "*")
	if m := rule("redis-noreplicas").Match; !reflect.DeepEqual(m, rules.Match{RedisCategory: "write"}) {
		t.Fatalf("redis-noreplicas match %+v, want the preset's suggested category", m)
	}
	// A --match given to rule add --preset replaces the suggestion.
	mustCLI(t, "rule", "add", "--preset", "redis_misconf", "--proxy", "*", "--match", "redis_command=ping")
	if m := rule("redis-misconf").Match; !reflect.DeepEqual(m, rules.Match{RedisCommand: "ping"}) {
		t.Fatalf("redis-misconf match %+v, want only the given --match", m)
	}
	// Presets without a suggestion leave the match empty.
	mustCLI(t, "preset", "apply", "redis_loading", "--proxy", "*")
	if m := rule("redis-loading").Match; !reflect.DeepEqual(m, rules.Match{}) {
		t.Fatalf("redis-loading match %+v, want none", m)
	}

	for _, proxy := range []string{"web", "raw"} {
		r := runCLI(t, "preset", "apply", "redis_oom", "--proxy", proxy)
		if r.code != 1 || !strings.Contains(r.stderr, "actions[0].redis_error") || !strings.Contains(r.stderr, "supported: redis") {
			t.Fatalf("redis preset on %s: exit %d stderr %q", proxy, r.code, r.stderr)
		}
	}
}
