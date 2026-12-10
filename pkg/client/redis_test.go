package client_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// TestRedisRuleRoundTrip: a rule with every redis match field and action,
// written through the client and read back, keeps every field, and
// writing it (or the whole config) back again changes nothing.
func TestRedisRuleRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	if _, err := h.c.AddProxy(ctx, client.ProxySpec{Name: "cache", Protocol: client.ProtocolRedis, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	sent := []client.Rule{
		{Name: "cold", Proxy: "cache",
			Match: client.Match{RedisCommand: "get", RedisKey: "session:*", RedisCategory: "read"},
			Actions: []client.Action{
				{RedisDelay: &client.RedisDelayAction{MS: 20, JitterMS: 5}},
				{RedisError: &client.RedisErrorAction{Code: "READONLY", Message: "replica"}},
				{RedisMiss: &client.Empty{}},
			}},
		{Name: "end", Proxy: "cache", Match: client.Match{RedisCommand: "incr*"},
			Actions: []client.Action{{RedisWatchAbort: &client.Empty{}}, {RedisDrop: &client.Empty{}}, {RedisTerminate: &client.Empty{}}}},
		{Name: "full", Proxy: "cache", Actions: []client.Action{{RedisError: &client.RedisErrorAction{Preset: "redis_max_clients"}}}},
	}
	// check reads every rule back and compares it with what was sent.
	check := func(step string) {
		t.Helper()
		for _, r := range sent {
			got, err := h.c.Rule(ctx, r.Name)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Match, r.Match) || !reflect.DeepEqual(got.Actions, r.Actions) {
				t.Fatalf("%s: rule %s read back as %+v %+v", step, r.Name, got.Match, got.Actions)
			}
		}
	}
	for _, r := range sent {
		if _, err := h.c.AddRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	check("AddRule")
	for _, r := range sent {
		got, err := h.c.Rule(ctx, r.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.c.PutRule(ctx, r.Name, *got); err != nil {
			t.Fatal(err)
		}
	}
	check("PutRule")
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	check("PutConfig")
	cat, err := h.c.Presets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var p client.RedisPreset = cat.Redis[0]
	if p.Name != "redis_readonly" || p.Code != "READONLY" {
		t.Fatalf("first redis preset %+v", p)
	}
}

// TestRedisEventDecode: the client types decode an event's redis field.
func TestRedisEventDecode(t *testing.T) {
	var e client.Event
	if err := json.Unmarshal([]byte(`{"seq":1,"kind":"fault","proxy":"cache","protocol":"redis","method":"get",`+
		`"redis":{"keys":2,"key":"session:9","error":"READONLY","reply":"miss","passthrough":"subscribe"}}`), &e); err != nil {
		t.Fatal(err)
	}
	if e.Protocol != string(client.ProtocolRedis) || e.Redis == nil ||
		*e.Redis != (client.RedisInfo{Keys: 2, Key: "session:9", Error: "READONLY", Reply: "miss", Passthrough: "subscribe"}) {
		t.Fatalf("event %+v %+v", e, e.Redis)
	}
}
