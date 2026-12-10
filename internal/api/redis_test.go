package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// redisRulesYAML uses every Redis match field and action, on proxy "*"
// so that the config needs no Redis listener.
const redisRulesYAML = `
- name: rerr
  proxy: "*"
  match: {redis_command: "config|*", redis_key: "a?*", redis_category: admin}
  trigger: {every_nth: 2}
  scope: route
  actions:
    - redis_error: {code: READONLY, message: "You can't write against a read only replica.", phase: command, preset: redis_readonly}
    - redis_delay: {ms: 250, jitter_ms: 50}
- {name: rstart, proxy: "*", actions: [{redis_error: {preset: redis_max_clients}}]}
- {name: rplain, proxy: "*", actions: [{redis_error: {}}]}
- {name: rmiss, proxy: "*", match: {redis_command: get}, actions: [redis_miss]}
- {name: rwatch, proxy: "*", match: {redis_command: exec}, actions: [redis_watch_abort]}
- {name: rdrop, proxy: "*", actions: [redis_drop]}
- {name: rterm, proxy: "*", actions: [redis_terminate]}
- {name: rzero, proxy: "*", actions: [{redis_delay: {ms: 0}}]}
`

// TestConfigRoundTripRedis: every Redis field and action is stored as
// written (presets and defaults are not filled in) and round-trips
// through GET and PUT /v1/config in JSON and YAML.
func TestConfigRoundTripRedis(t *testing.T) {
	h := newHarness(t)
	var cfg rules.Config
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	var extra []rules.Rule
	if err := rules.DecodeYAML([]byte(redisRulesYAML), &extra); err != nil {
		t.Fatal(err)
	}
	cfg.Rules = append(cfg.Rules, extra...)
	cfg.Log.RedisKeys = true
	doc, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", doc), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	for _, s := range []string{`"redis_keys":true`, `"redis_command":"config|*"`, `"redis_key":"a?*"`, `"redis_category":"admin"`,
		`{"redis_error":{"preset":"redis_max_clients"}}`, `{"redis_error":{}}`, `{"redis_miss":{}}`, `{"redis_watch_abort":{}}`,
		`{"redis_drop":{}}`, `{"redis_terminate":{}}`, `{"redis_delay":{"ms":0}}`, `{"redis_delay":{"ms":250,"jitter_ms":50}}`,
		`"redis_error":{"code":"READONLY","message":"You can't write against a read only replica.","phase":"command","preset":"redis_readonly"}`} {
		if !strings.Contains(string(jsonDoc), s) {
			t.Errorf("GET /v1/config lacks %s:\n%s", s, jsonDoc)
		}
	}
	expect(t, h.do(http.MethodPut, "/v1/config", jsonDoc), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("JSON round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	yamlDoc := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("YAML round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	// A rule read back and written again keeps its Redis fields.
	var r rules.Rule
	h.do(http.MethodGet, "/v1/rules/rerr", nil).json(t, &r)
	body, _ := json.Marshal(r)
	expect(t, h.do(http.MethodPut, "/v1/rules/rerr", body), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("rule round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
}
