package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
)

const expectConfigYAML = `version: 1
seed: 9
rules:
  - {name: r, proxy: '*', actions: [{delay: {ms: 1}}]}
expect:
  fail_unfired: true
  inconclusive: pass
  min_samples: 5
  rules:
    - {name: r, action: delay, min_fired: 0, max_fired: 10}
  proxies:
    - name: api
      min_requests: 0
      max_error_rate: 0
      min_fault_rate: 0.25
      max_latency: [{quantile: 0.999, max_ms: 2500}]
`

// TestConfigKeepsExpect: the expect block is stored, returned and
// round-trips through GET and PUT /v1/config (JSON and YAML), and other
// writes keep it.
func TestConfigKeepsExpect(t *testing.T) {
	h := newHarness(t)
	expect(t, h.do(http.MethodPut, "/v1/config", expectConfigYAML, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	if !strings.Contains(string(jsonDoc), `"expect":{"fail_unfired":true`) || !strings.Contains(string(jsonDoc), `"min_requests":0`) ||
		!strings.Contains(string(jsonDoc), `"max_error_rate":0`) {
		t.Fatalf("GET /v1/config: %s", jsonDoc)
	}
	yamlDoc := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("YAML round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", jsonDoc), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("JSON round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	if again := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body; string(again) != string(yamlDoc) {
		t.Fatalf("YAML export not stable:\n%s\n%s", yamlDoc, again)
	}

	// Rule writes, reset and panic keep the block.
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"x","proxy":"*","actions":[{"delay":{"ms":1}}]}`), http.StatusCreated)
	expect(t, h.do(http.MethodPost, "/v1/rules/x/disable", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/reset", nil), http.StatusOK)
	var cfg struct {
		Expect json.RawMessage `json:"expect"`
	}
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	var orig struct {
		Expect json.RawMessage `json:"expect"`
	}
	if err := json.Unmarshal(jsonDoc, &orig); err != nil {
		t.Fatal(err)
	}
	if string(cfg.Expect) != string(orig.Expect) {
		t.Fatalf("expect changed by other writes:\n%s\n%s", orig.Expect, cfg.Expect)
	}

	// Invalid blocks are refused with absolute paths.
	r := h.do(http.MethodPut, "/v1/config", "version: 1\nexpect: {proxies: [{name: api, max_latency: [{quantile: 0.99, max_ms: 7}]}]}\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "expect.proxies[0].max_latency[0].max_ms" {
		t.Fatalf("error %+v", e)
	}
	r = h.do(http.MethodPost, "/v1/validate", `{"version": 1, "expect": {"inconclusive": "maybe"}}`)
	expect(t, r, http.StatusOK)
	var vv ValidateView
	r.json(t, &vv)
	if vv.OK || len(vv.Errors) != 1 || vv.Errors[0].Field != "expect.inconclusive" {
		t.Fatalf("validate %+v", vv)
	}
}

// TestStatsResetsAndRequestErrors: /v1/stats always carries resets and
// each proxy's requests_with_errors.
func TestStatsResetsAndRequestErrors(t *testing.T) {
	h := newHarness(t)
	var before map[string]any
	h.do(http.MethodGet, "/v1/stats", nil).json(t, &before)
	if before["resets"] != float64(0) {
		t.Fatalf("resets %v", before["resets"])
	}
	expect(t, h.do(http.MethodPost, "/v1/reset", nil), http.StatusOK)
	var after map[string]any
	h.do(http.MethodGet, "/v1/stats", nil).json(t, &after)
	if after["resets"] != float64(1) {
		t.Fatalf("resets after reset %v", after["resets"])
	}
	h.eng.Bus().Publish(events.Event{Kind: events.KindPass, Proxy: "p", ReqID: 1})
	body := h.do(http.MethodGet, "/v1/stats", nil).body
	if !strings.Contains(string(body), `"requests_with_errors":0`) {
		t.Fatalf("stats %s", body)
	}
}
