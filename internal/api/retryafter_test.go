package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
)

const retryAfterConfigYAML = `version: 1
seed: 9
proxies:
  - {name: web, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:9', enabled: false}
  - {name: web2, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:9', enabled: false}
rules:
  - {name: lim, proxy: web, actions: [{abort: {status: 429, retry_after_s: 2}}]}
retry_after:
  proxies: [web]
  statuses: [503, 429]
  source: injected
  key_headers: [Authorization]
  key_client: true
  tolerance_ms: 0
  refault: true
expect:
  proxies: [{name: web, max_retry_after_violations: 0}]
`

// TestConfigKeepsRetryAfter: the retry_after block is stored with its
// defaults filled, returned, and round-trips byte for byte through GET
// and PUT /v1/config (JSON and YAML); other writes keep it.
func TestConfigKeepsRetryAfter(t *testing.T) {
	h := newHarness(t)
	expect(t, h.do(http.MethodPut, "/v1/config", retryAfterConfigYAML, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	if !strings.Contains(string(jsonDoc), `"retry_after":{"proxies":["web"],"statuses":[503,429],"source":"injected","key_headers":["Authorization"],"key_client":true,"max_keys":4096,"refault":true}`) ||
		!strings.Contains(string(jsonDoc), `"max_retry_after_violations":0`) {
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
	expect(t, h.do(http.MethodPost, "/v1/rules", `{"name":"x","proxy":"web","actions":[{"delay":{"ms":1}}]}`), http.StatusCreated)
	expect(t, h.do(http.MethodPost, "/v1/rules/x/disable", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/reset", nil), http.StatusOK)
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true}`), http.StatusOK)
	var cfg, orig struct {
		RetryAfter json.RawMessage `json:"retry_after"`
	}
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	if err := json.Unmarshal(jsonDoc, &orig); err != nil {
		t.Fatal(err)
	}
	if string(cfg.RetryAfter) != string(orig.RetryAfter) {
		t.Fatalf("retry_after changed by other writes:\n%s\n%s", orig.RetryAfter, cfg.RetryAfter)
	}

	// Deleting a proxy the block names is a dangling reference.
	expect(t, h.do(http.MethodDelete, "/v1/rules/lim", nil), http.StatusNoContent)
	expect(t, h.do(http.MethodDelete, "/v1/rules/x", nil), http.StatusNoContent)
	r := h.do(http.MethodDelete, "/v1/proxies/web", nil)
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "retry_after.proxies[0]" {
		t.Fatalf("delete proxy error %+v", e)
	}
	// A proxy the block does not name can go.
	expect(t, h.do(http.MethodDelete, "/v1/proxies/web2", nil), http.StatusNoContent)

	// Invalid blocks are refused with absolute paths.
	r = h.do(http.MethodPut, "/v1/config", "version: 1\nretry_after: {refault: true}\n", withHeader("Content-Type", "application/yaml"))
	expect(t, r, http.StatusUnprocessableEntity)
	if e := r.errBody(t); e.Field != "retry_after.refault" || len(e.Errors) != 1 || e.Errors[0].Message != "requires source: injected" {
		t.Fatalf("error %+v", e)
	}
	r = h.do(http.MethodPost, "/v1/validate", `{"version": 1, "retry_after": {"statuses": [200]}}`)
	expect(t, r, http.StatusOK)
	var vv ValidateView
	r.json(t, &vv)
	if vv.OK || len(vv.Errors) != 1 || vv.Errors[0].Field != "retry_after.statuses[0]" {
		t.Fatalf("validate %+v", vv)
	}
	r = h.do(http.MethodPut, "/v1/config", `{"version": 1, "retry_after": {"bogus": 1}}`)
	expect(t, r, http.StatusBadRequest)
	if e := r.errBody(t); e.Field != "retry_after.bogus" {
		t.Fatalf("unknown field error %+v", e)
	}
}

// TestStatsAndMetricsRetryAfter: /v1/stats carries the per-proxy
// retry_after counters (omitted while zero) and /metrics the four
// counters.
func TestStatsAndMetricsRetryAfter(t *testing.T) {
	h := newHarness(t)
	h.eng.Bus().Publish(events.Event{Kind: events.KindPass, Proxy: "db", ReqID: 1})
	if body := h.do(http.MethodGet, "/v1/stats", nil).body; strings.Contains(string(body), "retry_after") {
		t.Fatalf("zero counters shown: %s", body)
	}
	h.eng.Bus().Publish(events.Event{Kind: events.KindPass, Proxy: "web", ReqID: 2, RetryAfter: &events.RetryAfterInfo{Violation: true, EarlyMS: 3}})
	body := h.do(http.MethodGet, "/v1/stats", nil).body
	if !strings.Contains(string(body), `"retry_after":{"armed":0,"honored":0,"violations":1,"refaulted":0}`) {
		t.Fatalf("stats %s", body)
	}
	m := h.do(http.MethodGet, "/metrics", nil).body
	if !strings.Contains(string(m), `snag_retry_after_violations_total{proxy="web"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
	log := h.do(http.MethodGet, "/v1/log?limit=10", nil).body
	if !strings.Contains(string(log), `"retry_after":{"violation":true,"early_ms":3}`) {
		t.Fatalf("log %s", log)
	}
}
