package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// mysqlRulesYAML uses every MySQL action and field, on proxy "*" so that
// the config needs no MySQL listener. munset leaves rollback and close
// absent, mfalse sets both to false: the two must stay apart.
const mysqlRulesYAML = `
- name: merr
  proxy: "*"
  match: {statement: "^insert"}
  trigger: {every_nth: 2}
  scope: route
  actions:
    - mysql_error: {errno: 1213, sqlstate: "40001", message: "Deadlock found", phase: statement, rollback: true, close: true, preset: mysql_deadlock}
    - mysql_delay: {ms: 250, jitter_ms: 50}
- {name: munset, proxy: "*", actions: [{mysql_error: {preset: mysql_deadlock}}]}
- {name: mfalse, proxy: "*", actions: [{mysql_error: {preset: mysql_deadlock, rollback: false, close: false}}]}
- {name: mstart, proxy: "*", actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
- {name: mterm, proxy: "*", actions: [mysql_terminate]}
- {name: mzero, proxy: "*", actions: [{mysql_delay: {ms: 0}}]}
`

// TestConfigRoundTripMySQL: every MySQL field and action is stored as
// written (presets and defaults are not filled in) and round-trips through
// GET and PUT /v1/config in JSON and YAML, with an absent rollback or
// close kept apart from false.
func TestConfigRoundTripMySQL(t *testing.T) {
	h := newHarness(t)
	var cfg rules.Config
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	var extra []rules.Rule
	if err := rules.DecodeYAML([]byte(mysqlRulesYAML), &extra); err != nil {
		t.Fatal(err)
	}
	cfg.Rules = append(cfg.Rules, extra...)
	cfg.Log.MySQLStatements = true
	cfg.Proxies = append(cfg.Proxies, rules.ProxySpec{Name: "sql", Protocol: rules.ProtocolMySQL, Listen: "127.0.0.1:0",
		Upstream: "127.0.0.1:1", MySQL: &rules.MySQLOptions{ClientTLS: rules.ClientTLSPassthrough}},
		rules.ProxySpec{Name: "sqlt", Protocol: rules.ProtocolMySQL, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1",
			MySQL: &rules.MySQLOptions{ClientTLS: rules.ClientTLSTerminate}, TLS: &rules.TLSSpec{Upstream: true, CertNames: []string{"DB.Localhost"}}})
	doc, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", doc), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	for _, s := range []string{`"mysql_statements":true`, `"mysql":{"client_tls":"passthrough"}`,
		`"tls":{"upstream":true,"cert_names":["db.localhost"],"client_auth":"none"},"mysql":{"client_tls":"terminate"}`,
		`{"name":"munset","proxy":"*","enabled":true,"scope":"rule","actions":[{"mysql_error":{"preset":"mysql_deadlock"}}]}`,
		`{"mysql_error":{"rollback":false,"close":false,"preset":"mysql_deadlock"}}`,
		`{"mysql_error":{"preset":"mysql_too_many_connections"}}`, `{"mysql_terminate":{}}`, `{"mysql_delay":{"ms":0}}`,
		`{"mysql_delay":{"ms":250,"jitter_ms":50}}`,
		`"mysql_error":{"errno":1213,"sqlstate":"40001","message":"Deadlock found","phase":"statement","rollback":true,"close":true,"preset":"mysql_deadlock"}`} {
		if !strings.Contains(string(jsonDoc), s) {
			t.Errorf("GET /v1/config lacks %s:\n%s", s, jsonDoc)
		}
	}
	expect(t, h.do(http.MethodPut, "/v1/config", jsonDoc), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("JSON round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	yamlDoc := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body
	if !strings.Contains(string(yamlDoc), "rollback: false") {
		t.Fatalf("YAML lacks rollback: false:\n%s", yamlDoc)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("YAML round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	// Rules read back and written again keep their MySQL fields.
	for _, name := range []string{"merr", "munset", "mfalse"} {
		var r rules.Rule
		h.do(http.MethodGet, "/v1/rules/"+name, nil).json(t, &r)
		body, _ := json.Marshal(r)
		expect(t, h.do(http.MethodPut, "/v1/rules/"+name, body), http.StatusOK)
	}
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("rule round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
}
