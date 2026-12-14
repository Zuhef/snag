package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// TestConfigRoundTripOTel: the otel block is stored with its defaults
// written back and round-trips through GET and PUT /v1/config in JSON
// and YAML; a PUT without it turns it off.
func TestConfigRoundTripOTel(t *testing.T) {
	h := newHarness(t)
	var cfg rules.Config
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	doc, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	doc = []byte(strings.Replace(string(doc), "{", `{"otel":{"sampler":"always_on","propagate":false},`, 1))
	expect(t, h.do(http.MethodPut, "/v1/config", doc), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	const block = `"otel":{"endpoint":"http://127.0.0.1:4318","sampler":"always_on","propagate":false,"sql_commenter":true,` +
		`"service_name":"snag","batch_timeout":"1s","max_queue_spans":2048}`
	if !strings.Contains(string(jsonDoc), block) {
		t.Fatalf("GET /v1/config lacks %s:\n%s", block, jsonDoc)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", jsonDoc), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("JSON round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	yamlDoc := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body
	if !strings.Contains(string(yamlDoc), "propagate: false") {
		t.Fatalf("YAML lacks propagate: false:\n%s", yamlDoc)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", yamlDoc, withHeader("Content-Type", "application/yaml")), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("YAML round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
	if again := h.do(http.MethodGet, "/v1/config", nil, withHeader("Accept", "application/yaml")).body; string(again) != string(yamlDoc) {
		t.Fatalf("YAML GET changed:\n%s\n%s", yamlDoc, again)
	}
	// The old field name is refused.
	bad := strings.Replace(string(jsonDoc), `"sql_commenter"`, `"pg_sqlcommenter"`, 1)
	expect(t, h.do(http.MethodPut, "/v1/config", []byte(bad)), http.StatusBadRequest)
	// A config without the block turns export off.
	expect(t, h.do(http.MethodPut, "/v1/config", []byte(strings.Replace(string(jsonDoc), ","+block, "", 1))), http.StatusOK)
	if strings.Contains(string(h.do(http.MethodGet, "/v1/config", nil).body), `"otel"`) {
		t.Fatal("block still present")
	}
}

// TestOTelMergePatch: merge patches on the JSON form of a config edit the
// block field by field, null removes a field (its default comes back) or
// the whole block, and the result reads back unchanged.
func TestOTelMergePatch(t *testing.T) {
	base, err := rules.LoadJSON([]byte(`{"version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := json.Marshal(base)
	step := func(patch, want string) {
		t.Helper()
		merged, err := MergePatch(cur, []byte(patch))
		if err != nil {
			t.Fatalf("%s: %v", patch, err)
		}
		c, err := rules.LoadJSON(merged)
		if err != nil {
			t.Fatalf("%s: %v", patch, err)
		}
		out, _ := json.Marshal(c)
		var got struct {
			OTel json.RawMessage `json:"otel"`
		}
		_ = json.Unmarshal(out, &got)
		if string(got.OTel) != want {
			t.Fatalf("%s:\n got %s\nwant %s", patch, got.OTel, want)
		}
		// What was written reads back the same.
		again, err := rules.LoadJSON(out)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(again); string(b) != string(out) {
			t.Fatalf("%s: read back differs:\n%s\n%s", patch, out, b)
		}
		cur = out
	}
	const def = `{"endpoint":"http://127.0.0.1:4318","sampler":"parent_based","propagate":true,"sql_commenter":true,"service_name":"snag","batch_timeout":"1s","max_queue_spans":2048}`
	step(`{"otel":{}}`, def)
	step(`{"otel":{"propagate":false,"sampler":"always_on"}}`, strings.NewReplacer(`"propagate":true`, `"propagate":false`, "parent_based", "always_on").Replace(def))
	step(`{"otel":{"sql_commenter":false}}`, strings.NewReplacer(`"propagate":true`, `"propagate":false`, "parent_based", "always_on", `"sql_commenter":true`, `"sql_commenter":false`).Replace(def))
	step(`{"otel":{"sql_commenter":null,"propagate":null,"sampler":null}}`, def)
	step(`{"otel":{"endpoint":"http://localhost:9999/x"}}`, strings.Replace(def, "http://127.0.0.1:4318", "http://localhost:9999/x", 1))
	step(`{"otel":null}`, "")
	step(`{"seed":7}`, "")
}

// TestValidateOTelDestination: /v1/validate refuses a block whose endpoint
// this process may not export to, like the commit would, and a PUT of it
// is refused with the same field.
func TestValidateOTelDestination(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct {
		endpoint string
		ok       bool
	}{{"http://127.0.0.1:4318", true}, {"http://localhost:9", true}, {"http://192.0.2.10:4318", false}, {"http://collector.example:4318", false}} {
		doc := `{"version": 1, "otel": {"endpoint": "` + c.endpoint + `"}}`
		var vv ValidateView
		h.do(http.MethodPost, "/v1/validate", doc).json(t, &vv)
		if vv.OK != c.ok || !c.ok && (len(vv.Errors) != 1 || vv.Errors[0].Field != "otel.endpoint" ||
			!strings.Contains(vv.Errors[0].Message, "--allow-remote-otel=")) {
			t.Fatalf("%s: validate %+v", c.endpoint, vv)
		}
		if !c.ok {
			r := h.do(http.MethodPut, "/v1/config", doc)
			expect(t, r, http.StatusUnprocessableEntity)
			if e := r.errBody(t); e.Field != "otel.endpoint" {
				t.Fatalf("%s: PUT error %+v", c.endpoint, e)
			}
		}
	}
}
