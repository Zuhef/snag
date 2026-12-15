package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// TestConfigRoundTripClientTLS: the client TLS fields are stored
// normalised (lower-case names, canonical IPs, client_auth none on a
// terminating proxy) and round-trip through GET and PUT /v1/config and
// /v1/proxies/{name} unchanged. The proxies are disabled: this checks the
// config surface, not a listener.
func TestConfigRoundTripClientTLS(t *testing.T) {
	h := newHarness(t)
	var cfg rules.Config
	h.do(http.MethodGet, "/v1/config", nil).json(t, &cfg)
	cfg.Proxies = append(cfg.Proxies,
		rules.ProxySpec{Name: "secure", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1",
			TLS: &rules.TLSSpec{Upstream: true, Client: rules.ClientTLSTerminate, CertNames: []string{"API.Localhost", "0:0::1"}}},
		rules.ProxySpec{Name: "rpc", Protocol: rules.ProtocolGRPC, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1",
			TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthNone}},
		rules.ProxySpec{Name: "plain", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1",
			TLS: &rules.TLSSpec{CertNames: []string{}, ClientAuth: rules.ClientAuthNone}})
	doc, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, h.do(http.MethodPut, "/v1/config", doc), http.StatusOK)
	jsonDoc := h.do(http.MethodGet, "/v1/config", nil).body
	for _, s := range []string{
		`"tls":{"upstream":true,"client":"terminate","cert_names":["api.localhost","::1"],"client_auth":"none"}`,
		`"tls":{"client":"terminate","cert_names":["localhost"],"client_auth":"none"}`,
		`"name":"plain","protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false,"tls":{}`,
	} {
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
	// A proxy read back and written again keeps its client TLS fields.
	var pv ProxyView
	h.do(http.MethodGet, "/v1/proxies/secure", nil).json(t, &pv)
	body, _ := json.Marshal(pv.ProxySpec)
	expect(t, h.do(http.MethodPut, "/v1/proxies/secure", body), http.StatusOK)
	if again := h.do(http.MethodGet, "/v1/config", nil).body; string(again) != string(jsonDoc) {
		t.Fatalf("proxy round trip changed the config:\n%s\n%s", jsonDoc, again)
	}
}

// TestStatusTLS: a terminating proxy reports status.tls in /v1/state,
// /v1/proxies and /v1/proxies/{name}, and the Go client decodes it; a
// proxy that does not terminate has none. An apply that needs a CA the
// engine lacks is a 409 that leaves the config alone.
func TestStatusTLS(t *testing.T) {
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := src.Info()
	factories := map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}
	h := newHarnessEngine(t, engine.Options{CA: src, Factories: factories})
	spec := rules.ProxySpec{Name: "secure", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: h.upstream, Enabled: true,
		TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}}}
	expect(t, h.do(http.MethodPost, "/v1/proxies", spec), http.StatusCreated)
	check := func(where string, st client.ProxyStatus) {
		t.Helper()
		ts := st.TLS
		if ts == nil || ts.Mode != "terminate" || !slices.Equal(ts.CertNames, []string{"localhost"}) || len(ts.LeafSHA256) != 64 ||
			ts.CASHA256 != ca.SHA256 || ts.ClientAuth != "none" || ts.Problem != "" || ts.LeafNotAfter.IsZero() {
			t.Fatalf("%s: status.tls %+v", where, ts)
		}
	}
	var state client.State
	h.do(http.MethodGet, "/v1/state", nil).json(t, &state)
	for _, p := range state.Proxies {
		switch p.Name {
		case "secure":
			check("/v1/state", p.Status)
		default:
			if p.Status.TLS != nil {
				t.Fatalf("/v1/state: %s has status.tls %+v", p.Name, p.Status.TLS)
			}
		}
	}
	var list []client.ProxyView
	h.do(http.MethodGet, "/v1/proxies", nil).json(t, &list)
	if i := slices.IndexFunc(list, func(p client.ProxyView) bool { return p.Name == "secure" }); i < 0 {
		t.Fatalf("/v1/proxies: %+v", list)
	} else {
		check("/v1/proxies", list[i].Status)
	}
	var one client.ProxyView
	r := h.do(http.MethodGet, "/v1/proxies/secure", nil)
	r.json(t, &one)
	check("/v1/proxies/secure", one.Status)
	if !strings.Contains(string(r.body), `"tls":{"mode":"terminate","cert_names":["localhost"],"leaf_not_after":"`) {
		t.Fatalf("status.tls JSON: %s", r.body)
	}

	h2 := newHarnessEngine(t, engine.Options{Factories: factories})
	v := h2.eng.Version()
	spec.Upstream = h2.upstream
	r = h2.do(http.MethodPost, "/v1/proxies", spec)
	expect(t, r, http.StatusConflict)
	if want := `apply failed: proxy secure: client TLS needs a local CA; run \"snag cert init\" (snag never creates one by itself) or start with --ephemeral-ca`; !strings.Contains(string(r.body), want) {
		t.Fatalf("body %s, want %s", r.body, want)
	}
	if h2.eng.Version() != v || len(h2.eng.Config().Proxies) != 1 {
		t.Fatal("a failed apply changed the config")
	}
}
