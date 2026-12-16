package rules

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestRedisClientTLS: a redis proxy may terminate client TLS, with the
// cert_names and client-field rules of every terminating proxy.
func TestRedisClientTLS(t *testing.T) {
	for name, doc := range map[string]string{
		"terminate":          tlsProxy("redis", ", tls: {client: terminate, cert_names: [cache.localhost, 127.0.0.1]}"),
		"terminate upstream": tlsProxy("redis", ", tls: {upstream: true, client: terminate, cert_names: [localhost], client_auth: none}"),
	} {
		cfg, err := Load([]byte(doc))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !cfg.Proxies[0].TerminatesClientTLS() {
			t.Errorf("%s: not terminating", name)
		}
	}
	for _, c := range []struct{ name, doc, field, msg string }{
		{"no names", tlsProxy("redis", ", tls: {client: terminate}"), "proxies[0].tls.cert_names", "required when snag terminates client TLS"},
		{"bad name", tlsProxy("redis", ", tls: {client: terminate, cert_names: ['*.localhost']}"), "proxies[0].tls.cert_names[0]", "wildcard names are not supported; list each name"},
		{"client_auth", tlsProxy("redis", ", tls: {client: terminate, cert_names: [localhost], client_auth: require}"), "proxies[0].tls.client_auth", "client certificates are checked only on http, grpc and pg proxies"},
		{"client_ca_file", tlsProxy("redis", ", tls: {client: terminate, cert_names: [localhost], client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "client certificates are checked only on http, grpc and pg proxies"},
	} {
		_, err := Load([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		ve := fieldErrs(t, err)
		if len(ve) != 1 || !hasFieldErr(ve, c.field, c.msg) {
			t.Errorf("%s: want only %s: %q, got %v", c.name, c.field, c.msg, err)
		}
	}
}

// TestRedisClientTLSRoundTrip: a terminating redis proxy survives YAML and
// JSON round trips unchanged.
func TestRedisClientTLSRoundTrip(t *testing.T) {
	c1, err := Load([]byte(tlsProxy("redis", ", tls: {client: terminate, cert_names: [Cache.Localhost, '::1']}")))
	if err != nil {
		t.Fatal(err)
	}
	if got := c1.Proxies[0].TLS; !reflect.DeepEqual(got.CertNames, []string{"cache.localhost", "::1"}) || got.ClientAuth != ClientAuthNone {
		t.Fatalf("tls %+v", *got)
	}
	out, err := c1.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	if c2, err := Load(out); err != nil || !reflect.DeepEqual(c1, c2) {
		t.Fatalf("YAML round trip: %v\n%s", err, out)
	}
	j, err := json.Marshal(c1)
	if err != nil {
		t.Fatal(err)
	}
	if c3, err := LoadJSON(j); err != nil || !reflect.DeepEqual(c1, c3) {
		t.Fatalf("JSON round trip: %v\n%s", err, j)
	}
}
