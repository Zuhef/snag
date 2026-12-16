package rules

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/localca"
)

// tlsProxy is a one-proxy config of protocol proto with extra fields.
func tlsProxy(proto, extra string) string {
	return "proxies: [{name: a, protocol: " + proto + ", listen: '127.0.0.1:1', upstream: 'a:1'" + extra + "}]"
}

func TestClientTLSValid(t *testing.T) {
	for name, doc := range map[string]string{
		"http":           tlsProxy("http", ", tls: {client: terminate, cert_names: [api.localhost, localhost, 127.0.0.1, '::1']}"),
		"http upstream":  tlsProxy("http", ", tls: {upstream: true, server_name: api.internal, client: terminate, cert_names: [localhost]}"),
		"grpc":           tlsProxy("grpc", ", tls: {client: terminate, cert_names: [localhost], client_auth: none}"),
		"http optional":  tlsProxy("http", ", tls: {client: terminate, cert_names: [localhost], client_auth: optional, client_ca_file: ca.pem}"),
		"grpc require":   tlsProxy("grpc", ", tls: {client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: /etc/snag/client-ca.pem}"),
		"mock require":   "proxies: [{name: a, protocol: http, listen: '127.0.0.1:1', tls: {client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: ca.pem}, mock: {}}]",
		"remote":         "proxies: [{name: a, protocol: http, listen: '0.0.0.0:1', allow_remote: true, upstream: 'a:1', tls: {client: terminate, cert_names: [x.test]}}]",
		"16 names":       tlsProxy("http", ", tls: {client: terminate, cert_names: ["+names(16)+"]}"),
		"253 bytes":      tlsProxy("http", ", tls: {client: terminate, cert_names: ["+longName(253)+"]}"),
		"63 label":       tlsProxy("http", ", tls: {client: terminate, cert_names: ["+strings.Repeat("a", 63)+".localhost]}"),
		"digit labels":   tlsProxy("http", ", tls: {client: terminate, cert_names: [1a.localhost, a-1.test, 0x1.example, a.0b1, a.0o7, a.0xg]}"),
		"none on tcp":    tlsProxy("tcp", ", tls: {client_auth: none}"),
		"empty names":    tlsProxy("tcp", ", tls: {cert_names: []}"),
		"pg deny":        tlsProxy("pg", ", pg: {client_tls: deny}, tls: {client_auth: none}"),
		"pg terminate":   tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: [localhost, 127.0.0.1]}"),
		"pg term up":     tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {upstream: true, cert_names: [db.localhost], client_auth: none}"),
		"pg optional":    tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_auth: optional, client_ca_file: ca.pem}"),
		"pg require":     tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {upstream: true, cert_names: [localhost], client_auth: require, client_ca_file: /etc/client-ca.pem}"),
		"mysql passthru": tlsProxy("mysql", ", mysql: {client_tls: passthrough}, tls: {client_auth: none}"),
		"mysql term":     tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true, cert_names: [localhost, 127.0.0.1], client_auth: none}"),
	} {
		if _, err := Load([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func names(n int) string {
	s := make([]string, n)
	for i := range s {
		s[i] = "n" + string(rune('a'+i)) + ".localhost"
	}
	return strings.Join(s, ", ")
}

// longName is a valid DNS name of exactly n bytes (n >= 11).
func longName(n int) string {
	var b strings.Builder
	for b.Len()+64 < n-10 {
		b.WriteString(strings.Repeat("a", 63) + ".")
	}
	b.WriteString(strings.Repeat("b", n-10-b.Len()) + ".localhost")
	return b.String()
}

// TestClientTLSInvalid: each problem is exactly one error, at the path of
// the offending field.
func TestClientTLSInvalid(t *testing.T) {
	term := func(names string) string { return ", tls: {client: terminate, cert_names: [" + names + "]}" }
	const cn, cn0 = "proxies[0].tls.cert_names", "proxies[0].tls.cert_names[0]"
	cases := []struct{ name, doc, field, msg string }{
		{"client value", tlsProxy("http", ", tls: {client: yes, cert_names: [localhost]}"), "proxies[0].tls.client", `must be terminate (got "yes")`},
		{"client case", tlsProxy("http", ", tls: {client: Terminate}"), "proxies[0].tls.client", `must be terminate (got "Terminate")`},
		{"tcp", tlsProxy("tcp", term("localhost")), "proxies[0].tls.client", "tcp proxies cannot terminate TLS (use protocol http, grpc, pg, redis or mysql)"},
		{"tcp no names", tlsProxy("tcp", ", tls: {client: terminate}"), "proxies[0].tls.client", "tcp proxies cannot terminate TLS"},
		{"pg tls.client", tlsProxy("pg", term("localhost")), "proxies[0].tls.client", "use pg.client_tls: terminate on pg proxies"},
		{"mysql tls.client", tlsProxy("mysql", term("localhost")), "proxies[0].tls.client", "use mysql.client_tls: terminate on mysql proxies"},
		{"pg terminate no tls", tlsProxy("pg", ", pg: {client_tls: terminate}"), cn, "required when snag terminates client TLS"},
		{"pg terminate no names", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {upstream: true}"), cn, "required when snag terminates client TLS"},
		{"pg terminate wildcard", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: ['*.localhost']}"), cn0, "wildcard names are not supported"},
		{"pg terminate and tls.client", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {client: terminate, cert_names: [localhost]}"), "proxies[0].tls.client", "use pg.client_tls: terminate on pg proxies"},
		{"pg bad value", tlsProxy("pg", ", pg: {client_tls: on}"), "proxies[0].pg.client_tls", `must be deny, passthrough or terminate (got "on")`},
		{"mysql terminate no upstream tls", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {cert_names: [localhost]}"), "proxies[0].tls.upstream", "must be true with mysql.client_tls: terminate; a TLS client would send its password in cleartext over the plaintext upstream"},
		{"mysql terminate no names", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true}"), cn, "required when snag terminates client TLS"},
		{"mysql terminate wildcard", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true, cert_names: ['*.localhost']}"), cn0, "wildcard names are not supported"},
		{"mysql terminate and tls.client", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true, client: terminate, cert_names: [localhost]}"), "proxies[0].tls.client", "use mysql.client_tls: terminate on mysql proxies"},
		{"mysql bad value", tlsProxy("mysql", ", mysql: {client_tls: on}"), "proxies[0].mysql.client_tls", `must be deny, passthrough or terminate (got "on")`},
		{"client_auth on mysql terminate", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true, cert_names: [localhost], client_auth: require}"), "proxies[0].tls.client_auth", "client certificates are checked only on"},
		{"file on mysql terminate", tlsProxy("mysql", ", mysql: {client_tls: terminate}, tls: {upstream: true, cert_names: [localhost], client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "client certificates are checked only on"},
		{"names required", tlsProxy("http", ", tls: {client: terminate}"), cn, "required when snag terminates client TLS"},
		{"names empty list", tlsProxy("grpc", ", tls: {client: terminate, cert_names: []}"), cn, "required when snag terminates client TLS"},
		{"names not terminating", tlsProxy("http", ", tls: {cert_names: [localhost]}"), cn, "only valid with tls.client: terminate"},
		{"names on tcp", tlsProxy("tcp", ", tls: {cert_names: [localhost]}"), cn, "only valid with tls.client: terminate"},
		{"names pg passthrough", tlsProxy("pg", ", pg: {client_tls: passthrough}, tls: {cert_names: [localhost]}"), cn, "cannot be combined with pg.client_tls: passthrough"},
		{"names mysql passthrough", tlsProxy("mysql", ", mysql: {client_tls: passthrough}, tls: {cert_names: [localhost]}"), cn, "cannot be combined with mysql.client_tls: passthrough"},
		{"17 names", tlsProxy("http", term(names(17))), cn, "at most 16 names"},
		{"empty name", tlsProxy("http", term("''")), cn0, "must not be empty"},
		{"254 bytes", tlsProxy("http", term(longName(254))), cn0, "longer than 253 bytes"},
		{"wildcard", tlsProxy("http", term("'*.localhost'")), cn0, "wildcard names are not supported; list each name"},
		{"inner wildcard", tlsProxy("http", term("'a*.localhost'")), cn0, "wildcard names are not supported"},
		{"trailing dot", tlsProxy("http", term("localhost.")), cn0, "must not end with a dot"},
		{"zone", tlsProxy("http", term("'fe80::1%eth0'")), cn0, "zone"},
		{"brackets", tlsProxy("http", term("'[::1]'")), cn0, "brackets"},
		{"unspecified v4", tlsProxy("http", term("0.0.0.0")), cn0, "unspecified address"},
		{"unspecified v6", tlsProxy("http", term("'::'")), cn0, "unspecified address"},
		{"empty label", tlsProxy("http", term("a..localhost")), cn0, "not a DNS name"},
		{"leading dot", tlsProxy("http", term(".localhost")), cn0, "not a DNS name"},
		{"64 label", tlsProxy("http", term(strings.Repeat("a", 64)+".localhost")), cn0, "not a DNS name"},
		{"leading hyphen", tlsProxy("http", term("-a.localhost")), cn0, "not a DNS name"},
		{"trailing hyphen", tlsProxy("http", term("a-.localhost")), cn0, "not a DNS name"},
		{"underscore", tlsProxy("http", term("a_b.localhost")), cn0, "not a DNS name"},
		{"space", tlsProxy("http", term("'a b'")), cn0, "not a DNS name"},
		{"non-ascii", tlsProxy("http", term("caf\u00e9.localhost")), cn0, "not a DNS name"},
		{"kelvin", tlsProxy("http", term("\u212a.localhost")), cn0, "not a DNS name"},
		{"numeric last label", tlsProxy("http", term("01.2.3.4")), cn0, "not a DNS name"},
		{"long numeric label", tlsProxy("http", term("a.99999999999999999999")), cn0, "not a DNS name"},
		{"long number", tlsProxy("http", term("'99999999999999999999'")), cn0, "not a DNS name"},
		{"octal-looking label", tlsProxy("http", term("a.08")), cn0, "not a DNS name"},
		{"bare hex prefix", tlsProxy("http", term("a.0x")), cn0, "not a DNS name"},
		{"hex label", tlsProxy("http", term("a.0X1f")), cn0, "not a DNS name"},
		{"bad ipv4", tlsProxy("http", term("1.2.3.400")), cn0, "not a DNS name"},
		{"dup case", tlsProxy("http", term("localhost, LOCALHOST")), cn + "[1]", "duplicate of cert_names[0]"},
		{"dup v6", tlsProxy("http", term("a.test, '::1', '0:0::1'")), cn + "[2]", "duplicate of cert_names[1]"},
		{"dup mapped", tlsProxy("http", term("127.0.0.1, '::ffff:127.0.0.1'")), cn + "[1]", "duplicate of cert_names[0]"},
		{"client_auth value", tlsProxy("http", ", tls: {client: terminate, cert_names: [localhost], client_auth: always}"), "proxies[0].tls.client_auth", `must be none, optional or require (got "always")`},
		{"client_auth bad value with file", tlsProxy("http", ", tls: {client: terminate, cert_names: [localhost], client_auth: Require, client_ca_file: ca.pem}"), "proxies[0].tls.client_auth", `must be none, optional or require (got "Require")`},
		{"optional without file", tlsProxy("http", ", tls: {client: terminate, cert_names: [localhost], client_auth: optional}"), "proxies[0].tls.client_auth", "optional needs client_ca_file (a PEM file of the CAs that sign client certificates)"},
		{"require without file", tlsProxy("grpc", ", tls: {client: terminate, cert_names: [localhost], client_auth: require}"), "proxies[0].tls.client_auth", "require needs client_ca_file"},
		{"file without client_auth", tlsProxy("http", ", tls: {client: terminate, cert_names: [localhost], client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "needs client_auth: optional or require"},
		{"file with none", tlsProxy("grpc", ", tls: {client: terminate, cert_names: [localhost], client_auth: none, client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "needs client_auth: optional or require"},
		{"client_auth not terminating", tlsProxy("http", ", tls: {client_auth: require}"), "proxies[0].tls.client_auth", "only valid with tls.client: terminate"},
		{"client_auth not terminating grpc", tlsProxy("grpc", ", tls: {upstream: true, client_auth: optional}"), "proxies[0].tls.client_auth", "only valid with tls.client: terminate"},
		{"file not terminating", tlsProxy("http", ", tls: {client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "only valid with tls.client: terminate"},
		{"client_auth on pg", tlsProxy("pg", ", tls: {client_auth: require}"), "proxies[0].tls.client_auth", "only valid with pg.client_tls: terminate"},
		{"client_auth on pg deny", tlsProxy("pg", ", pg: {client_tls: deny}, tls: {client_auth: require, client_ca_file: ''}"), "proxies[0].tls.client_auth", "only valid with pg.client_tls: terminate"},
		{"client_auth on pg passthrough", tlsProxy("pg", ", pg: {client_tls: passthrough}, tls: {client_auth: optional}"), "proxies[0].tls.client_auth", "cannot be combined with pg.client_tls: passthrough"},
		{"client_auth on redis", tlsProxy("redis", ", tls: {client_auth: require}"), "proxies[0].tls.client_auth", "client certificates are checked only on http, grpc and pg proxies"},
		{"client_auth on mysql", tlsProxy("mysql", ", tls: {client_auth: optional}"), "proxies[0].tls.client_auth", "client certificates are checked only on http, grpc and pg proxies"},
		{"file on pg", tlsProxy("pg", ", tls: {client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "only valid with pg.client_tls: terminate"},
		{"file on pg passthrough", tlsProxy("pg", ", pg: {client_tls: passthrough}, tls: {client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "cannot be combined with pg.client_tls: passthrough"},
		{"file on redis", tlsProxy("redis", ", tls: {client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "client certificates are checked only on http, grpc and pg proxies"},
		{"file on tcp", tlsProxy("tcp", ", tls: {client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "client certificates are checked only on http, grpc and pg proxies"},
		// A terminating pg proxy that checks client certificates refuses
		// plaintext startups, so the fields are valid there and pair as on
		// http and grpc.
		{"client_auth on pg terminate", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_auth: require}"), "proxies[0].tls.client_auth", "require needs client_ca_file (a PEM file of the CAs that sign client certificates)"},
		{"file on pg terminate", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "needs client_auth: optional or require"},
		{"file with none on pg terminate", tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_auth: none, client_ca_file: ca.pem}"), "proxies[0].tls.client_ca_file", "needs client_auth: optional or require"},
		{"client_auth on redis terminate", tlsProxy("redis", ", tls: {client: terminate, cert_names: [localhost], client_auth: optional}"), "proxies[0].tls.client_auth", "client certificates are checked only on http, grpc and pg proxies"},
	}
	for _, c := range cases {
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

// TestCertNamesNotTerminatingHint: cert_names without termination names
// the terminate field of the proxy's own protocol.
func TestCertNamesNotTerminatingHint(t *testing.T) {
	for proto, want := range map[string]string{
		"http":  "only valid with tls.client: terminate",
		"grpc":  "only valid with tls.client: terminate",
		"redis": "only valid with tls.client: terminate",
		"tcp":   "only valid with tls.client: terminate",
		"pg":    "only valid with pg.client_tls: terminate",
		"mysql": "only valid with mysql.client_tls: terminate",
	} {
		_, err := Load([]byte(tlsProxy(proto, ", tls: {cert_names: [localhost]}")))
		ve := fieldErrs(t, err)
		if len(ve) != 1 || ve[0].Field != "proxies[0].tls.cert_names" || ve[0].Message != want {
			t.Errorf("%s: want %q, got %v", proto, want, err)
		}
	}
}

// TestClientTLSIndependentErrors: a refused tls.client or a refused
// client_tls does not hide the client_auth and client_ca_file problems.
func TestClientTLSIndependentErrors(t *testing.T) {
	for name, c := range map[string]struct {
		doc    string
		fields []string
	}{
		"client value": {tlsProxy("http", ", tls: {client: yes, client_auth: always}"),
			[]string{"proxies[0].tls.client", "proxies[0].tls.client_auth"}},
		"tcp": {tlsProxy("tcp", ", tls: {client: terminate, client_ca_file: ca.pem}"),
			[]string{"proxies[0].tls.client", "proxies[0].tls.client_ca_file"}},
		"pg terminate": {tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {client_auth: require}"),
			[]string{"proxies[0].tls.cert_names", "proxies[0].tls.client_auth"}},
		"pg terminate ca file no names": {tlsProxy("pg", ", pg: {client_tls: terminate}, tls: {client_ca_file: ca.pem, client_auth: optional}"),
			[]string{"proxies[0].tls.cert_names"}},
		"pg both fields": {tlsProxy("pg", ", tls: {client_auth: require, client_ca_file: ca.pem}"),
			[]string{"proxies[0].tls.client_auth", "proxies[0].tls.client_ca_file"}},
		"not terminating both": {tlsProxy("http", ", tls: {client_auth: optional, client_ca_file: ca.pem}"),
			[]string{"proxies[0].tls.client_auth", "proxies[0].tls.client_ca_file"}},
		"mysql terminate no tls": {tlsProxy("mysql", ", mysql: {client_tls: terminate}"),
			[]string{"proxies[0].tls.upstream", "proxies[0].tls.cert_names"}},
		"redis terminate both": {tlsProxy("redis", ", tls: {client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: ca.pem}"),
			[]string{"proxies[0].tls.client_auth", "proxies[0].tls.client_ca_file"}},
	} {
		_, err := Load([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		ve := fieldErrs(t, err)
		if len(ve) != len(c.fields) {
			t.Errorf("%s: want %v, got %v", name, c.fields, err)
			continue
		}
		for _, f := range c.fields {
			if !hasFieldErr(ve, f, "") {
				t.Errorf("%s: no error for %s in %v", name, f, err)
			}
		}
	}
}

func TestClientTLSDefaults(t *testing.T) {
	p := ProxySpec{Name: "a", Protocol: ProtocolHTTP, TLS: &TLSSpec{Client: ClientTLSTerminate,
		CertNames: []string{"API.LocalHost", "0:0::1", "::FFFF:127.0.0.2", "\u212a.localhost", "Caf\u00c9", "[::1]"}}}
	p.ApplyDefaults()
	want := []string{"api.localhost", "::1", "127.0.0.2", "\u212a.localhost", "caf\u00c9", "[::1]"}
	if !reflect.DeepEqual(p.TLS.CertNames, want) || p.TLS.ClientAuth != ClientAuthNone {
		t.Fatalf("defaults: %+v", *p.TLS)
	}
	again := p.DeepCopy()
	again.ApplyDefaults()
	if !reflect.DeepEqual(p, again) {
		t.Fatalf("not idempotent: %+v vs %+v", *p.TLS, *again.TLS)
	}

	// Not terminating: an explicit none and an empty list go away.
	q := ProxySpec{Name: "b", Protocol: ProtocolTCP, TLS: &TLSSpec{Upstream: true, CertNames: []string{}, ClientAuth: ClientAuthNone}}
	q.ApplyDefaults()
	if !reflect.DeepEqual(*q.TLS, TLSSpec{Upstream: true}) {
		t.Fatalf("not terminating: %+v", *q.TLS)
	}
	// Switching termination off drops the written-back none.
	p.TLS.Client = ""
	p.TLS.CertNames = nil
	p.ApplyDefaults()
	if p.TLS.ClientAuth != "" {
		t.Fatalf("client_auth kept after termination was switched off: %+v", *p.TLS)
	}
	// optional and require are kept; no tls block is invented.
	r := ProxySpec{Name: "c", Protocol: ProtocolHTTP, TLS: &TLSSpec{Client: ClientTLSTerminate, ClientAuth: ClientAuthRequire}}
	r.ApplyDefaults()
	s := ProxySpec{Name: "d", Protocol: ProtocolPG, PG: &PGOptions{ClientTLS: ClientTLSTerminate}}
	s.ApplyDefaults()
	if r.TLS.ClientAuth != ClientAuthRequire || s.TLS != nil {
		t.Fatalf("got %+v, %+v", *r.TLS, s.TLS)
	}
	// pg and mysql terminate count as terminating.
	for _, u := range []ProxySpec{
		{Protocol: ProtocolPG, PG: &PGOptions{ClientTLS: ClientTLSTerminate}, TLS: &TLSSpec{}},
		{Protocol: ProtocolMySQL, MySQL: &MySQLOptions{ClientTLS: ClientTLSTerminate}, TLS: &TLSSpec{}},
	} {
		if u.ApplyDefaults(); u.TLS.ClientAuth != ClientAuthNone {
			t.Errorf("%s: client_auth %q", u.Protocol, u.TLS.ClientAuth)
		}
	}
}

const clientTLSYAML = `
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18443
    upstream: api.internal:443
    tls:
      upstream: true
      server_name: api.internal
      client: terminate
      cert_names: [API.localhost, localhost, 127.0.0.1, "0:0::1"]
  - {name: orders, protocol: grpc, listen: '127.0.0.1:19443', upstream: '127.0.0.1:9090', tls: {client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: client-ca.pem}}
  - {name: maybe, protocol: http, listen: '127.0.0.1:18446', upstream: 'a:1', tls: {client: terminate, cert_names: [localhost], client_auth: optional, client_ca_file: /etc/ca.pem}}
  - {name: mocked, protocol: http, listen: '127.0.0.1:18444', tls: {client: terminate, cert_names: [mock.test]}, mock: {}}
  - {name: plain, protocol: tcp, listen: '127.0.0.1:18445', upstream: 'a:1', tls: {client_auth: none, cert_names: []}}
  - {name: db, protocol: pg, listen: '127.0.0.1:18447', upstream: 'a:5432', pg: {client_tls: terminate}, tls: {upstream: true, cert_names: [DB.localhost]}}
  - {name: dbm, protocol: pg, listen: '127.0.0.1:18448', upstream: 'a:5432', pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_auth: require, client_ca_file: client-ca.pem}}
`

func TestClientTLSRoundTrip(t *testing.T) {
	c1, err := Load([]byte(clientTLSYAML))
	if err != nil {
		t.Fatal(err)
	}
	if got := c1.Proxies[0].TLS; !reflect.DeepEqual(got.CertNames, []string{"api.localhost", "localhost", "127.0.0.1", "::1"}) || got.ClientAuth != ClientAuthNone {
		t.Fatalf("api tls %+v", *got)
	}
	if c1.Proxies[4].TLS == nil || !reflect.DeepEqual(*c1.Proxies[4].TLS, TLSSpec{}) {
		t.Fatalf("plain tls %+v", c1.Proxies[4].TLS)
	}
	out, err := c1.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(out)
	if err != nil || !reflect.DeepEqual(c1, c2) {
		t.Fatalf("YAML round trip: %v\n%s", err, out)
	}
	j, err := json.Marshal(c1)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`"tls":{"upstream":true,"server_name":"api.internal","client":"terminate","cert_names":["api.localhost","localhost","127.0.0.1","::1"],"client_auth":"none"}`,
		`"tls":{"client":"terminate","cert_names":["mock.test"],"client_auth":"none"}`,
		`"tls":{"upstream":true,"cert_names":["db.localhost"],"client_auth":"none"},"pg":{"client_tls":"terminate"}`,
		`"tls":{"client":"terminate","cert_names":["localhost"],"client_auth":"require","client_ca_file":"client-ca.pem"}`,
		`"tls":{"cert_names":["localhost"],"client_auth":"require","client_ca_file":"client-ca.pem"},"pg":{"client_tls":"terminate"}`,
	} {
		if !strings.Contains(string(j), s) {
			t.Errorf("JSON lacks %s:\n%s", s, j)
		}
	}
	c3, err := LoadJSON(j)
	if err != nil || !reflect.DeepEqual(c1, c3) {
		t.Fatalf("JSON round trip: %v\n%s", err, j)
	}
	out3, err := c3.MarshalYAML()
	if err != nil || string(out3) != string(out) {
		t.Fatalf("YAML after JSON differs: %v\n%s\n%s", err, out, out3)
	}
}

func TestTLSSpecDeepCopy(t *testing.T) {
	p := ProxySpec{TLS: &TLSSpec{Client: ClientTLSTerminate, CertNames: []string{"a.localhost"}}}
	d := p.DeepCopy()
	d.TLS.CertNames[0] = "b.localhost"
	if p.TLS.CertNames[0] != "a.localhost" {
		t.Fatal("DeepCopy shares cert_names")
	}
	if n := (ProxySpec{TLS: &TLSSpec{}}).DeepCopy(); n.TLS.CertNames != nil {
		t.Fatal("DeepCopy turned nil cert_names into an empty list")
	}
}

// FuzzCertName: normalising a certificate name is idempotent, a valid
// name stays valid after normalisation, every valid name goes into a
// certificate as written, and a fixed local CA's Permits agrees with
// x509.Verify of a leaf for the name signed by that CA.
func FuzzCertName(f *testing.F) {
	for _, s := range []string{"localhost", "API.localhost", "127.0.0.1", "::1", "0:0::1", "::ffff:10.0.0.1", "0.0.0.0", "::",
		"*.localhost", "localhost.", "fe80::1%eth0", "[::1]", "a..b", "-a", "a-", "01.2.3.4", "1.2.3.400", "\u212a", "caf\u00e9",
		"", "\xff", strings.Repeat("a", 63) + ".test", longName(253), longName(254), "1e100", "a.0x1", "FE80::1",
		"null", "true", "no", "on", "y", "1e3", "12e03", "0x1f", "~", "yes", "nan", "inf", "0o17", "1_000",
		"a.99999999999999999999", "18446744073709551616", "a.08", "a.0x", "a.0X1f", "a.0b1", "a.0o7", "a.0xg",
		// Both sides of each permit of the fixed CA below.
		"a.localhost", "localhostx", "xlocalhost", "test", "x.test", "testx", "x.tests", "example.com", "a.b.example.com",
		"example.co", "xexample.com", "10.1.0.0", "10.1.255.255", "10.2.0.0", "10.0.255.255", "fd00::1", "fd00::ffff:ffff:ffff:ffff",
		"fd00:0:0:1::", "fd01::1", "127.255.255.254", "128.0.0.1", "::2", "::ffff:10.1.0.1", "::ffff:127.0.0.1"} {
		f.Add(s)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	// A fixed local CA with extra permits, and its intermediate key read
	// back from the files, so leaves for names it does not permit can be
	// signed too.
	caDir := filepath.Join(f.TempDir(), "snag", "ca")
	if _, _, err := localca.Create(caDir, localca.CreateOptions{Permit: []string{"test", "example.com", "10.1.0.0/16", "fd00::/64"}, AllowRealNames: true}); err != nil {
		f.Fatal(err)
	}
	iss, err := localca.Load(caDir)
	if err != nil {
		f.Fatal(err)
	}
	der := func(name, typ string) []byte {
		b, err := os.ReadFile(filepath.Join(caDir, name))
		if err != nil {
			f.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		if blk == nil || blk.Type != typ {
			f.Fatalf("%s: no %s block", name, typ)
		}
		return blk.Bytes
	}
	root, err := x509.ParseCertificate(der("root.pem", "CERTIFICATE"))
	if err != nil {
		f.Fatal(err)
	}
	inter, err := x509.ParseCertificate(der("ca.pem", "CERTIFICATE"))
	if err != nil {
		f.Fatal(err)
	}
	interKey, err := x509.ParsePKCS8PrivateKey(der("ca-key.pem", "PRIVATE KEY"))
	if err != nil {
		f.Fatal(err)
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	now := time.Now()
	f.Fuzz(func(t *testing.T, s string) {
		n := normalizeCertName(s)
		if again := normalizeCertName(n); again != n {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, n, again)
		}
		bad := certNameProblem(s)
		if bad == "" && certNameProblem(n) != "" {
			t.Fatalf("%q is valid, its normal form %q is not: %s", s, n, certNameProblem(n))
		}
		// The whole config path: defaults twice equal defaults once, and the
		// name next to its normal form is a duplicate.
		c := &Config{Proxies: []ProxySpec{{Name: "a", Protocol: ProtocolHTTP, Listen: "127.0.0.1:1", Upstream: "a:1", Enabled: true,
			TLS: &TLSSpec{Client: ClientTLSTerminate, CertNames: []string{s, n}}}}}
		c.ApplyDefaults()
		once := c.DeepCopy()
		c.ApplyDefaults()
		if !reflect.DeepEqual(c, once) {
			t.Fatalf("ApplyDefaults not idempotent for %q", s)
		}
		err := c.Validate()
		if bad != "" {
			if err == nil {
				t.Fatalf("%q (%s) accepted", s, bad)
			}
			return
		}
		if ve := fieldErrs(t, err); len(ve) != 1 || !hasFieldErr(ve, "proxies[0].tls.cert_names[1]", "duplicate of cert_names[0]") {
			t.Fatalf("%q: %v", s, err)
		}
		c.Proxies[0].TLS.CertNames = c.Proxies[0].TLS.CertNames[:1]
		if err := c.Validate(); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		y, err := c.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		j, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		cy, erry := Load(y)
		cj, errj := LoadJSON(j)
		if erry != nil || errj != nil || !reflect.DeepEqual(c, cy) || !reflect.DeepEqual(c, cj) {
			t.Fatalf("%q: round trip: %v, %v\n%s\n%s", s, erry, errj, y, j)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
		ip := net.ParseIP(n)
		if ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		} else {
			tmpl.DNSNames = []string{n}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("%q: CreateCertificate: %v", n, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%q: ParseCertificate: %v", n, err)
		}
		if ip != nil && (len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != n) ||
			ip == nil && (len(cert.DNSNames) != 1 || cert.DNSNames[0] != n) {
			t.Fatalf("%q: certificate names %v %v", n, cert.DNSNames, cert.IPAddresses)
		}

		lt := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: tmpl.DNSNames, IPAddresses: tmpl.IPAddresses}
		ld, err := x509.CreateCertificate(rand.Reader, lt, inter, &key.PublicKey, interKey)
		if err != nil {
			t.Fatalf("%q: leaf: %v", n, err)
		}
		leaf, err := x509.ParseCertificate(ld)
		if err != nil {
			t.Fatalf("%q: leaf: %v", n, err)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: n, CurrentTime: now})
		if got := iss.Permits(n); got != (verr == nil) {
			t.Fatalf("Permits(%q) = %v but Verify: %v", n, got, verr)
		}
	})
}

// TestClientCertRefusalFollowsList: the refusal on other protocols names
// exactly the protocols in clientCertProtocols.
func TestClientCertRefusalFollowsList(t *testing.T) {
	defer func(l []Protocol) { clientCertProtocols = l }(clientCertProtocols)
	for _, c := range []struct {
		list []Protocol
		want string
	}{
		{[]Protocol{ProtocolHTTP}, "http"},
		{[]Protocol{ProtocolHTTP, ProtocolGRPC}, "http and grpc"},
		{[]Protocol{ProtocolHTTP, ProtocolGRPC, ProtocolPG}, "http, grpc and pg"},
	} {
		clientCertProtocols = c.list
		p := ProxySpec{Name: "r", Protocol: ProtocolRedis, TLS: &TLSSpec{ClientCAFile: "ca.pem"}}
		var errs ValidationErrors
		validateClientTLS("proxies[0]", &p, &errs)
		if got := errs.Error(); !strings.Contains(got, "client certificates are checked only on "+c.want+" proxies") {
			t.Errorf("%v: %q", c.list, got)
		}
	}
}
