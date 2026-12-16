package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// proxyByName returns the proxy name of the running config.
func proxyByName(t *testing.T, in *instance, name string) rules.ProxySpec {
	t.Helper()
	for _, p := range in.eng.Config().Proxies {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no proxy %s", name)
	return rules.ProxySpec{}
}

// TestProxyAddTLSClient: the client TLS flags of proxy add reach the
// proxy's tls block, on http, grpc, pg and redis proxies (client
// certificates on http, grpc and pg), proxy ls shows
// the TLS column and --json the status, and enable/disable keep the
// fields.
func TestProxyAddTLSClient(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	ca := createTestCA(t, 0)
	clientCA := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := os.WriteFile(clientCA, []byte(ca.RootPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	in := startInstance(t, baseConfig)
	add := func(name string, extra ...string) {
		t.Helper()
		args := append([]string{"proxy", "add", "--name", name, "--protocol", "http", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1"}, extra...)
		if out := mustCLI(t, args...); !strings.Contains(out, "added proxy "+name+" (http)") || !strings.Contains(out, "listening") {
			t.Fatalf("proxy add %s: %q", name, out)
		}
	}
	add("both", "--tls-client", "terminate", "--tls-cert-name", "API.localhost", "--tls-cert-name", "127.0.0.1", "--tls-upstream")
	add("cl", "--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "none")
	add("up", "--tls-upstream")
	add("plain")
	if out := mustCLI(t, "proxy", "add", "--name", "kv", "--protocol", "redis", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--tls-client", "terminate", "--tls-cert-name", "localhost"); !strings.Contains(out, "added proxy kv (redis)") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add kv: %q", out)
	}
	if out := mustCLI(t, "proxy", "add", "--name", "db", "--protocol", "pg", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--pg-client-tls", "terminate", "--tls-cert-name", "localhost"); !strings.Contains(out, "added proxy db (pg)") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add db: %q", out)
	}
	if p := proxyByName(t, in, "db"); p.PG == nil || p.PG.ClientTLS != rules.ClientTLSTerminate || p.TLS == nil ||
		!reflect.DeepEqual(*p.TLS, rules.TLSSpec{CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthNone}) {
		t.Fatalf("proxy db: pg %+v tls %+v", p.PG, p.TLS)
	}
	add("mt", "--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require", "--tls-client-ca-file", clientCA)
	if out := mustCLI(t, "proxy", "add", "--name", "rpc", "--protocol", "grpc", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "optional", "--tls-client-ca-file", clientCA); !strings.Contains(out, "added proxy rpc (grpc)") {
		t.Fatalf("proxy add rpc: %q", out)
	}
	if out := mustCLI(t, "proxy", "add", "--name", "dbm", "--protocol", "pg", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--pg-client-tls", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require", "--tls-client-ca-file", clientCA); !strings.Contains(out, "added proxy dbm (pg)") {
		t.Fatalf("proxy add dbm: %q", out)
	}
	dbmWant := rules.TLSSpec{CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthRequire, ClientCAFile: clientCA}
	if p := proxyByName(t, in, "dbm"); p.TLS == nil || !reflect.DeepEqual(*p.TLS, dbmWant) {
		t.Fatalf("proxy dbm tls %+v", p.TLS)
	}
	mtWant := rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthRequire, ClientCAFile: clientCA}
	for name, auth := range map[string]string{"mt": rules.ClientAuthRequire, "rpc": rules.ClientAuthOptional} {
		w := mtWant
		w.ClientAuth = auth
		if p := proxyByName(t, in, name); p.TLS == nil || !reflect.DeepEqual(*p.TLS, w) {
			t.Fatalf("proxy %s tls %+v", name, p.TLS)
		}
	}
	want := rules.TLSSpec{Upstream: true, Client: rules.ClientTLSTerminate, CertNames: []string{"api.localhost", "127.0.0.1"}, ClientAuth: rules.ClientAuthNone}
	if p := proxyByName(t, in, "both"); p.TLS == nil || !reflect.DeepEqual(*p.TLS, want) {
		t.Fatalf("proxy both tls %+v", p.TLS)
	}

	out := mustCLI(t, "proxy", "ls")
	if !strings.Contains(out, "TLS") {
		t.Fatalf("proxy ls has no TLS column:\n%s", out)
	}
	for name, col := range map[string]string{"both": "client+upstream", "cl": "client", "kv": "client", "up": "upstream", "plain": "-", "db": "client", "dbm": "client", "mt": "client", "rpc": "client"} {
		if !hasRowField(out, name, col) {
			t.Fatalf("proxy ls: %s should show %s:\n%s", name, col, out)
		}
	}
	var views []client.ProxyView
	if err := json.Unmarshal([]byte(mustCLI(t, "proxy", "ls", "--json")), &views); err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		terminates := v.Name == "both" || v.Name == "cl" || v.Name == "kv" || v.Name == "db" || v.Name == "dbm" || v.Name == "mt" || v.Name == "rpc"
		if st := v.Status.TLS; terminates != (st != nil) || terminates && (st.Mode != "terminate" || st.LeafSHA256 == "" || !reflect.DeepEqual(st.CertNames, v.TLS.CertNames) || st.ClientAuth != v.TLS.ClientAuth) {
			t.Fatalf("proxy ls --json %s: status.tls %+v", v.Name, st)
		}
	}

	// enable and disable write the whole proxy back.
	mustCLI(t, "proxy", "disable", "both")
	if out := mustCLI(t, "proxy", "ls"); !hasRowField(out, "both", "client+upstream") {
		t.Fatalf("disabled proxy lost its TLS column:\n%s", out)
	}
	mustCLI(t, "proxy", "enable", "both")
	if p := proxyByName(t, in, "both"); !p.Enabled || p.TLS == nil || !reflect.DeepEqual(*p.TLS, want) {
		t.Fatalf("proxy both after disable/enable: %+v %+v", p, p.TLS)
	}
	mustCLI(t, "proxy", "disable", "db")
	mustCLI(t, "proxy", "enable", "db")
	if p := proxyByName(t, in, "db"); !p.Enabled || p.PG == nil || p.PG.ClientTLS != rules.ClientTLSTerminate || p.TLS == nil || len(p.TLS.CertNames) != 1 {
		t.Fatalf("proxy db after disable/enable: pg %+v tls %+v", p.PG, p.TLS)
	}
	mustCLI(t, "proxy", "disable", "dbm")
	mustCLI(t, "proxy", "enable", "dbm")
	if p := proxyByName(t, in, "dbm"); !p.Enabled || p.PG == nil || p.PG.ClientTLS != rules.ClientTLSTerminate || p.TLS == nil || !reflect.DeepEqual(*p.TLS, dbmWant) {
		t.Fatalf("proxy dbm after disable/enable: pg %+v tls %+v", p.PG, p.TLS)
	}
	mustCLI(t, "proxy", "disable", "mt")
	mustCLI(t, "proxy", "enable", "mt")
	if p := proxyByName(t, in, "mt"); !p.Enabled || p.TLS == nil || !reflect.DeepEqual(*p.TLS, mtWant) {
		t.Fatalf("proxy mt after disable/enable: %+v %+v", p, p.TLS)
	}
}

// hasRowField reports whether out has a table row for name with field
// among its columns.
func hasRowField(out, name, field string) bool {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == name {
			for _, x := range f[1:] {
				if x == field {
					return true
				}
			}
		}
	}
	return false
}

// TestProxyAddTLSRefused: the server's validation refuses the client TLS
// values snag does not support, and a terminating proxy without a local
// CA is not added.
func TestProxyAddTLSRefused(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	base := []string{"proxy", "add", "--name", "x", "--protocol", "http", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--tls-client", "yes", "--tls-cert-name", "localhost"}, "  tls.client: must be terminate (got \"yes\")"},
		{[]string{"--tls-client", "terminate"}, "  tls.cert_names: required when snag terminates client TLS"},
		{[]string{"--tls-cert-name", "localhost"}, "  tls.cert_names: only valid with tls.client: terminate"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "*.localhost"}, "  tls.cert_names[0]: wildcard names are not supported; list each name"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require"}, "  tls.client_auth: require needs client_ca_file"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-ca-file", "ca.pem"}, "  tls.client_ca_file: needs client_auth: optional or require"},
		{[]string{"--tls-client-auth", "optional", "--tls-client-ca-file", "ca.pem"}, "  tls.client_auth: only valid with tls.client: terminate"},
		{[]string{"--protocol", "pg", "--tls-client-auth", "require", "--tls-client-ca-file", "ca.pem"}, "  tls.client_auth: only valid with pg.client_tls: terminate"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "passthrough", "--tls-client-auth", "require", "--tls-client-ca-file", "ca.pem"}, "  tls.client_auth: cannot be combined with pg.client_tls: passthrough"},
		{[]string{"--protocol", "redis", "--tls-client-auth", "optional", "--tls-client-ca-file", "ca.pem"}, "  tls.client_ca_file: client certificates are checked only on http, grpc and pg proxies"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require", "--tls-client-ca-file", "/nonexistent/ca.pem"}, "x: tls.client_ca_file: open /nonexistent/ca.pem: "},
		{[]string{"--protocol", "pg", "--pg-client-tls", "terminate"}, "  tls.cert_names: required when snag terminates client TLS"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "on"}, "  pg.client_tls: must be deny, passthrough or terminate (got \"on\")"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require"}, "  tls.client_auth: require needs client_ca_file"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require", "--tls-client-ca-file", "/nonexistent/ca.pem"}, "x: tls.client_ca_file: open /nonexistent/ca.pem: "},
		{[]string{"--protocol", "redis", "--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "optional", "--tls-client-ca-file", "ca.pem"}, "  tls.client_ca_file: client certificates are checked only on http, grpc and pg proxies"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost"}, noCAHint[:len("proxy ")] + `x: client TLS needs a local CA; run "snag cert init"`},
	} {
		r := runCLI(t, append(append([]string(nil), base...), c.args...)...)
		if r.code != 1 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: exit %d stderr %q, want %q", c.args, r.code, r.stderr, c.want)
		}
	}
	if n := len(in.eng.Config().Proxies); n != 2 {
		t.Fatalf("%d proxies after refused adds", n)
	}
	help := strings.Join(strings.Fields(mustCLI(t, "proxy", "add", "--help")), " ")
	for _, flag := range []string{"--tls-client string", "--tls-cert-name stringArray", "--tls-client-auth string", "--tls-client-ca-file string", "pg only: deny (default), passthrough or terminate", "none, optional or require (http, grpc and pg;", "client certificates (http, grpc and pg; with --tls-client-auth optional or require)"} {
		if !strings.Contains(help, flag) {
			t.Errorf("proxy add --help lacks %q:\n%s", flag, help)
		}
	}
}
