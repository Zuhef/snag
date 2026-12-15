package main

import (
	"encoding/json"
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
// proxy's tls block, on http and redis proxies, proxy ls shows the TLS
// column and --json the status, and enable/disable keep the fields.
func TestProxyAddTLSClient(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	createTestCA(t, 0)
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
	want := rules.TLSSpec{Upstream: true, Client: rules.ClientTLSTerminate, CertNames: []string{"api.localhost", "127.0.0.1"}, ClientAuth: rules.ClientAuthNone}
	if p := proxyByName(t, in, "both"); p.TLS == nil || !reflect.DeepEqual(*p.TLS, want) {
		t.Fatalf("proxy both tls %+v", p.TLS)
	}

	out := mustCLI(t, "proxy", "ls")
	if !strings.Contains(out, "TLS") {
		t.Fatalf("proxy ls has no TLS column:\n%s", out)
	}
	for name, col := range map[string]string{"both": "client+upstream", "cl": "client", "kv": "client", "up": "upstream", "plain": "-", "db": "client"} {
		if !hasRowField(out, name, col) {
			t.Fatalf("proxy ls: %s should show %s:\n%s", name, col, out)
		}
	}
	var views []client.ProxyView
	if err := json.Unmarshal([]byte(mustCLI(t, "proxy", "ls", "--json")), &views); err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		terminates := v.Name == "both" || v.Name == "cl" || v.Name == "kv" || v.Name == "db"
		if st := v.Status.TLS; terminates != (st != nil) || terminates && (st.Mode != "terminate" || st.LeafSHA256 == "" || !reflect.DeepEqual(st.CertNames, v.TLS.CertNames)) {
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
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-auth", "require"}, "  tls.client_auth: optional and require are not supported yet"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost", "--tls-client-ca-file", "ca.pem"}, "  tls.client_ca_file: client certificates are not supported yet"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "terminate"}, "  tls.cert_names: required when snag terminates client TLS"},
		{[]string{"--protocol", "pg", "--pg-client-tls", "on"}, "  pg.client_tls: must be deny, passthrough or terminate (got \"on\")"},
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
	for _, flag := range []string{"--tls-client string", "--tls-cert-name stringArray", "--tls-client-auth string", "--tls-client-ca-file string", "pg only: deny (default), passthrough or terminate"} {
		if !strings.Contains(help, flag) {
			t.Errorf("proxy add --help lacks %q:\n%s", flag, help)
		}
	}
}
