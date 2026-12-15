package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
)

// TestSpecEqualCertNames: equal cert_names keep the listener, changed ones
// restart it, and an empty tls block equals an absent one.
func TestSpecEqualCertNames(t *testing.T) {
	a := rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:1", Upstream: "a:1",
		TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthNone}}
	b := a.DeepCopy()
	if !specEqual(a, b) {
		t.Fatal("copies compare unequal")
	}
	if b.TLS.CertNames = append(b.TLS.CertNames, "a.localhost"); specEqual(a, b) {
		t.Fatal("added cert name compares equal")
	}
	if b.TLS.CertNames = []string{"b.localhost"}; specEqual(a, b) {
		t.Fatal("changed cert name compares equal")
	}
	if b = a.DeepCopy(); func() bool { b.TLS.Client = ""; return specEqual(a, b) }() {
		t.Fatal("termination switched off compares equal")
	}
	plain := rules.ProxySpec{Name: "web", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:1", Upstream: "a:1"}
	empty := plain
	empty.TLS = &rules.TLSSpec{CertNames: []string{}}
	empty.ApplyDefaults()
	if !specEqual(plain, empty) {
		t.Fatal("tls: {cert_names: []} compares unequal to no tls block")
	}
}

const tlsDoc = `version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
    tls: {client: terminate, cert_names: [localhost]}
  - name: plain
    protocol: http
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
`

func ephemeralCA(t *testing.T) localca.Source {
	t.Helper()
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// TestClientTLSLeafAcrossApply: an Apply that leaves a terminating proxy's
// spec alone keeps its certificate; one that changes cert_names restarts
// the proxy with a new certificate for the new names. status.tls is set on
// terminating proxies only.
func TestClientTLSLeafAcrossApply(t *testing.T) {
	src := ephemeralCA(t)
	e := newEngine(t, tlsDoc, Options{Factories: httpFactories(), CA: src})
	info, ok := e.CAInfo()
	if !ok || info.Source != "ephemeral" {
		t.Fatalf("CAInfo %+v %v", info, ok)
	}
	st := status(t, e, "web")
	if st.TLS == nil || st.TLS.Mode != "terminate" || !slices.Equal(st.TLS.CertNames, []string{"localhost"}) ||
		st.TLS.LeafSHA256 == "" || st.TLS.CASHA256 != info.SHA256 || st.TLS.ClientAuth != "none" ||
		st.TLS.Problem != "" || time.Until(st.TLS.LeafNotAfter) < 6*24*time.Hour {
		t.Fatalf("status.tls %+v", st.TLS)
	}
	if p := status(t, e, "plain"); p.TLS != nil {
		t.Fatalf("plain proxy has status.tls %+v", p.TLS)
	}
	fp, addr := st.TLS.LeafSHA256, st.Addr
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[1].Upstream = "127.0.0.1:2"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e, "web"); st.TLS.LeafSHA256 != fp || st.Addr != addr {
		t.Fatalf("unchanged spec: leaf %s at %s, was %s at %s", st.TLS.LeafSHA256, st.Addr, fp, addr)
	}
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].TLS.CertNames = []string{"localhost", "127.0.0.1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st = status(t, e, "web")
	if st.TLS.LeafSHA256 == fp || !slices.Equal(st.TLS.CertNames, []string{"localhost", "127.0.0.1"}) {
		t.Fatalf("changed cert_names: %+v", st.TLS)
	}
}

// TestClientTLSWithoutCA: without a CA a terminating proxy stops the
// start, and an Apply that adds one fails with nothing touched.
func TestClientTLSWithoutCA(t *testing.T) {
	const want = `proxy web: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca`
	cfg, err := rules.Load([]byte(tlsDoc))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{Factories: httpFactories()})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(t.Context()); err == nil || err.Error() != want {
		t.Fatalf("Start: %v, want %q", err, want)
	}
	e.Close()
	if info, ok := e.CAInfo(); ok || info.Source != "none" {
		t.Fatalf("CAInfo without CA: %+v %v", info, ok)
	}

	e = newEngine(t, "version: 1\nproxies:\n  - {name: plain, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}\n", Options{Factories: httpFactories()})
	before, v := status(t, e, "plain"), e.Version()
	_, err = e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Upstream = "127.0.0.1:2"
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true,
			TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}}})
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Apply: %v, want %q", err, want)
	}
	if after := status(t, e, "plain"); !after.Listening || after.Addr != before.Addr || e.Version() != v ||
		len(e.Config().Proxies) != 1 || e.Config().Proxies[0].Upstream != "127.0.0.1:1" {
		t.Fatalf("failed Apply touched the running state: %+v, version %d (was %d)", after, e.Version(), v)
	}
}

// TestRelayHandlersRefuseClientTLS: the pg, redis and mysql handlers relay
// plaintext, so a client TLS config handed to them fails the build instead
// of being dropped.
func TestRelayHandlersRefuseClientTLS(t *testing.T) {
	for proto, f := range map[rules.Protocol]adapter.Factory{
		rules.ProtocolPG: newPGHandler, rules.ProtocolRedis: newRedisHandler, rules.ProtocolMySQL: newMySQLHandler,
	} {
		_, err := f(&adapter.Env{
			Spec:      rules.ProxySpec{Name: "db", Protocol: proto},
			RuleSet:   func() *rules.RuleSet { return nil },
			Emit:      func(events.Event) {},
			Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
			NextReqID: func() uint64 { return 1 },
			ClientTLS: &tls.Config{},
		})
		if err == nil || !strings.Contains(err.Error(), "cannot terminate client TLS") {
			t.Errorf("%s: err %v", proto, err)
		}
	}
}
