package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
)

// fileCA creates a persistent CA in a temp state dir and returns its source.
func fileCA(t *testing.T) localca.Source {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "snag", "ca")
	if _, _, err := localca.Create(dir, localca.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	return localca.NewDirSource(dir, nil)
}

func ephemeralCA(t *testing.T) localca.Source {
	t.Helper()
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func terminating(proto rules.Protocol, names ...string) rules.ProxySpec {
	return rules.ProxySpec{Name: "api", Protocol: proto, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1",
		TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: names, ClientAuth: rules.ClientAuthNone}}
}

// countingSource fails the test when a non-terminating proxy touches the CA.
type countingSource struct{ calls int }

func (c *countingSource) Issuer() (*localca.Issuer, error) { c.calls++; return nil, localca.ErrNoCA }
func (c *countingSource) Info() (localca.Info, bool) {
	c.calls++
	return localca.Info{Source: "none"}, false
}

func TestClientTLSConfigNotTerminating(t *testing.T) {
	src := &countingSource{}
	for _, s := range []rules.ProxySpec{
		{Name: "a", Protocol: rules.ProtocolHTTP},
		{Name: "b", Protocol: rules.ProtocolHTTP, TLS: &rules.TLSSpec{Upstream: true}},
		{Name: "c", Protocol: rules.ProtocolPG, PG: &rules.PGOptions{ClientTLS: rules.ClientTLSPassthrough}},
	} {
		cfg, leaf, err := ClientTLSConfig(s, src, nil)
		if cfg != nil || leaf != nil || err != nil {
			t.Fatalf("%s: %v %v %v", s.Name, cfg, leaf, err)
		}
	}
	if src.calls != 0 {
		t.Fatalf("CA touched %d times by proxies that do not terminate", src.calls)
	}
}

func TestClientTLSConfigNoCA(t *testing.T) {
	const want = `proxy api: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca`
	empty := localca.NewDirSource(filepath.Join(t.TempDir(), "snag", "ca"), nil)
	for name, src := range map[string]localca.Source{"nil source": nil, "no CA files": empty} {
		_, leaf, err := ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost"), src, nil)
		if err == nil || err.Error() != want || leaf != nil {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}

func TestClientTLSConfigNotPermitted(t *testing.T) {
	const base = `proxy api: tls.cert_names[1]: "api.example.com" is not permitted by the local CA (permitted: localhost, 127.0.0.0/8, ::1/128)`
	for name, c := range map[string]struct {
		src  localca.Source
		hint string
	}{
		"file":      {fileCA(t), "; re-create the CA with snag cert init --force --permit ... (names outside localhost, test, example and invalid also need --allow-real-names)"},
		"ephemeral": {ephemeralCA(t), "; restart with --ca-permit ... (names outside localhost, test, example and invalid also need --ca-allow-real-names)"},
	} {
		_, leaf, err := ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost", "api.example.com"), c.src, nil)
		if err == nil || err.Error() != base+c.hint || leaf != nil {
			t.Errorf("%s:\n got %v\nwant %s", name, err, base+c.hint)
		}
		if !errors.Is(err, localca.ErrNotPermitted) {
			t.Errorf("%s: error does not wrap ErrNotPermitted", name)
		}
	}
}

// brokenSource is a CA that exists but cannot be used.
type brokenSource struct{ err error }

func (b brokenSource) Issuer() (*localca.Issuer, error) { return nil, b.err }
func (b brokenSource) Info() (localca.Info, bool)       { return localca.Info{Source: "file"}, true }

func TestClientTLSConfigBrokenCA(t *testing.T) {
	err := errors.New("ca-key.pem: permissions 0644 allow group or others to read; fix with chmod 600")
	_, _, got := ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost"), brokenSource{err}, nil)
	if want := "proxy api: client TLS needs a usable local CA: " + err.Error(); got == nil || got.Error() != want {
		t.Fatalf("got %v, want %q", got, want)
	}
	_, _, got = ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost"), brokenSource{localca.ErrCAExpired}, nil)
	if !errors.Is(got, localca.ErrCAExpired) {
		t.Fatalf("expired CA: %v", got)
	}
}

func TestClientTLSConfigSettings(t *testing.T) {
	src := ephemeralCA(t)
	info, _ := src.Info()
	pg := terminating(rules.ProtocolPG, "localhost")
	pg.TLS.Client = ""
	pg.PG = &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate}
	my := terminating(rules.ProtocolMySQL, "localhost")
	my.TLS.Client, my.TLS.Upstream = "", true
	my.MySQL = &rules.MySQLOptions{ClientTLS: rules.ClientTLSTerminate}
	for _, c := range []struct {
		spec rules.ProxySpec
		alpn []string
	}{
		{terminating(rules.ProtocolHTTP, "localhost", "127.0.0.1"), []string{"http/1.1"}},
		{terminating(rules.ProtocolGRPC, "localhost"), []string{"h2"}},
		{pg, []string{"postgresql"}},
		{terminating(rules.ProtocolRedis, "localhost"), nil},
		{my, nil},
	} {
		cfg, leaf, err := ClientTLSConfig(c.spec, src, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.spec.Protocol, err)
		}
		if !slices.Equal(cfg.NextProtos, c.alpn) {
			t.Errorf("%s: NextProtos %q, want %q", c.spec.Protocol, cfg.NextProtos, c.alpn)
		}
		if cfg.MinVersion != tls.VersionTLS12 || cfg.MaxVersion != 0 {
			t.Errorf("%s: versions %x..%x", c.spec.Protocol, cfg.MinVersion, cfg.MaxVersion)
		}
		suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
		if !slices.Equal(cfg.CipherSuites, suites) {
			t.Errorf("%s: cipher suites %x", c.spec.Protocol, cfg.CipherSuites)
		}
		if cfg.GetCertificate == nil || cfg.GetConfigForClient == nil || len(cfg.Certificates) != 0 ||
			cfg.ClientAuth != tls.NoClientCert || cfg.SessionTicketsDisabled {
			t.Errorf("%s: unexpected config %+v", c.spec.Protocol, cfg)
		}
		li := leaf.Info()
		if !slices.Equal(li.Names, c.spec.TLS.CertNames) || li.CASHA256 != info.SHA256 || li.Problem != "" {
			t.Errorf("%s: leaf %+v", c.spec.Protocol, li)
		}
	}
}

// TestClientTLSConfigHandshake: a client trusting only the root completes
// a handshake against the config for every cert name, over TLS 1.2 and 1.3.
func TestClientTLSConfigHandshake(t *testing.T) {
	src := ephemeralCA(t)
	cfg, leaf, err := ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost", "127.0.0.1"), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := src.Info()
	blk, _ := pem.Decode([]byte(info.RootPEM))
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	for _, name := range []string{"localhost", "127.0.0.1"} {
		for _, max := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			a, b := net.Pipe()
			done := make(chan error, 1)
			go func() {
				s := tls.Server(a, cfg)
				done <- s.Handshake()
			}()
			c := tls.Client(b, &tls.Config{RootCAs: pool, ServerName: name, MaxVersion: max, NextProtos: []string{"http/1.1"}})
			if err := c.Handshake(); err != nil {
				t.Fatalf("%s TLS %x: client: %v", name, max, err)
			}
			if err := <-done; err != nil {
				t.Fatalf("%s TLS %x: server: %v", name, max, err)
			}
			st := c.ConnectionState()
			if st.NegotiatedProtocol != "http/1.1" || len(st.PeerCertificates) != 2 {
				t.Errorf("%s: ALPN %q, chain of %d", name, st.NegotiatedProtocol, len(st.PeerCertificates))
			}
			if fp := leaf.Info().SHA256; fp == "" {
				t.Error("leaf has no fingerprint")
			}
			// Closing the pipe, not the TLS conns: nobody reads a close_notify here.
			a.Close()
			b.Close()
		}
	}
}

// TestClientTLSConfigRefusals: the config of each protocol with an ALPN
// value refuses TLS 1.0 and 1.1, TLS 1.2 without an ECDHE-ECDSA AEAD
// suite, and another protocol's ALPN, and accepts each allowed TLS 1.2
// suite. The server's own error names why it refused. Go's server default
// also refuses TLS 1.0 and 1.1, so the version rows catch a lowered
// MinVersion; TestClientTLSConfigSettings pins the field itself.
func TestClientTLSConfigRefusals(t *testing.T) {
	src := ephemeralCA(t)
	info, _ := src.Info()
	blk, _ := pem.Decode([]byte(info.RootPEM))
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	pg := terminating(rules.ProtocolPG, "localhost")
	pg.TLS.Client = ""
	pg.PG = &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate}
	const (
		version = "client offered only unsupported versions"
		suite   = "no cipher suite supported by both client and server"
		alpn    = "client requested unsupported application protocols"
	)
	type row struct {
		name      string
		min, max  uint16
		suites    []uint16
		protos    []string // nil: the protocol's own ALPN value
		refused   string   // "" when the handshake must succeed
		wantSuite uint16
	}
	rows := []row{
		{name: "TLS 1.0", min: tls.VersionTLS10, max: tls.VersionTLS10, refused: version},
		{name: "TLS 1.1", min: tls.VersionTLS11, max: tls.VersionTLS11, refused: version},
		// ECDSA CBC suites match the leaf's key type, so only the suite
		// list refuses them.
		{name: "TLS 1.2 CBC only", max: tls.VersionTLS12, refused: suite, suites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256}},
		// Refused by the suite list and also by the key type: the leaf is ECDSA.
		{name: "TLS 1.2 ECDHE-RSA only", max: tls.VersionTLS12, refused: suite, suites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}},
	}
	for _, s := range []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256} {
		rows = append(rows, row{name: "TLS 1.2 " + tls.CipherSuiteName(s), max: tls.VersionTLS12, suites: []uint16{s}, wantSuite: s})
	}
	for _, c := range []struct {
		spec    rules.ProxySpec
		alpn    string
		foreign []string
	}{
		{terminating(rules.ProtocolHTTP, "localhost"), "http/1.1", []string{"postgresql"}},
		{terminating(rules.ProtocolGRPC, "localhost"), "h2", []string{"postgresql"}},
		{pg, "postgresql", []string{"http/1.1", "h2"}},
	} {
		cfg, _, err := ClientTLSConfig(c.spec, src, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.spec.Protocol, err)
		}
		all := append(slices.Clone(rows),
			row{name: "foreign ALPN", protos: c.foreign, refused: alpn},
			row{name: "foreign ALPN over TLS 1.2", max: tls.VersionTLS12, protos: c.foreign, refused: alpn})
		for _, r := range all {
			t.Run(string(c.spec.Protocol)+"/"+r.name, func(t *testing.T) {
				protos := r.protos
				if protos == nil {
					protos = []string{c.alpn}
				}
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				deadline := time.Now().Add(10 * time.Second)
				a.SetDeadline(deadline)
				b.SetDeadline(deadline)
				done := make(chan error, 1)
				go func() { done <- tls.Server(a, cfg).Handshake() }()
				cl := tls.Client(b, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: r.min, MaxVersion: r.max,
					CipherSuites: r.suites, NextProtos: protos})
				cerr := cl.Handshake()
				if cerr != nil {
					b.Close() // unblocks a server still writing to the client
				}
				serr := <-done
				if r.refused != "" {
					if cerr == nil || serr == nil || !strings.Contains(serr.Error(), r.refused) {
						t.Fatalf("client %v, server %v; want a refusal: %s", cerr, serr, r.refused)
					}
					return
				}
				if cerr != nil || serr != nil {
					t.Fatalf("client %v, server %v", cerr, serr)
				}
				st := cl.ConnectionState()
				if st.Version != tls.VersionTLS12 || st.CipherSuite != r.wantSuite || st.NegotiatedProtocol != c.alpn {
					t.Errorf("version %x, suite %s, ALPN %q", st.Version, tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol)
				}
			})
		}
	}
}

// TestBuildRefusesClientTLSOnTCP: a tcp proxy has no adapter to serve the
// client TLS config, so Build refuses it instead of relaying plaintext.
func TestBuildRefusesClientTLSOnTCP(t *testing.T) {
	m, err := NewManager(Options{RuleSet: func() *rules.RuleSet { return nil }, Emit: func(events.Event) {}, CA: ephemeralCA(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if pp, err := m.Build(terminating(rules.ProtocolTCP, "localhost")); err == nil || !strings.Contains(err.Error(), "cannot terminate client TLS") {
		if pp != nil {
			pp.Abort()
		}
		t.Fatalf("Build: %v", err)
	}
}

// TestStatusTLSWithoutTLSBlock: the status of a proxy that terminates
// through pg.client_tls without a tls block has status.tls and no
// client_auth.
func TestStatusTLSWithoutTLSBlock(t *testing.T) {
	_, leaf, err := ClientTLSConfig(terminating(rules.ProtocolHTTP, "localhost"), ephemeralCA(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{spec: rules.ProxySpec{Name: "db", Protocol: rules.ProtocolPG, PG: &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate}}, leaf: leaf}
	if st := p.status(); st.TLS == nil || st.TLS.Mode != rules.ClientTLSTerminate || st.TLS.ClientAuth != "" || st.TLS.LeafSHA256 == "" {
		t.Fatalf("status.tls %+v", st.TLS)
	}
}
