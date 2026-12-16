//go:build drivers

package pg

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/proxy"
	"github.com/zuhef/snag/internal/rules"
)

// certFiles is a client certificate and its key as files: key is PKCS-8
// PEM and keyDER PKCS-8 DER, both mode 0600.
type certFiles struct {
	cert, key, keyDER string
	leaf              *x509.Certificate
}

// writeClientCA writes a new client CA's certificate to dir/name-ca.pem
// and a client certificate it signed to dir/name.crt with its keys.
func writeClientCA(t *testing.T, dir, name string) (caFile string, c certFiles) {
	t.Helper()
	write := func(file string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, file)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca, der, key := newClientCert(t, name)
	var err error
	if c.leaf, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	pk8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caFile = write(name+"-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o644)
	c.cert = write(name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	// libpq and pgJDBC refuse a key file that group or others can read.
	c.key = write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8}), 0o600)
	c.keyDER = write(name+".pk8", pk8, 0o600)
	return caFile, c
}

// certRow is one login of clientCertRows.
type certRow struct {
	name   string
	cfg    *tls.Config
	host   string
	params url.Values
	direct bool
	// fail is the driver's error ("" when the login must succeed), relay
	// the reason the relay must log for the refusal ("" for none).
	fail, relay string
	// cert is the client certificate the relay must have verified, nil
	// for none.
	cert *x509.Certificate
	// skip is why the driver cannot run the row, note what the row checks
	// instead of what its name says.
	skip, note string
}

// clientCertRows runs driver d against relays that check client
// certificates as a pg proxy with client_tls: terminate, tls.client_auth
// and tls.client_ca_file does: the TLS config is the one
// proxy.ClientTLSConfig builds, and plaintext startups are refused when it
// asks for client certificates, as the engine sets it up. A refused login
// must never reach the StartupMessage, and the relay must record why.
func clientCertRows(t *testing.T, d tlsDriver, upstream, caDir, rootPEM string, env func(*tlsRelay, string, url.Values, string) []string) {
	dir := t.TempDir()
	caFile, good := writeClientCA(t, dir, "client")
	_, other := writeClientCA(t, dir, "other")
	// The same key, readable by everyone.
	loose := good
	loose.key, loose.keyDER = filepath.Join(dir, "loose.key"), filepath.Join(dir, "loose.pk8")
	for _, f := range [][2]string{{good.key, loose.key}, {good.keyDER, loose.keyDER}} {
		b, err := os.ReadFile(f[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f[1], b, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f[1], 0o644); err != nil { // past the umask
			t.Fatal(err)
		}
	}
	config := func(auth string) *tls.Config {
		spec := rules.ProxySpec{Name: "pg-mtls", Protocol: rules.ProtocolPG, Listen: "127.0.0.1:0", Upstream: upstream,
			PG:  &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate},
			TLS: &rules.TLSSpec{CertNames: []string{"localhost", "127.0.0.1"}, ClientAuth: auth, ClientCAFile: caFile}}
		cfg, _, err := proxy.ClientTLSConfig(spec, localca.NewDirSource(caDir, nil), nil)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	require, optional := config(rules.ClientAuthRequire), config(rules.ClientAuthOptional)
	withCert := func(v url.Values, c certFiles) url.Values {
		key := c.key
		if d.pk8 {
			key = c.keyDER
		}
		return with(v, "sslcert", c.cert, "sslkey", key)
	}
	plain := url.Values{"sslmode": {"disable"}}
	const refusedPlain = "snag: this proxy requires TLS (it checks client certificates)"
	const (
		classRequired  = "client TLS handshake failed: client certificate required"
		classUntrusted = "client TLS handshake failed: client certificate not trusted"
	)
	// A driver that sends no certificate from another CA logs in without
	// one where certificates are optional.
	otherReq := certRow{name: "require/other-ca-cert", cfg: require, host: "127.0.0.1", params: withCert(d.require, other), fail: d.certUntrusted, relay: classUntrusted}
	otherOpt := certRow{name: "optional/other-ca-cert", cfg: optional, host: "127.0.0.1", params: withCert(d.require, other), fail: d.certUntrusted, relay: classUntrusted}
	if d.skipsOtherCA {
		otherReq.fail, otherReq.relay = d.certRequired, classRequired
		otherOpt.fail, otherOpt.relay = "", ""
		otherReq.note = d.name + " sends no certificate whose issuer the relay does not list; this row checks the refusal of a login without one"
		otherOpt.note = d.name + " sends no certificate whose issuer the relay does not list; this row checks a login without one"
	}
	rows := []certRow{
		{name: "require/cert", cfg: require, host: "127.0.0.1", params: withCert(d.require, good), cert: good.leaf},
		{name: "require/no-cert", cfg: require, host: "127.0.0.1", params: d.require, fail: d.certRequired, relay: classRequired},
		otherReq,
		{name: "require/plaintext", cfg: require, host: "127.0.0.1", params: plain, fail: refusedPlain, relay: ErrClientTLSRequired.Error()},
		{name: "require/verify-full-cert", cfg: require, host: "localhost", params: withCert(d.verifyFull(rootPEM), good), cert: good.leaf},
		{name: "require/key-readable-by-others", cfg: require, host: "127.0.0.1", params: withCert(d.require, loose), fail: d.keyMode, cert: good.leaf},
		{name: "optional/no-cert", cfg: optional, host: "127.0.0.1", params: d.require},
		{name: "optional/cert", cfg: optional, host: "127.0.0.1", params: withCert(d.require, good), cert: good.leaf},
		otherOpt,
		{name: "optional/plaintext", cfg: optional, host: "127.0.0.1", params: plain, fail: refusedPlain, relay: ErrClientTLSRequired.Error()},
	}
	direct := certRow{name: "require/direct-cert", cfg: require, host: "localhost", direct: true, cert: good.leaf, skip: d.noDirect}
	if d.noDirect == "" {
		direct.params = withCert(d.direct(rootPEM), good)
	}
	rows = append(rows, direct)
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if row.skip != "" {
				t.Skip(row.skip)
			}
			if row.note != "" {
				t.Log(row.note)
			}
			r := startTLSRelay(t, upstream, row.cfg, false)
			out, err := d.run(t, env(r, row.host, row.params, "login"))
			r.stop()
			if row.fail == "" {
				if err != nil {
					t.Fatalf("login failed: %v", err)
				}
				r.checkTLS(t, d, row.host, row.direct)
				for i, cs := range r.tls.cs {
					switch {
					case row.cert == nil && len(cs.PeerCertificates) != 0:
						t.Errorf("handshake %d: client sent %q, want no certificate", i, cs.PeerCertificates[0].Subject)
					case row.cert != nil && (len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, row.cert.Raw) || len(cs.VerifiedChains) == 0):
						t.Errorf("handshake %d: the relay did not verify the client certificate (%d sent, %d verified chains)", i, len(cs.PeerCertificates), len(cs.VerifiedChains))
					}
				}
				return
			}
			if err == nil || !strings.Contains(out, row.fail) {
				t.Fatalf("want a refused login reporting %q, got %v", row.fail, err)
			}
			if len(r.inj.ids) != 0 {
				t.Fatalf("%d sessions reached the StartupMessage", len(r.inj.ids))
			}
			logs := r.logs.String()
			switch {
			case row.relay == "":
				// The driver gave up on its own key file.
				if r.tls.n() != 0 {
					t.Fatalf("%d handshakes completed, want none", r.tls.n())
				}
			case !strings.Contains(logs, row.relay):
				t.Fatalf("relay log lacks %q:\n%s", row.relay, logs)
			case row.relay == ErrClientTLSRequired.Error() && r.handshakes.Load() != 0:
				t.Fatalf("%d handshakes started on a plaintext login", r.handshakes.Load())
			case row.relay != ErrClientTLSRequired.Error() && (r.handshakes.Load() == 0 || r.tls.n() != 0):
				t.Fatalf("%d handshakes started, %d completed; want a failed one", r.handshakes.Load(), r.tls.n())
			}
		})
	}
}
