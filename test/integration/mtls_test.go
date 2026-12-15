//go:build integration

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// testCA is a CA for client certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t testing.TB, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// pemFile writes the CA certificate to a file in dir and returns its path.
func (c *testCA) pemFile(t testing.TB, dir string) string {
	t.Helper()
	p := filepath.Join(dir, c.cert.Subject.CommonName+".pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// clientCert issues a client certificate (EKU clientAuth) signed by c.
func (c *testCA) clientCert(t testing.TB) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// certFiles writes cert and its key as PEM files in dir for curl.
func certFiles(t testing.TB, dir, name string, cert *tls.Certificate) (string, string) {
	t.Helper()
	k, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// sendCert returns a client TLS config that trusts pool and sends cert
// (no certificate when nil) whatever CAs the server asks for, so a
// certificate from another CA is really sent.
func sendCert(pool *x509.CertPool, cert *tls.Certificate) *tls.Config {
	return &tls.Config{RootCAs: pool, ServerName: "localhost",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if cert == nil {
				return &tls.Certificate{}, nil
			}
			return cert, nil
		}}
}

// waitHandshakeError waits until proxy has one handshake error event more
// than before and checks that each new one is want and, when one is
// true, that no second one follows.
func waitHandshakeError(t testing.TB, snag *snagProc, proxy string, before int, want string, one bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(handshakeErrors(t, snag, proxy)) == before {
		if time.Now().After(deadline) {
			t.Fatalf("no handshake error event, want %q", want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // a second event would arrive by now
	errs := handshakeErrors(t, snag, proxy)[before:]
	if one && len(errs) != 1 {
		t.Fatalf("handshake error events %q, want one %q", errs, want)
	}
	for _, d := range errs {
		if d != want {
			t.Fatalf("handshake error events %q, want %q", errs, want)
		}
	}
}

// TestMTLS runs the snag binary with http and grpc proxies that require
// client certificates and connects with Go's http.Client, grpc-go and
// curl, each with a valid certificate, one from another CA and none.
func TestMTLS(t *testing.T) {
	up := startHTTPUpstream(t)
	lis := startGRPCHealth(t)
	dir := t.TempDir()
	ca, other := newTestCA(t, "client-ca"), newTestCA(t, "other-ca")
	caFile := ca.pemFile(t, dir)
	snag, rootPEM, pool, _ := startHTTPS(t, yamlf(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: '%s' }
  - name: rpc
    protocol: grpc
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost], client_auth: require, client_ca_file: '%s' }
`, up.Addr(), caFile, lis, caFile))
	valid, wrong := ca.clientCert(t), other.clientCert(t)
	sum := sha256.Sum256(valid.Certificate[0])
	validFP := hex.EncodeToString(sum[:])
	const (
		required  = handshakeFailed + "client certificate required (sni=localhost)"
		untrusted = handshakeFailed + "client certificate not trusted (sni=localhost)"
	)
	cases := []struct {
		name string
		cert *tls.Certificate
		want string // "" when served
	}{
		{"valid", valid, ""},
		{"another CA", wrong, untrusted},
		{"no certificate", nil, required},
	}

	for _, proxy := range []string{"web", "rpc"} {
		v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), proxy)
		if err != nil {
			t.Fatal(err)
		}
		if v.Status.TLS == nil || v.Status.TLS.ClientAuth != "require" {
			t.Fatalf("%s status.tls %+v", proxy, v.Status.TLS)
		}
		if v.TLS == nil || v.TLS.ClientAuth != "require" || v.TLS.ClientCAFile != caFile {
			t.Fatalf("%s spec.tls %+v", proxy, v.TLS)
		}
	}

	t.Run("go client", func(t *testing.T) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: sendCert(pool, c.cert)}
				defer tr.CloseIdleConnections()
				hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
				before := len(handshakeErrors(t, snag, "web"))
				path := "/go-" + strings.ReplaceAll(c.name, " ", "-")
				code, _, _, err := get(t, hc, "https://"+snag.Addr("web")+path, nil)
				if c.want != "" {
					if err == nil {
						t.Fatalf("served with status %d", code)
					}
					waitHandshakeError(t, snag, "web", before, c.want, true)
					return
				}
				if err != nil || code != 200 {
					t.Fatalf("%d %v", code, err)
				}
				if e := lastTerminal(t, snag, "web", path); e.Kind != "pass" || e.TLS == nil || e.TLS.ClientCert != validFP {
					t.Fatalf("event %+v tls %+v, want client_cert %s", e, e.TLS, validFP)
				}
			})
		}
	})

	t.Run("grpc-go", func(t *testing.T) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				before := len(handshakeErrors(t, snag, "rpc"))
				cc, err := grpc.NewClient("passthrough:///"+snag.Addr("rpc"),
					grpc.WithTransportCredentials(credentials.NewTLS(sendCert(pool, c.cert))))
				if err != nil {
					t.Fatal(err)
				}
				_, err = grpc_health_v1.NewHealthClient(cc).Check(ctxFor(t, 30*time.Second), &grpc_health_v1.HealthCheckRequest{})
				// Closing stops grpc-go from dialling again after a refusal.
				cc.Close()
				if c.want != "" {
					if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
						t.Fatalf("call: %v, want Unavailable", err)
					}
					waitHandshakeError(t, snag, "rpc", before, c.want, false)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if e := lastTerminal(t, snag, "rpc", "/grpc.health.v1.Health/Check"); e.Kind != "pass" || e.TLS == nil || e.TLS.ClientCert != validFP {
					t.Fatalf("event %+v tls %+v, want client_cert %s", e, e.TLS, validFP)
				}
			})
		}
	})

	t.Run("curl", func(t *testing.T) {
		curl, err := exec.LookPath("curl")
		if err != nil {
			t.Skip("curl not on PATH")
		}
		files := t.TempDir()
		_, webPort, err := net.SplitHostPort(snag.Addr("web"))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				path := "/curl-" + strings.ReplaceAll(c.name, " ", "-")
				args := []string{"-sS", "--noproxy", "*", "--cacert", rootPEM, "-o", "/dev/null", "-w", "%{http_code}"}
				if c.cert != nil {
					crt, key := certFiles(t, files, strings.ReplaceAll(c.name, " ", "-"), c.cert)
					args = append(args, "--cert", crt, "--key", key)
				}
				before := len(handshakeErrors(t, snag, "web"))
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, curl, append(args, "https://localhost:"+webPort+path)...).CombinedOutput()
				t.Logf("curl: exit %d: %s", exitCode(err), out)
				if c.want != "" {
					if err == nil {
						t.Fatalf("served: %s", out)
					}
					waitHandshakeError(t, snag, "web", before, c.want, true)
					return
				}
				if err != nil || string(out) != "200" {
					t.Fatalf("%q %v", out, err)
				}
				if e := lastTerminal(t, snag, "web", path); e.TLS == nil || e.TLS.ClientCert != validFP {
					t.Fatalf("event tls %+v, want client_cert %s", e.TLS, validFP)
				}
			})
		}
	})
}

// startGRPCHealth starts a plaintext gRPC upstream with the health
// service and returns its address.
func startGRPCHealth(t testing.TB) string {
	t.Helper()
	srv := grpc.NewServer()
	grpc_health_v1.RegisterHealthServer(srv, &watchHealth{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr().String()
}
