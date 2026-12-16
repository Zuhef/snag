//go:build integration

package integration

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// TestCARotationAndRemovalUnderRunningProxy: a running terminating proxy
// follows snag cert init --force at its first handshake a minute after
// its last CA check, serving a certificate from the new CA only, and
// after snag cert rm it keeps serving the certificate it has, mints no
// other, reports the CA as unavailable in status.tls and logs one warning
// at the check that finds the CA gone. Later checks run a minute apart, so
// the warning's dedupe across checks is pinned by the localca unit tests.
func TestCARotationAndRemovalUnderRunningProxy(t *testing.T) {
	dir := t.TempDir()
	env := baseEnv(dir)
	caDir := filepath.Join(dir, "state", "snag", "ca")
	initCA := func(args ...string) (*x509.CertPool, string) {
		t.Helper()
		if code, out := runSnagOnce(t, time.Minute, env, append([]string{"cert", "init"}, args...)...); code != 0 {
			t.Fatalf("snag cert init %v: exit %d\n%s", args, code, out)
		}
		b, err := os.ReadFile(filepath.Join(caDir, "root.pem"))
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			t.Fatal("root.pem holds no certificate")
		}
		return pool, rootFP(t, b)
	}
	oldPool, oldFP := initCA()

	up := startHTTPUpstream(t)
	snag := startSnagIn(t, dir, yamlf(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
`, up.Addr()))
	addr := snag.Addr("web")
	both := oldPool.Clone()
	// handshake makes a new connection, so each call runs GetCertificate,
	// and returns the chain the proxy served.
	handshake := func() []*x509.Certificate {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{RootCAs: both, ServerName: "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates
	}
	chainsTo := func(chain []*x509.Certificate, roots *x509.CertPool) bool {
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "localhost"})
		return err == nil
	}
	leafFP := func(chain []*x509.Certificate) string {
		sum := sha256.Sum256(chain[0].Raw)
		return hex.EncodeToString(sum[:])
	}
	tlsStatus := func() client.TLSStatus {
		t.Helper()
		v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), "web")
		if err != nil {
			t.Fatal(err)
		}
		if v.Status.TLS == nil {
			t.Fatalf("no status.tls: %+v", v.Status)
		}
		return *v.Status.TLS
	}

	first := handshake()
	if !chainsTo(first, oldPool) {
		t.Fatal("the first certificate does not chain to the CA snag started with")
	}
	firstFP := leafFP(first)
	if st := tlsStatus(); st.CASHA256 != oldFP || st.LeafSHA256 != firstFP || st.Problem != "" {
		t.Fatalf("status.tls %+v, want CA %s and leaf %s", st, oldFP, firstFP)
	}

	newPool, newFP := initCA("--force")
	if newFP == oldFP {
		t.Fatal("snag cert init --force kept the root")
	}
	if b, err := os.ReadFile(filepath.Join(caDir, "root.pem")); err != nil || !both.AppendCertsFromPEM(b) {
		t.Fatalf("new root.pem: %v", err)
	}
	var rotated []*x509.Certificate
	for deadline := time.Now().Add(75 * time.Second); ; time.Sleep(time.Second) {
		if chain := handshake(); leafFP(chain) != firstFP {
			rotated = chain
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the proxy still serves its first certificate 75s after the CA was replaced")
		}
	}
	checked := time.Now() // the proxy checked its CA during the handshake above
	if !chainsTo(rotated, newPool) || chainsTo(rotated, oldPool) {
		t.Fatalf("certificate after rotation: chains to new root %v, to old root %v; want only the new",
			chainsTo(rotated, newPool), chainsTo(rotated, oldPool))
	}
	rotatedFP := leafFP(rotated)
	if st := tlsStatus(); st.CASHA256 != newFP || st.LeafSHA256 != rotatedFP || st.Problem != "" {
		t.Fatalf("status.tls after rotation %+v, want CA %s and leaf %s", st, newFP, rotatedFP)
	}
	waitFor(t, "the rotation log line", func() bool {
		for _, line := range strings.Split(snag.Stderr(), "\n") {
			if strings.Contains(line, `msg="local CA changed; serving a new certificate"`) && strings.Contains(line, " old_sha256="+oldFP+" sha256="+newFP) {
				return true
			}
		}
		return false
	})

	if code, out := runSnagOnce(t, time.Minute, env, "cert", "rm", "--yes"); code != 0 {
		t.Fatalf("snag cert rm: exit %d\n%s", code, out)
	}
	var st client.TLSStatus
	for deadline := checked.Add(75 * time.Second); ; time.Sleep(time.Second) {
		if fp := leafFP(handshake()); fp != rotatedFP {
			t.Fatalf("the proxy served certificate %s after the CA was removed, want %s", fp, rotatedFP)
		}
		if st = tlsStatus(); st.Problem != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no status.tls.problem 75s after the last CA check")
		}
	}
	if st.Problem != "local CA unavailable: no local CA" || st.LeafSHA256 != rotatedFP || st.CASHA256 != newFP {
		t.Errorf("status.tls after removal %+v, want the problem, leaf %s and CA %s", st, rotatedFP, newFP)
	}
	for range 5 {
		if fp := leafFP(handshake()); fp != rotatedFP {
			t.Fatalf("the proxy served certificate %s after the CA was removed, want %s", fp, rotatedFP)
		}
	}
	snag.Stop()
	if n := strings.Count(snag.Stderr(), `level=WARN msg="local CA problem; no new certificate is issued"`); n != 1 || !strings.Contains(snag.Stderr(), ` problem="local CA unavailable: no local CA"`) {
		t.Errorf("warned %d times, want once:\n%s", n, snag.Stderr())
	}
}

// rootFP is the SHA-256 fingerprint of the certificate in rootPEM, as
// status.tls.ca_sha256 gives it.
func rootFP(t *testing.T, rootPEM []byte) string {
	t.Helper()
	b, _ := pem.Decode(rootPEM)
	if b == nil {
		t.Fatal("root.pem is not PEM")
	}
	sum := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(sum[:])
}
