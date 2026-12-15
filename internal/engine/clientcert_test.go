package engine

import (
	"bufio"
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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/grpcx"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// clientPKI is a CA for client certificates.
type clientPKI struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newClientPKI(t *testing.T, cn string) *clientPKI {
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
	return &clientPKI{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue returns a client certificate signed by p with usages, valid until
// notAfter.
func (p *clientPKI) issue(t *testing.T, usages []x509.ExtKeyUsage, notAfter time.Time) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func (p *clientPKI) client(t *testing.T) *tls.Certificate {
	return p.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, time.Now().Add(time.Hour))
}

func fingerprint(c *tls.Certificate) string {
	if c == nil {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// writeFile writes b to path in place.
func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// grpcUpstream runs a plaintext gRPC server with the health service.
func grpcUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healthpb.RegisterHealthServer(srv, health.NewServer())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Stop(); <-done })
	return ln.Addr().String()
}

// mtlsDoc is an http proxy "web" and a grpc proxy "rpc", both
// terminating client TLS with client_auth auth and client_ca_file file.
func mtlsDoc(t *testing.T, auth, file string) string {
	t.Helper()
	tlsBlock := "{client: terminate, cert_names: [localhost], client_auth: " + auth
	if file != "" {
		tlsBlock += ", client_ca_file: '" + file + "'"
	}
	tlsBlock += "}"
	return fmt.Sprintf(`version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: '%s', tls: %s}
  - {name: rpc, protocol: grpc, listen: 127.0.0.1:0, upstream: '%s', tls: %s}
`, upstreamServer(t), tlsBlock, grpcUpstream(t), tlsBlock)
}

func mtlsEngine(t *testing.T, doc string) (*Engine, *x509.CertPool) {
	t.Helper()
	e := newEngine(t, doc, Options{CA: ephemeralCA(t), Factories: map[rules.Protocol]adapter.Factory{
		rules.ProtocolHTTP: httpx.New, rules.ProtocolGRPC: grpcx.New}})
	info, _ := e.CAInfo()
	root := x509.NewCertPool()
	if !root.AppendCertsFromPEM([]byte(info.RootPEM)) {
		t.Fatal("no root")
	}
	return e, root
}

// clientTLS trusts root and sends cert (no certificate when nil) whatever
// CAs the server asks for, so a certificate from another CA is sent too.
func clientTLS(root *x509.CertPool, cert *tls.Certificate, alpn string, maxVer uint16, cache tls.ClientSessionCache) *tls.Config {
	return &tls.Config{RootCAs: root, ServerName: "localhost", NextProtos: []string{alpn}, MaxVersion: maxVer, ClientSessionCache: cache,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if cert == nil {
				return &tls.Certificate{}, nil
			}
			return cert, nil
		}}
}

func lastSeq(e *Engine) uint64 {
	evs := e.Bus().Recent(events.Query{Limit: 1})
	if len(evs) == 0 {
		return 0
	}
	return evs[len(evs)-1].Seq
}

func since(e *Engine, proxy, kind string, mark uint64) []events.Event {
	return e.Bus().Recent(events.Query{Proxy: proxy, Kind: kind, SinceSeq: mark, Limit: 10000})
}

// terminalSince returns the pass and fault events of proxy after mark.
func terminalSince(e *Engine, proxy string, mark uint64) []events.Event {
	return append(since(e, proxy, events.KindPass, mark), since(e, proxy, events.KindFault, mark)...)
}

// httpsTwice sends two requests on one TLS connection to an http proxy
// and reports whether the session was resumed.
func httpsTwice(addr string, cfg *tls.Config) (bool, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return false, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	for range 2 {
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			return false, err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return false, err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || string(b) != "upstream" {
			return false, fmt.Errorf("status %d body %q: %v", resp.StatusCode, b, err)
		}
	}
	return c.ConnectionState().DidResume, nil
}

// grpcTwice makes two health calls on one TLS connection to a grpc proxy.
func grpcTwice(addr string, cfg *tls.Config) error {
	cc, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return err
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 2 {
		if _, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{}); err != nil {
			return err
		}
	}
	return nil
}

// refused opens one TLS connection that the proxy must refuse and checks
// that exactly one error event with class, and nothing else, was
// published for it.
func refused(t *testing.T, e *Engine, proxy, addr string, cfg *tls.Config, class string) {
	t.Helper()
	mark := lastSeq(e)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err == nil {
		// TLS 1.3 reports a refused client certificate after the
		// client's side of the handshake is done.
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1))
		c.Close()
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection not refused: %v", err)
	}
	// A connection served before mark may still close after it: match
	// the close by the refused connection's ID.
	waitFor(t, "error event", func() bool { return len(since(e, proxy, events.KindError, mark)) > 0 })
	id := since(e, proxy, events.KindError, mark)[0].ConnID
	waitFor(t, "conn_close", func() bool {
		for _, ev := range since(e, proxy, events.KindConnClose, mark) {
			if ev.ConnID == id {
				return true
			}
		}
		return false
	})
	errs := since(e, proxy, events.KindError, mark)
	want := "client TLS handshake failed: " + class + " (sni=localhost)"
	if len(errs) != 1 || errs[0].Detail != want {
		t.Fatalf("error events %+v, want one %q", errs, want)
	}
	if strings.Contains(errs[0].Detail, "tls:") {
		t.Fatalf("raw TLS text in %q", errs[0].Detail)
	}
	if ts := terminalSince(e, proxy, mark); len(ts) != 0 {
		t.Fatalf("terminal events after a refused handshake: %+v", ts)
	}
}

// served checks that cfg completes two requests or calls through proxy,
// whose terminal events all carry ClientCert fp ("" for none).
func served(t *testing.T, e *Engine, proxy, addr string, cfg *tls.Config, fp string) {
	t.Helper()
	mark := lastSeq(e)
	var err error
	if proxy == "rpc" {
		err = grpcTwice(addr, cfg)
	} else {
		_, err = httpsTwice(addr, cfg)
	}
	if err != nil {
		t.Fatalf("not served: %v", err)
	}
	waitFor(t, "two terminal events", func() bool { return len(terminalSince(e, proxy, mark)) == 2 })
	for _, ev := range terminalSince(e, proxy, mark) {
		if ev.TLS == nil || ev.TLS.ClientCert != fp {
			t.Fatalf("event tls %+v, want client_cert %q", ev.TLS, fp)
		}
	}
	if errs := since(e, proxy, events.KindError, mark); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestClientCertModes: none, optional and require on http and grpc
// proxies, over TLS 1.2 and 1.3, with no certificate, a valid one, one
// from another CA, one with only the serverAuth usage and an expired one.
func TestClientCertModes(t *testing.T) {
	ca, other := newClientPKI(t, "client CA"), newClientPKI(t, "other CA")
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, ca.pem)
	valid := ca.client(t)
	certs := []struct {
		name string
		cert *tls.Certificate
	}{
		{"no certificate", nil},
		{"valid", valid},
		{"another CA", other.client(t)},
		{"serverAuth only", ca.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, time.Now().Add(time.Hour))},
		{"expired", ca.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, time.Now().Add(-time.Hour))},
	}
	const required, untrusted = "client certificate required", "client certificate not trusted"
	// outcome per mode and certificate: "" is served, with ClientCert
	// set for the valid certificate under optional and require.
	outcome := map[string][]string{
		rules.ClientAuthNone:     {"", "", "", "", ""},
		rules.ClientAuthOptional: {"", "", untrusted, untrusted, untrusted},
		rules.ClientAuthRequire:  {required, "", untrusted, untrusted, untrusted},
	}
	for _, mode := range []string{rules.ClientAuthNone, rules.ClientAuthOptional, rules.ClientAuthRequire} {
		t.Run(mode, func(t *testing.T) {
			f := file
			if mode == rules.ClientAuthNone {
				f = ""
			}
			e, root := mtlsEngine(t, mtlsDoc(t, mode, f))
			for _, proxy := range []string{"web", "rpc"} {
				st := status(t, e, proxy)
				if st.TLS == nil || st.TLS.ClientAuth != mode {
					t.Fatalf("%s status.tls %+v", proxy, st.TLS)
				}
				alpn := map[string]string{"web": "http/1.1", "rpc": "h2"}[proxy]
				for i, c := range certs {
					for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
						t.Run(fmt.Sprintf("%s/%s/%x", proxy, c.name, v), func(t *testing.T) {
							cfg := clientTLS(root, c.cert, alpn, v, nil)
							if class := outcome[mode][i]; class != "" {
								refused(t, e, proxy, st.Addr, cfg, class)
								return
							}
							fp := ""
							if mode != rules.ClientAuthNone && c.cert == valid {
								fp = fingerprint(valid)
							}
							served(t, e, proxy, st.Addr, cfg, fp)
						})
					}
				}
			}
		})
	}
}

// TestClientCAFileReapply: replacing client_ca_file (by a rename over it,
// and by an in-place rewrite) changes nothing until the same config is
// applied again; then the proxies are rebuilt, a certificate from the old
// CA is refused (also when the client offers a session ticket issued
// under the old CA) and one from the new CA is served.
func TestClientCAFileReapply(t *testing.T) {
	for _, how := range []string{"rename", "in place"} {
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s/%x", how, v), func(t *testing.T) {
				dir := t.TempDir()
				file := filepath.Join(dir, "client-ca.pem")
				oldCA, newCA := newClientPKI(t, "old client CA"), newClientPKI(t, "the new client CA")
				writeFile(t, file, oldCA.pem)
				e, root := mtlsEngine(t, mtlsDoc(t, rules.ClientAuthRequire, file))
				oldCert, newCert := oldCA.client(t), newCA.client(t)
				cache := tls.NewLRUClientSessionCache(8)
				addr := status(t, e, "web").Addr
				// served waits for the first connection's events, so none
				// of them lands after mark.
				served(t, e, "web", addr, clientTLS(root, oldCert, "http/1.1", v, cache), fingerprint(oldCert))
				// The ticket is good while the proxy is not rebuilt, and the
				// resumed session still reports the verified certificate.
				mark := lastSeq(e)
				if resumed, err := httpsTwice(addr, clientTLS(root, oldCert, "http/1.1", v, cache)); err != nil || !resumed {
					t.Fatalf("second connection: resumed %v, %v", resumed, err)
				}
				waitFor(t, "two terminal events", func() bool { return len(terminalSince(e, "web", mark)) == 2 })
				for _, ev := range terminalSince(e, "web", mark) {
					if ev.TLS == nil || !ev.TLS.Resumed || ev.TLS.ClientCert != fingerprint(oldCert) {
						t.Fatalf("resumed session event tls %+v", ev.TLS)
					}
				}

				if how == "rename" {
					writeFile(t, filepath.Join(dir, "next.pem"), newCA.pem)
					if err := os.Rename(filepath.Join(dir, "next.pem"), file); err != nil {
						t.Fatal(err)
					}
				} else {
					writeFile(t, file, newCA.pem)
				}
				// No Apply: the old CA still decides.
				served(t, e, "web", addr, clientTLS(root, oldCert, "http/1.1", v, nil), fingerprint(oldCert))
				refused(t, e, "web", addr, clientTLS(root, newCert, "http/1.1", v, nil), "client certificate not trusted")

				if _, err := e.Apply(func(*rules.Config) error { return nil }); err != nil {
					t.Fatal(err)
				}
				addr = status(t, e, "web").Addr
				if _, ok := cache.Get("localhost"); !ok {
					t.Fatal("no session ticket to offer")
				}
				refused(t, e, "web", addr, clientTLS(root, oldCert, "http/1.1", v, cache), "client certificate not trusted")
				served(t, e, "web", addr, clientTLS(root, newCert, "http/1.1", v, nil), fingerprint(newCert))
				rpc := status(t, e, "rpc").Addr
				refused(t, e, "rpc", rpc, clientTLS(root, oldCert, "h2", v, nil), "client certificate not trusted")
				served(t, e, "rpc", rpc, clientTLS(root, newCert, "h2", v, nil), fingerprint(newCert))
				if !strings.Contains(lastConfig(e), "started rpc,web") {
					t.Fatalf("config event %q", lastConfig(e))
				}
			})
		}
	}
}

// TestClientCAFileRebuildDropsSessions: a rebuild for a client_ca_file
// that changed on disk, even to the same CAs, gives the proxy new session
// ticket keys, so a ticket from before is not resumed.
func TestClientCAFileRebuildDropsSessions(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("%x", v), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "client-ca.pem")
			ca := newClientPKI(t, "client CA")
			writeFile(t, file, ca.pem)
			e, root := mtlsEngine(t, mtlsDoc(t, rules.ClientAuthRequire, file))
			cert := ca.client(t)
			cache := tls.NewLRUClientSessionCache(8)
			addr := status(t, e, "web").Addr
			served(t, e, "web", addr, clientTLS(root, cert, "http/1.1", v, cache), fingerprint(cert))
			if resumed, err := httpsTwice(addr, clientTLS(root, cert, "http/1.1", v, cache)); err != nil || !resumed {
				t.Fatalf("before the rebuild: resumed %v, %v", resumed, err)
			}

			later := time.Now().Add(2 * time.Second)
			if err := os.Chtimes(file, later, later); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Apply(func(*rules.Config) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(lastConfig(e), "started rpc,web") {
				t.Fatalf("config event %q", lastConfig(e))
			}
			addr = status(t, e, "web").Addr
			if _, ok := cache.Get("localhost"); !ok {
				t.Fatal("no session ticket to offer")
			}
			mark := lastSeq(e)
			if resumed, err := httpsTwice(addr, clientTLS(root, cert, "http/1.1", v, cache)); err != nil || resumed {
				t.Fatalf("after the rebuild: resumed %v, %v", resumed, err)
			}
			waitFor(t, "two terminal events", func() bool { return len(terminalSince(e, "web", mark)) == 2 })
			for _, ev := range terminalSince(e, "web", mark) {
				if ev.TLS == nil || ev.TLS.Resumed || ev.TLS.ClientCert != fingerprint(cert) {
					t.Fatalf("event tls %+v", ev.TLS)
				}
			}
		})
	}
}

// TestClientCAFileOnlyOnApply: an unchanged client_ca_file restarts
// nothing, and commits that are not an Apply (rule expiry, mock reloads)
// never look at the file. A missing file fails the next Apply and leaves
// the running proxies serving, until every proxy naming it is disabled in
// one Apply.
func TestClientCAFileOnlyOnApply(t *testing.T) {
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	ca := newClientPKI(t, "client CA")
	writeFile(t, file, ca.pem)
	e, root := mtlsEngine(t, mtlsDoc(t, rules.ClientAuthOptional, file))
	addr := status(t, e, "web").Addr
	if _, err := e.Apply(func(*rules.Config) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e, "web"); st.Addr != addr || strings.Contains(lastConfig(e), "started") {
		t.Fatalf("unchanged file restarted the proxy: %s, %q", st.Addr, lastConfig(e))
	}

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{commitExpire, commitReload + "web, 0 files"} {
		e.mu.Lock()
		_, err := e.applyLocked(func(*rules.Config) error { return nil }, kind, e.clock.Now(), nil)
		e.mu.Unlock()
		if err != nil || status(t, e, "web").Addr != addr {
			t.Fatalf("%s commit: %v", kind, err)
		}
	}
	v := e.Version()
	_, err := e.Apply(func(*rules.Config) error { return nil })
	want := "proxy web: tls.client_ca_file: open " + file + ": "
	if !errors.Is(err, os.ErrNotExist) || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("Apply with the file gone: %v, want %q...", err, want)
	}
	if e.Version() != v || status(t, e, "web").Addr != addr {
		t.Fatal("failed Apply touched the running state")
	}
	cert := ca.client(t)
	served(t, e, "web", addr, clientTLS(root, cert, "http/1.1", 0, nil), fingerprint(cert))

	// web and rpc name the same file: disabling one fails on the other,
	// disabling both in one change works.
	disable := func(all bool) func(*rules.Config) error {
		return func(c *rules.Config) error {
			for i := range c.Proxies {
				if all || c.Proxies[i].Name == "web" {
					c.Proxies[i].Enabled = false
				}
			}
			return nil
		}
	}
	if _, err := e.Apply(disable(false)); !errors.Is(err, os.ErrNotExist) || !strings.HasPrefix(err.Error(), "proxy rpc: tls.client_ca_file: open ") {
		t.Fatalf("disabling web alone: %v", err)
	}
	if _, err := e.Apply(disable(true)); err != nil {
		t.Fatalf("disabling web and rpc: %v", err)
	}
	if e.mgr.Running("web") || e.mgr.Running("rpc") {
		t.Fatal("disabled proxies still running")
	}
}
