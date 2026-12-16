package adapter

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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/localca"
)

// testCert is a throwaway self-signed ECDSA P-256 certificate for names.
func testCert(t testing.TB, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "snag test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func serverConfig(t testing.TB, proto string) (*tls.Config, *x509.CertPool) {
	cert := testCert(t, "api.test", "127.0.0.1")
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{proto},
		GetConfigForClient: HelloHook,
	}, pool
}

type handshakeResult struct {
	err    error
	class  string
	detail string
	hc     *HelloConn
	tc     *tls.Conn
}

// handshake runs ServerHandshake on one loopback connection while client
// drives the other end, and classifies the outcome. The server conn is
// closed before client's conn, so a client blocked on a read returns.
func handshake(t *testing.T, ctx context.Context, cfg *tls.Config, client func(net.Conn)) handshakeResult {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		client(c)
	}()
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	tc, hc, err := ServerHandshake(ctx, raw, cfg)
	class := ClassifyClientHandshake(err, raw, hc)
	if err == nil {
		tc.Close()
	} else {
		raw.Close()
	}
	wg.Wait()
	return handshakeResult{err: err, class: class, detail: (&ClientHandshakeError{Class: class, SNI: hc.SNI()}).Error(), hc: hc, tc: tc}
}

func tlsClient(cfg *tls.Config) func(net.Conn) {
	return func(c net.Conn) {
		tc := tls.Client(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	}
}

// helloOnly sends a complete ClientHello and closes without an alert.
func helloOnly(serverName string) func(net.Conn) {
	return func(c net.Conn) {
		tc := tls.Client(firstWriteCloses{Conn: c}, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = tc.Handshake()
	}
}

// firstWriteCloses closes the conn right after the client's first write
// (its ClientHello).
type firstWriteCloses struct{ net.Conn }

func (f firstWriteCloses) Write(p []byte) (int, error) {
	n, err := f.Conn.Write(p)
	f.Conn.Close()
	return n, err
}

// halfHello sends the first bytes of a ClientHello, then calls next.
func halfHello(next func(net.Conn)) func(net.Conn) {
	return func(c net.Conn) {
		c.Write([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03})
		next(c)
	}
}

func clientCert(t testing.TB) tls.Certificate { return testCert(t, "client.test") }

// plainAlertClient rejects the server certificate in a TLS 1.3 handshake
// the way OpenSSL clients (curl, Python, Node) do: its fatal alert desc
// goes out as an unencrypted record.
func plainAlertClient(desc uint8) func(net.Conn) {
	return func(c net.Conn) {
		pc := &plainAlertConn{Conn: c, desc: desc}
		tc := tls.Client(pc, &tls.Config{ServerName: "api.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			VerifyConnection: func(tls.ConnectionState) error { pc.rejected = true; return errors.New("untrusted") }})
		_ = tc.Handshake()
	}
}

// plainAlertConn replaces every write after the rejection (the encrypted
// alert) with the plaintext alert.
type plainAlertConn struct {
	net.Conn
	desc     uint8
	rejected bool
}

func (p *plainAlertConn) Write(b []byte) (int, error) {
	if !p.rejected {
		return p.Conn.Write(b)
	}
	_, err := p.Conn.Write([]byte{21, 3, 3, 0, 2, 2, p.desc})
	return len(b), err
}

func TestClassifyRealHandshakes(t *testing.T) {
	ctx := context.Background()
	httpCfg, pool := serverConfig(t, "http/1.1")
	trusting := func(c *tls.Config) *tls.Config { c.RootCAs, c.ServerName = pool, "api.test"; return c }
	mtls := func(auth tls.ClientAuthType, cas *x509.CertPool) *tls.Config {
		c := httpCfg.Clone()
		c.ClientAuth, c.ClientCAs = auth, cas
		return c
	}
	aeadOnly := httpCfg.Clone()
	aeadOnly.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	cert := clientCert(t)
	for _, tc := range []struct {
		name   string
		cfg    *tls.Config
		client func(net.Conn)
		class  string
		sni    string
	}{
		{"trusted client", httpCfg, tlsClient(trusting(&tls.Config{})), "", "api.test"},
		{"no trust", httpCfg, tlsClient(&tls.Config{ServerName: "api.test"}), "client rejected the certificate (does it trust the snag CA?)", "api.test"},
		{"no trust, TLS 1.2", httpCfg, tlsClient(&tls.Config{ServerName: "api.test", MaxVersion: tls.VersionTLS12}),
			"client rejected the certificate (does it trust the snag CA?)", "api.test"},
		{"no trust, plaintext alert", httpCfg, plainAlertClient(48), "client rejected the certificate (does it trust the snag CA?)", "api.test"},
		{"plaintext decode_error alert", httpCfg, plainAlertClient(50), "other", "api.test"},
		{"h2-only client", httpCfg, tlsClient(trusting(&tls.Config{NextProtos: []string{"h2"}})), "no common application protocol (ALPN)", "api.test"},
		{"TLS 1.1 client", httpCfg, tlsClient(trusting(&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})),
			"no common TLS version or cipher suite", "api.test"},
		{"RSA-only suite", httpCfg, tlsClient(trusting(&tls.Config{MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})), "no common TLS version or cipher suite", "api.test"},
		{"CBC-only suite", aeadOnly, tlsClient(trusting(&tls.Config{MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}})), "no common TLS version or cipher suite", "api.test"},
		{"plaintext HTTP", httpCfg, func(c net.Conn) { fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); io.Copy(io.Discard, c) }, "not TLS", ""},
		{"SSLv2 hello", httpCfg, func(c net.Conn) { c.Write([]byte{0x80, 0x2e, 0x01, 0x00, 0x02}); io.Copy(io.Discard, c) },
			"no common TLS version or cipher suite", ""},
		{"probe", httpCfg, func(net.Conn) {}, "", ""},
		{"half hello, close", httpCfg, halfHello(func(net.Conn) {}), "connection closed", ""},
		{"hello, close", httpCfg, helloOnly("api.test"), "connection closed", "api.test"},
		{"hello without SNI, close", httpCfg, helloOnly(""), "connection closed", ""},
		{"no client certificate", mtls(tls.RequireAnyClientCert, nil), tlsClient(trusting(&tls.Config{})), "client certificate required", "api.test"},
		{"no client certificate, TLS 1.2", mtls(tls.RequireAnyClientCert, nil), tlsClient(trusting(&tls.Config{MaxVersion: tls.VersionTLS12})),
			"client certificate required", "api.test"},
		{"untrusted client certificate", mtls(tls.RequireAndVerifyClientCert, x509.NewCertPool()),
			tlsClient(trusting(&tls.Config{Certificates: []tls.Certificate{cert}})), "client certificate not trusted", "api.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := handshake(t, ctx, tc.cfg, tc.client)
			if r.class != tc.class {
				t.Fatalf("class %q, want %q (err %v)", r.class, tc.class, r.err)
			}
			if got := r.hc.SNI(); got != tc.sni {
				t.Errorf("SNI %q, want %q", got, tc.sni)
			}
			if tc.class == "" {
				return
			}
			want := "client TLS handshake failed: " + tc.class
			if tc.sni != "" {
				want += " (sni=" + tc.sni + ")"
			}
			if r.detail != want {
				t.Errorf("detail %q, want %q", r.detail, want)
			}
			if strings.Contains(r.detail, "tls:") || strings.Contains(r.detail, "remote error") {
				t.Errorf("detail carries library text: %q", r.detail)
			}
		})
	}
}

// TestPlaintextReplyConn: the RecordHeaderError of a plaintext client
// carries the HelloConn, which writes to raw, so the caller can answer.
func TestPlaintextReplyConn(t *testing.T) {
	cfg, _ := serverConfig(t, "http/1.1")
	got := make(chan string, 1)
	r := handshake(t, context.Background(), cfg, func(c net.Conn) {
		fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		b, _ := io.ReadAll(c)
		got <- string(b)
	})
	var rhe tls.RecordHeaderError
	if !errors.As(r.err, &rhe) {
		t.Fatalf("err %v", r.err)
	}
	if rhe.Conn != net.Conn(r.hc) {
		t.Fatalf("RecordHeaderError.Conn is %T", rhe.Conn)
	}
	<-got
}

func TestClassifyTimeoutAndCancel(t *testing.T) {
	cfg, _ := serverConfig(t, "http/1.1")
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	stall := func(c net.Conn) { io.Copy(io.Discard, c) }

	// A stalled client that sent nothing is a probe; one that sent part
	// of a ClientHello timed out.
	if r := handshake(t, short(), cfg, stall); r.class != "" || !errors.Is(r.err, context.DeadlineExceeded) {
		t.Errorf("idle: class %q err %v", r.class, r.err)
	}
	if r := handshake(t, short(), cfg, halfHello(stall)); r.class != "timeout" || !errors.Is(r.err, context.DeadlineExceeded) {
		t.Errorf("half hello: class %q err %v", r.class, r.err)
	}

	// Cancelling the parent (shutdown) mid-handshake publishes nothing,
	// even after a complete ClientHello.
	ctx, cancel := context.WithCancel(context.Background())
	stalled := func(c net.Conn) {
		tc := tls.Client(stallAfterHello{Conn: c, cancel: cancel}, &tls.Config{ServerName: "api.test", InsecureSkipVerify: true})
		_ = tc.Handshake()
	}
	start := time.Now()
	r := handshake(t, ctx, cfg, stalled)
	if r.class != "" || !errors.Is(r.err, context.Canceled) {
		t.Errorf("cancelled: class %q err %v", r.class, r.err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("cancelled handshake took %v", d)
	}
}

// stallAfterHello sends the ClientHello, cancels the server's context once
// the server has read it, and then reads until the server closes.
type stallAfterHello struct {
	net.Conn
	cancel context.CancelFunc
}

func (s stallAfterHello) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	go func() { time.Sleep(100 * time.Millisecond); s.cancel() }()
	io.Copy(io.Discard, s.Conn)
	return n, err
}

// statsConn is a conn with l4 statistics.
type statsConn struct {
	net.Conn
	st l4.Stats
}

func (s statsConn) Stats() l4.Stats { return s.st }

func TestClassifyTable(t *testing.T) {
	hello := func(sni string, read int64) *HelloConn {
		hc := &HelloConn{}
		hc.read.Store(read)
		if sni != "-" {
			hc.sni.Store(&sni)
			hc.helloSeen.Store(true)
		}
		return hc
	}
	none := hello("-", 0)
	partial := hello("-", 11)
	seen := hello("api.test", 300)
	plain := net.Conn(nil)
	faulted := statsConn{st: l4.Stats{Faults: l4.FaultCounts{Delayed: 3}}}
	for _, end := range []l4.EndReason{l4.EndReset, l4.EndLimit, l4.EndStallTimeout} {
		ended := statsConn{st: l4.Stats{End: end, Faults: l4.FaultCounts{Stalls: 1}}}
		for _, hc := range []*HelloConn{none, partial, seen} {
			for _, err := range []error{context.DeadlineExceeded, io.EOF, tls.RecordHeaderError{Msg: "x"}, errors.New("tls: bad")} {
				if c := ClassifyClientHandshake(err, ended, hc); c != "" {
					t.Errorf("L4 end %s, %v: class %q, want none", end, err, c)
				}
			}
		}
	}
	remote := func(code uint8) error { return &net.OpError{Op: "remote error", Err: tls.AlertError(code)} }
	local := func(code uint8) error { return &net.OpError{Op: "local error", Err: tls.AlertError(code)} }
	const (
		rejected = "client rejected the certificate (does it trust the snag CA?)"
		alpn     = "no common application protocol (ALPN)"
		version  = "no common TLS version or cipher suite"
	)
	for _, c := range []struct {
		name string
		err  error
		raw  net.Conn
		hc   *HelloConn
		want string
	}{
		{"nil", nil, plain, seen, ""},
		{"canceled", context.Canceled, plain, seen, ""},
		{"canceled with fault", fmt.Errorf("x: %w", context.Canceled), faulted, partial, ""},
		{"probe EOF", io.EOF, plain, none, ""},
		{"probe unexpected EOF", io.ErrUnexpectedEOF, plain, none, ""},
		{"probe closed", net.ErrClosed, plain, none, ""},
		{"probe reset", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, plain, none, ""},
		{"probe broken pipe", syscall.EPIPE, plain, none, ""},
		{"probe timeout", context.DeadlineExceeded, plain, none, ""},
		{"probe deadline", os.ErrDeadlineExceeded, plain, none, ""},
		{"silent under L4 fault", context.DeadlineExceeded, faulted, none, "timeout (an L4 fault was active on this connection)"},
		{"probe hangup under L4 fault", io.EOF, faulted, none, ""},
		{"idle then garbage", errors.New("other"), plain, none, "other"},
		{"partial EOF", io.ErrUnexpectedEOF, plain, partial, "connection closed"},
		{"partial reset", syscall.ECONNRESET, plain, partial, "connection closed"},
		{"partial timeout", context.DeadlineExceeded, plain, partial, "timeout"},
		{"partial conn deadline", os.ErrDeadlineExceeded, plain, partial, "timeout"},
		{"timeout after hello", context.DeadlineExceeded, plain, seen, "timeout"},
		{"timeout under L4 fault", context.DeadlineExceeded, faulted, seen, "timeout (an L4 fault was active on this connection)"},
		{"timeout, no faults counted", context.DeadlineExceeded, statsConn{}, seen, "timeout"},
		{"closed after hello", io.EOF, plain, seen, "connection closed"},
		{"closed after hello, net.ErrClosed", net.ErrClosed, plain, seen, "connection closed"},
		{"not TLS", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, plain, partial, "not TLS"},
		{"bad record after hello", tls.RecordHeaderError{Msg: "oversized record"}, plain, seen, "other"},
		{"SSLv2", tls.RecordHeaderError{Msg: "unsupported SSLv2 handshake received"}, plain, partial, version},
		{"bad_certificate", remote(42), plain, seen, rejected},
		{"certificate_unknown", remote(46), plain, seen, rejected},
		{"unknown_ca", remote(48), plain, seen, rejected},
		{"certificate_expired", remote(45), plain, seen, "other"},
		{"remote no_application_protocol", remote(120), plain, seen, alpn},
		{"remote protocol_version", remote(70), plain, seen, version},
		{"remote insufficient_security", remote(71), plain, seen, version},
		{"remote handshake_failure", remote(40), plain, seen, version},
		{"remote decode_error", remote(50), plain, seen, "other"},
		{"local bad_certificate", local(42), plain, seen, "other"},
		{"local ALPN", errors.New(`tls: client requested unsupported application protocols (["h2"])`), plain, seen, alpn},
		{"local version", errors.New("tls: client offered only unsupported versions: [302 301]"), plain, seen, version},
		{"local cipher", errors.New("tls: no cipher suite supported by both client and server; client offered: [c02f]"), plain, seen, version},
		{"local key exchange", errors.New("tls: no key exchanges supported by both client and server"), plain, seen, version},
		{"client cert missing", errors.New("tls: client didn't provide a certificate"), plain, seen, "client certificate required"},
		{"client cert untrusted", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, plain, seen, "client certificate not trusted"},
		{"unknown", errors.New("tls: unexpected message"), plain, seen, "other"},
		{"CA expired", fmt.Errorf("%w: root.pem expired", localca.ErrCAExpired), plain, seen, "local CA expired"},
		{"CA unavailable", fmt.Errorf("%w: no local CA", localca.ErrCAUnavailable), plain, seen, "local CA unavailable"},
		{"CA expired, conn ended by L4", localca.ErrCAExpired, statsConn{st: l4.Stats{End: l4.EndReset}}, seen, ""},
		{"CA unavailable, canceled", errors.Join(localca.ErrCAUnavailable, context.Canceled), plain, seen, ""},
	} {
		if got := ClassifyClientHandshake(c.err, c.raw, c.hc); got != c.want {
			t.Errorf("%s: class %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClientHandshakeError(t *testing.T) {
	for _, c := range []struct {
		e    ClientHandshakeError
		want string
	}{
		{ClientHandshakeError{Class: "not TLS"}, "client TLS handshake failed: not TLS"},
		{ClientHandshakeError{Class: "timeout", SNI: "api.test"}, "client TLS handshake failed: timeout (sni=api.test)"},
	} {
		var err error = &c.e
		if got := err.Error(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
		var che *ClientHandshakeError
		if !errors.As(fmt.Errorf("relay: %w", err), &che) || che.Class != c.e.Class {
			t.Errorf("%+v: errors.As failed", c.e)
		}
	}
}

func TestHelloConnAndHook(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	hc := &HelloConn{Conn: a}
	go b.Write([]byte("hello"))
	buf := make([]byte, 3)
	for n := 0; n < 5; {
		m, err := hc.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	if hc.read.Load() != 5 || hc.helloSeen.Load() || hc.SNI() != "" {
		t.Fatalf("read %d seen %v sni %q", hc.read.Load(), hc.helloSeen.Load(), hc.SNI())
	}
	// Hook on a conn that is not a HelloConn: nothing to mark, no error.
	if cfg, err := HelloHook(&tls.ClientHelloInfo{Conn: a, ServerName: "x"}); cfg != nil || err != nil {
		t.Fatalf("foreign conn: %v %v", cfg, err)
	}
	if cfg, err := HelloHook(&tls.ClientHelloInfo{Conn: hc, ServerName: "API.test\x1b​"}); cfg != nil || err != nil {
		t.Fatalf("hook: %v %v", cfg, err)
	}
	if !hc.helloSeen.Load() || hc.SNI() != "API.test??" {
		t.Fatalf("seen %v sni %q", hc.helloSeen.Load(), hc.SNI())
	}
}

// TestHelloConnPlainAlert: the last seven bytes read are kept across
// reads of any size, and only a fatal unencrypted alert record that ends
// the input is reported.
func TestHelloConnPlainAlert(t *testing.T) {
	alert := []byte{21, 3, 3, 0, 2, 2, 48}
	ccs := []byte{20, 3, 3, 0, 1, 1}
	for _, c := range []struct {
		name   string
		chunks [][]byte
		want   bool
	}{
		{"alone", [][]byte{alert}, true},
		{"after CCS, one read", [][]byte{append(slices.Clone(ccs), alert...)}, true},
		{"byte by byte", [][]byte{{20}, {3}, {3}, {0}, {1}, {1}, {21}, {3}, {3}, {0}, {2}, {2}, {48}}, true},
		{"split 3+4", [][]byte{alert[:3], alert[3:]}, true},
		{"split 6+1 after data", [][]byte{{1, 2, 3, 4, 5, 6, 7, 8}, alert[:6], alert[6:]}, true},
		{"warning level", [][]byte{{21, 3, 3, 0, 2, 1, 48}}, false},
		{"longer record", [][]byte{{21, 3, 3, 0, 3, 2, 48}}, false},
		{"bytes after it", [][]byte{alert, {0}}, false},
		{"short", [][]byte{alert[1:]}, false},
		{"nothing", nil, false},
	} {
		a, b := net.Pipe()
		hc := &HelloConn{Conn: a}
		go func() {
			for _, ch := range c.chunks {
				b.Write(ch)
			}
			b.Close()
		}()
		buf := make([]byte, 16)
		for {
			if _, err := hc.Read(buf); err != nil {
				break
			}
		}
		a.Close()
		got, ok := hc.plainAlert()
		if ok != c.want || ok && got != 48 {
			t.Errorf("%s: alert %v %v, want %v", c.name, got, ok, c.want)
		}
		badMAC := &net.OpError{Op: "local error", Err: tls.AlertError(20)}
		want := "other"
		if c.want {
			want = "client rejected the certificate (does it trust the snag CA?)"
		}
		hc.helloSeen.Store(true)
		if cl := ClassifyClientHandshake(badMAC, nil, hc); cl != want {
			t.Errorf("%s: class %q, want %q", c.name, cl, want)
		}
	}
}

func TestTLSInfoFrom(t *testing.T) {
	cert := clientCert(t)
	sum := sha256.Sum256(cert.Leaf.Raw)
	long := strings.Repeat("a", 300)
	for _, c := range []struct {
		name string
		cs   tls.ConnectionState
		want events.TLSInfo
	}{
		{"1.3", tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2", ServerName: "api.test", DidResume: true},
			events.TLSInfo{Version: "1.3", ALPN: "h2", SNI: "api.test", Resumed: true}},
		{"1.2", tls.ConnectionState{Version: tls.VersionTLS12}, events.TLSInfo{Version: "1.2"}},
		{"unverified client cert", tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert.Leaf}},
			events.TLSInfo{Version: "1.3"}},
		{"verified client cert", tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert.Leaf},
			VerifiedChains: [][]*x509.Certificate{{cert.Leaf}}}, events.TLSInfo{Version: "1.3", ClientCert: hex.EncodeToString(sum[:])}},
		{"dirty SNI", tls.ConnectionState{Version: tls.VersionTLS12, ServerName: "a\x00b‮\xffc"}, events.TLSInfo{Version: "1.2", SNI: "a?b??c"}},
		{"long SNI", tls.ConnectionState{Version: tls.VersionTLS12, ServerName: long}, events.TLSInfo{Version: "1.2", SNI: long[:253]}},
	} {
		got := TLSInfoFrom(c.cs)
		if *got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, *got, c.want)
		}
	}

	// The bus keeps what TLSInfoFrom built.
	b, err := events.NewBus(events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sni := strings.Repeat("é", 200) + "\u0085x"
	info := TLSInfoFrom(tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "http/1.1", ServerName: sni,
		PeerCertificates: []*x509.Certificate{cert.Leaf}, VerifiedChains: [][]*x509.Certificate{{cert.Leaf}}})
	b.Publish(events.Event{Kind: events.KindPass, TLS: info})
	if got := b.Recent(events.Query{})[0].TLS; *got != *info {
		t.Fatalf("published %+v, built %+v", *got, *info)
	}
}

func TestServerHandshakeSuccess(t *testing.T) {
	cfg, pool := serverConfig(t, "h2")
	r := handshake(t, context.Background(), cfg, tlsClient(&tls.Config{RootCAs: pool, ServerName: "api.test", NextProtos: []string{"h2"}}))
	if r.err != nil || r.class != "" {
		t.Fatalf("err %v class %q", r.err, r.class)
	}
	info := TLSInfoFrom(r.tc.ConnectionState())
	if *info != (events.TLSInfo{Version: "1.3", ALPN: "h2", SNI: "api.test"}) {
		t.Fatalf("info %+v", *info)
	}
	if !r.hc.helloSeen.Load() || r.hc.read.Load() == 0 {
		t.Fatalf("hello conn: seen %v read %d", r.hc.helloSeen.Load(), r.hc.read.Load())
	}
}

func TestClientHangup(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNRESET, syscall.EPIPE,
		fmt.Errorf("read: %w", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)})} {
		if !ClientHangup(err) {
			t.Errorf("%v: not a hangup", err)
		}
	}
	for _, err := range []error{nil, errors.New("eof"), context.Canceled, os.ErrDeadlineExceeded, syscall.ECONNREFUSED} {
		if ClientHangup(err) {
			t.Errorf("%v: hangup", err)
		}
	}
}

func TestL4FaultEnded(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if L4FaultEnded(a) {
		t.Fatal("plain conn")
	}
	for end, want := range map[l4.EndReason]bool{
		"": false, l4.EndEOF: false, l4.EndClosed: false, l4.EndCanceled: false, l4.EndError: false,
		l4.EndReset: true, l4.EndLimit: true, l4.EndStallTimeout: true,
	} {
		if got := L4FaultEnded(statsConn{Conn: a, st: l4.Stats{End: end}}); got != want {
			t.Errorf("%q: %v", end, got)
		}
	}
}

func TestCleanSNI(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "",
		"api.test":                     "api.test",
		"Api.Test":                     "Api.Test",
		"a\tb\nc\x7fd":                 "a?b?c?d",
		"­soft‍hyphen":                 "?soft?hyphen",
		"bad\xff\xfeutf8":              "bad??utf8",
		"\u0085c1":                     "?c1",
		"bidi‮abc":                     "bidi?abc",
		"ü.test":                       "?.test",
		"x) tls: bad\u2028y":           "x??tls??bad?y",
		"a b(c)=d:e\u00a0f":            "a?b?c??d?e?f",
		strings.Repeat("ab", 200):      strings.Repeat("ab", 200)[:253],
		strings.Repeat("a", 252) + "é": strings.Repeat("a", 252) + "?",
	} {
		if got := cleanSNI(in); got != want {
			t.Errorf("cleanSNI(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzCleanSNI(f *testing.F) {
	for _, s := range []string{"", "api.test", "a\x00b", "\xff", "‮", strings.Repeat("é", 200), "\u0085", "x) tls: bad\u2028y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := cleanSNI(s)
		if len(out) > events.MaxSNIBytes || !utf8.ValidString(out) {
			t.Fatalf("%q -> %q", s, out)
		}
		if strings.Trim(out, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_?") != "" {
			t.Fatalf("%q -> %q keeps a character outside a host name", s, out)
		}
		if again := cleanSNI(out); again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, out, again)
		}
	})
}

// failingSource is a CA that turns unusable when err is set.
type failingSource struct {
	localca.Source
	mu  sync.Mutex
	err error
}

func (f *failingSource) Issuer() (*localca.Issuer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.Source.Issuer()
}

func (f *failingSource) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

// TestClassifyLocalCA: once the leaf has expired and the CA is expired or
// gone, a real handshake (TLS 1.2 and 1.3) fails with the local CA class.
func TestClassifyLocalCA(t *testing.T) {
	for _, c := range []struct {
		err   error
		class string
	}{
		{fmt.Errorf("%w: ca.pem expired at 2026-01-01T00:00:00Z", localca.ErrCAExpired), "local CA expired"},
		{localca.ErrNoCA, "local CA unavailable"},
		{errors.New("ca-key.pem: permissions 0644 allow group or others to read; fix with chmod 600"), "local CA unavailable"},
	} {
		for _, max := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			eph, err := localca.NewEphemeral(localca.CreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			src := &failingSource{Source: eph}
			clk := clock.NewFake(time.Now())
			leaf, err := localca.NewLeafSource(src, []string{"localhost"}, clk, nil)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: leaf.GetCertificate, GetConfigForClient: HelloHook}
			if r := handshake(t, context.Background(), cfg, helloOnly("localhost")); r.class != "connection closed" {
				t.Fatalf("before the CA failed: class %q (%v)", r.class, r.err)
			}
			src.fail(c.err)
			clk.Advance(8 * 24 * time.Hour)
			r := handshake(t, context.Background(), cfg, tlsClient(&tls.Config{ServerName: "localhost", InsecureSkipVerify: true, MaxVersion: max}))
			if r.class != c.class {
				t.Fatalf("%v, TLS %x: class %q, want %q (err %v)", c.err, max, r.class, c.class, r.err)
			}
			if want := "client TLS handshake failed: " + c.class + " (sni=localhost)"; r.detail != want {
				t.Errorf("detail %q, want %q", r.detail, want)
			}
		}
	}
}
