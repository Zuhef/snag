package grpcx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/rules"
)

// TestNewRefusesTerminateWithoutConfig: a proxy that terminates client TLS
// never starts without a server TLS config, so it cannot serve plaintext.
func TestNewRefusesTerminateWithoutConfig(t *testing.T) {
	rs, err := rules.Compile(&rules.Config{Version: 1, Seed: 1, Proxies: []rules.ProxySpec{}, Rules: []rules.Rule{}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	env := &adapter.Env{
		Spec: rules.ProxySpec{Name: "rpc", Protocol: rules.ProtocolGRPC, Upstream: "127.0.0.1:1", Enabled: true,
			TLS: &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}}},
		RuleSet:   func() *rules.RuleSet { return rs },
		Log:       func() rules.LogConfig { return rules.LogConfig{} },
		Emit:      func(events.Event) {},
		Dial:      func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		NextReqID: func() uint64 { return 1 },
	}
	if h, err := New(env); err == nil || !strings.Contains(err.Error(), "tls.client") {
		if h != nil {
			h.Shutdown(t.Context())
		}
		t.Fatalf("New without ClientTLS: %v", err)
	}
	env.ClientTLS = &tls.Config{MinVersion: tls.VersionTLS12}
	h, err := New(env)
	if err != nil {
		t.Fatalf("New with ClientTLS: %v", err)
	}
	h.Shutdown(t.Context())
}

// testCertNames are the names of the proxy certificate of a clientTLS
// harness.
var testCertNames = []string{"api.test", "127.0.0.1"}

// serverTLS is a server config shaped like the one snag serves for a grpc
// proxy (ALPN h2, ECDSA leaf, AEAD suites only), with a throwaway
// certificate for testCertNames, and a pool that trusts it.
func serverTLS(t testing.TB) (*tls.Config, *x509.CertPool) {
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
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api.test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
		NextProtos:         []string{"h2"},
		GetConfigForClient: adapter.HelloHook,
	}, pool
}

// dialTLS returns a grpc-go client connection to the proxy over TLS,
// trusting the proxy's certificate, closed at cleanup.
func (hs *harness) dialTLS(t testing.TB) *grpc.ClientConn {
	t.Helper()
	creds := credentials.NewTLS(&tls.Config{RootCAs: hs.pool, ServerName: "api.test"})
	cc, err := grpc.NewClient("passthrough:///"+hs.addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

// dialRaw opens a plain TCP connection to the harness.
func dialRaw(t testing.TB, hs *harness) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(time.Minute))
	return c
}

// handshakeErrors waits until the one connection the test made was
// served and returns the error events.
func (hs *harness) handshakeErrors(t testing.TB) []events.Event {
	t.Helper()
	for deadline := time.Now().Add(45 * time.Second); hs.served.Load() < 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("connection not served")
		}
	}
	return hs.rec.errors()
}

// oneHandshakeError checks that exactly one error event, with detail and
// without TLS library text, was published for the first connection.
func oneHandshakeError(t testing.TB, hs *harness, detail string) {
	t.Helper()
	errs := hs.handshakeErrors(t)
	if len(errs) != 1 || errs[0].Detail != detail || errs[0].ConnID != 101 || errs[0].ReqID != 0 {
		t.Fatalf("error events %+v, want one with %q", errs, detail)
	}
	if d := errs[0].Detail; strings.Contains(d, "tls:") || strings.Contains(d, "remote error") {
		t.Fatalf("detail has TLS library text: %q", d)
	}
	if ts := hs.rec.terminals(); len(ts) != 0 {
		t.Fatalf("terminal events %+v", ts)
	}
}

// halfHello is the start of a ClientHello record: a TLS server reads the
// record header and then waits for the rest.
var halfHello = []byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03}

// TestTLSCalls: unary and streaming calls over client TLS pass and fault,
// and their terminal events carry the connection's TLS session; a
// plaintext proxy's events have none.
func TestTLSCalls(t *testing.T) {
	up := newUpstream(t, nil)
	const rule = `
  - name: f
    proxy: rpc
    trigger: { header: x-snag-fault }
    actions:
      - abort: { code: 9, message: tls-fault }
`
	hs := newHarness(t, up.addr, rule, harnessOpts{clientTLS: true})
	cc := hs.dialTLS(t)
	ctx := testCtx(t)
	faulty := metadata.AppendToOutgoingContext(ctx, "x-snag-fault", "1")

	if got, err := unary(ctx, cc, "hi"); err != nil || got != "echo:hi" {
		t.Fatalf("unary = %q, %v", got, err)
	}
	_, err := unary(faulty, cc, "hi")
	wantCode(t, err, codes.FailedPrecondition)

	s := openChat(t, ctx, cc)
	msg := []byte("m")
	var out []byte
	if err := s.SendMsg(&msg); err != nil {
		t.Fatal(err)
	}
	if err := s.RecvMsg(&out); err != nil || string(out) != "echo:m" {
		t.Fatalf("RecvMsg = %q, %v", out, err)
	}
	s.CloseSend()
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("RecvMsg at end = %v", err)
	}
	s = openChat(t, faulty, cc)
	wantCode(t, s.RecvMsg(&out), codes.FailedPrecondition)

	ts := hs.rec.waitTerminals(t, 4)
	kinds := map[string]int{}
	for _, e := range ts {
		kinds[e.Kind]++
		if e.TLS == nil || e.TLS.Version != "1.3" || e.TLS.ALPN != "h2" || e.TLS.SNI != "api.test" || e.ConnID != 101 {
			t.Fatalf("event %+v TLS %+v", e, e.TLS)
		}
	}
	if kinds[events.KindPass] != 2 || kinds[events.KindFault] != 2 {
		t.Fatalf("kinds %v", kinds)
	}

	plain := newHarness(t, up.addr, "")
	if _, err := unary(ctx, plain.dial(t), "hi"); err != nil {
		t.Fatal(err)
	}
	if e := plain.rec.waitTerminals(t, 1)[0]; e.TLS != nil {
		t.Fatalf("plaintext event has TLS %+v", e.TLS)
	}
}

// TestTLSHandshakeRefused: clients that share no suite, version or ALPN
// protocol with the proxy, and an h2c client on the TLS port, fail with
// one classified event that carries no TLS library text.
func TestTLSHandshakeRefused(t *testing.T) {
	trusting := func(pool *x509.CertPool, c *tls.Config) *tls.Config {
		c.RootCAs, c.ServerName = pool, "api.test"
		return c
	}
	for _, c := range []struct {
		name   string
		cfg    *tls.Config
		detail string
	}{
		{"CBC suite only", &tls.Config{MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2"},
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}},
			"client TLS handshake failed: no common TLS version or cipher suite (sni=api.test)"},
		// RFC 9113 asks h2 servers to support this suite; an ECDSA
		// certificate cannot.
		{"ECDHE-RSA-AES128-GCM only", &tls.Config{MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2"},
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}},
			"client TLS handshake failed: no common TLS version or cipher suite (sni=api.test)"},
		{"unknown ALPN only", &tls.Config{NextProtos: []string{"spdy/3"}},
			"client TLS handshake failed: no common application protocol (ALPN) (sni=api.test)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
			tc := tls.Client(dialRaw(t, hs), trusting(hs.pool, c.cfg))
			if err := tc.Handshake(); err == nil {
				t.Fatal("handshake succeeded")
			}
			tc.Close()
			oneHandshakeError(t, hs, c.detail)
		})
	}
}

// TestTLSPlaintextClient: an h2c client on the TLS port gets one "not TLS"
// event and no reply.
func TestTLSPlaintextClient(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Fatalf("reply %q", got)
	}
	oneHandshakeError(t, hs, "client TLS handshake failed: not TLS")
}

// TestTLSHTTP1Client: a client that offers only http/1.1 completes the
// handshake without a protocol (crypto/tls lets it through for h2
// servers), and the HTTP/2 server then refuses its request.
func TestTLSHTTP1Client(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "", harnessOpts{clientTLS: true})
	tc := tls.Client(dialRaw(t, hs), &tls.Config{RootCAs: hs.pool, ServerName: "api.test", NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "" {
		t.Fatalf("negotiated %q", p)
	}
	io.WriteString(tc, "POST /test.Echo/Unary HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\n\r\n")
	got, err := io.ReadAll(tc)
	if strings.Contains(string(got), "200 OK") {
		t.Fatalf("served over HTTP/1.1: %q", got)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("server did not close the connection")
	}
	if errs := hs.handshakeErrors(t); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
	if ts := hs.rec.terminals(); len(ts) != 0 || up.calls.Load() != 0 {
		t.Fatalf("terminal events %+v, upstream calls %d", ts, up.calls.Load())
	}
}

// TestTLSProbesNoEvent: a connection that sends nothing and closes, at
// once or after a while, is a port probe: no error event.
func TestTLSProbesNoEvent(t *testing.T) {
	for _, wait := range []time.Duration{0, time.Second} {
		t.Run(wait.String(), func(t *testing.T) {
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
			c := dialRaw(t, hs)
			time.Sleep(wait)
			c.Close()
			if errs := hs.handshakeErrors(t); len(errs) != 0 {
				t.Fatalf("error events %+v", errs)
			}
		})
	}
}

// TestTLSHalfHelloThenClose: a client that sent part of a ClientHello and
// hung up gets one error event.
func TestTLSHalfHelloThenClose(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	c.Write(halfHello)
	c.Close()
	oneHandshakeError(t, hs, "client TLS handshake failed: connection closed")
}

// TestTLSShutdownStalledHandshake: Shutdown does not wait for a client
// stalled in the handshake, which is tracked while it lasts.
func TestTLSShutdownStalledHandshake(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	c.Write(halfHello)
	h := hs.h.(*handler)
	for deadline := time.Now().Add(waitLimit); ; time.Sleep(time.Millisecond) {
		h.mu.Lock()
		n := len(h.conns)
		h.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("handshaking connection not tracked")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := hs.h.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Shutdown took %v", d)
	}
	if errs := hs.handshakeErrors(t); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestTLSConcurrentStreams: 32 streams open at once on one TLS connection
// share the connection's TLSInfo, which the event bus and its readers
// only read while the streams publish (run with -race).
func TestTLSConcurrentStreams(t *testing.T) {
	const n = 32
	bus, err := events.NewBus(events.Options{RingSize: 4 * n})
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	sub := bus.Subscribe(events.Filter{})
	read := make(chan int, 1)
	go func() {
		got := 0
		for e := range sub.C() {
			if e.TLS != nil && e.TLS.SNI == "api.test" && e.TLS.ALPN == "h2" {
				got++
			}
			if got == n+1 {
				break
			}
		}
		read <- got
	}()

	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "", harnessOpts{clientTLS: true, emit: bus.Publish})
	cc := hs.dialTLS(t)
	ctx := testCtx(t)
	if _, err := unary(ctx, cc, "warm-up"); err != nil {
		t.Fatal(err)
	}
	shared := hs.rec.waitTerminals(t, 1)[0].TLS
	if shared == nil {
		t.Fatal("no TLS on the warm-up event")
	}
	// Read the shared TLSInfo unsynchronised while the streams publish.
	stopReading := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stopReading:
				return
			default:
				_ = shared.SNI + shared.Version + shared.ALPN + shared.ClientCert
				_ = shared.Resumed
			}
		}
	}()

	var opened, wg sync.WaitGroup
	release := make(chan struct{})
	errs := make(chan error, n)
	opened.Add(n)
	for i := range n {
		wg.Go(func() {
			s, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/test.Echo/Chat", raw)
			msg := []byte{byte('a' + i%26)}
			var out []byte
			if err == nil {
				if err = s.SendMsg(&msg); err == nil {
					err = s.RecvMsg(&out)
				}
			}
			opened.Done()
			if err != nil {
				errs <- err
				return
			}
			// Hold every stream open until all 32 are.
			<-release
			s.CloseSend()
			if err := s.RecvMsg(&out); err != io.EOF {
				errs <- err
			}
		})
	}
	opened.Wait()
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	ts := hs.rec.waitTerminals(t, n+1)
	close(stopReading)
	<-readerDone
	for _, e := range ts {
		if e.ConnID != ts[0].ConnID || e.TLS != shared {
			t.Fatalf("event %+v: want conn %d and its shared TLSInfo", e, ts[0].ConnID)
		}
	}
	select {
	case got := <-read:
		if got != n+1 {
			t.Fatalf("subscriber saw %d TLS events", got)
		}
	case <-time.After(waitLimit):
		t.Fatal("subscriber did not see the events")
	}
	if *shared != (events.TLSInfo{Version: "1.3", ALPN: "h2", SNI: "api.test"}) {
		t.Fatalf("TLS %+v", *shared)
	}
}

// TestTLSCallErrorEvent: a call's error event (an upstream that cannot be
// reached) carries the connection's TLS session over TLS and none over
// plaintext.
func TestTLSCallErrorEvent(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: useTLS})
		cc := hs.dial(t)
		if useTLS {
			cc = hs.dialTLS(t)
		}
		if _, err := unary(testCtx(t), cc, "x"); err == nil {
			t.Fatalf("tls=%v: call to a closed upstream succeeded", useTLS)
		}
		hs.rec.waitTerminals(t, 1)
		errs := hs.rec.errors()
		if len(errs) != 1 || errs[0].ReqID == 0 || (errs[0].TLS != nil) != useTLS || useTLS && errs[0].TLS.ALPN != "h2" {
			t.Fatalf("tls=%v: error events %+v", useTLS, errs)
		}
	}
}

// recConn records the bytes a TLS client reads, so a test can see the
// record types the server sent.
type recConn struct {
	net.Conn
	mu  sync.Mutex
	b   []byte
	end atomic.Bool // a Read returned an error
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.b = append(c.b, p[:n]...)
	c.mu.Unlock()
	if err != nil {
		c.end.Store(true)
	}
	return n, err
}

// alerts counts the alert records (content type 21) received. Under TLS
// 1.2 an alert sent after the handshake keeps its record type.
func (c *recConn) alerts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for b := c.b; len(b) >= 5; {
		l := 5 + (int(b[3])<<8 | int(b[4]))
		if len(b) < l {
			break
		}
		if b[0] == 21 {
			n++
		}
		b = b[l:]
	}
	return n
}

// dialTLS12 returns a grpc-go client connection to the proxy over TLS 1.2
// and the recConn below it, once the first RPC dialled it.
func (hs *harness) dialTLS12(t testing.TB) (*grpc.ClientConn, func() *recConn) {
	t.Helper()
	var mu sync.Mutex
	var rc *recConn
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		defer mu.Unlock()
		rc = &recConn{Conn: c}
		return rc, nil
	}
	creds := credentials.NewTLS(&tls.Config{RootCAs: hs.pool, ServerName: "api.test", MaxVersion: tls.VersionTLS12})
	cc, err := grpc.NewClient("passthrough:///"+hs.addr, grpc.WithTransportCredentials(creds), grpc.WithContextDialer(dial))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc, func() *recConn {
		mu.Lock()
		defer mu.Unlock()
		return rc
	}
}

// TestTLSCloseNotifyGraceful: a graceful Shutdown ends an established
// TLS connection that the client keeps open with a close_notify after the
// GOAWAY, so the client reads a clean end.
func TestTLSCloseNotifyGraceful(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	rc := &recConn{Conn: dialRaw(t, hs)}
	tc := tls.Client(rc, &tls.Config{RootCAs: hs.pool, ServerName: "api.test", MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2"}})
	// The HTTP/2 client preface and an empty SETTINGS frame.
	if _, err := tc.Write(append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	// The server's SETTINGS frame: the connection is served over HTTP/2.
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(tc, hdr); err != nil || hdr[3] != 4 {
		t.Fatalf("first frame %v %v", hdr, err)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done <- hs.h.Shutdown(ctx)
	}()
	if _, err := io.Copy(io.Discard, tc); err != nil {
		t.Fatalf("read until the end: %v, want a clean end", err)
	}
	if n := rc.alerts(); n != 1 {
		t.Fatalf("%d alert records, want 1 close_notify", n)
	}
	if err := <-done; err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
}

// TestTLSShutdownForcesOpenStream: a Shutdown whose grace period ends with
// a stream still open over TLS cuts the connection below TLS, without a
// close_notify, and the stream gets its one terminal event.
func TestTLSShutdownForcesOpenStream(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "", harnessOpts{clientTLS: true})
	cc, conn := hs.dialTLS12(t)
	s := openChat(t, testCtx(t), cc)
	chatRoundTrip(t, s, "a")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := hs.h.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want deadline exceeded", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Shutdown took %v", el)
	}
	var out []byte
	if err := s.RecvMsg(&out); err == nil {
		t.Fatal("stream still alive after forced shutdown")
	}
	ts := hs.rec.waitTerminals(t, 1)
	if len(ts) != 1 || ts[0].Path != "/test.Echo/Chat" || ts[0].TLS == nil {
		t.Fatalf("terminal events %+v", ts)
	}
	rc := conn()
	for deadline := time.Now().Add(waitLimit); !rc.end.Load(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("connection not closed after Shutdown")
		}
	}
	if n := rc.alerts(); n != 0 {
		t.Fatalf("%d alert records after a forced close", n)
	}
}

// TestTLSHandshakeTimeout: a handshake that does not finish within the
// limit gives one timeout event, marked when an L4 fault was active; a
// silent client gives none, and neither does a connection the L4 stall
// timeout ended first (the manager reports that one).
func TestTLSHandshakeTimeout(t *testing.T) {
	t.Parallel()
	stall := l4.DirParams{Stall: l4.StallParams{Enabled: true}}
	for _, c := range []struct {
		name   string
		l4     l4.Params
		send   []byte
		detail string // "" for no event
	}{
		{"half hello", l4.Params{}, halfHello, "client TLS handshake failed: timeout"},
		{"silent", l4.Params{}, nil, ""},
		{"stalled hello", l4.Params{Up: stall}, halfHello, "client TLS handshake failed: timeout (an L4 fault was active on this connection)"},
		{"stall timeout", l4.Params{Up: l4.DirParams{Stall: l4.StallParams{Enabled: true, CloseAfterMS: 1000}}}, halfHello, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true, l4: c.l4})
			conn := dialRaw(t, hs)
			start := time.Now()
			conn.Write(c.send)
			io.Copy(io.Discard, conn) // until snag closes
			errs := hs.handshakeErrors(t)
			if c.detail == "" {
				if len(errs) != 0 {
					t.Fatalf("error events %+v", errs)
				}
				return
			}
			if len(errs) != 1 || errs[0].Detail != c.detail {
				t.Fatalf("error events %+v", errs)
			}
			if d := time.Since(start); d < adapter.ClientHandshakeLimit-time.Second {
				t.Fatalf("closed after %v", d)
			}
		})
	}
}
