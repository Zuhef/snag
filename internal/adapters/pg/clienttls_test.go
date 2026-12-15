package pg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/adapter"
)

// serverTLS is a server config like the one snag builds for a terminating
// pg proxy, with a self-signed certificate for localhost.
func serverTLS(t testing.TB) (*tls.Config, *x509.CertPool) {
	t.Helper()
	cert, pool := selfSigned(t)
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		NextProtos: []string{"postgresql"}, GetConfigForClient: adapter.HelloHook}, pool
}

// tlsStates records the connections OnClientTLS reports.
type tlsStates struct {
	mu  sync.Mutex
	ids []uint64
	cs  []tls.ConnectionState
}

func (s *tlsStates) record(id uint64, cs tls.ConnectionState) {
	s.mu.Lock()
	s.ids = append(s.ids, id)
	s.cs = append(s.cs, cs)
	s.mu.Unlock()
}

func (s *tlsStates) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cs)
}

// terminateOpts returns relay options that terminate client TLS.
func terminateOpts(t testing.TB) (Options, *x509.CertPool, *tlsStates) {
	cfg, pool := serverTLS(t)
	st := &tlsStates{}
	return Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: cfg, OnClientTLS: st.record}, pool, st
}

// askTLS sends an encryption request and returns the one-byte answer.
func askTLS(t *testing.T, c net.Conn, code uint32) byte {
	t.Helper()
	if _, err := c.Write(startupPacket(code, nil)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatalf("no answer to encryption request: %v", err)
	}
	return b[0]
}

// clientHandshake runs a client TLS handshake on c, which got 'S'.
func clientHandshake(c net.Conn, pool *x509.CertPool, alpn ...string) (*tls.Conn, error) {
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: alpn})
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	return tc, tc.Handshake()
}

// TestClientTLSTerminateSSLRequest: GSSENCRequest gets 'N', SSLRequest gets 'S',
// and the session then runs inside TLS: the startup and statements reach
// the upstream, and OnClientTLS saw the handshake before the startup.
func TestClientTLSTerminateSSLRequest(t *testing.T) {
	checkGoroutines(t)
	for _, alpn := range [][]string{nil, {"postgresql"}, {"h2", "postgresql"}} {
		got := make(chan pgproto3.FrontendMessage, 16)
		up := fakeUpstream(t, echoBackend(t, got))
		opts, pool, st := terminateOpts(t)
		inj := &testInjector{}
		addr, _ := startRelay(t, up, inj, opts)
		c := dialRelay(t, addr)
		if b := askTLS(t, c, codeGSSENCRequest); b != 'N' {
			t.Fatalf("GSSENCRequest answered %q", b)
		}
		if b := askTLS(t, c, codeSSLRequest); b != 'S' {
			t.Fatalf("SSLRequest answered %q", b)
		}
		tc, err := clientHandshake(c, pool, alpn...)
		if err != nil {
			t.Fatalf("ALPN %v: %v", alpn, err)
		}
		if p := tc.ConnectionState().NegotiatedProtocol; p != "" && p != "postgresql" {
			t.Fatalf("ALPN %q", p)
		}
		if _, err := tc.Write(startupMessage("alice", "shop")); err != nil {
			t.Fatal(err)
		}
		if sm := (<-got).(*pgproto3.StartupMessage); sm.Parameters["user"] != "alice" {
			t.Fatalf("startup %v", sm.Parameters)
		}
		fe := pgproto3.NewFrontend(tc, tc)
		for range 2 {
			if _, err := fe.Receive(); err != nil {
				t.Fatal(err)
			}
		}
		fe.Send(&pgproto3.Query{String: "SELECT 1"})
		fe.Send(&pgproto3.Terminate{})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		if q, ok := (<-got).(*pgproto3.Query); !ok || q.String != "SELECT 1" {
			t.Fatalf("query %#v", q)
		}
		if st.n() != 1 || st.cs[0].Version != tls.VersionTLS13 || st.cs[0].NegotiatedProtocol != tc.ConnectionState().NegotiatedProtocol ||
			len(inj.ids) == 0 || inj.ids[0] != st.ids[0] {
			t.Fatalf("OnClientTLS %v %+v, injector ids %v", st.ids, st.cs, inj.ids)
		}
	}
}

// TestClientTLSTerminatePlaintextStartup: a client that never asks for TLS gets a
// plaintext session, as in deny.
func TestClientTLSTerminatePlaintextStartup(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	opts, _, st := terminateOpts(t)
	addr, _ := startRelay(t, up, nil, opts)
	c := dialRelay(t, addr)
	if _, err := c.Write(startupMessage("bob", "shop")); err != nil {
		t.Fatal(err)
	}
	if sm := (<-got).(*pgproto3.StartupMessage); sm.Parameters["user"] != "bob" {
		t.Fatalf("startup %v", sm.Parameters)
	}
	fe := pgproto3.NewFrontend(c, c)
	for range 2 {
		if _, err := fe.Receive(); err != nil {
			t.Fatal(err)
		}
	}
	if st.n() != 0 {
		t.Fatal("OnClientTLS called for a plaintext session")
	}
}

// TestClientTLSTerminateStartupFaultOverTLS: a startup fault reaches the client as
// a FATAL inside TLS, and the upstream is never dialed.
func TestClientTLSTerminateStartupFaultOverTLS(t *testing.T) {
	checkGoroutines(t)
	opts, pool, _ := terminateOpts(t)
	addr, dials := startRelay(t, "127.0.0.1:1", &testInjector{startup: func(string, string) *Fault {
		return &Fault{Error: &ErrorSpec{SQLState: "53300", Message: "too many connections"}}
	}}, opts)
	c := dialRelay(t, addr)
	if askTLS(t, c, codeSSLRequest) != 'S' {
		t.Fatal("no S")
	}
	tc, err := clientHandshake(c, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(startupMessage("a", "b")); err != nil {
		t.Fatal(err)
	}
	readFatal(t, tc, "53300")
	if dials.Load() != 0 {
		t.Fatal("upstream dialed")
	}
}

// TestClientTLSTerminateEncryptionAfterTLS: a second encryption request inside TLS
// is refused with FATAL 08P01, sent inside TLS.
func TestClientTLSTerminateEncryptionAfterTLS(t *testing.T) {
	checkGoroutines(t)
	for _, code := range []uint32{codeSSLRequest, codeGSSENCRequest} {
		opts, pool, _ := terminateOpts(t)
		addr, dials := startRelay(t, "127.0.0.1:1", nil, opts)
		c := dialRelay(t, addr)
		if askTLS(t, c, codeSSLRequest) != 'S' {
			t.Fatal("no S")
		}
		tc, err := clientHandshake(c, pool)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tc.Write(startupPacket(code, nil)); err != nil {
			t.Fatal(err)
		}
		fe := pgproto3.NewFrontend(tc, io.Discard)
		m, err := fe.Receive()
		if er, ok := m.(*pgproto3.ErrorResponse); err != nil || !ok || er.Code != "08P01" || er.Severity != "FATAL" || er.Message != "encryption already negotiated" {
			t.Fatalf("code %d: got %#v, %v", code, m, err)
		}
		if _, err := fe.Receive(); err == nil {
			t.Fatal("connection open after FATAL")
		}
		if dials.Load() != 0 {
			t.Fatal("upstream dialed")
		}
	}
}

// TestClientTLSTerminateBufferStuffing: plaintext bytes sent with the SSLRequest,
// before the answer, get FATAL 08P01 in plaintext and no handshake.
func TestClientTLSTerminateBufferStuffing(t *testing.T) {
	checkGoroutines(t)
	opts, _, st := terminateOpts(t)
	addr, dials := startRelay(t, "127.0.0.1:1", nil, opts)
	c := dialRelay(t, addr)
	if _, err := c.Write(append(startupPacket(codeSSLRequest, nil), startupMessage("eve", "db")...)); err != nil {
		t.Fatal(err)
	}
	fe := pgproto3.NewFrontend(c, io.Discard)
	m, err := fe.Receive()
	if er, ok := m.(*pgproto3.ErrorResponse); err != nil || !ok || er.Code != "08P01" || er.Message != "received unencrypted data after encryption request" {
		t.Fatalf("got %#v, %v", m, err)
	}
	if _, err := fe.Receive(); err == nil {
		t.Fatal("connection open after FATAL")
	}
	if st.n() != 0 || dials.Load() != 0 {
		t.Fatal("handshake or upstream dial after stuffing")
	}
}

// TestClientTLSTerminateCancelInsideTLS: a CancelRequest sent inside TLS is
// forwarded to the upstream.
func TestClientTLSTerminateCancelInsideTLS(t *testing.T) {
	checkGoroutines(t)
	got := make(chan []byte, 1)
	up := fakeUpstream(t, func(c net.Conn) {
		b, _ := io.ReadAll(io.LimitReader(c, 1<<10))
		got <- b
	})
	opts, pool, _ := terminateOpts(t)
	// No session tickets, so every raw byte after the handshake is the close.
	opts.ClientTLSConfig.SessionTicketsDisabled = true
	addr, _ := startRelay(t, up, nil, opts)
	c := dialRelay(t, addr)
	if askTLS(t, c, codeSSLRequest) != 'S' {
		t.Fatal("no S")
	}
	rc := &recordConn{Conn: c}
	tc, err := clientHandshake(rc, pool)
	if err != nil {
		t.Fatal(err)
	}
	n := len(rc.read)
	rest := make([]byte, 8)
	binary.BigEndian.PutUint32(rest, 77)
	binary.BigEndian.PutUint32(rest[4:], 0xdeadbeef)
	pkt := startupPacket(codeCancelRequest, rest)
	if _, err := tc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, pkt) {
			t.Fatalf("upstream got %x, want %x", b, pkt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel request not forwarded")
	}
	// The relay ends the TLS session with close_notify, as PostgreSQL does.
	if _, err := io.Copy(io.Discard, tc); err != nil || len(rc.read) == n {
		t.Fatalf("no close_notify after the cancel: %v, %d bytes", err, len(rc.read)-n)
	}
}

// handleOne runs HandleConn on the server end of a loopback pair while
// client drives the other end, and returns HandleConn's error.
func handleOne(t *testing.T, ctx context.Context, opts Options, client func(c net.Conn)) error {
	t.Helper()
	cl, srv := tcpPair(t)
	r := New(func(context.Context) (net.Conn, error) { return nil, errors.New("no upstream") }, nil, opts)
	done := make(chan error, 1)
	go func() { done <- r.HandleConn(ctx, srv, 1) }()
	_ = cl.SetDeadline(time.Now().Add(10 * time.Second))
	client(cl)
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("HandleConn did not return")
		return nil
	}
}

// TestClientTLSTerminateHandshakeFailures: a failed handshake is returned as a
// ClientHandshakeError with its class (none for a probe), never with the
// TLS library's text, and the client gets no FATAL.
func TestClientTLSTerminateHandshakeFailures(t *testing.T) {
	checkGoroutines(t)
	opts, pool, _ := terminateOpts(t)
	for _, c := range []struct {
		name, class string
		client      func(c net.Conn)
	}{
		{"probe", "", func(c net.Conn) {}},
		{"untrusting", "client rejected the certificate (does it trust the snag CA?)", func(c net.Conn) {
			if _, err := clientHandshake(c, x509.NewCertPool()); err == nil {
				t.Error("handshake succeeded without trust")
			}
		}},
		{"alpn", "no common application protocol (ALPN)", func(c net.Conn) {
			if _, err := clientHandshake(c, pool, "h2"); err == nil {
				t.Error("handshake succeeded with ALPN h2 only")
			}
		}},
		{"plaintext", "not TLS", func(c net.Conn) { _, _ = c.Write(startupMessage("a", "b")) }},
		{"half hello", "connection closed", func(c net.Conn) {
			tc := tls.Client(&cutConn{Conn: c, left: 40}, &tls.Config{RootCAs: pool, ServerName: "localhost"})
			_ = tc.Handshake()
		}},
	} {
		var after []byte
		err := handleOne(t, t.Context(), opts, func(cl net.Conn) {
			if askTLS(t, cl, codeSSLRequest) != 'S' {
				t.Fatal("no S")
			}
			c.client(cl)
			if tc, ok := cl.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			after, _ = io.ReadAll(cl)
		})
		var he *adapter.ClientHandshakeError
		if !errors.As(err, &he) || he.Class != c.class {
			t.Errorf("%s: err %v, want class %q", c.name, err, c.class)
		}
		if err != nil && strings.Contains(err.Error(), "tls:") {
			t.Errorf("%s: raw TLS text in %q", c.name, err)
		}
		if bytes.Contains(after, []byte("FATAL")) {
			t.Errorf("%s: client got a FATAL after the handshake failed: %q", c.name, after)
		}
	}
}

// cutConn writes only the first left bytes, then closes.
type cutConn struct {
	net.Conn
	left int
}

func (c *cutConn) Write(p []byte) (int, error) {
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Write(p)
	c.left -= n
	if c.left == 0 {
		c.Conn.Close()
		return n, net.ErrClosed
	}
	return n, err
}

// TestClientTLSTerminateTLSErrorText: a bad record after the handshake, before
// the startup or in the session, ends the connection without the TLS
// library's text in the error or the log.
func TestClientTLSTerminateTLSErrorText(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	opts, pool, _ := terminateOpts(t)
	logger, logged := newCaptureLogger()
	opts.Logger = logger
	badRecord := []byte{0x17, 0x03, 0x03, 0x00, 0x20}
	badRecord = append(badRecord, bytes.Repeat([]byte{0xaa}, 0x20)...)
	for _, inSession := range []bool{false, true} {
		cl, srv := tcpPair(t)
		r := New(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up)
		}, nil, opts)
		done := make(chan error, 1)
		go func() { done <- r.HandleConn(t.Context(), srv, 1) }()
		_ = cl.SetDeadline(time.Now().Add(10 * time.Second))
		if askTLS(t, cl, codeSSLRequest) != 'S' {
			t.Fatal("no S")
		}
		tc, err := clientHandshake(cl, pool)
		if err != nil {
			t.Fatal(err)
		}
		if inSession {
			if _, err := tc.Write(startupMessage("a", "b")); err != nil {
				t.Fatal(err)
			}
			<-got
			fe := pgproto3.NewFrontend(tc, tc)
			for range 2 {
				if _, err := fe.Receive(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := cl.Write(badRecord); err != nil {
			t.Fatal(err)
		}
		select {
		case err = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("HandleConn did not return")
		}
		if err == nil || strings.Contains(err.Error(), "tls:") {
			t.Errorf("session %v: err %v", inSession, err)
		}
	}
	if l := logged(); strings.Contains(l, "tls:") {
		t.Errorf("TLS text logged:\n%s", l)
	}
}

// TestClientTLSTerminateStalledHandshake: a client that gets 'S' and sends nothing
// is let go when the relay is cancelled or the startup timeout passes,
// without an error class.
func TestClientTLSTerminateStalledHandshake(t *testing.T) {
	checkGoroutines(t)
	opts, _, _ := terminateOpts(t)
	ctx, cancel := context.WithCancel(t.Context())
	start := time.Now()
	err := handleOne(t, ctx, opts, func(c net.Conn) {
		if askTLS(t, c, codeSSLRequest) != 'S' {
			t.Fatal("no S")
		}
		time.AfterFunc(100*time.Millisecond, cancel)
	})
	var he *adapter.ClientHandshakeError
	if !errors.As(err, &he) || he.Class != "" || time.Since(start) > 3*time.Second {
		t.Fatalf("cancel: %v after %s", err, time.Since(start))
	}

	opts.StartupTimeout = 200 * time.Millisecond
	start = time.Now()
	err = handleOne(t, t.Context(), opts, func(c net.Conn) {
		if askTLS(t, c, codeSSLRequest) != 'S' {
			t.Fatal("no S")
		}
	})
	if !errors.As(err, &he) || he.Class != "" || time.Since(start) > 3*time.Second {
		t.Fatalf("startup timeout: %v after %s", err, time.Since(start))
	}
}

// TestPGClientTLSTerminate runs pgx over TLS through a terminating relay in
// front of the test server: SCRAM with channel_binding disable and prefer
// works (the upstream leg is plaintext, so the server offers no
// SCRAM-SHA-256-PLUS), require fails at the client, and a statement fault
// applies inside TLS.
func TestPGClientTLSTerminate(t *testing.T) {
	checkGoroutines(t)
	up, err := pgconn.ParseConfig(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	opts, pool, st := terminateOpts(t)
	inj := &testInjector{statement: matchFault("snag_tls_fault")}
	addr, _ := startRelay(t, net.JoinHostPort(up.Host, strconv.Itoa(int(up.Port))), inj, opts)
	e := &relayEnv{addr: addr, cfg: up}
	ctx := tctx(t)
	connect := func(cb string) (*pgx.Conn, error) {
		cfg, err := pgx.ParseConfig(strings.Replace(e.dsn("channel_binding="+cb), "sslmode=disable", "sslmode=require", 1))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Fallbacks = nil
		cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: "localhost"}
		return pgx.ConnectConfig(ctx, cfg)
	}
	for _, cb := range []string{"disable", "prefer"} {
		c, err := connect(cb)
		if err != nil {
			t.Fatalf("channel_binding=%s: %v", cb, err)
		}
		if scalar(t, ctx, c, "SELECT 1") != 1 {
			t.Fatal("SELECT 1")
		}
		_, err = c.Exec(ctx, "SELECT 1 AS snag_tls_fault")
		wantSQLState(t, err, "40001")
		_ = c.Close(ctx)
	}
	if st.n() != 2 {
		t.Fatalf("%d TLS sessions, want 2", st.n())
	}
	if _, err := connect("require"); err == nil || !strings.Contains(err.Error(), "channel binding required but server does not support SCRAM-SHA-256-PLUS") {
		t.Fatalf("channel_binding=require: %v", err)
	}
}

// TestClientTLSTerminateDirectSSLRefused: a client that starts with a ClientHello
// instead of an SSLRequest (direct TLS) gets FATAL 08P01 in plaintext and
// no handshake.
func TestClientTLSTerminateDirectSSLRefused(t *testing.T) {
	checkGoroutines(t)
	opts, pool, st := terminateOpts(t)
	addr, _ := startRelay(t, "127.0.0.1:1", nil, opts)
	c := dialRelay(t, addr)
	rec := &recordConn{Conn: c}
	tc := tls.Client(rec, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"postgresql"}})
	if err := tc.Handshake(); err == nil {
		t.Fatal("direct TLS handshake succeeded")
	}
	fe := pgproto3.NewFrontend(bytes.NewReader(rec.read), io.Discard)
	m, err := fe.Receive()
	if er, ok := m.(*pgproto3.ErrorResponse); err != nil || !ok || er.Code != "08P01" || er.Message != "invalid startup packet length" {
		t.Fatalf("got %#v %v", m, err)
	}
	if st.n() != 0 {
		t.Fatal("handshake ran")
	}
}

// recordConn keeps what it reads.
type recordConn struct {
	net.Conn
	read []byte
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read = append(c.read, p[:n]...)
	return n, err
}

// TestTLSClientConnErrors: after a bad record, reads and writes of a
// terminated client connection fail without the TLS library's text.
func TestTLSClientConnErrors(t *testing.T) {
	cfg, pool := serverTLS(t)
	cl, srv := tcpPair(t)
	_ = cl.SetDeadline(time.Now().Add(10 * time.Second))
	_ = srv.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, err := clientHandshake(cl, pool)
		if err == nil {
			_, err = cl.Write(append([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, bytes.Repeat([]byte{0xaa}, 0x20)...))
		}
		done <- err
	}()
	tc := tls.Server(srv, cfg)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c := tlsClientConn{tc}
	if _, err := c.Read(make([]byte, 64)); err != errClientTLS {
		t.Fatalf("read: %v", err)
	}
	if _, err := c.Write([]byte("x")); err != errClientTLS {
		t.Fatalf("write: %v", err)
	}
	if _, err := tc.Write([]byte("x")); err == nil || !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("the unwrapped write should carry the TLS text: %v", err)
	}
}
