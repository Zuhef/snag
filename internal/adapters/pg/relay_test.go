package pg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// fakeUpstream accepts connections and runs handle on each.
func fakeUpstream(t *testing.T, handle func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return ln.Addr().String()
}

func dialRelay(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func startupPacket(code uint32, rest []byte) []byte {
	b := make([]byte, 8, 8+len(rest))
	binary.BigEndian.PutUint32(b, uint32(8+len(rest)))
	binary.BigEndian.PutUint32(b[4:], code)
	return append(b, rest...)
}

func startupMessage(user, db string) []byte {
	b, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber,
		Parameters: map[string]string{"user": user, "database": db, "application_name": "secret-app"}}).Encode(nil)
	return b
}

// readFatal reads one ErrorResponse from c and checks its code, then
// expects the relay to close the connection.
func readFatal(t *testing.T, c net.Conn, code string) {
	t.Helper()
	fe := pgproto3.NewFrontend(c, io.Discard)
	m, err := fe.Receive()
	if err != nil {
		t.Fatalf("want FATAL %s, got %v", code, err)
	}
	er, ok := m.(*pgproto3.ErrorResponse)
	if !ok || er.Code != code || er.Severity != "FATAL" {
		t.Fatalf("want FATAL %s, got %#v", code, m)
	}
	if _, err := fe.Receive(); err == nil {
		t.Fatal("connection still open after FATAL")
	}
}

// echoBackend completes a trivial login and answers each Query with
// CommandComplete + ReadyForQuery until Terminate.
func echoBackend(t *testing.T, got chan<- pgproto3.FrontendMessage) func(c net.Conn) {
	return func(c net.Conn) {
		be := pgproto3.NewBackend(c, c)
		sm, err := be.ReceiveStartupMessage()
		if err != nil {
			t.Errorf("upstream startup: %v", err)
			return
		}
		got <- sm
		be.Send(&pgproto3.AuthenticationOk{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := be.Flush(); err != nil {
			return
		}
		for {
			m, err := be.Receive()
			if err != nil {
				return
			}
			got <- m
			switch m.(type) {
			case *pgproto3.Query:
				be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 0")})
				be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				_ = be.Flush()
			case *pgproto3.Terminate:
				return
			}
		}
	}
}

func TestStartupDeniesEncryption(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	addr, _ := startRelay(t, up, nil, Options{})
	c := dialRelay(t, addr)
	for _, code := range []uint32{codeGSSENCRequest, codeSSLRequest} {
		if _, err := c.Write(startupPacket(code, nil)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'N' {
			t.Fatalf("encryption request answered %q, %v", b[0], err)
		}
	}
	if _, err := c.Write(startupMessage("alice", "shop")); err != nil {
		t.Fatal(err)
	}
	sm := (<-got).(*pgproto3.StartupMessage)
	if sm.Parameters["user"] != "alice" || sm.Parameters["application_name"] != "secret-app" {
		t.Fatalf("startup not forwarded verbatim: %v", sm.Parameters)
	}
	fe := pgproto3.NewFrontend(c, c)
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
		t.Fatalf("query not forwarded: %#v", q)
	}
	if _, ok := (<-got).(*pgproto3.Terminate); !ok {
		t.Fatal("terminate not forwarded")
	}
}

func TestStartupFaultSkipsUpstream(t *testing.T) {
	checkGoroutines(t)
	inj := &testInjector{startup: func(user, database string) *Fault {
		if user != "bob" || database != "bob" {
			t.Errorf("injector saw user=%q database=%q (database defaults to user)", user, database)
		}
		return &Fault{Error: &ErrorSpec{Severity: "ERROR", SQLState: "57P03", Message: "the database system is starting up"}}
	}}
	addr, dials := startRelay(t, "127.0.0.1:1", inj, Options{})
	c := dialRelay(t, addr)
	b, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "bob"}}).Encode(nil)
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	readFatal(t, c, "57P03")
	if dials.Load() != 0 {
		t.Fatal("upstream dialed")
	}
	inj.startup = func(string, string) *Fault { return &Fault{Terminate: true} }
	c = dialRelay(t, addr)
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	readFatal(t, c, sqlstateAdminShutdown)
}

func TestStartupBadPackets(t *testing.T) {
	checkGoroutines(t)
	addr, dials := startRelay(t, "127.0.0.1:1", nil, Options{})
	cases := []struct {
		name string
		in   []byte
		code string
	}{
		{"short", []byte{0, 0, 0, 3}, sqlstateProtocolViolation},
		{"huge", []byte{0, 0, 0x4e, 0x21}, sqlstateProtocolViolation},
		{"maxint", []byte{0xff, 0xff, 0xff, 0xff}, sqlstateProtocolViolation},
		{"protocol2", startupPacket(2<<16, []byte{0}), sqlstateFeatureNotSupp},
		{"ssl-with-payload", startupPacket(codeSSLRequest, []byte{1, 2, 3, 4}), sqlstateProtocolViolation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialRelay(t, addr)
			if _, err := c.Write(tc.in); err != nil {
				t.Fatal(err)
			}
			readFatal(t, c, tc.code)
		})
	}
	t.Run("repeated-ssl", func(t *testing.T) {
		c := dialRelay(t, addr)
		var b [1]byte
		_, _ = c.Write(startupPacket(codeSSLRequest, nil))
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'N' {
			t.Fatal("first SSLRequest not denied")
		}
		_, _ = c.Write(startupPacket(codeSSLRequest, nil))
		readFatal(t, c, sqlstateProtocolViolation)
	})
	if dials.Load() != 0 {
		t.Fatal("upstream dialed for a bad startup")
	}
}

func TestStartupTimeout(t *testing.T) {
	checkGoroutines(t)
	addr, _ := startRelay(t, "127.0.0.1:1", nil, Options{StartupTimeout: 200 * time.Millisecond})
	c := dialRelay(t, addr)
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent client got data")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("startup timeout not applied")
	}
}

func TestCancelRequestForwarded(t *testing.T) {
	checkGoroutines(t)
	got := make(chan []byte, 4)
	up := fakeUpstream(t, func(c net.Conn) {
		b, _ := io.ReadAll(io.LimitReader(c, 1<<10))
		got <- b
	})
	addr, _ := startRelay(t, up, nil, Options{})
	for _, keyLen := range []int{4, 32, 256} {
		rest := make([]byte, 4+keyLen)
		binary.BigEndian.PutUint32(rest, 4242)
		for i := range keyLen {
			rest[4+i] = byte(i + 1)
		}
		pkt := startupPacket(codeCancelRequest, rest)
		c := dialRelay(t, addr)
		if _, err := c.Write(pkt); err != nil {
			t.Fatal(err)
		}
		// The relay closes the client side once the request is relayed.
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("client got a reply to CancelRequest")
		}
		select {
		case b := <-got:
			if !bytes.Equal(b, pkt) {
				t.Fatalf("upstream got %x, want %x", b, pkt)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancel request not forwarded")
		}
	}
}

func TestPassthroughIsRaw(t *testing.T) {
	checkGoroutines(t)
	up := fakeUpstream(t, func(c net.Conn) {
		buf := make([]byte, 8)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		if binary.BigEndian.Uint32(buf[4:]) != codeSSLRequest {
			t.Errorf("upstream got %x, want SSLRequest", buf)
		}
		_, _ = c.Write([]byte{'S'})
		_, _ = io.Copy(c, c) // echo whatever follows
	})
	addr, _ := startRelay(t, up, &testInjector{statement: matchFault(".")}, Options{ClientTLS: ClientTLSPassthrough})
	c := dialRelay(t, addr)
	if _, err := c.Write(startupPacket(codeSSLRequest, nil)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'S' {
		t.Fatalf("got %q %v", b[0], err)
	}
	payload := []byte("\x16\x03\x01 not really tls, and Q\x00\x00\x00\x09SELECT\x00")
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(c, echo); err != nil || !bytes.Equal(echo, payload) {
		t.Fatalf("passthrough altered bytes: %q %v", echo, err)
	}
}

// selfSigned returns a server certificate for localhost and a pool that
// trusts it.
func selfSigned(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestUpstreamTLS(t *testing.T) {
	checkGoroutines(t)
	cert, pool := selfSigned(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	echo := echoBackend(t, got)
	tlsUp := func(answer byte) func(c net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 8)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if binary.BigEndian.Uint32(buf[4:]) != codeSSLRequest {
				t.Errorf("upstream got %x, want SSLRequest", buf)
				return
			}
			_, _ = c.Write([]byte{answer})
			if answer != 'S' {
				return
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			defer tc.Close()
			if err := tc.Handshake(); err != nil {
				return
			}
			echo(tc)
		}
	}

	t.Run("ok", func(t *testing.T) {
		up := fakeUpstream(t, tlsUp('S'))
		addr, _ := startRelay(t, up, nil, Options{UpstreamTLS: &tls.Config{RootCAs: pool, ServerName: "localhost"}})
		c := dialRelay(t, addr)
		if _, err := c.Write(startupMessage("carol", "db")); err != nil {
			t.Fatal(err)
		}
		if sm := (<-got).(*pgproto3.StartupMessage); sm.Parameters["user"] != "carol" {
			t.Fatalf("startup over TLS: %v", sm.Parameters)
		}
		fe := pgproto3.NewFrontend(c, c)
		for range 2 {
			if _, err := fe.Receive(); err != nil {
				t.Fatal(err)
			}
		}
		fe.Send(&pgproto3.Terminate{})
		_ = fe.Flush()
		<-got
	})
	t.Run("refused", func(t *testing.T) {
		up := fakeUpstream(t, tlsUp('N'))
		addr, _ := startRelay(t, up, nil, Options{UpstreamTLS: &tls.Config{RootCAs: pool, ServerName: "localhost"}})
		c := dialRelay(t, addr)
		_, _ = c.Write(startupMessage("carol", "db"))
		readFatal(t, c, sqlstateUnableToConnect)
	})
	t.Run("untrusted", func(t *testing.T) {
		up := fakeUpstream(t, tlsUp('S'))
		addr, _ := startRelay(t, up, nil, Options{UpstreamTLS: &tls.Config{ServerName: "localhost"}})
		c := dialRelay(t, addr)
		_, _ = c.Write(startupMessage("carol", "db"))
		readFatal(t, c, sqlstateConnectionFailure)
	})
}

func TestUpstreamDown(t *testing.T) {
	checkGoroutines(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	addr, _ := startRelay(t, dead, nil, Options{})
	c := dialRelay(t, addr)
	_, _ = c.Write(startupMessage("dave", "db"))
	readFatal(t, c, sqlstateConnectionFailure)
}

// TestServerShutdown cancels the server while connections are open.
func TestServerShutdown(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Server(ctx, ln, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up)
		}, nil, Options{})
	}()
	idle := dialRelay(t, ln.Addr().String()) // never sends a startup packet
	live := dialRelay(t, ln.Addr().String())
	_, _ = live.Write(startupMessage("erin", "db"))
	<-got
	fe := pgproto3.NewFrontend(live, live)
	for range 2 {
		if _, err := fe.Receive(); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Server did not return after cancel")
	}
	for _, c := range []net.Conn{idle, live} {
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection still open after shutdown")
		}
	}
}

func TestIsCommit(t *testing.T) {
	yes := []string{"COMMIT", "commit", "  commit;", "END", "end transaction", "COMMIT WORK", "/* x /* nested */ */ COMMIT",
		"-- c\nCOMMIT", "commit and chain"}
	no := []string{"", "COMMITTED", "SELECT 1", "COMMIT PREPARED 'x'", "commit  prepared 'x'", "ROLLBACK", "/* unterminated COMMIT",
		"-- COMMIT", "endx", "BEGIN; COMMIT"}
	for _, s := range yes {
		if !isCommit(s) {
			t.Errorf("isCommit(%q) = false", s)
		}
	}
	for _, s := range no {
		if isCommit(s) {
			t.Errorf("isCommit(%q) = true", s)
		}
	}
}

func TestSQLCacheBounds(t *testing.T) {
	c := newSQLCache(3, 20)
	c.put("a", "1234")
	c.put("b", "1234")
	c.put("c", "1234")
	c.put("d", "1234")
	if len(c.m) != 3 {
		t.Fatalf("entries %d", len(c.m))
	}
	if _, ok := c.get("d"); !ok {
		t.Fatal("newest entry evicted")
	}
	c.put("e", strings.Repeat("x", 30))
	if _, ok := c.get("e"); ok {
		t.Fatal("oversized entry stored")
	}
	c.put("f", strings.Repeat("x", 18))
	if c.bytes > 20 {
		t.Fatalf("bytes %d over budget", c.bytes)
	}
	c.del("f")
	if c.bytes != 0 || len(c.m) != 0 {
		t.Fatalf("after delete: %d bytes, %d entries", c.bytes, len(c.m))
	}
}

func TestFrameReaderBounds(t *testing.T) {
	cases := []struct {
		in      []byte
		wantErr error
	}{
		{[]byte{'Q', 0, 0, 0, 3}, errFrameLength},
		{[]byte{'Q', 0x40, 0, 0, 1}, errFrameLength},
		{[]byte{'Q', 0x40, 0, 0, 0}, io.ErrUnexpectedEOF},
		{[]byte{'Q', 0, 0, 0, 4}, nil},
	}
	for _, tc := range cases {
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(tc.in)))
		_, n, err := fr.next()
		if err == nil {
			_, err = fr.readBody(n)
		}
		if !errors.Is(err, tc.wantErr) && !(tc.wantErr == nil && err == nil) {
			t.Errorf("%x: got %v, want %v", tc.in, err, tc.wantErr)
		}
	}
	// A 1 GiB claim backed by 100 KiB allocates in proportion to the data.
	in := append([]byte{'d', 0x40, 0, 0, 0}, make([]byte, 100<<10)...)
	fr := newFrameReader(bufio.NewReader(bytes.NewReader(in)))
	_, n, err := fr.next()
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := fr.readBody(n); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 4<<20 {
		t.Fatalf("allocated %d bytes for 100 KiB of input", d)
	}
}

func TestHandleConnUsesCallerConnID(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	inj := &testInjector{}
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up)
	}
	relay := New(dial, inj, Options{NextConnID: func() uint64 {
		t.Error("NextConnID called by HandleConn")
		return 1
	}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		done <- relay.HandleConn(context.Background(), c, 4242)
	}()
	c := dialRelay(t, ln.Addr().String())
	if _, err := c.Write(startupMessage("alice", "shop")); err != nil {
		t.Fatal(err)
	}
	<-got
	fe := pgproto3.NewFrontend(c, c)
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
	<-got
	<-got
	if err := <-done; err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if len(inj.ids) != 2 || inj.ids[0] != 4242 || inj.ids[1] != 4242 {
		t.Fatalf("injector saw conn IDs %v, want [4242 4242]", inj.ids)
	}
}
