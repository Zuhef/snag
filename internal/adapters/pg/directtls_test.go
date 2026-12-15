package pg

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/adapter"
)

// splitConn sends its first write in two parts, the first byte alone, so
// the relay's first read holds only the 0x16 of the ClientHello.
type splitConn struct {
	net.Conn
	done bool
}

func (c *splitConn) Write(p []byte) (int, error) {
	if c.done || len(p) < 2 {
		return c.Conn.Write(p)
	}
	c.done = true
	if _, err := c.Conn.Write(p[:1]); err != nil {
		return 0, err
	}
	time.Sleep(50 * time.Millisecond)
	n, err := c.Conn.Write(p[1:])
	return n + 1, err
}

// holdConn passes its first write (the ClientHello) through and keeps the
// later ones until flush, so the client's last handshake flight and its
// first records arrive in one write. Later writes pass through.
type holdConn struct {
	net.Conn
	first, flushed bool
	held           []byte
}

func (c *holdConn) Write(p []byte) (int, error) {
	if !c.first || c.flushed {
		c.first = true
		return c.Conn.Write(p)
	}
	c.held = append(c.held, p...)
	return len(p), nil
}

func (c *holdConn) flush() error {
	c.flushed = true
	_, err := c.Conn.Write(c.held)
	return err
}

// captureConn records the first write of a TLS client and fails it.
type captureConn struct {
	net.Conn
	b []byte
}

func (c *captureConn) Write(p []byte) (int, error) {
	c.b = append(c.b, p...)
	return 0, errors.New("captured")
}
func (c *captureConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *captureConn) Close() error             { return nil }
func (c *captureConn) SetDeadline(time.Time) error {
	return nil
}
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// clientHello returns the bytes of a ClientHello offering ALPN postgresql.
func clientHello(t testing.TB) []byte {
	t.Helper()
	c := &captureConn{}
	_ = tls.Client(c, &tls.Config{ServerName: "localhost", NextProtos: []string{"postgresql"}}).Handshake()
	if len(c.b) < 50 || c.b[0] != 0x16 {
		t.Fatalf("no ClientHello captured: %x", c.b)
	}
	return c.b
}

// TestClientTLSTerminateDirect: a client that starts with a ClientHello
// offering ALPN postgresql (direct TLS, no SSLRequest) gets a TLS session,
// also when the ClientHello arrives in pieces or the client sends its
// first records together with its last handshake flight. OnClientHandshake
// runs before the handshake and OnClientTLS after it, before the startup.
func TestClientTLSTerminateDirect(t *testing.T) {
	checkGoroutines(t)
	for _, c := range []struct {
		name string
		wrap func(net.Conn) net.Conn
		alpn []string
	}{
		{"whole", func(c net.Conn) net.Conn { return c }, []string{"postgresql"}},
		{"two protocols", func(c net.Conn) net.Conn { return c }, []string{"h2", "postgresql"}},
		{"split hello", func(c net.Conn) net.Conn { return &splitConn{Conn: c} }, []string{"postgresql"}},
		{"pipelined", func(c net.Conn) net.Conn { return &holdConn{Conn: c} }, []string{"postgresql"}},
	} {
		got := make(chan pgproto3.FrontendMessage, 16)
		up := fakeUpstream(t, echoBackend(t, got))
		opts, pool, st := terminateOpts(t)
		var started atomic.Int32
		opts.OnClientHandshake = func(uint64) {
			if st.n() != 0 {
				t.Errorf("%s: OnClientHandshake after OnClientTLS", c.name)
			}
			started.Add(1)
		}
		inj := &testInjector{}
		addr, _ := startRelay(t, up, inj, opts)
		raw := c.wrap(dialRelay(t, addr))
		tc, err := clientHandshake(raw, pool, c.alpn...)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if p := tc.ConnectionState().NegotiatedProtocol; p != "postgresql" {
			t.Fatalf("%s: ALPN %q", c.name, p)
		}
		if _, err := tc.Write(startupMessage("alice", "shop")); err != nil {
			t.Fatal(err)
		}
		if hc, ok := raw.(*holdConn); ok {
			if err := hc.flush(); err != nil {
				t.Fatal(err)
			}
		}
		if sm := (<-got).(*pgproto3.StartupMessage); sm.Parameters["user"] != "alice" {
			t.Fatalf("%s: startup %v", c.name, sm.Parameters)
		}
		fe := pgproto3.NewFrontend(tc, tc)
		for range 2 {
			if _, err := fe.Receive(); err != nil {
				t.Fatal(err)
			}
		}
		fe.Send(&pgproto3.Query{String: "SELECT 1 AS snag_direct"})
		fe.Send(&pgproto3.Terminate{})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		if q, ok := (<-got).(*pgproto3.Query); !ok || q.String != "SELECT 1 AS snag_direct" {
			t.Fatalf("%s: query %#v", c.name, q)
		}
		if started.Load() != 1 || st.n() != 1 || st.cs[0].NegotiatedProtocol != "postgresql" || st.cs[0].ServerName != "localhost" {
			t.Fatalf("%s: OnClientHandshake %d, OnClientTLS %+v", c.name, started.Load(), st.cs)
		}
		inj.mu.Lock()
		seen := inj.seen
		inj.mu.Unlock()
		if len(seen) != 1 || seen[0] != "SELECT 1 AS snag_direct" {
			t.Fatalf("%s: injector saw %q", c.name, seen)
		}
	}
}

// TestClientTLSTerminateDirectALPN: direct TLS needs ALPN postgresql. A
// client that offers only other protocols fails the handshake; one that
// offers none completes it and is then closed. Both get the ALPN class
// and no Postgres error, and the upstream is never dialed.
func TestClientTLSTerminateDirectALPN(t *testing.T) {
	checkGoroutines(t)
	opts, pool, st := terminateOpts(t)
	var dials atomic.Int32
	r := New(func(context.Context) (net.Conn, error) { dials.Add(1); return nil, errors.New("no upstream") }, nil, opts)
	var classes []string
	for _, alpn := range [][]string{nil, {"h2"}} {
		var after []byte
		var hsErr error
		err := handleWith(t, t.Context(), r, func(cl net.Conn) {
			rec := &recordConn{Conn: cl}
			tc, err := clientHandshake(rec, pool, alpn...)
			hsErr = err
			if err == nil {
				// The relay closes the session at once; nothing but the
				// end of TLS may follow.
				if n, err := tc.Read(make([]byte, 1)); n != 0 || err == nil {
					t.Errorf("ALPN %q: read %d, %v after the handshake", alpn, n, err)
				}
			}
			_ = cl.(*net.TCPConn).CloseWrite()
			rest, _ := io.ReadAll(cl)
			after = append(rec.read, rest...)
		})
		if (alpn == nil) != (hsErr == nil) {
			t.Errorf("ALPN %q: client handshake %v", alpn, hsErr)
		}
		var he *adapter.ClientHandshakeError
		if !errors.As(err, &he) || he.SNI != "localhost" {
			t.Fatalf("ALPN %q: err %v", alpn, err)
		}
		classes = append(classes, he.Class)
		if bytes.Contains(after, []byte("FATAL")) || strings.Contains(err.Error(), "tls:") {
			t.Errorf("ALPN %q: FATAL or TLS text: %q, %v", alpn, after, err)
		}
	}
	// The no-ALPN class is the classifier's class for an ALPN failure.
	if classes[0] != "no common application protocol (ALPN)" || classes[1] != classes[0] {
		t.Fatalf("classes %q", classes)
	}
	if st.n() != 0 || dials.Load() != 0 {
		t.Fatalf("OnClientTLS called %d times, upstream dialed %d times, for refused sessions", st.n(), dials.Load())
	}
}

// TestClientTLSTerminateDirectFailures: a direct handshake that fails is
// classified like any other client handshake, and bytes sent behind the
// ClientHello are never read as plaintext Postgres.
func TestClientTLSTerminateDirectFailures(t *testing.T) {
	checkGoroutines(t)
	opts, _, st := terminateOpts(t)
	hello := clientHello(t)
	for _, c := range []struct {
		name, class string
		send        []byte
	}{
		{"plaintext after the hello", "other", append(append([]byte{}, hello...), startupMessage("eve", "db")...)},
		{"partial hello", "connection closed", hello[:20]},
		{"first byte only", "connection closed", hello[:1]},
	} {
		var after []byte
		err := handleOne(t, t.Context(), opts, func(cl net.Conn) {
			if _, err := cl.Write(c.send); err != nil {
				t.Fatal(err)
			}
			_ = cl.(*net.TCPConn).CloseWrite()
			after, _ = io.ReadAll(cl)
		})
		var he *adapter.ClientHandshakeError
		if !errors.As(err, &he) || he.Class != c.class || strings.Contains(err.Error(), "tls:") {
			t.Errorf("%s: err %v, want class %q", c.name, err, c.class)
		}
		if bytes.Contains(after, []byte("FATAL")) {
			t.Errorf("%s: Postgres error in plaintext: %q", c.name, after)
		}
	}
	// A port probe never reaches the handshake: the relay ends on EOF.
	err := handleOne(t, t.Context(), opts, func(c net.Conn) { c.Close() })
	var he *adapter.ClientHandshakeError
	if errors.As(err, &he) || !adapter.ClientHangup(err) {
		t.Errorf("probe: %v", err)
	}
	if st.n() != 0 {
		t.Fatal("OnClientTLS called")
	}
}

// TestClientTLSTerminateDirectStalled: a client that sends the start of a
// ClientHello and then nothing is let go when the relay is cancelled (no
// class) or when the startup timeout passes (timeout).
func TestClientTLSTerminateDirectStalled(t *testing.T) {
	checkGoroutines(t)
	opts, _, _ := terminateOpts(t)
	hello := clientHello(t)
	ctx, cancel := context.WithCancel(t.Context())
	start := time.Now()
	err := handleOne(t, ctx, opts, func(c net.Conn) {
		if _, err := c.Write(hello[:20]); err != nil {
			t.Fatal(err)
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
		if _, err := c.Write(hello[:20]); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.As(err, &he) || he.Class != "timeout" || time.Since(start) > 3*time.Second {
		t.Fatalf("startup timeout: %v after %s", err, time.Since(start))
	}
}

// TestClientTLSDirectRefusedWithoutTerminate: on a deny relay, and on a
// terminating one without a TLS config, a ClientHello is a bad startup
// packet: FATAL 08P01 in plaintext and no handshake.
func TestClientTLSDirectRefusedWithoutTerminate(t *testing.T) {
	checkGoroutines(t)
	_, pool := serverTLS(t)
	for _, opts := range []Options{{}, {ClientTLS: ClientTLSTerminate}} {
		addr, dials := startRelay(t, "127.0.0.1:1", nil, opts)
		c := dialRelay(t, addr)
		rec := &recordConn{Conn: c}
		tc := tls.Client(rec, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"postgresql"}})
		if err := tc.Handshake(); err == nil {
			t.Fatal("direct TLS handshake succeeded")
		}
		fe := pgproto3.NewFrontend(bytes.NewReader(rec.read), io.Discard)
		m, err := fe.Receive()
		if er, ok := m.(*pgproto3.ErrorResponse); err != nil || !ok || er.Code != "08P01" || er.Message != "invalid startup packet length" {
			t.Fatalf("mode %d: got %#v %v", opts.ClientTLS, m, err)
		}
		if dials.Load() != 0 {
			t.Fatal("upstream dialed")
		}
	}
}
