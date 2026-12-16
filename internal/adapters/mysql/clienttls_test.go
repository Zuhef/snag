package mysql

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// terminateOpts are the Options of a terminating relay whose client leg
// serves srvCfg and whose upstream leg trusts cliCfg's roots. The
// returned record collects the callbacks.
func terminateOpts(srvCfg, cliCfg *tls.Config) (Options, *tlsRecord) {
	rec := &tlsRecord{}
	return Options{
		ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg, UpstreamTLS: cliCfg,
		OnClientHandshake: func(uint64) { rec.started.Add(1) },
		OnClientTLS: func(_ uint64, cs tls.ConnectionState) {
			rec.mu.Lock()
			rec.versions = append(rec.versions, cs.Version)
			rec.mu.Unlock()
		},
	}, rec
}

type tlsRecord struct {
	started  atomic.Int32
	mu       sync.Mutex
	versions []uint16
}

func (r *tlsRecord) done() []uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uint16(nil), r.versions...)
}

// firstWriteConn sends pre together with the first Write, as one write:
// a client whose ClientHello arrives in the same segment as its
// SSLRequest.
type firstWriteConn struct {
	net.Conn
	pre []byte
}

func (c *firstWriteConn) Write(p []byte) (int, error) {
	if c.pre != nil {
		b := append(c.pre, p...)
		c.pre = nil
		if _, err := c.Conn.Write(b); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// clientTLS reads the greeting from cl, checks that it offers TLS, sends
// an SSLRequest with flags and runs the TLS handshake with cfg. With
// oneWrite the SSLRequest and the ClientHello leave in one write.
func clientTLS(t *testing.T, cl net.Conn, cfg *tls.Config, flags uint32, oneWrite bool) *tls.Conn {
	t.Helper()
	_, g := readPkt(t, cl)
	if mustGreeting(g).caps&capSSL == 0 {
		t.Fatalf("the greeting of a terminating relay does not offer TLS: % x", g)
	}
	var c net.Conn = cl
	if oneWrite {
		c = &firstWriteConn{Conn: cl, pre: mysqltest.Packets(1, sslRequest(flags, 0))}
	} else {
		writePkt(t, cl, 1, sslRequest(flags, 0))
	}
	tc := tls.Client(c, cfg)
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return tc
}

// TestMaskGreetingTerminate: a terminating relay offers CLIENT_SSL and
// nothing else that deny masks; deny never offers it.
func TestMaskGreetingTerminate(t *testing.T) {
	for _, caps := range []uint32{mysqldCaps, mariadbCaps} {
		deny, err := maskGreeting(testGreeting(caps, mariadbExt), capAllow)
		if err != nil {
			t.Fatal(err)
		}
		term, err := maskGreeting(testGreeting(caps, mariadbExt), capAllow|capSSL)
		if err != nil {
			t.Fatal(err)
		}
		if deny.offered&capSSL != 0 || term.offered != deny.offered|capSSL || term.extOff != deny.extOff {
			t.Fatalf("caps %#x: deny %#x, terminate %#x", caps, deny.offered, term.offered)
		}
	}
}

// TestRelayTerminateTLSClient terminates a client's TLS after its
// SSLRequest: the handshake response arrives inside TLS at seq 2 and
// reaches the server at seq 2 after snag's own SSLRequest, so the two legs
// keep the same sequence ids. caching_sha2_password full authentication
// then works: the client sends its password in cleartext inside TLS, and
// the server receives it inside TLS. Over TLS 1.2 and 1.3, with the
// ClientHello in its own write or in the SSLRequest's.
func TestRelayTerminateTLSClient(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	for _, c := range []struct {
		name      string
		caps, ext uint32
		flags     uint32
		cext      uint32
		eff, eext uint32
		version   uint16
		oneWrite  bool
	}{
		{"mysqld TLS 1.3", mysqldCaps, 0, cliCaps | capSSL, 0, cliCaps&^(1<<27) | capSSL, 0, tls.VersionTLS13, false},
		{"mysqld TLS 1.2 one write", mysqldCaps, 0, cliCaps | capSSL, 0, cliCaps&^(1<<27) | capSSL, 0, tls.VersionTLS12, true},
		{"mariadb TLS 1.3 one write", mariadbCaps, mariadbExt, 0x001aa284 | capSSL, 0x8 | 0x2, 0x001aa284 | capSSL, 0x8, tls.VersionTLS13, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts, rec := terminateOpts(srvCfg, cliCfg)
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, opts)
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			ccfg := cliCfg.Clone()
			ccfg.MaxVersion = c.version
			done := make(chan *tls.Conn, 1)
			go func() { done <- clientTLS(t, cl, ccfg, c.flags, c.oneWrite) }()
			writePkt(t, up, 0, testGreeting(c.caps, c.ext))
			tc := <-done
			if tc == nil {
				return
			}
			ctr := bufio.NewReader(tc)
			writePkt(t, tc, 2, testResponse(c.flags, c.cext))
			if seq, p := readPkt(t, up); seq != 1 || !bytes.Equal(p, sslRequest(c.eff, c.eext)) {
				t.Fatalf("snag's SSLRequest %d % x", seq, p)
			}
			stc := tls.Server(up, srvCfg)
			if err := stc.Handshake(); err != nil {
				t.Fatal(err)
			}
			sbr := bufio.NewReader(stc)
			if seq, p := readPkt(t, sbr); seq != 2 || !bytes.Equal(p, testResponse(c.eff, c.eext)) {
				t.Fatalf("server got response %d\n% x\nwant\n% x", seq, p, testResponse(c.eff, c.eext))
			}
			if rec.started.Load() != 1 || len(rec.done()) != 1 || rec.done()[0] != c.version {
				t.Fatalf("handshakes started %d, done %x", rec.started.Load(), rec.done())
			}
			// Full authentication: same sequence ids on both legs.
			writePkt(t, stc, 3, []byte{0x01, 0x04})
			if seq, p := readPkt(t, ctr); seq != 3 || !bytes.Equal(p, []byte{1, 4}) {
				t.Fatalf("client got %d % x", seq, p)
			}
			writePkt(t, tc, 4, []byte("secret\x00"))
			if seq, p := readPkt(t, sbr); seq != 4 || string(p) != "secret\x00" {
				t.Fatalf("server got %d %q", seq, p)
			}
			writePkt(t, stc, 5, mysqltest.OK(0, 0, 2, 0))
			if seq, p := readPkt(t, ctr); seq != 5 || p[0] != 0 {
				t.Fatalf("client got %d % x", seq, p)
			}
			writePkt(t, tc, 0, []byte("\x03SELECT 1"))
			if seq, p := readPkt(t, sbr); seq != 0 || string(p) != "\x03SELECT 1" {
				t.Fatalf("server got %d %q", seq, p)
			}
			writePkt(t, stc, 1, mysqltest.OK(0, 0, 2, 0))
			if seq, _ := readPkt(t, ctr); seq != 1 {
				t.Fatalf("client got seq %d", seq)
			}
			tc.Close()
			expectEOF(t, sbr, "server")
			stc.Close()
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestRelayTerminatePlaintextClient: a client that does not ask for TLS
// continues in plaintext on a terminating relay, one sequence id apart
// from the server as with deny and tls.upstream; caching_sha2 full
// authentication then fails with the hint.
func TestRelayTerminatePlaintextClient(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	for _, full := range []bool{false, true} {
		opts, rec := terminateOpts(srvCfg, cliCfg)
		dial, ups := fakeUpstream(t)
		addr, res := startRelay(t, dial, nil, opts)
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		if _, g := readPkt(t, cl); mustGreeting(g).caps&capSSL == 0 {
			t.Fatal("no TLS offered")
		}
		writePkt(t, cl, 1, testResponse(cliCaps, 0))
		eff := uint32(cliCaps &^ (1 << 27))
		if seq, p := readPkt(t, up); seq != 1 || !bytes.Equal(p, sslRequest(eff|capSSL, 0)) {
			t.Fatalf("snag's SSLRequest %d % x", seq, p)
		}
		stc := tls.Server(up, srvCfg)
		if err := stc.Handshake(); err != nil {
			t.Fatal(err)
		}
		sbr := bufio.NewReader(stc)
		if seq, p := readPkt(t, sbr); seq != 2 || !bytes.Equal(p, testResponse(eff|capSSL, 0)) {
			t.Fatalf("server got %d % x", seq, p)
		}
		if full {
			writePkt(t, stc, 3, []byte{0x01, 0x04})
			if seq, p := readPkt(t, cl); seq != 2 || !bytes.Equal(p, []byte{1, 4}) {
				t.Fatalf("client got %d % x", seq, p)
			}
			writePkt(t, cl, 3, []byte{0x02})
			if seq, p := readPkt(t, sbr); seq != 4 || !bytes.Equal(p, []byte{2}) {
				t.Fatalf("server got %d % x", seq, p)
			}
			writePkt(t, stc, 5, mysqltest.Err(1045, "28000", "Access denied"))
			if seq, _ := readPkt(t, cl); seq != 4 {
				t.Fatalf("client got seq %d", seq)
			}
			if err := result(t, res); err != ErrFullAuthTLS {
				t.Fatalf("HandleConn: %v", err)
			}
			continue
		}
		writePkt(t, stc, 3, mysqltest.OK(0, 0, 2, 0))
		if seq, p := readPkt(t, cl); seq != 2 || p[0] != 0 {
			t.Fatalf("client got %d % x", seq, p)
		}
		writePkt(t, cl, 0, []byte("\x03SELECT 1"))
		if seq, p := readPkt(t, sbr); seq != 0 || string(p) != "\x03SELECT 1" {
			t.Fatalf("server got %d %q", seq, p)
		}
		writePkt(t, stc, 1, mysqltest.OK(0, 0, 2, 0))
		if seq, _ := readPkt(t, cl); seq != 1 {
			t.Fatalf("client got seq %d", seq)
		}
		cl.Close()
		expectEOF(t, sbr, "server")
		stc.Close()
		if err := result(t, res); err != nil || rec.started.Load() != 0 {
			t.Fatalf("HandleConn %v, handshakes %d", err, rec.started.Load())
		}
	}
}

// TestRelayTerminateRefusals: data sent with the SSLRequest, an SSLRequest
// that is not 32 bytes and a second SSLRequest inside TLS are refused with
// an ERR (in plaintext before TLS, inside TLS after it) and never reach
// the server.
func TestRelayTerminateRefusals(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	req := sslRequest(cliCaps|capSSL, 0)
	for _, c := range []struct {
		name   string
		raw    []byte // client bytes after the greeting, in one write
		second bool   // a second SSLRequest inside TLS
	}{
		{"stuffed", append(mysqltest.Packets(1, req), mysqltest.Packets(2, testResponse(cliCaps|capSSL, 0))...), false},
		{"stuffed one byte", append(mysqltest.Packets(1, req), 0), false},
		{"long SSLRequest", mysqltest.Packets(1, append(req, 0)), false},
		{"second SSLRequest", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts, rec := terminateOpts(srvCfg, cliCfg)
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, opts)
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
			var rd io.Reader = cl
			want := byte(2)
			if c.second {
				tc := clientTLS(t, cl, cliCfg, cliCaps|capSSL, false)
				writePkt(t, tc, 2, req)
				rd, want = tc, 3
			} else {
				readPkt(t, cl)
				if _, err := cl.Write(c.raw); err != nil {
					t.Fatal(err)
				}
			}
			seq, p := readPkt(t, rd)
			if seq != want || errno(p) != 1043 || string(p[3:9]) != "#08S01" || !strings.Contains(string(p), "TLS") {
				t.Fatalf("client got %d %q", seq, p)
			}
			expectEOF(t, rd, "client")
			expectEOF(t, up, "server")
			err := result(t, res)
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("HandleConn: %v", err)
			}
			if started := rec.started.Load(); started != map[bool]int32{false: 0, true: 1}[c.second] {
				t.Fatalf("handshakes started %d", started)
			}
		})
	}
}

// TestRelayTerminateHandshakeFailures: a failed client handshake ends the
// connection with an *adapter.ClientHandshakeError naming its class only,
// an empty class for a client that leaves before its ClientHello; nothing
// is sent to the server after the greeting.
func TestRelayTerminateHandshakeFailures(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	req := mysqltest.Packets(1, sslRequest(cliCaps|capSSL, 0))
	for _, c := range []struct {
		name  string
		run   func(t *testing.T, cl net.Conn)
		class string
	}{
		{"untrusted", func(t *testing.T, cl net.Conn) {
			_, _ = cl.Write(req)
			_ = tls.Client(cl, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "127.0.0.1"}).Handshake()
		}, "client rejected the certificate (does it trust the snag CA?)"},
		{"not TLS", func(t *testing.T, cl net.Conn) {
			_, _ = cl.Write(req)
			time.Sleep(50 * time.Millisecond)
			_, _ = cl.Write(mysqltest.Packets(2, testResponse(cliCaps, 0)))
		}, "not TLS"},
		{"complete bogus record with the SSLRequest", func(t *testing.T, cl net.Conn) {
			_, _ = cl.Write(append(append([]byte{}, req...), 0x16, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef))
		}, "other"},
		{"partial record with the SSLRequest, then close", func(t *testing.T, cl net.Conn) {
			_, _ = cl.Write(append(append([]byte{}, req...), 0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x02))
			cl.(*net.TCPConn).CloseWrite()
		}, "connection closed"},
		{"probe", func(t *testing.T, cl net.Conn) {
			_, _ = cl.Write(req)
			cl.(*net.TCPConn).CloseWrite()
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts, _ := terminateOpts(srvCfg, cliCfg)
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, opts)
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
			readPkt(t, cl)
			c.run(t, cl)
			var he *adapter.ClientHandshakeError
			if err := result(t, res); !errors.As(err, &he) || he.Class != c.class || strings.Contains(err.Error(), "tls:") {
				t.Fatalf("HandleConn: %v", err)
			}
			expectEOF(t, up, "server")
		})
	}
}

// TestRelayTerminateUpstreamGivesUp: a server that ends the connection
// phase (its connect_timeout) while the client's TLS handshake runs gets
// the connection closed without a plaintext byte inside the handshake; the
// handshake is reported as a timeout once the client sent part of it, and
// with an empty class (no event) when it sent nothing after the
// SSLRequest. A plaintext packet sent with the SSLRequest whose first byte
// is that of a TLS handshake record goes to the handshake and is never
// read as a packet. After the handshake the server's error packet reaches
// the client inside TLS.
func TestRelayTerminateUpstreamGivesUp(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	timeout := mysqltest.Err(1159, "08S01", "Got timeout reading communication packets")
	// A 278-byte packet: its header 16 01 00 02 reads as a TLS record.
	stuffed := mysqltest.Packets(2, append(testResponse(cliCaps, 0), make([]byte, 0x116-len(testResponse(cliCaps, 0)))...))
	for _, c := range []struct {
		name  string
		after []byte // sent with the SSLRequest
		class string
	}{
		{"partial ClientHello", []byte{0x16, 0x03, 0x01, 0x00, 0x80}, "timeout"},
		{"stuffed packet", stuffed, "timeout"},
		{"nothing", nil, ""},
	} {
		for _, withErr := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s error packet %v", c.name, withErr), func(t *testing.T) {
				opts, rec := terminateOpts(srvCfg, cliCfg)
				dial, ups := fakeUpstream(t)
				addr, res := startRelay(t, dial, nil, opts)
				cl := dialRelay(t, addr)
				up := accept(t, ups)
				writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
				readPkt(t, cl)
				_, _ = cl.Write(append(mysqltest.Packets(1, sslRequest(cliCaps|capSSL, 0)), c.after...))
				time.Sleep(50 * time.Millisecond)
				if withErr {
					writePkt(t, up, 1, timeout)
				}
				up.Close()
				expectEOF(t, cl, "client")
				var he *adapter.ClientHandshakeError
				if err := result(t, res); !errors.As(err, &he) || he.Class != c.class {
					t.Fatalf("HandleConn: %v", err)
				}
				if rec.started.Load() != 1 || len(rec.done()) != 0 {
					t.Fatalf("handshakes started %d, done %d", rec.started.Load(), len(rec.done()))
				}
			})
		}
	}
	t.Run("after the handshake", func(t *testing.T) {
		opts, rec := terminateOpts(srvCfg, cliCfg)
		dial, ups := fakeUpstream(t)
		addr, res := startRelay(t, dial, nil, opts)
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		done := make(chan *tls.Conn, 1)
		go func() { done <- clientTLS(t, cl, cliCfg, cliCaps|capSSL, true) }()
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		tc := <-done
		// With TLS 1.3 the client is done before the relay read its
		// Finished; wait for the relay's side.
		for end := time.Now().Add(5 * time.Second); len(rec.done()) == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the relay did not finish the handshake")
			}
		}
		writePkt(t, up, 1, timeout)
		up.Close()
		if seq, p := readPkt(t, tc); seq != 1 || !bytes.Equal(p, timeout) {
			t.Fatalf("client got %d % x", seq, p)
		}
		expectEOF(t, tc, "client")
		if err := result(t, res); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
	})
}

// tlsSession logs a TLS client in through a terminating relay with inj.
// It returns the client's TLS conn, the raw conn under it, the server's
// TLS conn and the relay's result.
func tlsSession(t *testing.T, opts Options, inj Injector, srvCfg, cliCfg *tls.Config) (*tls.Conn, *recordConn, *tls.Conn, <-chan error) {
	t.Helper()
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, inj, opts)
	raw := &recordConn{Conn: dialRelay(t, addr)}
	up := accept(t, ups)
	done := make(chan *tls.Conn, 1)
	go func() { done <- clientTLS(t, raw, cliCfg, cliCaps|capSSL, false) }()
	writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
	tc := <-done
	if tc == nil {
		t.FailNow()
	}
	writePkt(t, tc, 2, testResponse(cliCaps|capSSL, 0))
	readPkt(t, up) // snag's SSLRequest
	stc := tls.Server(up, srvCfg)
	if err := stc.Handshake(); err != nil {
		t.Fatal(err)
	}
	readPkt(t, stc)
	writePkt(t, stc, 3, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, tc)
	return tc, raw, stc, res
}

// TestRelayTerminateFaultOverTLS: a terminated statement on a TLS session
// closes the client below TLS, so not even a close_notify reaches it.
func TestRelayTerminateFaultOverTLS(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	opts, _ := terminateOpts(srvCfg, cliCfg)
	inj := &recordInjector{fault: func(StatementInfo) *Fault { return &Fault{Terminate: true} }}
	tc, raw, stc, res := tlsSession(t, opts, inj, srvCfg, cliCfg)
	before := len(raw.bytes())
	writePkt(t, tc, 0, []byte("\x03SELECT 1"))
	expectEOF(t, stc, "server")
	_, _ = io.Copy(io.Discard, tc)
	if n := len(raw.bytes()) - before; n != 0 {
		t.Fatalf("the client got %d bytes after the terminated statement", n)
	}
	if err := result(t, res); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if _, outs := inj.seen(); len(outs) != 1 || outs[0].Kind != OutcomeTerminated {
		t.Fatalf("outcomes %+v", outs)
	}
}

// TestRelayTerminateTLSErrorText: a bad TLS record from the client after
// the handshake, before its handshake response or in the session, ends the
// connection with an error that carries no TLS library text, and none is
// logged.
func TestRelayTerminateTLSErrorText(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	bad := append([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, bytes.Repeat([]byte{0xaa}, 0x20)...)
	for _, inSession := range []bool{false, true} {
		var logs bytes.Buffer
		opts, _ := terminateOpts(srvCfg, cliCfg)
		opts.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		var raw net.Conn
		var res <-chan error
		if inSession {
			_, rc, _, r := tlsSession(t, opts, nil, srvCfg, cliCfg)
			raw, res = rc, r
		} else {
			dial, ups := fakeUpstream(t)
			addr, r := startRelay(t, dial, nil, opts)
			raw, res = dialRelay(t, addr), r
			up := accept(t, ups)
			done := make(chan *tls.Conn, 1)
			go func() { done <- clientTLS(t, raw, cliCfg, cliCaps|capSSL, false) }()
			writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
			<-done
		}
		if _, err := raw.Write(bad); err != nil {
			t.Fatal(err)
		}
		if err := result(t, res); err != errClientTLSConn {
			t.Errorf("session %v: HandleConn %v", inSession, err)
		}
		if strings.Contains(logs.String(), "tls:") {
			t.Errorf("session %v: TLS text logged:\n%s", inSession, logs.String())
		}
	}
}

// TestRelayTerminateNeedsUpstreamTLS: a terminating relay without
// UpstreamTLS or ClientTLSConfig refuses every connection before dialing.
func TestRelayTerminateNeedsUpstreamTLS(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	for _, opts := range []Options{
		{ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg},
		{ClientTLS: ClientTLSTerminate, UpstreamTLS: cliCfg},
	} {
		var dials atomic.Int32
		dial := func(context.Context) (net.Conn, error) { dials.Add(1); return nil, errors.New("dialed") }
		addr, res := startRelay(t, dial, nil, opts)
		cl := dialRelay(t, addr)
		expectFirstErr(t, cl, 1043, "terminate")
		if err := result(t, res); err != errTerminateNoTLS || dials.Load() != 0 {
			t.Fatalf("HandleConn %v after %d dials", err, dials.Load())
		}
	}
}

// recordConn keeps every byte read from it.
type recordConn struct {
	net.Conn
	mu  sync.Mutex
	got []byte
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.got = append(c.got, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.got)
}

// TestRelayNoCleartextPasswordOnPlaintextUpstream: whatever the client
// TLS mode and upstream TLS, the password a client sends in cleartext
// after AuthMoreData 0x04 (which it does only on a TLS leg) never crosses
// the upstream wire in the clear: a terminating relay without upstream TLS
// never dials, and with it the password travels inside TLS. A client on a
// plaintext leg asks for the server's key instead.
func TestRelayNoCleartextPasswordOnPlaintextUpstream(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	const secret = "cleartext-secret-4c0d"
	for _, c := range []struct {
		name       string
		opts       Options
		clientTLS  bool
		neverDials bool
	}{
		{"deny, plaintext upstream", Options{}, false, false},
		{"deny, upstream TLS", Options{UpstreamTLS: cliCfg}, false, false},
		{"terminate, TLS client", Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg, UpstreamTLS: cliCfg}, true, false},
		{"terminate, plaintext client", Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg, UpstreamTLS: cliCfg}, false, false},
		{"terminate without upstream TLS", Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dial, ups := fakeUpstream(t)
			var dials atomic.Int32
			addr, res := startRelay(t, func(ctx context.Context) (net.Conn, error) { dials.Add(1); return dial(ctx) }, nil, c.opts)
			cl := dialRelay(t, addr)
			if c.neverDials {
				expectFirstErr(t, cl, 1043, "terminate")
				if err := result(t, res); err == nil || dials.Load() != 0 {
					t.Fatalf("HandleConn %v after %d dials", err, dials.Load())
				}
				return
			}
			up := &recordConn{Conn: accept(t, ups)}
			var crw io.ReadWriter = cl
			cseq := byte(2)
			type leg struct {
				rw  io.ReadWriter
				seq byte
			}
			srv := make(chan leg, 1)
			go func() {
				greet := testGreeting(mysqldCaps, 0)
				if c.opts.UpstreamTLS == nil {
					writePkt(t, up, 0, greet)
					readPkt(t, up)
					srv <- leg{up, 2}
					return
				}
				writePkt(t, up, 0, greet)
				readPkt(t, up) // snag's SSLRequest
				stc := tls.Server(up, srvCfg)
				if err := stc.Handshake(); err != nil {
					t.Error(err)
					srv <- leg{}
					return
				}
				br := bufio.NewReader(stc)
				readPkt(t, br)
				srv <- leg{struct {
					io.Reader
					io.Writer
				}{br, stc}, 3}
			}()
			if c.clientTLS {
				crw, cseq = clientTLS(t, cl, cliCfg, cliCaps|capSSL, true), 3
				writePkt(t, crw, 2, testResponse(cliCaps|capSSL, 0))
			} else {
				readPkt(t, cl)
				writePkt(t, cl, 1, testResponse(cliCaps, 0))
			}
			s := <-srv
			if s.rw == nil {
				return
			}
			writePkt(t, s.rw, s.seq, []byte{0x01, 0x04})
			if _, p := readPkt(t, crw); !bytes.Equal(p, []byte{1, 4}) {
				t.Fatalf("client got % x", p)
			}
			// The client's answer: the password on a TLS leg, a key
			// request otherwise.
			answer := []byte{0x02}
			if c.clientTLS {
				answer = []byte(secret + "\x00")
			}
			writePkt(t, crw, cseq+1, answer)
			if _, p := readPkt(t, s.rw); !bytes.Equal(p, answer) {
				t.Fatalf("server got %q, want %q", p, answer)
			}
			if bytes.Contains(up.bytes(), []byte(secret)) {
				t.Fatal("the password crossed the upstream wire in cleartext")
			}
			cl.Close()
			up.Close()
			_ = result(t, res)
		})
	}
}
