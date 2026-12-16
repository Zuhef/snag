package mysql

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
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

const testIO = 5 * time.Second

// startRelay serves HandleConn on a fresh 127.0.0.1 listener. Each
// connection's result arrives on the returned channel.
func startRelay(t *testing.T, dial DialFunc, inj Injector, opts Options) (addr string, results <-chan error) {
	t.Helper()
	return startRelayCtx(t, context.Background(), dial, inj, opts)
}

// startRelayCtx is startRelay with connections served under ctx.
func startRelayCtx(t *testing.T, ctx context.Context, dial DialFunc, inj Injector, opts Options) (addr string, results <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	res := make(chan error, 64)
	chk := &checkInjector{t: t, inj: inj, open: map[uint64]int{}}
	if inj == nil {
		chk.inj = nopInjector{}
	}
	r := New(dial, chk, opts)
	var wg sync.WaitGroup
	var ids atomic.Uint64
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := ids.Add(1)
			wg.Go(func() {
				err := r.HandleConn(ctx, c, id)
				chk.ended(id)
				res <- err
			})
		}
	})
	t.Cleanup(func() { cancel(); ln.Close(); wg.Wait() })
	return ln.Addr().String(), res
}

func dialAddr(addr string) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// fakeUpstream listens on 127.0.0.1 and hands each accepted connection
// to the test.
func fakeUpstream(t *testing.T) (DialFunc, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			ch <- c
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return dialAddr(ln.Addr().String()), ch
}

func accept(t *testing.T, ch <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-ch:
		_ = c.SetDeadline(time.Now().Add(testIO))
		return c
	case <-time.After(testIO):
		t.Fatal("the relay did not dial the upstream")
		return nil
	}
}

func dialRelay(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(testIO))
	t.Cleanup(func() { c.Close() })
	return c
}

func result(t *testing.T, res <-chan error) error {
	t.Helper()
	select {
	case err := <-res:
		return err
	case <-time.After(testIO):
		t.Fatal("HandleConn did not return")
		return nil
	}
}

func readPkt(t *testing.T, r io.Reader) (byte, []byte) {
	t.Helper()
	seq, p, err := mysqltest.ReadPacket(r)
	if err != nil {
		t.Fatalf("read packet: %v", err)
	}
	return seq, p
}

func writePkt(t *testing.T, w io.Writer, seq byte, p []byte) {
	t.Helper()
	if _, err := mysqltest.WritePacket(w, seq, p); err != nil {
		t.Fatalf("write packet: %v", err)
	}
}

// expectEOF checks that c sends nothing more before closing.
func expectEOF(t *testing.T, c io.Reader, who string) {
	t.Helper()
	if b, err := io.ReadAll(c); len(b) > 0 || (err != nil && !benign(err)) {
		t.Fatalf("%s received % x (%v), want nothing", who, b, err)
	}
}

const (
	mysqldCaps    = mysqltest.ServerCaps // 0xdfffffff
	mariadbCaps   = 0x81fffffe
	mariadbExt    = 0x1d
	cliCaps       = 0x19bfa285 // the stock mysql client 8.0
	testScramble1 = "abcdefgh"
	testScramble2 = "ijklmnopqrst"
)

// testGreeting returns a HandshakeV10 payload offering caps (and ext in
// bytes 28-31 of the reserved block when caps lacks CLIENT_MYSQL).
func testGreeting(caps, ext uint32) []byte {
	g := append([]byte{10}, "8.0.46-test\x00"...)
	g = append(append(g, 7, 0, 0, 0), testScramble1+"\x00"...)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = binary.LittleEndian.AppendUint16(append(g, 255), 2)
	g = append(binary.LittleEndian.AppendUint16(g, uint16(caps>>16)), 21, 0, 0, 0, 0, 0, 0)
	if caps&capLongPassword == 0 {
		g = binary.LittleEndian.AppendUint32(g, ext)
	} else {
		g = append(g, 0, 0, 0, 0)
	}
	return append(g, testScramble2+"\x00mysql_native_password\x00"...)
}

// testResponse returns a HandshakeResponse41 with flags and extended
// flags, user root, a 20-byte auth response and the native plugin.
func testResponse(flags, ext uint32) []byte {
	p := binary.LittleEndian.AppendUint32(nil, flags)
	p = append(binary.LittleEndian.AppendUint32(p, 1<<24), 45)
	p = binary.LittleEndian.AppendUint32(append(p, make([]byte, 19)...), ext)
	p = append(p, "root\x00"...)
	p = append(append(p, 20), bytes.Repeat([]byte{0xA5}, 20)...)
	return append(p, "mysql_native_password\x00"...)
}

// login sends greeting from up, checks what the client receives, then
// sends resp from the client and returns what the upstream received.
func login(t *testing.T, cl, up net.Conn, greet, resp []byte) (seq byte, got []byte) {
	t.Helper()
	writePkt(t, up, 0, greet)
	readPkt(t, cl)
	writePkt(t, cl, 1, resp)
	return readPkt(t, up)
}

func TestOptionsWithDefaults(t *testing.T) {
	type ints struct{ outstand, inspect, stmts, stmtBytes, savedTypes int }
	for _, tc := range []struct {
		in      Options
		start   time.Duration
		connect time.Duration
		ints
	}{
		{Options{}, 60 * time.Second, 30 * time.Second, ints{1024, 0xFFFFFE, 4096, 8 << 20, 1 << 20}},
		{Options{StartupTimeout: -1, ConnectTimeout: -1, MaxOutstanding: -1, MaxInspectBytes: -1, MaxStatements: -1, MaxStatementBytes: -1, MaxSavedTypeBytes: -1},
			60 * time.Second, 30 * time.Second, ints{1024, 0xFFFFFE, 4096, 8 << 20, 1 << 20}},
		{Options{StartupTimeout: time.Second, ConnectTimeout: 2 * time.Second, MaxOutstanding: 8, MaxInspectBytes: 100, MaxStatements: 3, MaxStatementBytes: 1000, MaxSavedTypeBytes: 7},
			time.Second, 2 * time.Second, ints{8, 100, 3, 1000, 7}},
		{Options{StartupTimeout: time.Hour, ConnectTimeout: time.Hour, MaxOutstanding: 1 << 20, MaxInspectBytes: 1 << 30, MaxStatements: 1 << 20, MaxStatementBytes: 1 << 30, MaxSavedTypeBytes: 1 << 30},
			10 * time.Minute, 10 * time.Minute, ints{1024, 0xFFFFFE, 4096, 8 << 20, 1 << 20}},
	} {
		o := tc.in.withDefaults()
		got := ints{o.MaxOutstanding, o.MaxInspectBytes, o.MaxStatements, o.MaxStatementBytes, o.MaxSavedTypeBytes}
		if o.StartupTimeout != tc.start || o.ConnectTimeout != tc.connect || got != tc.ints || o.Logger == nil {
			t.Errorf("%+v -> startup %v connect %v limits %+v logger %v", tc.in, o.StartupTimeout, o.ConnectTimeout, got, o.Logger)
		}
	}
}

func TestMaskGreeting(t *testing.T) {
	for _, tc := range []struct {
		name       string
		caps, ext  uint32
		offered    uint32
		extOffered uint32
	}{
		// SSL (11), compression (5, 26), bit 14, optional metadata (25),
		// query attributes (27) and the capability extension (29) go.
		{"mysqld", mysqldCaps, 0, 0xdfffffff &^ (1<<5 | 1<<11 | 1<<14 | 1<<25 | 1<<26 | 1<<27 | 1<<29), 0},
		// MariaDB keeps extended metadata (bit 3) only.
		{"mariadb", mariadbCaps, mariadbExt, 0x81fffffe &^ (1<<5 | 1<<11 | 1<<14 | 1<<25 | 1<<26 | 1<<27 | 1<<29), 0x8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := testGreeting(tc.caps, tc.ext)
			p := bytes.Clone(orig)
			g, err := maskGreeting(p, capAllow)
			if err != nil {
				t.Fatal(err)
			}
			if g.caps != tc.caps || g.offered != tc.offered || g.extOff != tc.extOffered || g.mariadb != (tc.ext != 0) {
				t.Fatalf("got %+v", g)
			}
			if want := testGreeting(tc.offered, tc.extOffered); !bytes.Equal(p, want) {
				t.Fatalf("masked greeting\n% x\nwant\n% x", p, want)
			}
		})
	}
}

func TestMaskGreetingRefusals(t *testing.T) {
	good := testGreeting(mysqldCaps, 0)
	v9 := bytes.Clone(good)
	v9[0] = 9
	no41 := testGreeting(mysqldCaps&^capProtocol41, 0)
	at := bytes.IndexByte(good, 0) + 14
	for name, p := range map[string][]byte{
		"empty": {}, "version 9": v9, "no protocol 4.1": no41,
		"no version end": good[:8], "short lower flags": good[:at+1], "short fixed part": good[:at+17],
	} {
		if _, err := maskGreeting(p, capAllow); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, p := range [][]byte{v9, no41} {
		if _, err := maskGreeting(p, capAllow); err != errPre41 {
			t.Errorf("% x: %v, want the pre-4.1 error", p[:2], err)
		}
	}
}

func mustMask(t *testing.T, caps, ext uint32) greeting {
	t.Helper()
	g, err := maskGreeting(testGreeting(caps, ext), capAllow)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestCheckResponse(t *testing.T) {
	my, maria := mustMask(t, mysqldCaps, 0), mustMask(t, mariadbCaps, mariadbExt)
	for _, tc := range []struct {
		name             string
		g                greeting
		flags, ext       uint32
		wantEff, wantExt uint32
	}{
		// The stock mysql client asserts query attributes unoffered: cleared.
		{"cli on mysqld", my, cliCaps, 0, cliCaps &^ (1 << 27), 0},
		// Against MariaDB it also asserts CLIENT_MYSQL and MFA, neither
		// offered: cleared, and the filler in 28-31 stays zero.
		{"cli on mariadb", maria, cliCaps, 0, cliCaps &^ (1<<0 | 1<<27 | 1<<28), 0},
		{"mysqlnd on mariadb", maria, 0x001aa285, 0, 0x001aa284, 0},
		// CLIENT_MYSQL set: bytes 28-31 are filler, written as zero.
		{"mysql client filler on mariadb", maria, cliCaps, 0x8, cliCaps &^ (1<<0 | 1<<27 | 1<<28), 0},
		{"mariadb ext", maria, 0x001aa284, 0x8 | 0x2, 0x001aa284, 0x8},
		{"local files and deprecate eof unoffered", mustMask(t, mysqldCaps&^(capLocalFiles|capDeprecateEOF), 0), cliCaps, 0, cliCaps &^ (1<<27 | 1<<24 | 1<<7), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := testResponse(tc.flags, tc.ext)
			p := bytes.Clone(orig)
			eff, ext, err := checkResponse(p, tc.g)
			if err != nil {
				t.Fatal(err)
			}
			if eff != tc.wantEff || ext != tc.wantExt {
				t.Fatalf("eff %#x ext %#x, want %#x %#x", eff, ext, tc.wantEff, tc.wantExt)
			}
			want := testResponse(tc.wantEff, tc.wantExt)
			if !tc.g.mariadb {
				want = testResponse(tc.wantEff, tc.ext)
			}
			if !bytes.Equal(p, want) {
				t.Fatalf("rewritten\n% x\nwant\n% x", p, want)
			}
		})
	}
}

func TestCheckResponseRefusals(t *testing.T) {
	my, maria := mustMask(t, mysqldCaps, 0), mustMask(t, mariadbCaps, mariadbExt)
	type tc struct {
		name       string
		g          greeting
		flags, ext uint32
		want       string // in the error; "" for a violation that is not answered
	}
	cases := []tc{
		{"short", my, 0, 0, ""},
		{"no protocol 4.1", my, cliCaps &^ capProtocol41, 0, ""},
		{"SSL", my, cliCaps | capSSL, 0, "client_tls: passthrough"},
		{"compress", my, cliCaps | capCompress, 0, "CLIENT_COMPRESS"},
		{"zstd", my, cliCaps | capZstd, 0, "CLIENT_ZSTD_COMPRESSION_ALGORITHM"},
		{"ext on mysqld", my, cliCaps, 0x8, "MariaDB extended capabilities"},
	}
	for bit, name := range capNames {
		if bit != capCompress && bit != capZstd {
			cases = append(cases, tc{name, mustMask(t, mysqldCaps&^bit, 0), cliCaps | bit, 0, name})
		}
	}
	for bit, name := range extNames {
		cases = append(cases, tc{name, maria, 0x001aa284, bit, name})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := testResponse(c.flags, c.ext)
			if c.name == "short" {
				p = p[:31]
			}
			orig := bytes.Clone(p)
			_, _, err := checkResponse(p, c.g)
			var rf refusal
			if !errors.Is(err, ErrProtocol) && !(errors.As(err, &rf) && errors.Is(rf.error, ErrProtocol)) {
				t.Fatalf("got %v, want a protocol violation", err)
			}
			if errors.As(err, &rf) != (c.want != "") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want a refusal naming %q", err, c.want)
			}
			if !bytes.Equal(p, orig) {
				t.Fatal("a refused response was rewritten")
			}
		})
	}
}

// TestRelayLoginAndQuery logs in through the relay with each auth flow of
// the fake server and runs a query.
func TestRelayLoginAndQuery(t *testing.T) {
	srv := &mysqltest.Server{
		Plugin: "caching_sha2_password",
		Users: map[string]mysqltest.User{
			"sha2":   {Password: "pw2"},
			"native": {Password: "pw1", Plugin: "mysql_native_password"}, // switched to
		},
		Script: []mysqltest.Step{{
			Cmd:   []byte("\x03SELECT 1"),
			Reply: mysqltest.Packets(1, []byte{1}, mysqltest.Column("1", mysqltest.TypeLongLong), mysqltest.TextRow("1"), mysqltest.OKTerm(2, 0)),
		}},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	addr, res := startRelay(t, dialAddr(srv.Addr()), nil, Options{})
	for _, u := range []struct{ user, pass string }{{"sha2", "pw2"}, {"native", "pw1"}} {
		c, err := mysqltest.Dial(addr, mysqltest.Config{User: u.user, Password: u.pass, Timeout: testIO})
		if err != nil {
			t.Fatalf("%s: %v", u.user, err)
		}
		if c.Greeting.Caps&(capSSL|capCompress|1<<27) != 0 {
			t.Fatalf("greeting offers %#x", c.Greeting.Caps)
		}
		r, err := c.Query("SELECT 1")
		if err != nil || len(r.Rows) != 1 {
			t.Fatalf("%s: query %v %v", u.user, r, err)
		}
		c.Close()
		if err := result(t, res); err != nil {
			t.Fatalf("%s: HandleConn: %v", u.user, err)
		}
	}
	if err := srv.Err(); err != nil {
		t.Fatal(err)
	}
	// A wrong password: the server's ERR reaches the client; a normal end.
	if _, err := mysqltest.Dial(addr, mysqltest.Config{User: "native", Password: "x", Timeout: testIO}); err == nil || !strings.Contains(err.Error(), "1045") {
		t.Fatalf("wrong password: %v", err)
	}
	if err := result(t, res); err != nil {
		t.Fatalf("refused login: HandleConn: %v", err)
	}
}

// TestRelayRewritesResponse replays the stock mysql client's flags against
// a mysqld and a MariaDB greeting: the client sees the masked greeting,
// the server gets the effective flags and every other byte unchanged, and
// the command phase is relayed.
func TestRelayRewritesResponse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		caps, ext uint32
		flags     uint32
		cext      uint32
		eff, eext uint32
	}{
		{"mysqld", mysqldCaps, 0, cliCaps, 0, cliCaps &^ (1 << 27), 0},
		// The mysql client asserts multi-factor authentication unoffered.
		{"mariadb", mariadbCaps, mariadbExt, cliCaps, 0, cliCaps &^ (1<<0 | 1<<27 | capMFA), 0},
		{"mariadb client", mariadbCaps, mariadbExt, 0x001aa284, 0x8 | 0x2 | 0x40, 0x001aa284, 0x8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, Options{})
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			greet := testGreeting(tc.caps, tc.ext)
			writePkt(t, up, 0, greet)
			masked := bytes.Clone(greet)
			if _, err := maskGreeting(masked, capAllow); err != nil {
				t.Fatal(err)
			}
			if seq, p := readPkt(t, cl); seq != 0 || !bytes.Equal(p, masked) {
				t.Fatalf("client got greeting %d % x", seq, p)
			}
			writePkt(t, cl, 1, testResponse(tc.flags, tc.cext))
			want := testResponse(tc.eff, tc.eext)
			if seq, p := readPkt(t, up); seq != 1 || !bytes.Equal(p, want) {
				t.Fatalf("server got %d\n% x\nwant\n% x", seq, p, want)
			}
			writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
			if seq, p := readPkt(t, cl); seq != 2 || p[0] != 0 {
				t.Fatalf("client got %d % x", seq, p)
			}
			writePkt(t, cl, 0, []byte("\x03SELECT 1"))
			if seq, p := readPkt(t, up); seq != 0 || string(p) != "\x03SELECT 1" {
				t.Fatalf("server got %d %q", seq, p)
			}
			writePkt(t, up, 1, mysqltest.OK(0, 0, 2, 0))
			if seq, _ := readPkt(t, cl); seq != 1 {
				t.Fatalf("client got seq %d", seq)
			}
			cl.Close()
			expectEOF(t, up, "server")
			up.Close()
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestRelayRefusesClient covers the clients refused after the greeting:
// with an ERR at sequence id 2 for a MySQL client that asked for what was
// not offered, and with a bare close for anything that is not a MySQL
// client. Nothing reaches the server.
func TestRelayRefusesClient(t *testing.T) {
	hello := clientHello(t, &tls.Config{ServerName: "db.example"})
	small := smallHello(t)
	sslReq := testResponse(cliCaps|capSSL, 0)[:32]
	for _, c := range []struct {
		name   string
		raw    []byte // client bytes after reading the greeting
		answer string // expected in the ERR; "" for a bare close
	}{
		{"SSLRequest", mysqltest.Packets(1, sslReq), "use client_tls: terminate, with tls.upstream and tls.cert_names, to terminate it with the local CA, or client_tls: passthrough"},
		{"compress", mysqltest.Packets(1, testResponse(cliCaps|capCompress, 0)), "CLIENT_COMPRESS"},
		{"layout", mysqltest.Packets(1, testResponse(cliCaps|capConnectWithDB, 0)), "CLIENT_CONNECT_WITH_DB"},
		{"HTTP", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ""},
		{"ClientHello", hello, ""},
		{"ClientHello with sequence id 1", small, ""},
		{"sequence id 0", mysqltest.Packets(0, testResponse(cliCaps, 0)), ""},
		{"oversized", []byte{0x01, 0x00, 0x10, 1}, ""},
		{"short", mysqltest.Packets(1, make([]byte, 31)), ""},
		{"no protocol 4.1", mysqltest.Packets(1, testResponse(cliCaps&^capProtocol41, 0)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			greet := testGreeting(mysqldCaps, 0)
			if c.name == "layout" {
				greet = testGreeting(mysqldCaps&^capConnectWithDB, 0)
			}
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, Options{})
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			writePkt(t, up, 0, greet)
			readPkt(t, cl)
			if _, err := cl.Write(c.raw); err != nil {
				t.Fatal(err)
			}
			if c.answer != "" {
				seq, p := readPkt(t, cl)
				if seq != 2 || errno(p) != 1043 || string(p[3:9]) != "#08S01" || !strings.Contains(string(p), c.answer) {
					t.Fatalf("client got %d %q", seq, p)
				}
			}
			expectEOF(t, cl, "client")
			expectEOF(t, up, "server")
			if err := result(t, res); !errors.Is(err, ErrProtocol) {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// clientHello returns the first TLS record a client sends with cfg.
func clientHello(t testing.TB, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, cfg).Handshake() }()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	rec := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, rec); err != nil {
		t.Fatal(err)
	}
	return append(hdr, rec...)
}

// smallHello returns a TLS ClientHello whose record is 256 to 511 bytes
// long, so its MySQL reading has sequence id 1.
func smallHello(t *testing.T) []byte {
	t.Helper()
	for n := 1; n < 60; n++ {
		b := clientHello(t, &tls.Config{
			ServerName: strings.Repeat("a", n) + ".example", CurvePreferences: []tls.CurveID{tls.X25519},
			MaxVersion: tls.VersionTLS12,
		})
		if b[3] == 1 {
			return b
		}
	}
	t.Fatal("no ClientHello of 256-511 bytes")
	return nil
}

// TestRelayLargeResponse passes a 900 KiB handshake response (large
// connection attributes) and refuses one over 1 MiB.
func TestRelayLargeResponse(t *testing.T) {
	big := append(testResponse(cliCaps, 0), bytes.Repeat([]byte{'a'}, 900<<10)...)
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	if _, got := login(t, cl, up, testGreeting(mysqldCaps, 0), big); len(got) != len(big) {
		t.Fatalf("server got %d bytes, want %d", len(got), len(big))
	}
	cl.Close()
	up.Close()
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}

	cl = dialRelay(t, addr)
	up = accept(t, ups)
	writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
	readPkt(t, cl)
	_, _ = cl.Write(append(mysqltest.Packets(1, make([]byte, maxAuthPacket+1))[:4], testResponse(cliCaps, 0)...))
	expectEOF(t, up, "server")
	if err := result(t, res); !errors.Is(err, ErrProtocol) {
		t.Fatalf("HandleConn: %v", err)
	}
}

// expectFirstErr reads an ERR sent in place of the greeting: sequence id
// 0, no SQLSTATE.
func expectFirstErr(t *testing.T, cl net.Conn, code uint16, text string) {
	t.Helper()
	seq, p := readPkt(t, cl)
	if seq != 0 || errno(p) != int(code) || p[3] == '#' || !strings.Contains(string(p[3:]), text) {
		t.Fatalf("client got %d %q, want ERR %d %q", seq, p, code, text)
	}
	expectEOF(t, cl, "client")
}

// TestRelayUpstreamRefusals covers what happens before the greeting
// reaches the client.
func TestRelayUpstreamRefusals(t *testing.T) {
	t.Run("upstream down", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		down := ln.Addr().String()
		ln.Close()
		addr, res := startRelay(t, dialAddr(down), nil, Options{})
		expectFirstErr(t, dialRelay(t, addr), 1043, "snag: upstream unavailable")
		if err := result(t, res); err == nil || !strings.Contains(err.Error(), "upstream unavailable") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
	for _, c := range []struct {
		name   string
		send   []byte // upstream bytes; nil sends nothing
		close  bool
		text   string
		proto  bool
		answer bool // the client gets the server's packet unchanged
	}{
		{"no greeting", nil, false, "snag: upstream sent no MySQL greeting", false, false},
		{"closed", nil, true, "snag: upstream closed before its greeting", false, false},
		{"pre-4.1", mysqltest.Packets(0, append([]byte{9}, testGreeting(mysqldCaps, 0)[1:]...)), false, "pre-4.1 protocol; use protocol tcp", true, false},
		{"oversized", []byte{0x01, 0x00, 0x01, 0}, false, "upstream greeting of 65537 bytes", true, false},
		{"bad sequence id", mysqltest.Packets(1, testGreeting(mysqldCaps, 0)), false, "sequence id 1", true, false},
		{"server refusal", mysqltest.Packets(0, append([]byte{0xFF, 0x10, 0x04}, "Too many connections"...)), true, "", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, Options{ConnectTimeout: 200 * time.Millisecond})
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			_, _ = up.Write(c.send)
			if c.close {
				up.Close()
			}
			if c.answer {
				b, _ := io.ReadAll(cl)
				if !bytes.Equal(b, c.send) {
					t.Fatalf("client got % x, want % x", b, c.send)
				}
				if err := result(t, res); err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
				return
			}
			expectFirstErr(t, cl, 1043, c.text)
			err := result(t, res)
			if err == nil || errors.Is(err, ErrProtocol) != c.proto || !strings.Contains("snag: "+err.Error(), c.text) {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// checkInjector wraps the Injector of every test relay: it hands out its
// own tokens and fails the test when a token is settled twice, or when
// HandleConn returns with one of its connection's tokens unsettled.
type checkInjector struct {
	t    *testing.T
	inj  Injector
	mu   sync.Mutex
	open map[uint64]int // connection id -> tokens not yet settled
}

type checkToken struct {
	conn uint64
	tok  Token
	done atomic.Bool
}

func (c *checkInjector) Startup(id uint64) *Fault { return c.inj.Startup(id) }

func (c *checkInjector) Statement(id uint64, st StatementInfo) (*Fault, Token) {
	f, tok := c.inj.Statement(id, st)
	c.mu.Lock()
	c.open[id]++
	c.mu.Unlock()
	return f, &checkToken{conn: id, tok: tok}
}

func (c *checkInjector) DelayActive(tok Token) time.Duration {
	return c.inj.DelayActive(tok.(*checkToken).tok)
}

func (c *checkInjector) Done(tok Token, out Outcome) {
	ct := tok.(*checkToken)
	if ct.done.Swap(true) {
		c.t.Errorf("connection %d: Done called twice for a token (%+v)", ct.conn, out)
		return
	}
	c.mu.Lock()
	c.open[ct.conn]--
	c.mu.Unlock()
	c.inj.Done(ct.tok, out)
}

func (c *checkInjector) ended(id uint64) {
	c.mu.Lock()
	n := c.open[id]
	delete(c.open, id)
	c.mu.Unlock()
	if n != 0 {
		c.t.Errorf("connection %d: HandleConn returned with %d tokens unsettled", id, n)
	}
}

// recordInjector counts Startup calls and answers them with f. Statement
// answers with fault(st) when set, and every outcome is recorded.
type recordInjector struct {
	f      *Fault
	calls  atomic.Int32
	fault  func(StatementInfo) *Fault
	active func() time.Duration // DelayActive; nil: the whole delay

	mu    sync.Mutex
	asked []StatementInfo
	outs  []Outcome
}

func (s *recordInjector) Startup(id uint64) *Fault { s.calls.Add(1); return s.f }

func (s *recordInjector) Statement(_ uint64, st StatementInfo) (*Fault, Token) {
	s.mu.Lock()
	s.asked = append(s.asked, st)
	s.mu.Unlock()
	if s.fault == nil {
		return nil, st.SQL
	}
	f := s.fault(st)
	return f, f
}

func (s *recordInjector) DelayActive(tok Token) time.Duration {
	if s.active != nil {
		return s.active()
	}
	if f, ok := tok.(*Fault); ok && f != nil {
		return f.Delay
	}
	return 0
}

func (s *recordInjector) Done(_ Token, out Outcome) {
	s.mu.Lock()
	s.outs = append(s.outs, out)
	s.mu.Unlock()
}

// seen returns the statements asked about and the outcomes reported.
func (s *recordInjector) seen() ([]StatementInfo, []Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked), slices.Clone(s.outs)
}

// TestRelayStartupFault refuses at accept without dialing.
func TestRelayStartupFault(t *testing.T) {
	for _, c := range []struct {
		spec ErrorSpec
		want []byte
	}{
		{ErrorSpec{Errno: 1040, SQLState: "08004", Message: "Too many connections"}, []byte("\x17\x00\x00\x00\xff\x10\x04Too many connections")},
		{ErrorSpec{}, []byte("\x1f\x00\x00\x00\xff\x13\x04snag: injected startup error")},
		// Cut to 512 bytes at a character boundary.
		{ErrorSpec{Message: "x" + strings.Repeat("é", 300)}, []byte("\x02\x02\x00\x00\xff\x13\x04x" + strings.Repeat("é", 255))},
		{ErrorSpec{Message: strings.Repeat("y", 17<<20)}, append([]byte("\x03\x02\x00\x00\xff\x13\x04"), strings.Repeat("y", 512)...)},
		// Invalid UTF-8 becomes U+FFFD.
		{ErrorSpec{Message: "a\xff\xfeb"}, []byte("\x08\x00\x00\x00\xff\x13\x04a�b")},
	} {
		var dials atomic.Int32
		inj := &recordInjector{f: &Fault{Error: &c.spec}}
		addr, res := startRelay(t, func(context.Context) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("dialed")
		}, inj, Options{})
		b, _ := io.ReadAll(dialRelay(t, addr))
		if !bytes.Equal(b, c.want) {
			t.Fatalf("client got %q, want %q", b, c.want)
		}
		if err := result(t, res); err != nil || dials.Load() != 0 || inj.calls.Load() != 1 {
			t.Fatalf("HandleConn %v, %d dials, %d Startup calls", err, dials.Load(), inj.calls.Load())
		}
	}
	// A Fault without an error lets the connection through.
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, &recordInjector{f: &Fault{}}, Options{})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
	cl.Close()
	up.Close()
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// TestRelayServerEndsBeforeResponse: the server's connect_timeout ERR
// (seq 1) while the client is silent is forwarded verbatim and the end is
// normal; a server that just closes ends it normally too.
func TestRelayServerEndsBeforeResponse(t *testing.T) {
	timeout := mysqltest.Packets(1, mysqltest.Err(1159, "08S01", "Got timeout reading communication packets"))
	for _, send := range [][]byte{timeout, nil} {
		dial, ups := fakeUpstream(t)
		addr, res := startRelay(t, dial, nil, Options{})
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		readPkt(t, cl)
		time.Sleep(50 * time.Millisecond)
		_, _ = up.Write(send)
		up.Close()
		if b, _ := io.ReadAll(cl); !bytes.Equal(b, send) {
			t.Fatalf("client got % x, want % x", b, send)
		}
		if err := result(t, res); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
	}
}

func TestRelayStartupTimeout(t *testing.T) {
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{StartupTimeout: 200 * time.Millisecond})
	for _, during := range []string{"response", "auth"} {
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		start := time.Now()
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		readPkt(t, cl)
		if during == "auth" {
			writePkt(t, cl, 1, testResponse(cliCaps, 0))
			readPkt(t, up)
		}
		expectEOF(t, cl, "client")
		if err := result(t, res); err != nil || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: HandleConn %v after %v", during, err, time.Since(start))
		}
	}
}

// TestRelayAuthExchange relays AuthSwitchRequest, AuthMoreData and
// AuthNextFactor exchanges byte for byte, and logs none of their bytes, on
// a plaintext relay and on one that terminates client TLS.
func TestRelayAuthExchange(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	for _, tlsOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", tlsOn), func(t *testing.T) {
			var logs bytes.Buffer
			opts := Options{}
			if tlsOn {
				opts, _ = terminateOpts(srvCfg, cliCfg)
			}
			opts.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, opts)
			secret := func(tag byte) []byte { return append([]byte{tag}, "s3cr3t-"+string(rune('a'+tag))...) }
			for _, end := range []string{"ok", "err"} {
				var cl, up net.Conn = dialRelay(t, addr), accept(t, ups)
				seq := byte(2)
				if tlsOn {
					// The upstream is TCP, so the greeting waits in its buffer.
					writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
					tc := clientTLS(t, cl, cliCfg, cliCaps|capSSL, false)
					writePkt(t, tc, 2, testResponse(cliCaps|capSSL, 0))
					readPkt(t, up) // snag's SSLRequest
					stc := tls.Server(up, srvCfg)
					if err := stc.Handshake(); err != nil {
						t.Fatal(err)
					}
					readPkt(t, stc)
					cl, up, seq = tc, stc, 3
				} else {
					login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
				}
				for _, server := range [][]byte{append([]byte{0xFE}, "caching_sha2_password\x00nonce\x00"...), secret(0x01), secret(0x02)} {
					writePkt(t, up, seq, server)
					if s, p := readPkt(t, cl); s != seq || !bytes.Equal(p, server) {
						t.Fatalf("client got %d % x", s, p)
					}
					reply := secret(seq)
					writePkt(t, cl, seq+1, reply)
					if s, p := readPkt(t, up); s != seq+1 || !bytes.Equal(p, reply) {
						t.Fatalf("server got %d % x", s, p)
					}
					seq += 2
				}
				last := mysqltest.OK(0, 0, 2, 0)
				if end == "err" {
					last = mysqltest.Err(1045, "28000", "Access denied")
				}
				writePkt(t, up, seq, last)
				if s, p := readPkt(t, cl); s != seq || !bytes.Equal(p, last) {
					t.Fatalf("client got %d % x", s, p)
				}
				cl.Close()
				expectEOF(t, up, "server")
				up.Close() // as a server does once its client is gone
				if err := result(t, res); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(logs.String(), "s3cr3t") || strings.Contains(logs.String(), "73 33 63") {
				t.Fatalf("auth bytes in the log:\n%s", logs.String())
			}
		})
	}
}

// TestRelayCommandBeforeFailedLogin: a command pipelined behind the
// handshake response waits for the login, and is dropped when it fails.
func TestRelayCommandBeforeFailedLogin(t *testing.T) {
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
	readPkt(t, cl)
	_, _ = cl.Write(mysqltest.Packets(1, testResponse(cliCaps, 0)))
	_, _ = cl.Write(mysqltest.Packets(0, []byte("\x03SELECT 1")))
	readPkt(t, up)
	denied := mysqltest.Err(1045, "28000", "Access denied")
	writePkt(t, up, 2, denied)
	if seq, p := readPkt(t, cl); seq != 2 || !bytes.Equal(p, denied) {
		t.Fatalf("client got %d % x", seq, p)
	}
	expectEOF(t, up, "server")
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// testTLS returns a server certificate for 127.0.0.1 and a client config
// that trusts it.
func testTLS(t testing.TB) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
}

// tlsLogin plays a TLS-capable server: it sends greet, checks snag's
// SSLRequest, runs the TLS handshake and returns the TLS connection with
// the client's handshake response.
func tlsLogin(t *testing.T, cl, up net.Conn, srvCfg *tls.Config, greet, resp []byte, wantReq []byte) (*tls.Conn, *bufio.Reader, []byte) {
	t.Helper()
	writePkt(t, up, 0, greet)
	readPkt(t, cl)
	writePkt(t, cl, 1, resp)
	if seq, p := readPkt(t, up); seq != 1 || !bytes.Equal(p, wantReq) {
		t.Fatalf("SSLRequest %d\n% x\nwant\n% x", seq, p, wantReq)
	}
	tc := tls.Server(up, srvCfg)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	seq, p := readPkt(t, br)
	if seq != 2 {
		t.Fatalf("response at seq %d", seq)
	}
	return tc, br, p
}

func sslRequest(flags, ext uint32) []byte {
	return testResponse(flags, ext)[:32]
}

// TestRelayUpstreamTLS starts TLS with the upstream after the client's
// response: snag's SSLRequest takes seq 1, so the connection phase runs
// one sequence id apart on the two legs, and the command phase does not.
// A command the client sends before the login finished waits for it.
func TestRelayUpstreamTLS(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	for _, c := range []struct {
		name       string
		caps, ext  uint32
		flags      uint32
		cext       uint32
		eff, eext  uint32
		upstreamSF uint32
	}{
		{"mysqld", mysqldCaps, 0, cliCaps, 0, cliCaps &^ (1 << 27), 0, 0},
		{"mariadb", mariadbCaps, mariadbExt, 0x001aa284, 0x8 | 0x2, 0x001aa284, 0x8, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, Options{UpstreamTLS: cliCfg})
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			resp := testResponse(c.flags, c.cext)
			tc, br, got := tlsLogin(t, cl, up, srvCfg, testGreeting(c.caps, c.ext), resp, sslRequest(c.eff|capSSL, c.eext))
			if want := testResponse(c.eff|capSSL, c.eext); !bytes.Equal(got, want) {
				t.Fatalf("response\n% x\nwant\n% x", got, want)
			}
			// The client pipelines a command before the login finishes.
			writePkt(t, cl, 0, []byte("\x03SELECT 1"))
			writePkt(t, tc, 3, []byte{0x01, 0x03})
			writePkt(t, tc, 4, mysqltest.OK(0, 0, 2, 0))
			if seq, p := readPkt(t, cl); seq != 2 || !bytes.Equal(p, []byte{1, 3}) {
				t.Fatalf("client got %d % x", seq, p)
			}
			if seq, p := readPkt(t, cl); seq != 3 || p[0] != 0 {
				t.Fatalf("client got %d % x", seq, p)
			}
			if seq, p := readPkt(t, br); seq != 0 || string(p) != "\x03SELECT 1" {
				t.Fatalf("server got %d %q", seq, p)
			}
			writePkt(t, tc, 1, mysqltest.OK(0, 0, 2, 0))
			if seq, _ := readPkt(t, cl); seq != 1 {
				t.Fatalf("client got seq %d", seq)
			}
			cl.Close()
			expectEOF(t, br, "server")
			tc.Close()
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRelayUpstreamTLSRefusals(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	t.Run("not offered", func(t *testing.T) {
		dial, ups := fakeUpstream(t)
		addr, res := startRelay(t, dial, nil, Options{UpstreamTLS: cliCfg})
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		writePkt(t, up, 0, testGreeting(mysqldCaps&^capSSL, 0))
		expectFirstErr(t, cl, 1043, "snag: upstream server does not offer TLS")
		if err := result(t, res); err == nil || !strings.Contains(err.Error(), "does not offer TLS") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
	t.Run("handshake fails", func(t *testing.T) {
		dial, ups := fakeUpstream(t)
		addr, res := startRelay(t, dial, nil, Options{UpstreamTLS: cliCfg})
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		readPkt(t, cl)
		writePkt(t, cl, 1, testResponse(cliCaps, 0))
		readPkt(t, up)
		_, _ = up.Write([]byte("not tls at all, sorry"))
		up.Close()
		seq, p := readPkt(t, cl)
		if seq != 2 || errno(p) != 1043 || !strings.Contains(string(p), "snag: upstream TLS handshake") {
			t.Fatalf("client got %d %q", seq, p)
		}
		if err := result(t, res); err == nil || !strings.Contains(err.Error(), "upstream TLS handshake") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
	t.Run("full authentication", func(t *testing.T) {
		// caching_sha2 full authentication over TLS: the server reads the
		// client's public key request as a password and refuses.
		for _, withTLS := range []bool{true, false} {
			dial, ups := fakeUpstream(t)
			opts := Options{}
			if withTLS {
				opts.UpstreamTLS = cliCfg
			}
			addr, res := startRelay(t, dial, nil, opts)
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			var srv io.ReadWriter = up
			shift := byte(0)
			if withTLS {
				tc, br, _ := tlsLogin(t, cl, up, srvCfg, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0), sslRequest(cliCaps&^(1<<27)|capSSL, 0))
				srv, shift = struct {
					io.Reader
					io.Writer
				}{br, tc}, 1
			} else {
				login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
			}
			writePkt(t, srv, 2+shift, []byte{0x01, 0x04})
			if seq, p := readPkt(t, cl); seq != 2 || !bytes.Equal(p, []byte{1, 4}) {
				t.Fatalf("client got %d % x", seq, p)
			}
			writePkt(t, cl, 3, []byte{0x02})
			if seq, p := readPkt(t, srv); seq != 3+shift || !bytes.Equal(p, []byte{2}) {
				t.Fatalf("server got %d % x", seq, p)
			}
			denied := mysqltest.Err(1045, "28000", "Access denied")
			writePkt(t, srv, 4+shift, denied)
			if seq, p := readPkt(t, cl); seq != 4 || !bytes.Equal(p, denied) {
				t.Fatalf("client got %d % x", seq, p)
			}
			err := result(t, res)
			if withTLS && err != ErrFullAuthTLS || !withTLS && err != nil {
				t.Fatalf("TLS %v: HandleConn %v", withTLS, err)
			}
		}
	})
}

// TestRelayPassthrough relays the greeting unmasked and everything else
// byte for byte.
func TestRelayPassthrough(t *testing.T) {
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{ClientTLS: ClientTLSPassthrough, UpstreamTLS: &tls.Config{}})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	greet := mysqltest.Packets(0, testGreeting(mysqldCaps, 0))
	_, _ = up.Write(greet)
	got := make([]byte, len(greet))
	if _, err := io.ReadFull(cl, got); err != nil || !bytes.Equal(got, greet) {
		t.Fatalf("client got % x %v", got, err)
	}
	hello := []byte("\x16\x03\x01anything")
	_, _ = cl.Write(hello)
	got = make([]byte, len(hello))
	if _, err := io.ReadFull(up, got); err != nil || !bytes.Equal(got, hello) {
		t.Fatalf("server got % x %v", got, err)
	}
	cl.(*net.TCPConn).CloseWrite()
	expectEOF(t, up, "server")
	up.Close()
	expectEOF(t, cl, "client")
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	down := ln.Addr().String()
	ln.Close()
	addr, res = startRelay(t, dialAddr(down), nil, Options{ClientTLS: ClientTLSPassthrough})
	expectFirstErr(t, dialRelay(t, addr), 1043, "snag: upstream unavailable")
	if err := result(t, res); err == nil {
		t.Fatal("HandleConn: nil for an unreachable upstream")
	}
}

// TestRelayClientGoesAway: a client that connects and leaves (a health
// probe, a port scan) ends the connection normally at any point of the
// connection phase.
func TestRelayClientGoesAway(t *testing.T) {
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{})
	for _, after := range []string{"connect", "greeting", "response"} {
		cl := dialRelay(t, addr)
		up := accept(t, ups)
		if after == "connect" {
			cl.Close()
			time.Sleep(20 * time.Millisecond)
		}
		writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
		if after != "connect" {
			readPkt(t, cl)
		}
		if after == "response" {
			writePkt(t, cl, 1, testResponse(cliCaps, 0))
			readPkt(t, up)
		}
		cl.Close()
		expectEOF(t, up, "server")
		up.Close() // as a server does once its client is gone
		if err := result(t, res); err != nil {
			t.Fatalf("client gone after %s: %v", after, err)
		}
	}
}

// TestRelayCancel ends a connection at each stage by cancelling its
// context: HandleConn returns promptly and leaves no goroutine behind.
func TestRelayCancel(t *testing.T) {
	dial, ups := fakeUpstream(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r := New(dial, nil, Options{})
	for _, stage := range []string{"greeting", "response", "auth", "command"} {
		base := runtime.NumGoroutine()
		cl := dialRelay(t, ln.Addr().String())
		sc, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.HandleConn(ctx, sc, 1) }()
		up := accept(t, ups)
		if stage != "greeting" {
			writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
			readPkt(t, cl)
		}
		if stage == "auth" || stage == "command" {
			writePkt(t, cl, 1, testResponse(cliCaps, 0))
			readPkt(t, up)
		}
		if stage == "command" {
			writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
			readPkt(t, cl)
		}
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: HandleConn did not return after cancel", stage)
		}
		up.Close()
		cl.Close()
		for i := 0; runtime.NumGoroutine() > base; i++ {
			if i == 200 {
				t.Fatalf("%s: %d goroutines, %d before", stage, runtime.NumGoroutine(), base)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// TestRelayAuthViolations covers oversized and empty authentication
// packets and a server that answers before the client's response.
func TestRelayAuthViolations(t *testing.T) {
	big := make([]byte, maxAuthPacket+1)
	for _, c := range []struct {
		name string
		run  func(t *testing.T, cl, up net.Conn)
	}{
		{"server packet over 1 MiB", func(t *testing.T, cl, up net.Conn) {
			login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
			_, _ = up.Write(mysqltest.Packets(2, big)[:4+64])
		}},
		{"empty server packet", func(t *testing.T, cl, up net.Conn) {
			login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
			writePkt(t, up, 2, nil)
		}},
		{"client packet over 1 MiB", func(t *testing.T, cl, up net.Conn) {
			login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
			writePkt(t, up, 2, append([]byte{0xFE}, "x\x00"...))
			readPkt(t, cl)
			_, _ = cl.Write(mysqltest.Packets(3, big)[:4+64])
		}},
		{"server packet before the response", func(t *testing.T, cl, up net.Conn) {
			writePkt(t, up, 0, testGreeting(mysqldCaps, 0))
			readPkt(t, cl)
			writePkt(t, up, 1, mysqltest.OK(0, 0, 2, 0))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dial, ups := fakeUpstream(t)
			addr, res := startRelay(t, dial, nil, Options{})
			cl := dialRelay(t, addr)
			up := accept(t, ups)
			c.run(t, cl, up)
			expectEOF(t, cl, "client")
			if err := result(t, res); !errors.Is(err, ErrProtocol) {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// TestRelayUpstreamTLSSilent: an upstream that takes the SSLRequest and
// never answers the TLS handshake is given up after ConnectTimeout.
func TestRelayUpstreamTLSSilent(t *testing.T) {
	_, cliCfg := testTLS(t)
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{UpstreamTLS: cliCfg, ConnectTimeout: 200 * time.Millisecond})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	start := time.Now()
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0))
	seq, p := readPkt(t, cl)
	if seq != 2 || errno(p) != 1043 || !strings.Contains(string(p), "snag: upstream TLS handshake") || time.Since(start) > 2*time.Second {
		t.Fatalf("client got %d %q after %v", seq, p, time.Since(start))
	}
	if err := result(t, res); err == nil || !strings.Contains(err.Error(), "upstream TLS handshake") {
		t.Fatalf("HandleConn: %v", err)
	}
}
