package mysqltest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	native = "mysql_native_password"
	sha2   = "caching_sha2_password"
)

// start runs srv for the test and fails the test on any server-side error.
func start(t *testing.T, srv *Server) *Server {
	t.Helper()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		if err := srv.Err(); err != nil {
			t.Errorf("server: %v", err)
		}
	})
	return srv
}

func dial(t *testing.T, addr string, cfg Config) *Client {
	t.Helper()
	c, err := Dial(addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestAuth(t *testing.T) {
	cases := []struct {
		name, greeting, user string
		fast                 bool
	}{
		{"native", native, native, false},
		{"caching_sha2 fast", sha2, sha2, true},
		{"switch to native", sha2, native, false},
		{"switch to caching_sha2", native, sha2, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := start(t, &Server{Plugin: c.greeting, Users: map[string]User{
				"u": {Password: "pw", Plugin: c.user},
				"e": {Plugin: c.user},
			}})
			cl := dial(t, srv.Addr(), Config{User: "u", Password: "pw"})
			if cl.Plugin != c.user || cl.FastAuth != c.fast {
				t.Fatalf("plugin %q fast %v, want %q %v", cl.Plugin, cl.FastAuth, c.user, c.fast)
			}
			if cl.Greeting.Plugin != c.greeting || len(cl.Greeting.Nonce) != 20 || !strings.HasPrefix(cl.Greeting.Version, "8.0") {
				t.Fatalf("greeting %+v", cl.Greeting)
			}
			// An empty password logs in without fast_auth_success.
			if e := dial(t, srv.Addr(), Config{User: "e"}); e.Plugin != c.user || e.FastAuth {
				t.Fatalf("empty password: plugin %q fast %v, want %q false", e.Plugin, e.FastAuth, c.user)
			}
			for _, bad := range []Config{{User: "u", Password: "nope"}, {User: "nobody", Password: "pw"}, {User: "e", Password: "x"}, {User: "u"}} {
				_, err := Dial(srv.Addr(), bad)
				var se *ServerError
				switch {
				case c.user == sha2 && bad.User != "nobody" && bad.Password != "":
					if !errors.Is(err, ErrFullAuth) {
						t.Fatalf("%+v: %v, want ErrFullAuth", bad, err)
					}
				case !errors.As(err, &se) || se.Code != 1045 || se.State != "28000":
					t.Fatalf("%+v: %v, want ERR 1045", bad, err)
				}
			}
		})
	}
}

func TestQueryResults(t *testing.T) {
	rows := [][]byte{TextRow("1", "a"), TextRow("2", "b")}
	cols := [][]byte{Column("n", TypeLongLong), Column("s", TypeVarString)}
	withDE := append(append([][]byte{{2}}, cols...), rows...)
	withDE = append(withDE, OKTerm(StatusAutocommit, 0))
	noDE := append(append([][]byte{{2}}, cols...), EOF(StatusAutocommit, 0))
	noDE = append(append(noDE, rows...), EOF(StatusAutocommit, 0))
	cases := []struct {
		name  string
		caps  uint32
		reply [][]byte
	}{
		{"deprecate eof", DefaultCaps, withDE},
		{"eof packets", DefaultCaps &^ CapDeprecateEOF, noDE},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{
				{Cmd: []byte("\x03\x00\x01SELECT n, s"), Reply: Packets(1, c.reply...)},
				{Cmd: []byte("\x03\x00\x01BAD"), Reply: Packets(1, Err(1064, "42000", "syntax"))},
				{Reply: Packets(1, OK(1, 0, StatusAutocommit|StatusMoreResults, 0), OK(0, 0, StatusAutocommit, 1))},
			}})
			cl := dial(t, srv.Addr(), Config{User: "u", Caps: c.caps})
			res, err := cl.Query("SELECT n, s")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(res.Columns, ",") != "n,s" || len(res.Rows) != 2 || !bytes.Equal(res.Rows[1], rows[1]) || res.Next != nil {
				t.Fatalf("result %+v", res)
			}
			var se *ServerError
			if _, err := cl.Query("BAD"); !errors.As(err, &se) || se.Code != 1064 || se.State != "42000" {
				t.Fatalf("%v, want ERR 1064", err)
			}
			res, err = cl.Query("INSERT 1; DO 2")
			if err != nil || res.Affected != 1 || res.Next == nil || res.Next.Warnings != 1 || res.Next.Next != nil {
				t.Fatalf("multi-result %+v %v", res, err)
			}
			if cl.Status != StatusAutocommit {
				t.Fatalf("status %d", cl.Status)
			}
		})
	}
}

func TestQueryAttributes(t *testing.T) {
	srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{
		// count, one set, null bitmap, bind flag, type and name, value, query.
		{Cmd: []byte("\x03\x01\x01\x00\x01\xfd\x00\x01k\x01vSELECT 1"), Reply: Packets(1, OK(0, 0, 0, 0))},
	}})
	cl := dial(t, srv.Addr(), Config{User: "u"})
	if cl.Caps&CapQueryAttributes == 0 {
		t.Fatal("query attributes not negotiated")
	}
	if _, err := cl.Query("SELECT 1", Attr{"k", "v"}); err != nil {
		t.Fatal(err)
	}

	// Without the flag the payload is the bare query, and attributes are
	// refused before anything is sent.
	srv2 := start(t, &Server{Caps: ServerCaps &^ CapQueryAttributes, Users: map[string]User{"u": {}}, Script: []Step{
		{Cmd: []byte("\x03SELECT 1"), Reply: Packets(1, OK(0, 0, 0, 0))},
	}})
	cl = dial(t, srv2.Addr(), Config{User: "u"})
	if _, err := cl.Query("SELECT 1", Attr{"k", "v"}); err == nil {
		t.Fatal("attributes sent without CLIENT_QUERY_ATTRIBUTES")
	}
	if _, err := cl.Query("SELECT 1"); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareExecute(t *testing.T) {
	le64 := func(v uint64) string { return string(binary.LittleEndian.AppendUint64(nil, v)) }
	binRow := []byte("\x00\x00" + le64(6))
	result := Packets(1, []byte{1}, Column("x", TypeLongLong), binRow, OKTerm(0, 0))
	srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{
		{Cmd: []byte("\x16SELECT ? + 1"), Reply: Packets(1, PrepareOK(9, 1, 1), Column("?", TypeLongLong), Column("x", TypeLongLong))},
		// First execute binds types: count, null bitmap, bind flag 1, type + empty name, value.
		{Cmd: []byte("\x17\x09\x00\x00\x00\x08\x01\x00\x00\x00\x01\x00\x01\x08\x00\x00" + le64(5)), Reply: result},
		// Same types again: bind flag 0, no type block.
		{Cmd: []byte("\x17\x09\x00\x00\x00\x08\x01\x00\x00\x00\x01\x00\x00" + le64(7)), Reply: result},
		// New types rebind; a NULL sets its bitmap bit and sends no value.
		{Cmd: []byte("\x17\x09\x00\x00\x00\x08\x01\x00\x00\x00\x01\x00\x01\xfd\x00\x00\x02ab"), Reply: result},
		{Cmd: []byte("\x17\x09\x00\x00\x00\x08\x01\x00\x00\x00\x01\x01\x01\x06\x00\x00"), Reply: Packets(1, Err(1048, "23000", "null"))},
	}})
	cl := dial(t, srv.Addr(), Config{User: "u"})
	st, err := cl.Prepare("SELECT ? + 1")
	if err != nil || st.ID != 9 || st.Params != 1 || st.Columns != 1 {
		t.Fatalf("prepare %+v %v", st, err)
	}
	for _, arg := range []any{int64(5), 7, "ab"} {
		res, err := cl.Execute(st, arg)
		if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], binRow) || res.Columns[0] != "x" {
			t.Fatalf("execute %v: %+v %v", arg, res, err)
		}
	}
	var se *ServerError
	if _, err := cl.Execute(st, nil); !errors.As(err, &se) || se.Code != 1048 {
		t.Fatalf("%v, want ERR 1048", err)
	}
	if _, err := cl.Execute(st); err == nil {
		t.Fatal("wrong argument count accepted")
	}
}

func TestPrepareExecuteWithoutAttributes(t *testing.T) {
	// Without CLIENT_QUERY_ATTRIBUTES there is no count and no names; a
	// statement without parameters sends only the fixed prefix. With EOF
	// packets, each definition block ends with one.
	srv := start(t, &Server{Caps: ServerCaps &^ CapQueryAttributes, Users: map[string]User{"u": {}}, Script: []Step{
		{Cmd: []byte("\x16DO ?"), Reply: Packets(1, PrepareOK(1, 0, 2), Column("?", TypeVarString), Column("?", TypeVarString), EOF(0, 0))},
		{Cmd: []byte("\x17\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01\xfc\x00\x08\x80\x01x" + string(binary.LittleEndian.AppendUint64(nil, 3))), Reply: Packets(1, OK(0, 0, 0, 0))},
		{Cmd: []byte("\x16SELECT 1"), Reply: Packets(1, PrepareOK(2, 1, 0), Column("1", TypeLongLong), EOF(0, 0))},
		{Cmd: []byte("\x17\x02\x00\x00\x00\x00\x01\x00\x00\x00"), Reply: Packets(1, []byte{1}, Column("1", TypeLongLong), EOF(0, 0), []byte{0, 0, 1, 0, 0, 0, 0, 0, 0, 0}, EOF(0, 0))},
	}})
	cl := dial(t, srv.Addr(), Config{User: "u", Caps: DefaultCaps &^ CapDeprecateEOF})
	st, err := cl.Prepare("DO ?")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Execute(st, []byte("x"), uint64(3)); err != nil {
		t.Fatal(err)
	}
	st, err = cl.Prepare("SELECT 1")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := cl.Execute(st); err != nil || len(res.Rows) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestUnsolicitedErrorAndClose(t *testing.T) {
	idle := Err(4031, "HY000", "The client was disconnected by the server because of inactivity.")
	srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{{Unsolicited: true, Reply: Packets(0, idle), Close: true}}})
	cl := dial(t, srv.Addr(), Config{User: "u"})
	seq, p, err := cl.ReadPacket()
	if err != nil || seq != 0 || !bytes.Equal(p, idle) {
		t.Fatalf("seq %d % x %v", seq, p, err)
	}
	if _, _, err := cl.ReadPacket(); err != io.EOF {
		t.Fatalf("after the ERR: %v, want EOF", err)
	}
}

func TestScriptMismatchIsReported(t *testing.T) {
	for name, script := range map[string][]Step{
		"unscripted": nil,
		"wrong cmd":  {{Cmd: []byte("\x03\x00\x01SELECT 2")}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &Server{Users: map[string]User{"u": {}}, Script: script}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			cl := dial(t, srv.Addr(), Config{User: "u"})
			if _, err := cl.Query("SELECT 1"); err == nil {
				t.Fatal("query answered")
			}
			srv.Close()
			if err := srv.Err(); err == nil || !strings.Contains(err.Error(), "SELECT 1") {
				t.Fatalf("server error %v", err)
			}
		})
	}
}

func TestRawPacketsAndQuit(t *testing.T) {
	// A test can drive the command phase byte by byte; COM_QUIT ends the
	// connection without a reply and without a script error.
	srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{{Cmd: []byte{0x0e}, Reply: Packets(1, OK(0, 0, 0, 0))}}})
	cl := dial(t, srv.Addr(), Config{User: "u"})
	if err := cl.WritePacket(0, []byte{0x0e}); err != nil {
		t.Fatal(err)
	}
	if seq, p, err := cl.ReadPacket(); err != nil || seq != 1 || p[0] != 0 {
		t.Fatalf("ping: %d % x %v", seq, p, err)
	}
	if err := cl.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMariaDBGreeting(t *testing.T) {
	// Without CLIENT_MYSQL the greeting carries extended capabilities in
	// its reserved bytes, and the client answers with its own in bytes
	// 28-31 of the response.
	srv := start(t, &Server{Version: "11.4.14-MariaDB", Caps: ServerCaps &^ CapLongPassword, ExtCaps: 1<<3 | 1<<4, Users: map[string]User{"u": {}}})
	rec, err := NewRecorder(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	cl := dial(t, rec.Addr(), Config{User: "u", ExtCaps: 1<<3 | 1<<5})
	if cl.Greeting.ExtCaps != 1<<3|1<<4 || cl.Caps&CapLongPassword != 0 {
		t.Fatalf("greeting ext %x caps %x", cl.Greeting.ExtCaps, cl.Caps)
	}
	cl.Close()
	rec.Close()
	caps := rec.Captures()
	if len(caps) != 1 {
		t.Fatalf("%d captures", len(caps))
	}
	resp := caps[0].ClientToServer
	if len(resp) < 36 || resp[3] != 1 || binary.LittleEndian.Uint32(resp[4+28:]) != 1<<3 {
		t.Fatalf("response % x", resp[:min(len(resp), 40)])
	}
	if s2c := caps[0].ServerToClient; len(s2c) < 5 || s2c[3] != 0 || s2c[4] != 10 {
		t.Fatalf("greeting capture % x", s2c[:min(len(s2c), 8)])
	}
}

func TestServerCloseEndsEverything(t *testing.T) {
	before := runtime.NumGoroutine()
	srv := &Server{Users: map[string]User{"u": {}}, Script: []Step{{Cmd: []byte{0x0e}}}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	var cls []*Client
	for range 20 {
		c, err := Dial(srv.Addr(), Config{User: "u"})
		if err != nil {
			t.Fatal(err)
		}
		cls = append(cls, c)
	}
	srv.Close()
	for _, c := range cls {
		if _, _, err := c.ReadPacket(); err == nil {
			t.Fatal("connection open after Close")
		}
		c.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("goroutines %d -> %d", before, n)
	}
}

func TestForcedCapsAndSchema(t *testing.T) {
	// Force sends flags the greeting did not offer, as some real clients
	// do; the schema and an empty attribute block follow the user.
	srv := start(t, &Server{Caps: ServerCaps &^ CapQueryAttributes, Users: map[string]User{"u": {Password: "pw"}}, Script: []Step{
		{Cmd: []byte("\x03\x00\x01SELECT 1"), Reply: Packets(1, OK(0, 0, 0, 0))},
	}})
	rec, err := NewRecorder(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	want := DefaultCaps | CapConnectAttrs
	cl := dial(t, rec.Addr(), Config{User: "u", Password: "pw", DB: "app", Caps: want, Force: true})
	if cl.Caps != want|CapConnectWithDB {
		t.Fatalf("caps %#x, want %#x", cl.Caps, want|CapConnectWithDB)
	}
	if _, err := cl.Query("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	cl.Close()
	rec.Close()
	c := rec.Captures()[0]
	_, resp, _ := ReadPacket(bytes.NewReader(c.ClientToServer))
	if !bytes.HasSuffix(resp, []byte("app\x00"+native+"\x00\x00")) {
		t.Fatalf("response tail % x", resp[max(0, len(resp)-40):])
	}
	// The server parsed the schema and plugin: no auth switch, straight to OK.
	r := bytes.NewReader(c.ServerToClient)
	ReadPacket(r)
	if seq, p, err := ReadPacket(r); err != nil || seq != 2 || p[0] != 0 {
		t.Fatalf("after the response: seq %d % x %v", seq, p, err)
	}
}

func TestRespond(t *testing.T) {
	// After the script, Respond answers every command.
	srv := start(t, &Server{Users: map[string]User{"u": {}}, Script: []Step{{Reply: Packets(1, OK(0, 0, 0, 0))}},
		Respond: func(cmd []byte) []byte { return Packets(1, Err(1064, "42000", string(cmd[1:]))) }})
	cl := dial(t, srv.Addr(), Config{User: "u", Caps: DefaultCaps &^ CapQueryAttributes})
	for i, sql := range []string{"SELECT 1", "SELECT 2", "SELECT 3"} {
		_, err := cl.Query(sql)
		if want := "ERROR 1064 (42000): " + sql; i > 0 && (err == nil || err.Error() != want) || i == 0 && err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	cl.Close()
}

// testTLS returns a server config with a self-signed certificate for
// 127.0.0.1 and a client config that trusts it.
func testTLS(t *testing.T) (srv, cli *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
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

// TestTLSLogin: SSLRequest at seq 1, the handshake response at seq 2 inside
// TLS, the auth exchange one sequence id later, and a wrong password sent
// in cleartext inside TLS after the full authentication request.
func TestTLSLogin(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	srv := start(t, &Server{Plugin: native, TLS: srvCfg, Users: map[string]User{
		"n": {Password: "pw"}, "s": {Password: "pw", Plugin: sha2},
	}, Respond: func([]byte) []byte { return Packets(1, OK(0, 0, StatusAutocommit, 0)) }})
	for _, u := range []string{"n", "s"} {
		cl := dial(t, srv.Addr(), Config{User: u, Password: "pw", TLS: cliCfg})
		if _, ok := cl.conn.(*tls.Conn); !ok || cl.Caps&CapSSL == 0 || cl.FastAuth != (u == "s") {
			t.Fatalf("%s: conn %T caps %#x fast %v", u, cl.conn, cl.Caps, cl.FastAuth)
		}
		if _, err := cl.Query("SELECT 1"); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
	}
	_, err := Dial(srv.Addr(), Config{User: "s", Password: "nope", TLS: cliCfg})
	var se *ServerError
	if !errors.As(err, &se) || se.Code != 1045 {
		t.Fatalf("wrong password over TLS: %v, want ERR 1045", err)
	}
	if _, err := Dial(srv.Addr(), Config{User: "n", Password: "pw", TLS: cliCfg, Caps: DefaultCaps}); err != nil {
		t.Fatal(err)
	}
	plain := start(t, &Server{Caps: ServerCaps &^ CapSSL, Users: map[string]User{"n": {}}})
	if _, err := Dial(plain.Addr(), Config{User: "n", TLS: cliCfg}); err == nil || !strings.Contains(err.Error(), "does not offer TLS") {
		t.Fatalf("TLS to a server without it: %v", err)
	}
}
