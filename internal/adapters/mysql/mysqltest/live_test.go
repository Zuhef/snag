package mysqltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// These tests check the client's encodings against real servers: the
// mysqld named by SNAG_TEST_MYSQL_DSN (scripts/mysql-test-server.sh start)
// and the MariaDB named by SNAG_TEST_MARIADB_DSN
// (scripts/mariadb-test-server.sh start). Each skips without its variable.

type live struct{ addr, user, pass string }

func liveServer(t *testing.T, env string) live {
	t.Helper()
	raw := os.Getenv(env)
	if raw == "" {
		t.Skipf("%s not set; run the matching scripts/*-test-server.sh start", env)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "mysql" || u.Host == "" {
		t.Fatalf("%s must be mysql://user:password@host:port/", env)
	}
	l := live{addr: u.Host, user: u.User.Username()}
	l.pass, _ = u.User.Password()
	return l
}

func liveDial(t *testing.T, l live, cfg Config) *Client {
	t.Helper()
	if cfg.User == "" {
		cfg.User, cfg.Password = l.user, l.pass
	}
	return dial(t, l.addr, cfg)
}

// warmCache logs root in once with the mysql client, which retrieves the
// server's RSA key for caching_sha2_password full authentication; the
// server then caches the account and later logins take the fast path. The
// password reaches the client only through a 0600 option file.
func warmCache(t *testing.T, l live) {
	t.Helper()
	host, port, _ := net.SplitHostPort(l.addr)
	cnf := filepath.Join(t.TempDir(), "client.cnf")
	body := "[client]\nuser=" + l.user + "\npassword=\"" + l.pass + "\"\nhost=" + host + "\nport=" + port + "\nprotocol=TCP\nget-server-public-key\n"
	if err := os.WriteFile(cnf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("mysql", "--defaults-file="+cnf, "-N", "-e", "SELECT 1").CombinedOutput()
	if err != nil || !bytes.Equal(bytes.TrimSpace(out), []byte("1")) {
		t.Fatalf("warm-up login with the mysql client failed: %v %s", err, out)
	}
}

var warmed sync.Once

// liveMySQL is liveServer for mysqld, with root's cache warmed once.
func liveMySQL(t *testing.T) live {
	t.Helper()
	l := liveServer(t, "SNAG_TEST_MYSQL_DSN")
	warmed.Do(func() { warmCache(t, l) })
	return l
}

func TestLiveMySQLAuth(t *testing.T) {
	l := liveMySQL(t)
	root := liveDial(t, l, Config{})
	if root.Greeting.Plugin != sha2 || root.Plugin != sha2 || !root.FastAuth {
		t.Fatalf("root: greeting plugin %q, authenticated with %q, fast auth %v; want caching_sha2_password fast auth",
			root.Greeting.Plugin, root.Plugin, root.FastAuth)
	}
	// snag_native uses mysql_native_password, so the server switches the
	// client away from the greeting's caching_sha2_password.
	nat := liveDial(t, l, Config{User: "snag_native", Password: l.pass})
	if nat.Plugin != native || nat.FastAuth {
		t.Fatalf("snag_native authenticated with %q (fast %v)", nat.Plugin, nat.FastAuth)
	}
	for _, bad := range []Config{{User: "snag_native", Password: "x"}, {User: "root"}} {
		var se *ServerError
		if _, err := Dial(l.addr, bad); !errors.As(err, &se) || se.Code != 1045 {
			t.Fatalf("user %s with a wrong password: %v, want ERR 1045", bad.User, err)
		}
	}
	// A fast-auth mismatch makes mysqld ask for full authentication.
	if _, err := Dial(l.addr, Config{User: "root", Password: l.pass + "x"}); !errors.Is(err, ErrFullAuth) {
		t.Fatalf("root with a wrong password: %v, want ErrFullAuth", err)
	}
	for _, c := range []*Client{root, nat} {
		exercise(t, c)
	}
	schema(t, l)
}

// schema checks that a schema named in the handshake is selected.
func schema(t *testing.T, l live) {
	t.Helper()
	c := liveDial(t, l, Config{DB: "mysql"})
	if res, err := c.Query("SELECT DATABASE()"); err != nil || !bytes.Equal(res.Rows[0], TextRow("mysql")) {
		t.Fatalf("schema: %+v %v", res, err)
	}
}

func TestLiveMySQLWithoutDeprecateEOF(t *testing.T) {
	l := liveMySQL(t)
	exercise(t, liveDial(t, l, Config{Caps: DefaultCaps &^ CapDeprecateEOF}))
	exercise(t, liveDial(t, l, Config{Caps: DefaultCaps &^ (CapDeprecateEOF | CapQueryAttributes)}))
}

func TestLiveMySQLQueryAttributes(t *testing.T) {
	l := liveMySQL(t)
	c := liveDial(t, l, Config{})
	if c.Caps&CapQueryAttributes == 0 {
		t.Fatal("mysqld did not negotiate CLIENT_QUERY_ATTRIBUTES")
	}
	// mysql_query_attribute_string() comes from a component; install it
	// once (another test run may race us to it).
	installed := func() bool {
		res, err := c.Query("SELECT COUNT(*) FROM mysql.component WHERE component_urn = 'file://component_query_attributes'")
		if err != nil {
			t.Fatal(err)
		}
		return !bytes.Equal(res.Rows[0], TextRow("0"))
	}
	if !installed() {
		if _, err := c.Query("INSTALL COMPONENT 'file://component_query_attributes'"); err != nil && !installed() {
			t.Fatal(err)
		}
	}
	res, err := c.Query("SELECT mysql_query_attribute_string('a'), mysql_query_attribute_string('b')", Attr{"a", "x1"}, Attr{"b", "é"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], TextRow("x1", "é")) {
		t.Fatalf("attributes read back as % x", res.Rows)
	}
	// Without attributes the count prefix is still sent and read.
	if res, err := c.Query("SELECT mysql_query_attribute_string('a') IS NULL"); err != nil || !bytes.Equal(res.Rows[0], TextRow("1")) {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestLiveMariaDB(t *testing.T) {
	l := liveServer(t, "SNAG_TEST_MARIADB_DSN")
	c := liveDial(t, l, Config{})
	if c.Plugin != native || c.Greeting.Caps&CapLongPassword != 0 || c.Caps&CapQueryAttributes != 0 {
		t.Fatalf("plugin %q greeting caps %#x negotiated %#x", c.Plugin, c.Greeting.Caps, c.Caps)
	}
	exercise(t, c)
	exercise(t, liveDial(t, l, Config{Caps: DefaultCaps &^ CapDeprecateEOF}))
	schema(t, l)
	var se *ServerError
	if _, err := Dial(l.addr, Config{User: l.user, Password: l.pass + "x"}); !errors.As(err, &se) || se.Code != 1045 {
		t.Fatalf("wrong password: %v, want ERR 1045", err)
	}
}

// exercise runs a query, a multi-statement query, an error and prepared
// statements with rebinding through c.
func exercise(t *testing.T, c *Client) {
	t.Helper()
	res, err := c.Query("SELECT 1 + 1 AS n, 'a' AS s")
	if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], TextRow("2", "a")) || len(res.Columns) != 2 || res.Columns[0] != "n" {
		t.Fatalf("select: %+v %v", res, err)
	}
	res, err = c.Query("DO 1; SELECT 3")
	if err != nil || res.Next == nil || !bytes.Equal(res.Next.Rows[0], TextRow("3")) || res.Next.Next != nil {
		t.Fatalf("multi-statement: %+v %v", res, err)
	}
	var se *ServerError
	if _, err := c.Query("SELEC 1"); !errors.As(err, &se) || se.Code != 1064 || se.State != "42000" {
		t.Fatalf("syntax error: %v", err)
	}
	st, err := c.Prepare("SELECT CAST(? AS SIGNED) + 1, CONCAT('<', ?, '>')")
	if err != nil || st.Params != 2 || st.Columns != 2 {
		t.Fatalf("prepare %+v %v", st, err)
	}
	for _, tc := range []struct {
		args []any
		n    uint64 // 0: NULL
		s    string
	}{{[]any{int64(41), "x"}, 42, "<x>"}, {[]any{int64(9), "yz"}, 10, "<yz>"}, {[]any{"5", []byte("b")}, 6, "<b>"}, {[]any{nil, "n"}, 0, "<n>"}} {
		res, err := c.Execute(st, tc.args...)
		if err != nil || len(res.Rows) != 1 {
			t.Fatalf("execute %v: %+v %v", tc.args, res, err)
		}
		// Binary row: header, null bitmap (offset 2), the integer, the string.
		row := res.Rows[0]
		if len(row) < 2 || row[0] != 0 || !bytes.HasSuffix(row, TextRow(tc.s)) {
			t.Fatalf("execute %v: row % x", tc.args, row)
		}
		if tc.n == 0 {
			if row[1] != 1<<2 || len(row) != 2+len(TextRow(tc.s)) {
				t.Fatalf("execute %v: row % x, want NULL first", tc.args, row)
			}
			continue
		}
		// The integer's width follows the type the server chose.
		size := map[byte]int{TypeLongLong: 8, 0x03: 4}[res.Types[0]]
		var le [8]byte
		if size == 0 || row[1] != 0 || len(row) != 2+size+len(TextRow(tc.s)) {
			t.Fatalf("execute %v: type %d row % x", tc.args, res.Types[0], row)
		}
		copy(le[:], row[2:2+size])
		if binary.LittleEndian.Uint64(le[:]) != tc.n {
			t.Fatalf("execute %v: row % x, want %d", tc.args, row, tc.n)
		}
	}
	nop, err := c.Prepare("DO 1")
	if err != nil || nop.Params != 0 {
		t.Fatalf("prepare %+v %v", nop, err)
	}
	if res, err := c.Execute(nop); err != nil || len(res.Rows) != 0 {
		t.Fatalf("execute without parameters: %+v %v", res, err)
	}
}
