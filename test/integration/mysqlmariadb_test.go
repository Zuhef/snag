//go:build integration

package integration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// MariaDB's extended capability flags, statement id -1 and the rules of
// the cases.
const (
	mariaProgress    uint32 = 1 << 0
	mariaBulk        uint32 = 1 << 2
	mariaExtMetadata uint32 = 1 << 3
	mariaCacheMeta   uint32 = 1 << 4
	mariaBulkUnitRes uint32 = 1 << 5
	mariaAllExtFlags uint32 = 0x3F
	mariaLastStmt           = 0xFFFFFFFF
	mariaOracleMsg          = "it's refusé"
	mariaRulesOracle        = "  - {name: ora, proxy: db, match: {statement: \"^update ora \"}, actions: [{mysql_error: {errno: 1213, sqlstate: \"40001\", message: \"" + mariaOracleMsg + "\", rollback: true}}]}\n"
	mariaRulesLastID        = "  - {name: lp, proxy: db, match: {statement: \"^insert into lp \"}, actions: [{mysql_error: {errno: 1105, message: lp refused}}]}\n"
)

// pipe logs in to the proxy as a through a loopback forwarder and returns
// the client and the forwarder's connection to the proxy, on which the
// test writes what the client cannot: several commands in one write. The
// client reads the answers.
func (e *mysqlEnv) pipe(t testing.TB, a mysqlAccount) (*mysqltest.Client, net.Conn) {
	t.Helper()
	addr, tap := clientTap(t, e.addr)
	c, err := mysqltest.Dial(addr, mysqltest.Config{User: a.user, Password: a.pass, DB: e.db})
	up := <-tap
	if up != nil {
		t.Cleanup(func() { up.Close() })
	}
	if err != nil || up == nil {
		t.Fatalf("login through a forwarder: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, up
}

// answers reads n packets from c and describes each: "prepare_ok",
// "def" (a definition), "ok <affected rows>" or "err <errno> <state>".
func answers(t testing.TB, c *mysqltest.Client, n int) []string {
	t.Helper()
	var out []string
	for range n {
		_, p, err := c.ReadPacket()
		if err != nil {
			t.Fatalf("after %q: %v", out, err)
		}
		switch {
		case len(p) >= 9 && p[0] == 0xFF:
			out = append(out, fmt.Sprintf("err %d %s", binary.LittleEndian.Uint16(p[1:]), p[4:9]))
		case len(p) == 12 && p[0] == 0:
			out = append(out, "prepare_ok")
		case len(p) > 1 && p[0] == 0:
			out = append(out, fmt.Sprintf("ok %d", p[1]))
		default:
			out = append(out, "def")
		}
	}
	return out
}

// stmtLast is a command for the statement prepared last (id -1).
func stmtLast(cmd byte, rest ...byte) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte{cmd}, mariaLastStmt), rest...)
}

// TestMariaDB runs the MariaDB-only cases through the snag binary.
func TestMariaDB(t *testing.T) {
	srv := mysqlFromEnv(t, "mariadb")

	t.Run("statement id -1 pipelined in one write", func(t *testing.T) {
		e := startMySQLSnag(t, srv, "", "rules:\n"+mariaRulesLastID)
		e.exec(t, "CREATE TABLE lp (v VARCHAR(20))")
		since := e.mark()
		c, up := e.pipe(t, e.acct)
		prep := append([]byte{0x16}, "INSERT INTO lp (v) VALUES (?)"...)
		// Execute -1 with one VARCHAR parameter, its types sent; val is
		// its value, nil when long data supplies it.
		exec := func(val string) []byte {
			p := stmtLast(0x17, 0, 1, 0, 0, 0, 0, 1, mysqltest.TypeVarString, 0)
			if val != "" {
				p = append(append(p, byte(len(val))), val...)
			}
			return p
		}
		one := func(cmds ...[]byte) {
			t.Helper()
			var b []byte
			for _, cmd := range cmds {
				b = append(b, mysqltest.Packets(0, cmd)...)
			}
			if _, err := up.Write(b); err != nil {
				t.Fatal(err)
			}
		}
		// The long data and the execute name the statement just prepared;
		// after CLOSE(-1) no statement is left to execute, and that
		// execute gets no event.
		one(prep, stmtLast(0x18, append([]byte{0, 0}, "hello"...)...), exec(""), stmtLast(0x19), exec("after close"))
		if got, want := answers(t, c, 4), []string{"prepare_ok", "def", "ok 1", "err 1243 HY000"}; !slices.Equal(got, want) {
			t.Errorf("first pipeline: %q, want %q", got, want)
		}
		// Without long data the rule applies to the execute: the server
		// gets the SIGNAL in its place.
		one(prep, exec("faulted"), stmtLast(0x19), append([]byte{0x03}, "SELECT 1"...))
		// SELECT 1 answers with a column count, its definition, a row and
		// the closing OK.
		if got, want := answers(t, c, 7), []string{"prepare_ok", "def", "err 1105 HY000", "def", "def", "def", "def"}; !slices.Equal(got, want) {
			t.Errorf("second pipeline: %q, want %q", got, want)
		}
		c.Close()
		if got := e.scalar(t, "SELECT GROUP_CONCAT(v) FROM lp"); got != "hello" {
			t.Errorf("server holds %q, want hello", got)
		}
		wantLines(t, e.connEvents(t, since),
			"pass execute INSERT INTO lp (v) VALUES (?) skipped=long_data",
			"fault execute INSERT INTO lp (v) VALUES (?) [lp/mysql_error] 1105 HY000",
			"pass query SELECT ?")
	})

	t.Run("progress, bulk and metadata cache are masked", func(t *testing.T) {
		e := startMySQLSnag(t, srv, "", "")
		// MariaDB 11.4 does not offer bulk unit results; snag would
		// withdraw them too.
		masked := []uint32{mariaProgress, mariaBulk, mariaCacheMeta, mariaBulkUnitRes}
		for _, f := range []uint32{mariaProgress, mariaBulk, mariaCacheMeta, mariaExtMetadata} {
			if e.admin.Greeting.ExtCaps&f == 0 {
				t.Fatalf("the server offers extended flags %#x, without %#x", e.admin.Greeting.ExtCaps, f)
			}
		}
		since := e.mark()
		c, err := mysqltest.Dial(e.addr, mysqltest.Config{User: e.acct.user, Password: e.acct.pass, DB: e.db, ExtCaps: mariaAllExtFlags})
		if err != nil {
			t.Fatal(err)
		}
		if c.Greeting.ExtCaps != mariaExtMetadata || c.ExtCaps != mariaExtMetadata {
			t.Errorf("through snag the greeting offers %#x and the client got %#x, want only extended metadata", c.Greeting.ExtCaps, c.ExtCaps)
		}
		if got := rows(t, query(t, c, "SELECT 'x'")); got != "x" {
			t.Errorf("SELECT: %q", got)
		}
		c.Close()
		wantLines(t, e.connEvents(t, since), "pass query SELECT ?")

		// A client that asserts a withdrawn flag would read packets the
		// relay cannot follow: it is refused before the server sees it.
		names := map[uint32]string{mariaProgress: "MARIADB_CLIENT_PROGRESS", mariaBulk: "MARIADB_CLIENT_STMT_BULK_OPERATIONS",
			mariaCacheMeta: "MARIADB_CLIENT_CACHE_METADATA", mariaBulkUnitRes: "MARIADB_CLIENT_BULK_UNIT_RESULTS"}
		for _, f := range masked {
			since := e.mark()
			_, err := mysqltest.Dial(e.addr, mysqltest.Config{User: e.acct.user, Password: e.acct.pass,
				Caps: mysqltest.DefaultCaps &^ mysqltest.CapLongPassword, ExtCaps: f, Force: true})
			want := "protocol violation: client asserted capability " + names[f] + " that the server's greeting did not offer"
			var se *mysqltest.ServerError
			if !errors.As(err, &se) || se.Code != 1043 || se.State != "08S01" || se.Message != "snag: "+want {
				t.Errorf("forced %s: %v", names[f], err)
			}
			wantLines(t, e.connEvents(t, since), "error "+want)
		}
	})

	t.Run("upstream SSLRequest carries the extended flags", func(t *testing.T) {
		rec, err := mysqltest.NewRecorder(srv.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rec.Close() })
		via := srv
		via.addr = rec.Addr()
		e := startMySQLSnag(t, via, "    tls: {upstream: true, insecure_skip_verify: true}\n", "")
		since := e.mark()
		c, err := mysqltest.Dial(e.addr, mysqltest.Config{User: e.acct.user, Password: e.acct.pass, DB: e.db, ExtCaps: mariaAllExtFlags})
		if err != nil {
			t.Fatal(err)
		}
		if c.ExtCaps != mariaExtMetadata {
			t.Errorf("client negotiated %#x, want extended metadata", c.ExtCaps)
		}
		if got := rows(t, query(t, c, "SHOW SESSION STATUS LIKE 'Ssl_version'")); !strings.HasPrefix(got, "Ssl_version\tTLSv1.") {
			t.Errorf("the upstream leg is not TLS: %q", got)
		}
		c.Close()
		wantLines(t, e.connEvents(t, since), "pass query SHOW SESSION STATUS LIKE ?")
		// The admin connection goes through the recorder too, in plain
		// text: snag's is the one that starts with an SSLRequest.
		var ssl []byte
		for _, cp := range rec.Captures() {
			if b := cp.ClientToServer; len(b) > 36 && b[0] == 32 && b[3] == 1 && binary.LittleEndian.Uint32(b[4:])&mysqltest.CapSSL != 0 {
				ssl = b
			}
		}
		switch {
		case ssl == nil:
			t.Fatal("no SSLRequest reached the server")
		case binary.LittleEndian.Uint32(ssl[4+28:]) != mariaExtMetadata:
			t.Errorf("SSLRequest extended flags %#x, want %#x", binary.LittleEndian.Uint32(ssl[4+28:]), mariaExtMetadata)
		case ssl[36] != 0x16:
			t.Errorf("no TLS handshake after the SSLRequest: % x", ssl[36:min(len(ssl), 44)])
		}
	})

	t.Run("substitution under sql_mode ORACLE", func(t *testing.T) {
		e := startMySQLSnag(t, srv, "", "rules:\n"+mariaRulesOracle)
		e.exec(t, "CREATE TABLE ora (id INT PRIMARY KEY, v INT)")
		since := e.mark()
		c := e.dial(t, e.acct, 0)
		lines := e.profile(t, c)
		query(t, c, "SET SESSION sql_mode = ORACLE")
		query(t, c, "START TRANSACTION")
		query(t, c, "INSERT INTO ora VALUES (1, 1)")
		wantServerErr(t, c, "UPDATE ora SET v = 2 WHERE id = 1", 1213, "40001", mariaOracleMsg)
		query(t, c, "GET DIAGNOSTICS CONDITION 1 @e = MYSQL_ERRNO, @s = RETURNED_SQLSTATE, @m = MESSAGE_TEXT")
		if got := rows(t, query(t, c, "SELECT @e, @s, @m")); got != "1213\t40001\t"+mariaOracleMsg {
			t.Errorf("GET DIAGNOSTICS: %q", got)
		}
		wantSignal(t, e.sessionStatements(t, c), rollbackPre, 1213, "40001", mariaOracleMsg, "UPDATE ora")
		query(t, c, "COMMIT")
		c.Close()
		if got := e.scalar(t, "SELECT COUNT(*) FROM ora"); got != "0" {
			t.Errorf("server holds %s rows, want 0: the INSERT was rolled back", got)
		}
		wantLines(t, e.connEvents(t, since), append(lines,
			"pass query SET SESSION sql_mode = ORACLE",
			"pass query START TRANSACTION",
			"pass query INSERT INTO ora VALUES (?, ?)",
			"fault query UPDATE ora SET v = ? WHERE id = ? [ora/mysql_error] 1213 40001 rollback",
			"pass query GET DIAGNOSTICS CONDITION ? @? = MYSQL_ERRNO, @? = RETURNED_SQLSTATE, @? = MESSAGE_TEXT",
			"pass query SELECT @?, @?, @?",
			"pass query SHOW PROFILES",
			"pass query COMMIT")...)
	})
}
