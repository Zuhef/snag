//go:build integration

package integration

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// mysqlFaultRules are the statement rules of TestMySQLFaults, one table or
// statement each, so that no rule touches another case's traffic.
const mysqlFaultRules = `rules:
  - {name: dl, proxy: db, match: {statement: "^update (dl|st) "}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: lw, proxy: db, match: {statement: "^delete from lw "}, actions: [{mysql_error: {preset: mysql_lock_wait_timeout}}]}
  - {name: ddl, proxy: db, match: {statement: "^create table ddl_new "}, actions: [{mysql_error: {errno: 1105, message: ddl refused}}]}
  - {name: tmp, proxy: db, match: {statement: "^create temporary table "}, actions: [{mysql_error: {errno: 1105, message: tmp refused}}]}
  - {name: uc, proxy: db, match: {statement: "^/\\*!50000 commit"}, actions: [{mysql_error: {errno: 1180, message: commit refused}}]}
  - {name: shut, proxy: db, match: {statement: "^delete from shut "}, actions: [{mysql_error: {preset: mysql_server_shutdown}}]}
  - {name: term, proxy: db, match: {statement: "^create table term_made "}, actions: [mysql_terminate]}
`

const (
	deadlockMsg = "Deadlock found when trying to get lock; try restarting transaction"
	lockWaitMsg = "Lock wait timeout exceeded; try restarting transaction"
	rollbackPre = "ROLLBACK AND NO CHAIN NO RELEASE"
	commitPre   = "COMMIT AND NO CHAIN NO RELEASE"
)

// query runs sql on c and fails the test on an error.
func query(t testing.TB, c *mysqltest.Client, sql string) *mysqltest.Result {
	t.Helper()
	r, err := c.Query(sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return r
}

// wantServerErr checks that c's answer to sql is the error code, state
// and msg.
func wantServerErr(t testing.TB, c *mysqltest.Client, sql string, code uint16, state, msg string) {
	t.Helper()
	_, err := c.Query(sql)
	var se *mysqltest.ServerError
	if !errors.As(err, &se) || se.Code != code || se.State != state || se.Message != msg {
		t.Fatalf("%s: got %v, want ERROR %d (%s): %s", sql, err, code, state, msg)
	}
}

// rows renders the text rows of r, columns joined by tabs.
func rows(t testing.TB, r *mysqltest.Result) string {
	t.Helper()
	var out []string
	for _, row := range r.Rows {
		out = append(out, strings.Join(textRow(t, row), "\t"))
	}
	return strings.Join(out, "\n")
}

// wantSignal checks that saw, the statements a session ran on the server,
// hold the SIGNAL that raises errno, state and msg, right after prelude
// (or after no prelude when it is ""), and never the replaced statement.
func wantSignal(t testing.TB, saw []string, prelude string, errno int, state, msg, replaced string) {
	t.Helper()
	sig := fmt.Sprintf("SIGNAL SQLSTATE '%s' SET MYSQL_ERRNO = %d, MESSAGE_TEXT = _utf8mb4 X'%s' /* snag ", state, errno, hex.EncodeToString([]byte(msg)))
	i := slices.IndexFunc(saw, func(s string) bool { return strings.HasPrefix(s, sig) })
	before := ""
	if i > 0 {
		before = saw[i-1]
	}
	if i < 0 || prelude != "" && before != prelude || prelude == "" && (before == rollbackPre || before == commitPre) {
		t.Errorf("the server ran:\n%s\nwant %q then %q...", strings.Join(saw, "\n"), prelude, sig)
	}
	if slices.ContainsFunc(saw, func(s string) bool { return strings.HasPrefix(s, replaced) }) {
		t.Errorf("the server ran the replaced statement %q:\n%s", replaced, strings.Join(saw, "\n"))
	}
}

// TestMySQLFaults injects statement faults through the snag binary on
// mysqld and MariaDB and checks what the client got, what the server did
// and what the event stream says.
func TestMySQLFaults(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", mysqlFaultRules)

		t.Run("deadlock preset rolls back", func(t *testing.T) {
			e.exec(t, "CREATE TABLE dl (id INT PRIMARY KEY, v INT)")
			since := e.mark()
			c := e.dial(t, e.acct, 0)
			lines := e.profile(t, c)
			query(t, c, "BEGIN")
			query(t, c, "INSERT INTO dl VALUES (1, 1)")
			wantServerErr(t, c, "UPDATE dl SET v = 2 WHERE id = 1", 1213, "40001", deadlockMsg)
			// The server raised the error itself, so its diagnostics
			// area holds it.
			if got := rows(t, query(t, c, "SHOW WARNINGS")); got != "Error\t1213\t"+deadlockMsg {
				t.Errorf("SHOW WARNINGS: %q", got)
			}
			query(t, c, "GET DIAGNOSTICS CONDITION 1 @e = MYSQL_ERRNO, @s = RETURNED_SQLSTATE, @m = MESSAGE_TEXT")
			if got := rows(t, query(t, c, "SELECT @e, @s, @m")); got != "1213\t40001\t"+deadlockMsg {
				t.Errorf("GET DIAGNOSTICS: %q", got)
			}
			wantSignal(t, e.sessionStatements(t, c), rollbackPre, 1213, "40001", deadlockMsg, "UPDATE dl")
			// The transaction no longer holds the row it inserted:
			// another connection takes the key at once.
			e.exec(t, "SET SESSION innodb_lock_wait_timeout = 1")
			e.exec(t, "INSERT INTO dl VALUES (1, 9)")
			query(t, c, "COMMIT")
			c.Close()
			if got := e.scalar(t, "SELECT GROUP_CONCAT(id, ':', v) FROM dl"); got != "1:9" {
				t.Errorf("server holds %q, want 1:9", got)
			}
			lines = append(lines,
				"pass query BEGIN",
				"pass query INSERT INTO dl VALUES (?, ?)",
				"fault query UPDATE dl SET v = ? WHERE id = ? [dl/mysql_error] 1213 40001 rollback",
				"pass query SHOW WARNINGS",
				"pass query GET DIAGNOSTICS CONDITION ? @? = MYSQL_ERRNO, @? = RETURNED_SQLSTATE, @? = MESSAGE_TEXT",
				"pass query SELECT @?, @?, @?")
			if srv.name == "mariadb" {
				lines = append(lines, "pass query SHOW PROFILES")
			}
			wantLines(t, e.connEvents(t, since), append(lines, "pass query COMMIT")...)
		})

		t.Run("faulted DDL commits like a failing DDL", func(t *testing.T) {
			e.exec(t, "CREATE TABLE ddl (id INT)")
			e.exec(t, "CREATE TABLE ddl_seen (a INT)")
			since := e.mark()
			c := e.dial(t, e.acct, 0)
			lines := e.profile(t, c)
			// A DDL statement that fails for real commits the work
			// before it...
			query(t, c, "BEGIN")
			query(t, c, "INSERT INTO ddl VALUES (1)")
			wantServerErr(t, c, "CREATE TABLE ddl_seen (a INT)", 1050, "42S01", "Table 'ddl_seen' already exists")
			query(t, c, "ROLLBACK")
			// ...and so does a faulted one, which never runs.
			query(t, c, "BEGIN")
			query(t, c, "INSERT INTO ddl VALUES (2)")
			wantServerErr(t, c, "CREATE TABLE ddl_new (a INT)", 1105, "HY000", "ddl refused")
			// mysqld adds a statement to its history only after sending
			// the reply, and nothing ran on c since: wait for the SIGNAL.
			var saw []string
			waitFor(t, "the SIGNAL in the session's statement history", func() bool {
				saw = e.sessionStatements(t, c)
				return slices.ContainsFunc(saw, func(s string) bool { return strings.HasPrefix(s, "SIGNAL ") })
			})
			wantSignal(t, saw, commitPre, 1105, "HY000", "ddl refused", "CREATE TABLE ddl_new")
			query(t, c, "ROLLBACK")
			c.Close()
			if got := e.scalar(t, "SELECT GROUP_CONCAT(id ORDER BY id) FROM ddl"); got != "1,2" {
				t.Errorf("server holds %q, want 1,2", got)
			}
			if n := len(e.exec(t, "SHOW TABLES LIKE 'ddl_new'").Rows); n != 0 {
				t.Errorf("the faulted CREATE TABLE ran")
			}
			lines = append(lines,
				"pass query BEGIN",
				"pass query INSERT INTO ddl VALUES (?)",
				// Errors of the server's own are not reported.
				"pass query CREATE TABLE ddl_seen (a INT)",
				"pass query ROLLBACK",
				"pass query BEGIN",
				"pass query INSERT INTO ddl VALUES (?)",
				"fault query CREATE TABLE ddl_new (a INT) [ddl/mysql_error] 1105 HY000")
			if srv.name == "mariadb" {
				lines = append(lines, "pass query SHOW PROFILES")
			}
			wantLines(t, e.connEvents(t, since), append(lines, "pass query ROLLBACK")...)
		})

		t.Run("lock wait timeout keeps the transaction", func(t *testing.T) {
			e.exec(t, "CREATE TABLE lw (id INT PRIMARY KEY)")
			since := e.mark()
			c := e.dial(t, e.acct, 0)
			lines := e.profile(t, c)
			query(t, c, "BEGIN")
			query(t, c, "INSERT INTO lw VALUES (1)")
			wantServerErr(t, c, "DELETE FROM lw WHERE id = 1", 1205, "HY000", lockWaitMsg)
			if c.Status&mysqltest.StatusInTrans == 0 {
				t.Errorf("status %#x: the transaction ended", c.Status)
			}
			if got := rows(t, query(t, c, "SELECT COUNT(*) FROM lw")); got != "1" {
				t.Errorf("the transaction sees %s rows, want 1", got)
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM lw"); got != "0" {
				t.Errorf("another connection sees %s rows before COMMIT, want 0", got)
			}
			// No prelude: the SIGNAL alone leaves the transaction open.
			wantSignal(t, e.sessionStatements(t, c), "", 1205, "HY000", lockWaitMsg, "DELETE FROM lw")
			query(t, c, "COMMIT")
			c.Close()
			if got := e.scalar(t, "SELECT COUNT(*) FROM lw"); got != "1" {
				t.Errorf("server holds %s rows after COMMIT, want 1", got)
			}
			lines = append(lines,
				"pass query BEGIN",
				"pass query INSERT INTO lw VALUES (?)",
				"fault query DELETE FROM lw WHERE id = ? [lw/mysql_error] 1205 HY000",
				"pass query SELECT COUNT(*) FROM lw")
			if srv.name == "mariadb" {
				lines = append(lines, "pass query SHOW PROFILES")
			}
			wantLines(t, e.connEvents(t, since), append(lines, "pass query COMMIT")...)
		})

		t.Run("CREATE TEMPORARY TABLE does not commit", func(t *testing.T) {
			e.exec(t, "CREATE TABLE tmp (id INT)")
			since := e.mark()
			out, err := e.cliScript(t, e.cnf(t, e.acct), `BEGIN;
INSERT INTO tmp VALUES (1);
CREATE TEMPORARY TABLE tmp_t (a INT);
SELECT COUNT(*) FROM tmp;
ROLLBACK;
SELECT COUNT(*) FROM tmp;
`, "--force")
			if want := "ERROR 1105 (HY000) at line 3: tmp refused\n1\n0"; out != want {
				t.Fatalf("mysql: %v\n%s\nwant:\n%s", err, out, want)
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM tmp"); got != "0" {
				t.Errorf("server holds %s rows, want 0", got)
			}
			wantLines(t, e.connEvents(t, since), "pass "+cliHello,
				"pass query BEGIN",
				"pass query INSERT INTO tmp VALUES (?)",
				"fault query CREATE TEMPORARY TABLE tmp_t (a INT) [tmp/mysql_error] 1105 HY000",
				"pass query SELECT COUNT(*) FROM tmp",
				"pass query ROLLBACK",
				"pass query SELECT COUNT(*) FROM tmp")
		})

		t.Run("executable-comment COMMIT is skipped", func(t *testing.T) {
			e.exec(t, "CREATE TABLE uc (id INT)")
			since := e.mark()
			// The lexer cannot class the statement, so the error is not
			// applied and the COMMIT runs.
			out, err := e.cliScript(t, e.cnf(t, e.acct), `BEGIN;
INSERT INTO uc VALUES (1);
/*!50000 COMMIT */;
ROLLBACK;
SELECT COUNT(*) FROM uc;
`)
			if err != nil || out != "1" {
				t.Fatalf("mysql: %v\n%s", err, out)
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM uc"); got != "1" {
				t.Errorf("server holds %s rows, want 1", got)
			}
			wantLines(t, e.connEvents(t, since), "pass "+cliHello,
				"pass query BEGIN",
				"pass query INSERT INTO uc VALUES (?)",
				"pass query  skipped=unclassified",
				"pass query ROLLBACK",
				"pass query SELECT COUNT(*) FROM uc")
		})

		t.Run("session_track_transaction_info", func(t *testing.T) {
			e.exec(t, "CREATE TABLE st (id INT PRIMARY KEY, v INT)")
			since := e.mark()
			c := e.dial(t, e.acct, capSessionTrack)
			trackedAnswer(t, c, "SET SESSION session_track_transaction_info = CHARACTERISTICS")
			var got []string
			for _, q := range []string{
				"START TRANSACTION READ WRITE",
				"INSERT INTO st VALUES (1, 1)",
				"UPDATE st SET v = 2 WHERE id = 1",
				"DO 1",
				"COMMIT",
			} {
				got = append(got, q+" -> "+trackedAnswer(t, c, q))
			}
			c.Close()
			// The ROLLBACK before the injected error ends the
			// transaction, but its OK, which reports that, goes no
			// further than snag: the client is never told.
			want := []string{
				"START TRANSACTION READ WRITE -> OK state=T_______ characteristics=START TRANSACTION READ WRITE;",
				"INSERT INTO st VALUES (1, 1) -> OK state=T___W___",
				"UPDATE st SET v = 2 WHERE id = 1 -> ERR 1213",
				"DO 1 -> OK",
				"COMMIT -> OK",
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("answers:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM st"); got != "0" {
				t.Errorf("server holds %s rows, want 0", got)
			}
			wantLines(t, e.connEvents(t, since),
				"pass query SET SESSION session_track_transaction_info = CHARACTERISTICS",
				"pass query START TRANSACTION READ WRITE",
				"pass query INSERT INTO st VALUES (?, ?)",
				"fault query UPDATE st SET v = ? WHERE id = ? [dl/mysql_error] 1213 40001 rollback",
				"pass query DO ?",
				"pass query COMMIT")
		})

		t.Run("close preset", func(t *testing.T) {
			e.exec(t, "CREATE TABLE shut (id INT PRIMARY KEY)")
			e.exec(t, "INSERT INTO shut VALUES (1)")
			since := e.mark()
			out, err := e.php(t, `$m = new mysqli($c['host'], $c['user'], $c['pass'], $c['db'], $c['port']);
try { $m->query("DELETE FROM shut WHERE id = 1"); } catch (mysqli_sql_exception $x) { echo $x->getCode(), " ", $x->getSqlState(), " ", $x->getMessage(), "\n"; }
try { $m->query("SELECT 1"); echo "still connected"; } catch (mysqli_sql_exception $x) { echo $x->getCode(); }`, e.acct)
			if want := "1053 08S01 Server shutdown in progress\n2006"; err != nil || out != want {
				t.Fatalf("php: %v\n%s\nwant:\n%s", err, out, want)
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM shut"); got != "1" {
				t.Errorf("server holds %s rows, want 1: the DELETE ran", got)
			}
			wantLines(t, e.connEvents(t, since),
				"fault query DELETE FROM shut WHERE id = ? [shut/mysql_error] 1053 08S01")
		})

		t.Run("mysql_terminate", func(t *testing.T) {
			e.exec(t, "CREATE TABLE term (id INT)")
			since := e.mark()
			// Had the DDL statement reached the server, it would have
			// committed the row and made the table.
			out, err := e.cli(t, e.cnf(t, e.acct), "-e", "BEGIN; INSERT INTO term VALUES (1); CREATE TABLE term_made (a INT)")
			if want := "ERROR 2013 (HY000) at line 1: Lost connection to MySQL server during query"; err == nil || out != want {
				t.Fatalf("mysql: %v\n%s\nwant:\n%s", err, out, want)
			}
			// The server ends the session and rolls it back.
			waitFor(t, "the server to end the session", func() bool {
				return e.scalar(t, fmt.Sprintf("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = '%s'", e.acct.user)) == "0"
			})
			if got := e.scalar(t, "SELECT COUNT(*) FROM term"); got != "0" {
				t.Errorf("server holds %s rows, want 0", got)
			}
			if n := len(e.exec(t, "SHOW TABLES LIKE 'term_made'").Rows); n != 0 {
				t.Errorf("the terminated CREATE TABLE ran")
			}
			wantLines(t, e.connEvents(t, since), "pass "+cliHello,
				"pass query BEGIN",
				"pass query INSERT INTO term VALUES (?)",
				"fault query CREATE TABLE term_made (a INT) [term/mysql_terminate]")
		})
	})
}

// TestMySQLCommitRetry faults the first COMMIT of a PHP retry loop: the
// failed attempt is rolled back, so the retry commits exactly one row.
func TestMySQLCommitRetry(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", `rules:
  - {name: cm, proxy: db, match: {statement: "^commit"}, trigger: {first_n: 1}, actions: [{mysql_error: {errno: 1180, message: commit refused}}]}
`)
		// No key: a first attempt that leaked would show as a second row.
		e.exec(t, "CREATE TABLE retry (k VARCHAR(8))")
		since := e.mark()
		out, err := e.php(t, `$m = new mysqli($c['host'], $c['user'], $c['pass'], $c['db'], $c['port']);
for ($i = 1; $i <= 3; $i++) {
	try {
		$m->begin_transaction();
		$m->query("INSERT INTO retry VALUES ('k')");
		$m->commit();
		echo "committed on attempt $i";
		exit(0);
	} catch (mysqli_sql_exception $x) {
		echo $x->getCode(), " ", $x->getSqlState(), "\n";
	}
}
exit(1);`, e.acct)
		if want := "1180 HY000\ncommitted on attempt 2"; err != nil || out != want {
			t.Fatalf("php: %v\n%s\nwant:\n%s", err, out, want)
		}
		if got := e.scalar(t, "SELECT COUNT(*) FROM retry"); got != "1" {
			t.Errorf("server holds %s rows, want 1", got)
		}
		wantLines(t, e.connEvents(t, since),
			"pass query START TRANSACTION",
			"pass query INSERT INTO retry VALUES (?)",
			"fault query COMMIT [cm/mysql_error] 1180 HY000 rollback",
			"pass query START TRANSACTION",
			"pass query INSERT INTO retry VALUES (?)",
			"pass query COMMIT")
	})
}

// TestMySQLStartupError refuses the login: the client reports 1040, and
// the server never sees the account.
func TestMySQLStartupError(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", `rules:
  - {name: s, proxy: db, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
`)
		since := e.mark()
		out, err := e.cli(t, e.cnf(t, e.acct), "-e", "SELECT 1")
		if want := "ERROR 1040 (HY000): Too many connections"; err == nil || out != want {
			t.Fatalf("mysql: %v\n%s\nwant:\n%s", err, out, want)
		}
		// MariaDB keeps no per-account count without performance_schema.
		if srv.name == "mysqld" {
			if got := e.scalar(t, fmt.Sprintf("SELECT COUNT(*) FROM performance_schema.accounts WHERE USER = '%s'", e.acct.user)); got != "0" {
				t.Errorf("the server saw %s logins of the account", got)
			}
		}
		wantLines(t, e.connEvents(t, since), "fault startup startup [s/mysql_error] 1040")
	})
}

// capSessionTrack is CLIENT_SESSION_TRACK.
const capSessionTrack uint32 = 1 << 23

// trackedAnswer sends sql on c, which logged in with capSessionTrack, and
// renders the answer: "ERR <code>", or "OK" followed by the transaction
// state and characteristics the server tracked, when it reports them.
func trackedAnswer(t testing.TB, c *mysqltest.Client, sql string) string {
	t.Helper()
	if err := c.WritePacket(0, append([]byte{0x03}, sql...)); err != nil {
		t.Fatal(err)
	}
	_, p, err := c.ReadPacket()
	if err != nil || len(p) == 0 {
		t.Fatalf("%s: %v", sql, err)
	}
	if p[0] == 0xFF {
		return "ERR " + strconv.Itoa(int(p[1])|int(p[2])<<8)
	}
	if p[0] != 0x00 {
		t.Fatalf("%s: answer % x is not an OK", sql, p)
	}
	_, rest := lenenc(t, p[1:])
	_, rest = lenenc(t, rest)
	if len(rest) < 4 {
		t.Fatalf("%s: short OK % x", sql, p)
	}
	status := uint16(rest[0]) | uint16(rest[1])<<8
	out := "OK"
	// The info text is left out when it is empty and no state changed.
	if status&0x4000 == 0 {
		return out
	}
	_, rest = lenencStr(t, rest[4:])
	// SERVER_SESSION_STATE_CHANGED: a list of (type, data) entries.
	state, _ := lenencStr(t, rest)
	for len(state) > 0 {
		typ := state[0]
		var data []byte
		data, state = lenencStr(t, state[1:])
		v, _ := lenencStr(t, data)
		switch typ {
		case 4:
			out += " characteristics=" + string(v)
		case 5:
			out += " state=" + string(v)
		}
	}
	return out
}
