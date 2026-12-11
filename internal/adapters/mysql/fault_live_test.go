package mysql

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// These tests apply error faults through the relay against the servers
// named by SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN, with the mysql
// client, PHP's mysqli and PDO, and the test client.

var liveSpec = ErrorSpec{Errno: 1213, SQLState: "40001", Message: "snag: deadlock é"}

// faultWhen answers the statements pred picks with f.
func faultWhen(pred func(StatementInfo) bool, f Fault) *recordInjector {
	return &recordInjector{fault: func(st StatementInfo) *Fault {
		if pred(st) {
			return &f
		}
		return nil
	}}
}

func hasBoom(st StatementInfo) bool { return strings.Contains(st.SQL, "'boom'") }

// livePHP runs script with the relay's address and the server's account.
func livePHP(t *testing.T, s *liveSrv, addr, script string) string {
	t.Helper()
	dir := t.TempDir()
	f, pw := filepath.Join(dir, "t.php"), filepath.Join(dir, "pw")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(addr)
	out, err := liveRun(t, "", "php", f, "127.0.0.1", port, s.user, pw, s.db)
	if err != nil {
		t.Fatalf("php: %v\n%s", err, out)
	}
	return out
}

// liveCount is the number of rows of the scratch table with a = v.
func liveCount(t *testing.T, d *mysqltest.Client, v int) string {
	t.Helper()
	r := liveQuery(t, d, "SELECT COUNT(*) FROM snag_tx WHERE a = "+strconv.Itoa(v))
	return string(r.Rows[0][1:])
}

// liveErr runs sql and checks it fails with code.
func liveErr(t *testing.T, c *mysqltest.Client, sql string, code uint16) *mysqltest.ServerError {
	t.Helper()
	_, err := c.Query(sql)
	var se *mysqltest.ServerError
	if !errors.As(err, &se) || se.Code != code {
		t.Fatalf("%s: %v, want error %d", sql, err, code)
	}
	return se
}

const phpErrors = `<?php
[$_, $host, $port, $user, $pf, $db] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$m = new mysqli($host, $user, $pass, $db, (int)$port);
try { $m->query("SELECT 'boom'"); } catch (mysqli_sql_exception $e) { echo "mysqli ", $e->getCode(), " ", $e->getSqlState(), " ", $e->getMessage(), "\n"; }
echo "warnings ", implode(" ", $m->query("SHOW WARNINGS")->fetch_row()), "\n";
$p = new PDO("mysql:host=$host;port=$port;dbname=$db", $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
$s = $p->prepare("SELECT 'boom' + ?");
try { $s->execute([1]); } catch (PDOException $e) { echo "pdo ", $e->errorInfo[1], " ", $e->errorInfo[0], " ", $e->errorInfo[2], "\n"; }
$p->setAttribute(PDO::ATTR_EMULATE_PREPARES, true);
$p->exec("GET DIAGNOSTICS CONDITION 1 @e = MYSQL_ERRNO, @s = RETURNED_SQLSTATE, @m = MESSAGE_TEXT");
echo "diagnostics ", implode(" ", $p->query("SELECT @e, @s, @m")->fetch(PDO::FETCH_NUM)), "\n";
$p->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
$s = $p->prepare("SELECT ? + 1");
$s->execute([1]);
echo "after ", $s->fetchColumn(), "\n";
`

// TestLiveErrorClients: the mysql client, mysqli, PDO with server-side
// prepares and the test client all see the configured error, number,
// SQLSTATE and message, for a query and an execute, and the server's
// diagnostics (SHOW WARNINGS, GET DIAGNOSTICS) show the same afterwards.
func TestLiveErrorClients(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			inj := faultWhen(hasBoom, Fault{Error: &liveSpec})
			addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
			msg := liveSpec.Message
			out, err := liveRun(t, "SELECT 'boom';\nSHOW WARNINGS;\nSELECT 'boom';\nGET DIAGNOSTICS CONDITION 1 @e = MYSQL_ERRNO, @s = RETURNED_SQLSTATE, @m = MESSAGE_TEXT;\nSELECT @e, @s, @m;\n",
				"mysql", "--defaults-file="+liveCnf(t, addr, s.user, s.pass, "default-character-set=utf8mb4"), "-N", "-B", "--force")
			for _, want := range []string{
				"ERROR 1213 (40001) at line 1: " + msg,
				"Error\t1213\t" + msg,
				"ERROR 1213 (40001) at line 3: " + msg,
				"1213\t40001\t" + msg,
			} {
				if !strings.Contains(out, want) {
					t.Errorf("mysql client: %v\n%s\nwant %q", err, out, want)
				}
			}
			out = livePHP(t, s, addr, phpErrors)
			if want := "mysqli 1213 40001 " + msg + "\nwarnings Error 1213 " + msg + "\npdo 1213 40001 " + msg + "\ndiagnostics 1213 40001 " + msg + "\nafter 2"; out != want {
				t.Errorf("php:\n%s\nwant\n%s", out, want)
			}
			c := s.dialAt(t, addr, mysqltest.Config{})
			se := liveErr(t, c, "SELECT 'boom'", 1213)
			if se.State != "40001" || se.Message != msg {
				t.Errorf("query: %+v", se)
			}
			st, err := c.Prepare("SELECT 'boom' + ?")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Execute(st, 1); !errors.As(err, &se) || *se != (mysqltest.ServerError{Code: 1213, State: "40001", Message: msg}) {
				t.Errorf("execute: %v", err)
			}
			if r := liveQuery(t, c, "SHOW WARNINGS"); len(r.Rows) != 1 || !bytes.Equal(r.Rows[0], mysqltest.TextRow("Error", "1213", msg)) {
				t.Errorf("warnings %q", r.Rows)
			}
			c.Close()
			liveResults(t, res, 4, "clients")
			_, outs := inj.seen()
			errored := 0
			for _, o := range outs {
				if o.Kind == OutcomeErrored {
					errored++
					if o.NotApplied || o.Errno != 1213 || o.SQLState != "40001" {
						t.Errorf("outcome %+v", o)
					}
				}
			}
			if errored != 6 {
				t.Errorf("%d errors applied in %q", errored, outcomesOf(outs))
			}

			// The diagnostics area keeps utf8mb3: a character beyond the
			// Basic Multilingual Plane shows there as '?', while the
			// client's error carries it.
			wide := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "dead \U0001F600 lock"}
			addr, res = startRelay(t, dialAddr(s.addr), faultWhen(hasBoom, Fault{Error: &wide}), Options{})
			c = s.dialAt(t, addr, mysqltest.Config{})
			if se := liveErr(t, c, "SELECT 'boom'", 1213); se.Message != wide.Message {
				t.Errorf("wide message %q", se.Message)
			}
			if r := liveQuery(t, c, "SHOW WARNINGS"); len(r.Rows) != 1 || !bytes.Equal(r.Rows[0], mysqltest.TextRow("Error", "1213", "dead ? lock")) {
				t.Errorf("wide warnings %q", r.Rows)
			}
			c.Close()
			liveResults(t, res, 1, "wide")
		})
	}
}

// TestLiveErrorTransactions: a faulted COMMIT rolls its transaction back,
// so the client's retry writes once (with the SIGNAL alone the retry's
// BEGIN commits the first attempt); a faulted implicitly committing
// statement commits earlier work, as its real failure does; Rollback
// discards the open transaction; and a server that refuses that rollback
// (inside XA) gets the connection closed with ErrRollbackRefused, which
// ends the transaction too.
func TestLiveErrorTransactions(t *testing.T) {
	for _, s := range liveServers(t) {
		t.Run(s.name, func(t *testing.T) {
			d := s.dial(t, mysqltest.Config{})
			liveQuery(t, d, "CREATE TABLE snag_tx (a INT) ENGINE=InnoDB")
			rb := liveSpec
			rb.Rollback = true
			var commits atomic.Int32
			inj := &recordInjector{fault: func(st StatementInfo) *Fault {
				switch {
				case st.SQL == "COMMIT" && commits.Add(1) == 1, st.SQL == "CREATE TABLE snag_tx2 (a INT)":
					return &Fault{Error: &liveSpec}
				case st.SQL == "SELECT 'rb'":
					return &Fault{Error: &rb}
				}
				return nil
			}}
			addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
			c := s.dialAt(t, addr, mysqltest.Config{})

			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (1)"} {
				liveQuery(t, c, sql)
			}
			liveErr(t, c, "COMMIT", 1213)
			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (1)", "COMMIT"} {
				liveQuery(t, c, sql)
			}
			if n := liveCount(t, d, 1); n != "1" {
				t.Errorf("retry after a faulted COMMIT: %s rows", n)
			}
			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (10)", "SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213", "BEGIN", "INSERT INTO snag_tx VALUES (10)", "COMMIT"} {
				d.Query(sql)
			}
			if n := liveCount(t, d, 10); n != "2" {
				t.Errorf("control, SIGNAL alone in place of COMMIT: %s rows, want the duplicate", n)
			}

			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (2)"} {
				liveQuery(t, c, sql)
			}
			liveErr(t, c, "CREATE TABLE snag_tx2 (a INT)", 1213)
			liveQuery(t, c, "ROLLBACK")
			if n := liveCount(t, d, 2); n != "1" {
				t.Errorf("faulted DDL: %s rows, want the earlier work committed", n)
			}
			if r := liveQuery(t, d, "SHOW TABLES LIKE 'snag_tx2'"); len(r.Rows) != 0 {
				t.Error("the faulted CREATE TABLE ran")
			}
			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (3)"} {
				liveQuery(t, d, sql)
			}
			liveErr(t, d, "CREATE TABLE snag_tx (a INT)", 1050)
			liveQuery(t, d, "ROLLBACK")
			if n := liveCount(t, d, 3); n != "1" {
				t.Errorf("control, a real failing DDL: %s rows", n)
			}

			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (4)"} {
				liveQuery(t, c, sql)
			}
			liveErr(t, c, "SELECT 'rb'", 1213)
			liveQuery(t, c, "COMMIT")
			if n := liveCount(t, d, 4); n != "0" {
				t.Errorf("rollback: %s rows, want the transaction discarded", n)
			}
			c.Close()
			liveResults(t, res, 1, "transactions")
			asked, _ := inj.seen()
			if i := slices.IndexFunc(asked, func(st StatementInfo) bool { return st.SQL == "COMMIT" }); i < 0 || !asked[i].InTx {
				t.Errorf("COMMIT asked outside a transaction: %+v", askedOf(asked))
			}

			c = s.dialAt(t, addr, mysqltest.Config{})
			for _, sql := range []string{"XA START 'snagx'", "INSERT INTO snag_tx VALUES (5)"} {
				liveQuery(t, c, sql)
			}
			liveErr(t, c, "SELECT 'rb'", 1213)
			if _, err := c.Query("SELECT 1"); err == nil {
				t.Error("the connection carried on after a refused rollback")
			}
			if err := result(t, res); !errors.Is(err, ErrRollbackRefused) {
				t.Errorf("HandleConn: %v, want ErrRollbackRefused", err)
			}
			for i := 0; liveCount(t, d, 5) != "0"; i++ {
				if i == 50 {
					t.Fatal("the XA transaction outlived its connection")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// TestLiveErrorServerOwnError: in the expired-password sandbox the server answers
// the SIGNAL with its own error, which the client gets unchanged; the
// outcome says the fault was not applied, and the connection carries on.
func TestLiveErrorServerOwnError(t *testing.T) {
	for _, s := range liveServers(t) {
		t.Run(s.name, func(t *testing.T) {
			d := s.dial(t, mysqltest.Config{DB: "-"})
			user := "snag_exp_" + s.db[len("snag_probe_"):]
			with := map[string]string{"mysqld": " WITH mysql_native_password"}[s.name]
			liveQuery(t, d, "CREATE USER '"+user+"'@'%' IDENTIFIED"+with+" BY 'pw' PASSWORD EXPIRE")
			t.Cleanup(func() { d.Query("DROP USER '" + user + "'@'%'") })
			inj := faultWhen(func(st StatementInfo) bool { return st.SQL == "SELECT 1" }, Fault{Error: &liveSpec})
			addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
			c, err := mysqltest.Dial(addr, mysqltest.Config{User: user, Password: "pw", Caps: mysqltest.DefaultCaps&^mysqltest.CapQueryAttributes | capExpiredPasswords, Timeout: testIO})
			if err != nil {
				t.Fatal(err)
			}
			se := liveErr(t, c, "SELECT 1", 1820)
			t.Logf("%s: %v", s.name, se)
			reset := map[string]string{"mysqld": "ALTER USER CURRENT_USER() IDENTIFIED BY 'pw2'", "mariadb": "SET PASSWORD = PASSWORD('pw2')"}[s.name]
			liveQuery(t, c, reset)
			liveQuery(t, c, "SELECT 2")
			c.Close()
			liveResults(t, res, 1, "sandbox")
			if _, outs := inj.seen(); len(outs) != 3 || outs[0].Kind != OutcomeErrored || !outs[0].NotApplied || outs[0].Errno != 1820 {
				t.Fatalf("outcomes %q", outcomesOf(outs))
			}
		})
	}
}

// TestLiveBindReplay: a prepared statement executed several times with the
// first execute faulted gives the right results afterwards: the client
// sent the parameter types only with the faulted one, and the server gets
// them with the next. Without them the server refuses that execute (1210).
// Executes just under, at and just over 16 MiB with the types added cross
// the fragment boundary.
func TestLiveBindReplay(t *testing.T) {
	for _, m := range liveModes(t) {
		t.Run(m.key(), func(t *testing.T) {
			var next atomic.Bool // fault the next execute
			inj := faultWhen(func(st StatementInfo) bool { return st.Command == commandExecute && next.Swap(false) }, Fault{Error: &liveSpec})
			addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
			caps := mysqltest.DefaultCaps
			if !m.de {
				caps &^= mysqltest.CapDeprecateEOF
			}
			d := m.srv.dial(t, mysqltest.Config{Caps: caps})
			id := livePrepare(t, d, "SELECT ? + 1 AS a")
			if got := liveExchange(t, d, liveExecute(id, 0, []byte{0}, nil, []byte{5})); !slices.Equal(got, []string{"1:err 1210 HY000"}) {
				t.Errorf("control, an execute without types first: %q", got)
			}

			c := m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})
			st, err := c.Prepare("SELECT ? + 1 AS a, CONCAT(?, 'x') AS b")
			if err != nil {
				t.Fatal(err)
			}
			next.Store(true)
			if _, err := c.Execute(st, 1, "a"); err == nil || !strings.HasPrefix(err.Error(), "ERROR 1213 ") {
				t.Fatalf("faulted execute: %v", err)
			}
			for i, v := range []string{"b", "c", "d"} {
				r, err := c.Execute(st, i+2, v)
				if err != nil || len(r.Rows) != 1 {
					t.Fatalf("execute %d: %v", i+2, err)
				}
				// Binary row: header, NULL bitmap, LONGLONG, then the string.
				if got := r.Rows[0][2:]; !bytes.HasSuffix(got, []byte{2, v[0], 'x'}) || int(got[0]) != i+3 {
					t.Fatalf("execute %d: row % x", i+2, r.Rows[0])
				}
			}
			if m.de {
				// One parameter: the prefix is 16 bytes with a 3-byte length.
				for _, size := range []int{maxFragment - 1, maxFragment - 2, maxFragment + 1} {
					big, err := c.Prepare("SELECT LENGTH(?) AS n")
					if err != nil {
						t.Fatal(err)
					}
					next.Store(true)
					if _, err := c.Execute(big, "x"); err == nil {
						t.Fatal("the faulted execute succeeded")
					}
					r, err := c.Execute(big, strings.Repeat("y", size-16))
					if err != nil || len(r.Rows) != 1 || binaryInt(r.Rows[0][2:]) != size-16 {
						t.Fatalf("execute of %d bytes: %v % x", size, err, r.Rows)
					}
				}
			}
			c.Close()
			liveResults(t, res, 1, "bind replay")
		})
	}
}

// binaryInt reads a LONGLONG binary column.
func binaryInt(b []byte) int {
	v := 0
	for i := min(len(b), 8) - 1; i >= 0; i-- {
		v = v<<8 | int(b[i])
	}
	return v
}

// TestLiveErrorLastPrepared: on MariaDB an error on EXECUTE(-1) pipelined
// behind its PREPARE is applied to the statement prepared last, whose
// types the next EXECUTE(-1) then gets; with long data the error is not
// applied and the pipeline answers as it does without the relay.
func TestLiveErrorLastPrepared(t *testing.T) {
	const last = 0xFFFFFFFF
	for _, m := range liveModes(t) {
		if m.srv.name != "mariadb" {
			continue
		}
		t.Run(m.key(), func(t *testing.T) {
			var n atomic.Int32
			inj := faultWhen(func(st StatementInfo) bool { return st.Command == commandExecute && n.Add(1) == 1 }, Fault{Error: &liveSpec})
			addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
			caps := mysqltest.DefaultCaps
			if !m.de {
				caps &^= mysqltest.CapDeprecateEOF
			}
			typ := []byte{mysqltest.TypeVarString, 0}
			var shapes [2][]string
			for i, at := range []string{m.srv.addr, addr} {
				c := m.srv.dialAt(t, at, mysqltest.Config{Caps: caps})
				cmds := [][]byte{
					prep("SELECT ? AS b"),
					liveExecute(last, 0, []byte{0}, typ, []byte{2, 'h', 'i'}),
					liveExecute(last, 0, []byte{0}, nil, []byte{2, 'y', 'o'}),
					stmtCmd(comStmtClose, last),
					liveExecute(last, 0, []byte{0}, nil, []byte{2, 'y', 'o'}),
				}
				if at == m.srv.addr {
					// Without the relay: no faulted execute, the types come
					// with the first.
					cmds = slices.Delete(cmds, 1, 2)
					cmds[1] = liveExecute(last, 0, []byte{0}, typ, []byte{2, 'y', 'o'})
				}
				shapes[i] = slices.DeleteFunc(liveExchange(t, c, cmds...), func(s string) bool { return strings.HasPrefix(s, "1:00 ") && len(s) > 30 })
				c.Close()
			}
			got := slices.Clone(shapes[1])
			i := slices.Index(got, "1:err 1213 40001")
			if i < 0 || !slices.Equal(slices.Delete(got, i, i+1), shapes[0]) {
				t.Errorf("through the relay %q, want %q with the error", shapes[1], shapes[0])
			}
			n.Store(0)
			c := m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})
			ld := liveExchange(t, c, prep("SELECT ? AS b"), append(stmtCmd(comStmtSendLongData, last, 0, 0), "hello"...),
				liveExecute(last, 0, []byte{0}, typ, nil))
			if !strings.Contains(strings.Join(ld, " "), "68 65 6c 6c 6f") {
				t.Errorf("long data: %q", ld)
			}
			c.Close()
			liveResults(t, res, 2, "last prepared")
			asked, _ := inj.seen()
			if i := slices.IndexFunc(asked, func(st StatementInfo) bool { return st.Skip == skipLongData }); i < 0 {
				t.Errorf("asked %+v", askedOf(asked))
			}
		})
	}
}

const phpClose = `<?php
[$_, $host, $port, $user, $pf, $db] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$m = new mysqli($host, $user, $pass, $db, (int)$port);
try { $m->query("SELECT 'boom'"); } catch (mysqli_sql_exception $e) { echo "mysqli ", $e->getCode(), " ", $e->getMessage(), "\n"; }
try { $m->query("SELECT 2"); } catch (mysqli_sql_exception $e) { echo "mysqli next ", $e->getCode(), "\n"; }
`

// TestLiveErrorClose: with Close the client gets the error, then a lost
// connection, and the server rolls the open transaction back.
func TestLiveErrorClose(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			spec := liveSpec
			spec.Close = true
			inj := faultWhen(hasBoom, Fault{Error: &spec})
			addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
			out, _ := liveRun(t, "SELECT 1;\nSELECT 'boom';\nSELECT 2;\n", "mysql", "--defaults-file="+liveCnf(t, addr, s.user, s.pass), "-N", "-B", "--force")
			if want := "1\nERROR 1213 (40001) at line 2: " + spec.Message + "\nERROR 2013 (HY000) at line 3: Lost connection to MySQL server during query"; !strings.HasPrefix(out, want) {
				t.Errorf("mysql client:\n%s\nwant\n%s", out, want)
			}
			if out, want := livePHP(t, s, addr, phpClose), "mysqli 1213 "+spec.Message+"\nmysqli next 2006"; out != want {
				t.Errorf("php:\n%s\nwant\n%s", out, want)
			}
			d := s.dial(t, mysqltest.Config{})
			liveQuery(t, d, "CREATE TABLE snag_tx (a INT) ENGINE=InnoDB")
			c := s.dialAt(t, addr, mysqltest.Config{})
			for _, sql := range []string{"BEGIN", "INSERT INTO snag_tx VALUES (6)"} {
				liveQuery(t, c, sql)
			}
			liveErr(t, c, "SELECT 'boom'", 1213)
			if _, err := c.Query("SELECT 1"); err == nil {
				t.Error("the connection carried on")
			}
			for i := 0; liveCount(t, d, 6) != "0"; i++ {
				if i == 50 {
					t.Fatal("the transaction outlived its connection")
				}
				time.Sleep(20 * time.Millisecond)
			}
			liveResults(t, res, 3, "close")
			_, outs := inj.seen()
			if errored := slices.IndexFunc(outs, func(o Outcome) bool { return o.Kind == OutcomeErrored && !o.NotApplied }); errored < 0 {
				t.Errorf("outcomes %q", outcomesOf(outs))
			}
		})
	}
}

// TestLiveSignalClasses records why the relay refuses SQLSTATE classes 00
// and 01: SIGNAL with class 00 fails with another error (1407) and with
// class 01 answers OK with a warning; class 02 raises the error. Through
// the relay a class 01 error is not applied and the statement runs.
func TestLiveSignalClasses(t *testing.T) {
	for _, s := range liveServers(t) {
		t.Run(s.name, func(t *testing.T) {
			d := s.dial(t, mysqltest.Config{})
			for _, c := range []struct{ state, want string }{
				{"00000", "1:err 1407 42000"},
				{"01000", "1:00 00 00 02 00 01 00"},
				{"02000", "1:err 1213 02000"},
			} {
				got := liveExchange(t, d, q("SIGNAL SQLSTATE '"+c.state+"' SET MYSQL_ERRNO = 1213"))
				if !slices.Equal(got, []string{c.want}) {
					t.Errorf("class %s: %q, want %q", c.state[:2], got, c.want)
				}
			}
			for _, c := range []struct {
				state string
				err   bool
			}{{"01000", false}, {"00000", false}, {"02000", true}} {
				spec := liveSpec
				spec.SQLState = c.state
				inj := faultWhen(hasBoom, Fault{Error: &spec})
				addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
				conn := s.dialAt(t, addr, mysqltest.Config{})
				_, err := conn.Query("SELECT 'boom'")
				if got := fmt.Sprint(err); c.err != (err != nil) || c.err && got != "ERROR 1213 ("+c.state+"): "+spec.Message {
					t.Errorf("SQLSTATE %s through the relay: %v", c.state, err)
				}
				conn.Close()
				liveResults(t, res, 1, "classes")
			}
		})
	}
}
