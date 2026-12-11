package mysql

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// These tests apply statement faults through the relay against the
// servers named by SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN.

const phpTerminate = `<?php
[$_, $host, $port, $user, $pf] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$m = new mysqli($host, $user, $pass, "", (int)$port);
try { $m->query("SELECT 'boom'"); } catch (mysqli_sql_exception $e) { echo "mysqli ", $e->getCode(), "\n"; }
try { $m->query("SELECT 2"); } catch (mysqli_sql_exception $e) { echo "mysqli next ", $e->getCode(), "\n"; }
$p = new PDO("mysql:host=$host;port=$port", $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
$s = $p->prepare("SELECT 'boom' + ?");
try { $s->execute([1]); } catch (PDOException $e) { echo "pdo ", $e->errorInfo[1], "\n"; }
`

// TestLiveStatementTerminate: clients see a terminated statement as a lost
// connection (the mysql client 2013, mysqlnd 2006), and the server never
// runs it.
func TestLiveStatementTerminate(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	script := filepath.Join(t.TempDir(), "t.php")
	if err := os.WriteFile(script, []byte(phpTerminate), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			inj := &recordInjector{fault: func(st StatementInfo) *Fault {
				return &Fault{Terminate: strings.Contains(st.SQL, "'boom'")}
			}}
			addr, _ := startRelay(t, dialAddr(s.addr), inj, Options{})
			out, err := liveRun(t, "SELECT 1;\nSELECT 'boom';\nSELECT 2;\n", "mysql", "--defaults-file="+liveCnf(t, addr, s.user, s.pass), "-N", "-B", "--force")
			if err != nil || !strings.HasPrefix(out, "1\nERROR 2013 (HY000) at line 2: Lost connection to MySQL server during query") {
				t.Errorf("mysql client: %v\n%s", err, out)
			}
			pw := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(addr)
			out, err = liveRun(t, "", "php", script, "127.0.0.1", port, s.user, pw)
			if want := "mysqli 2006\nmysqli next 2006\npdo 2006"; err != nil || out != want {
				t.Errorf("php: %v\n%s\nwant\n%s", err, out, want)
			}

			direct := s.dial(t, mysqltest.Config{})
			liveQuery(t, direct, "CREATE TABLE snag_term (a INT)")
			c := s.dialAt(t, addr, mysqltest.Config{})
			if _, err := c.Query("INSERT INTO snag_term VALUES ('boom')"); err == nil {
				t.Fatal("the terminated INSERT succeeded")
			}
			if r := liveQuery(t, direct, "SELECT COUNT(*) FROM snag_term"); !bytes.Equal(r.Rows[0], mysqltest.TextRow("0")) {
				t.Fatalf("the terminated INSERT ran: %q", r.Rows[0])
			}
			_, outs := inj.seen()
			terminated := 0
			for _, o := range outs {
				if o.Kind == OutcomeTerminated {
					terminated++
				}
			}
			if terminated != 4 {
				t.Fatalf("%d terminated statements in %+v", terminated, outs)
			}
		})
	}
}

// TestLiveStatementDelay: a delayed query returns its result after the
// delay, and so does the query pipelined behind it.
func TestLiveStatementDelay(t *testing.T) {
	for _, m := range liveModes(t) {
		t.Run(m.key(), func(t *testing.T) {
			inj := &recordInjector{fault: func(st StatementInfo) *Fault {
				if st.SQL == "SELECT 'slow' AS a" {
					return &Fault{Delay: 300 * time.Millisecond}
				}
				return nil
			}}
			addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
			caps := mysqltest.DefaultCaps
			if !m.de {
				caps &^= mysqltest.CapDeprecateEOF
			}
			c := m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})
			start := time.Now()
			got := liveExchange(t, c, q("SELECT 'slow' AS a"))
			if d := time.Since(start); d < 300*time.Millisecond {
				t.Errorf("answered after %v", d)
			}
			if !strings.Contains(strings.Join(got, " "), "04 73 6c 6f 77") {
				t.Errorf("got %q", got)
			}
			c.Close()
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
			if _, outs := inj.seen(); len(outs) != 2 || outs[0].Kind != OutcomeReplied || outs[0].Dur < 300*time.Millisecond {
				t.Fatalf("outcomes %+v", outs)
			}
		})
	}
}

// TestLiveStatementLongData: an execute that consumes long data is
// reported with the skip reason and runs unchanged with that data.
func TestLiveStatementLongData(t *testing.T) {
	for _, m := range liveModes(t) {
		t.Run(m.key(), func(t *testing.T) {
			inj := &recordInjector{fault: func(st StatementInfo) *Fault {
				if st.Command != commandExecute {
					return nil
				}
				return &Fault{Error: &ErrorSpec{Errno: 1213, SQLState: "40001"}}
			}}
			addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
			caps := mysqltest.DefaultCaps
			if !m.de {
				caps &^= mysqltest.CapDeprecateEOF
			}
			c := m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})
			id := livePrepare(t, c, "SELECT ? AS a")
			exec := liveExecute(id, 0, []byte{0}, []byte{mysqltest.TypeVarString, 0}, []byte{2, 'h', 'i'})
			got := liveExchange(t, c, append(stmtCmd(comStmtSendLongData, id, 0, 0), "hello"...), exec)
			if !strings.Contains(strings.Join(got, " "), "68 65 6c 6c 6f") {
				t.Errorf("got %q, want the long data", got)
			}
			c.Close()
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
			asked, outs := inj.seen()
			var skips []string
			for _, a := range asked {
				skips = append(skips, a.Skip)
			}
			// The sentinel query of liveExchange is asked too.
			if !slices.Equal(skips, []string{"long_data", ""}) || !outs[0].NotApplied || outs[0].Kind != OutcomeReplied {
				t.Fatalf("skips %q, outcomes %+v", skips, outs)
			}
		})
	}
}

// TestLiveStatementLastPrepared: MariaDB resolves statement id -1 to the
// statement prepared last, also when pipelined behind its PREPARE, and so
// does the relay, with and without a fault on the execute. mysqld rejects
// id -1, and the relay does not inspect it.
func TestLiveStatementLastPrepared(t *testing.T) {
	const last = 0xFFFFFFFF
	for _, m := range liveModes(t) {
		for _, delay := range []time.Duration{0, 100 * time.Millisecond} {
			t.Run(m.key()+"/delay="+delay.String(), func(t *testing.T) {
				inj := &recordInjector{fault: func(StatementInfo) *Fault { return &Fault{Delay: delay} }}
				addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
				var shape []string
				for _, at := range []string{m.srv.addr, addr} {
					caps := mysqltest.DefaultCaps
					if !m.de {
						caps &^= mysqltest.CapDeprecateEOF
					}
					c := m.srv.dialAt(t, at, mysqltest.Config{Caps: caps})
					got := liveExchange(t, c,
						prep("SELECT ? AS b"),
						append(stmtCmd(comStmtSendLongData, last, 0, 0), "hello"...),
						liveExecute(last, 0, []byte{0}, []byte{mysqltest.TypeVarString, 0}, nil),
						stmtCmd(comStmtClose, last),
						liveExecute(last, 0, []byte{0}, []byte{mysqltest.TypeVarString, 0}, []byte{2, 'h', 'i'}))
					got = slices.DeleteFunc(got, func(s string) bool { return strings.HasPrefix(s, "1:00 ") && len(s) > 30 }) // PREPARE_OK: ids differ
					c.Close()
					if at == m.srv.addr {
						shape = got
						continue
					}
					if !slices.Equal(got, shape) {
						t.Errorf("through the relay %q, want %q", got, shape)
					}
					if err := result(t, res); err != nil {
						t.Fatal(err)
					}
				}
				asked, _ := inj.seen()
				var got []string
				for _, a := range asked {
					got = append(got, a.SQL+"/"+a.Skip)
				}
				want := []string{"SELECT 1 AS snag_end/"}
				if m.srv.name == "mariadb" {
					want = []string{"SELECT ? AS b/long_data", "SELECT 1 AS snag_end/"}
				}
				if !slices.Equal(got, want) {
					t.Fatalf("asked %q, want %q", got, want)
				}
			})
		}
	}
}

// TestLiveCursorReexecuteShapes records why the relay cannot tell, under
// DEPRECATE_EOF, mysqld's OK after the column definitions of a cursorless
// execute from a binary row: no state the relay sees predicts it. The
// shape follows the statement's first execute since it was prepared: after
// a first execute with a cursor, every plain execute gets the OK, whether
// the cursor was fetched to the end, reset, or matched no row; after a
// first plain execute, rows. A re-prepare, which the server does on its
// own after DDL (from any connection), starts over unseen. MariaDB always
// sends a plain result set.
func TestLiveCursorReexecuteShapes(t *testing.T) {
	cur := func(id uint32) []byte { return stmtCmd(comStmtExecute, id, 1, 1, 0, 0, 0) }
	plain := func(id uint32) []byte { return stmtCmd(comStmtExecute, id, 0, 1, 0, 0, 0) }
	const ok, rows, none = "3:00 00 00 22 00 00 00", "3:00 00 01 78", "3:eof fe 00 00 22 00 00 00"
	for _, m := range liveModes(t) {
		if !m.de {
			continue
		}
		t.Run(m.srv.name, func(t *testing.T) {
			c := m.dial(t, 0)
			liveExchange(t, c, q("CREATE TEMPORARY TABLE ct (a VARCHAR(1))"), q("INSERT INTO ct VALUES ('x'), ('y')"))
			third := func(sql string, cmds ...[]byte) string {
				id := livePrepare(t, c, sql)
				var got []string
				for _, cmd := range cmds {
					if cmd == nil {
						liveExchange(t, c, q("ALTER TABLE ct ADD COLUMN b INT"))
						continue
					}
					got = liveExchange(t, c, slices.Replace(slices.Clone(cmd), 1, 5, liveU32(id)...))
				}
				return got[2]
			}
			first := map[string]string{"mysqld": ok, "mariadb": rows}[m.srv.name]
			for _, tc := range []struct {
				name, sql string
				cmds      [][]byte
				want      string
			}{
				{"cursor first", "SELECT a FROM ct", [][]byte{cur(0), plain(0), plain(0)}, first},
				{"cursor, plain thrice", "SELECT a FROM ct", [][]byte{cur(0), plain(0), plain(0), plain(0)}, first},
				{"cursor fetched to the end", "SELECT a FROM ct", [][]byte{cur(0), stmtCmd(comStmtFetch, 0, 5, 0, 0, 0), plain(0)}, first},
				{"cursor reset", "SELECT a FROM ct", [][]byte{cur(0), stmtCmd(comStmtReset, 0), plain(0)}, first},
				{"zero rows", "SELECT a FROM ct WHERE a = 'z'", [][]byte{cur(0), plain(0)}, map[string]string{"mysqld": ok, "mariadb": none}[m.srv.name]},
				{"plain first", "SELECT a FROM ct", [][]byte{plain(0), cur(0), plain(0)}, rows},
				{"plain, cursor twice", "SELECT a FROM ct", [][]byte{plain(0), cur(0), cur(0), plain(0)}, rows},
				{"re-prepared", "SELECT a FROM ct", [][]byte{cur(0), nil, plain(0)}, rows},
			} {
				if got := third(tc.sql, tc.cmds...); got != tc.want {
					t.Errorf("%s: third packet %q, want %q", tc.name, got, tc.want)
				}
			}
		})
	}
}
