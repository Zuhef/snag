package mysql

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// The oracle: with no faults the relay is transparent after the
// handshake. Each workload runs against the server directly and through
// the relay, and the client must see the same packets both ways. Through
// the relay, the tracker must end in command mode with nothing due.

// trackerEnds reports the tracker state of each session that ends. Call it
// before startRelay, so that the hook is removed after the relay stopped.
func trackerEnds(t *testing.T) <-chan string {
	t.Helper()
	ch := make(chan string, 64)
	testHookEnd = func(tr *tracker) { ch <- fmt.Sprintf("mode %d, %d due", tr.mode, len(tr.fifo)) }
	t.Cleanup(func() { testHookEnd = nil })
	return ch
}

// relayEnded checks that the relay's next connection ended normally with
// the tracker in command mode and nothing due.
func relayEnded(t *testing.T, res <-chan error, ends <-chan string, what string) {
	t.Helper()
	if err := result(t, res); err != nil {
		t.Errorf("%s: HandleConn: %v", what, err)
	}
	select {
	case got := <-ends:
		if want := fmt.Sprintf("mode %d, 0 due", modeCommand); got != want {
			t.Errorf("%s: tracker ended in %s, want %s", what, got, want)
		}
	case <-time.After(testIO):
		t.Errorf("%s: no session ended", what)
	}
}

// oracle records what one client connection sees: each packet's sequence
// id and payload, in order.
type oracle struct {
	t   *testing.T
	m   liveMode
	via string // "direct" or "relay"
	c   *mysqltest.Client
	out []string
}

func (o *oracle) record(seq byte, p []byte) {
	d := fmt.Sprintf("%d:%q", seq, p)
	switch {
	case bytes.HasPrefix(p, []byte("Uptime: ")):
		d = fmt.Sprintf("%d:statistics", seq) // counters and uptime change
	case len(p) > 0 && p[0] == 0xFF:
		// MariaDB numbers statements across connections, and its error
		// texts name them.
		d = stmtNumber.ReplaceAllString(d, "(N)")
	}
	o.out = append(o.out, d)
}

// exch pipelines cmds and records their responses (see liveExchange).
func (o *oracle) exch(cmds ...[]byte) []livePkt {
	o.t.Helper()
	got := liveExchangeRaw(o.t, o.c, cmds...)
	o.out = append(o.out, "|")
	for _, k := range got {
		o.record(k.seq, k.p)
	}
	return got
}

func (o *oracle) write(seq byte, p []byte) {
	o.t.Helper()
	if err := o.c.WritePacket(seq, p); err != nil {
		o.t.Fatal(err)
	}
}

func (o *oracle) read() (byte, []byte) {
	o.t.Helper()
	seq, p, err := o.c.ReadPacket()
	if err != nil {
		o.t.Fatalf("%s: after %q: %v", o.via, o.out, err)
	}
	o.record(seq, p)
	return seq, p
}

// toEnd records packets until the server closes.
func (o *oracle) toEnd() {
	o.t.Helper()
	for {
		seq, p, err := o.c.ReadPacket()
		if errors.Is(err, io.EOF) {
			o.out = append(o.out, "EOF")
			return
		}
		if err != nil {
			o.t.Fatalf("%s: after %q: %v", o.via, o.out, err)
		}
		o.record(seq, p)
	}
}

// must fails the workload unless a packet of got satisfies ok: each step
// checks that it did what it is meant to, so that two runs cannot agree by
// both failing.
func (o *oracle) must(got []livePkt, what string, ok func(p []byte) bool) {
	o.t.Helper()
	if !slices.ContainsFunc(got, func(k livePkt) bool { return len(k.p) > 0 && ok(k.p) }) {
		o.t.Fatalf("%s: %s missing", o.via, what)
	}
}

func isErrno(code int) func(p []byte) bool {
	return func(p []byte) bool { return p[0] == 0xFF && errno(p) == code }
}

// terminator returns a check for a result-set terminator (EOF, or the
// 0xFE OK of DEPRECATE_EOF) carrying the status flag.
func (o *oracle) terminator(flag uint16) func(p []byte) bool {
	return func(p []byte) bool {
		if p[0] != 0xFE || len(p) >= 9 && !o.m.de {
			return false
		}
		st := eofStatus(len(p), p)
		if o.m.de {
			st, _ = okStatus(p)
		}
		return st&flag != 0
	}
}

var stmtNumber = regexp.MustCompile(`\(\d+\)`)

func q(sql string) []byte { return append([]byte{comQuery}, sql...) }

func stmtCmd(cmd byte, id uint32, rest ...byte) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte{cmd}, id), rest...)
}

// prepare records a COM_STMT_PREPARE and returns the statement id.
func (o *oracle) prepare(sql string) uint32 {
	o.t.Helper()
	got := o.exch(append([]byte{comStmtPrepare}, sql...))
	p := got[0].p
	if len(p) < 5 || p[0] != 0 {
		o.t.Fatalf("%s: prepare %s: %q", o.via, sql, p)
	}
	// MariaDB numbers statements across connections.
	o.out[len(o.out)-len(got)] = fmt.Sprintf("1:prepare ok %q", p[5:])
	return binary.LittleEndian.Uint32(p[1:])
}

// The workloads, each on a connection of its own.
var oracleWorkloads = []struct {
	name string
	run  func(o *oracle)
}{
	{"commands", oracleCommands},
	{"statements", oracleStatements},
	{"local infile", oracleInfile},
	{"change user and reset", oracleChangeUser},
	{"large packets", func(o *oracle) {
		// A command and a row over 16 MiB, each in several fragments,
		// and no byte like its neighbours, so a misplaced one shows.
		var lit strings.Builder
		for i := 0; lit.Len() < 17<<20; i++ {
			fmt.Fprintf(&lit, "%08d", i)
		}
		got := o.exch(q("SELECT '" + lit.String() + "' AS big"))
		o.must(got, "the row over 16 MiB", func(p []byte) bool { return bytes.HasSuffix(p, []byte(lit.String())) })
	}},
	{"half-close", func(o *oracle) {
		// The server answers both queries before it reads the end.
		o.write(0, q("SELECT 1"))
		o.write(0, q("SELECT 2 AS b"))
		if err := o.c.CloseWrite(); err != nil {
			o.t.Fatal(err)
		}
		o.toEnd()
	}},
	{"idle close", func(o *oracle) {
		o.exch(q("SET SESSION wait_timeout = 1"))
		o.toEnd()
	}},
	{"opaque", func(o *oracle) {
		// COM_TIME is no command the relay models: what follows is
		// relayed uninspected, in both directions.
		o.must(o.exch([]byte{0x0F}), "ERR 1047", isErrno(1047))
		o.must(o.exch(q("SELECT 'after' AS a"), []byte{comPing}, q("SELECT 1; SELECT 2")), "MORE_RESULTS", o.terminator(statusMoreResults))
	}},
}

// oracleCommands pipelines every one-response command with queries of
// several result sets, errors among them, and COM_STATISTICS.
func oracleCommands(o *oracle) {
	got := o.exch(
		[]byte{comPing},
		append([]byte{comInitDB}, o.m.srv.db...),
		q("SELECT 1 AS a; SELECT 'b' AS b, 2 AS c; DO 1"),
		q("CALL snag_p()"),
		q("SELECT 1; SELECT * FROM snag_nosuch; SELECT 2"),
		[]byte("\x04snag_t\x00"),
		[]byte("\x04snag_t\x00b%"),
		[]byte("\x04snag_nosuch\x00"),
		[]byte{comSetOption, 1, 0},
		q("SELECT 1; SELECT 2"),
		[]byte{comSetOption, 0, 0},
		stmtCmd(comProcessKill, 0xFFFFFFF0),
		[]byte{comStatistics},
		[]byte{comDebug},
		[]byte{comStmtReset, 0xEE, 0, 0, 0},
		q("SELECT REPEAT('x', 300000) AS big, NULL AS n, 0.5 AS d"),
	)
	o.must(got, "MORE_RESULTS", o.terminator(statusMoreResults))
	o.must(got, "ERR 1146", isErrno(1146))
	o.must(got, "ERR 1064 with multi-statements off", isErrno(1064))
	o.must(got, "COM_STATISTICS", func(p []byte) bool { return bytes.HasPrefix(p, []byte("Uptime: ")) })
	o.must(got, "COM_FIELD_LIST column", func(p []byte) bool { return bytes.Contains(p, []byte("\x06snag_t")) })
	var pings [][]byte
	for range 50 {
		pings = append(pings, []byte{comPing})
	}
	o.exch(pings...)
}

// oracleStatements runs prepared statements: a cursor and its fetches, a
// procedure with an OUT parameter, SHOW and EXPLAIN, reset and close.
func oracleStatements(o *oracle) {
	id := o.prepare("SELECT 'x' AS a UNION SELECT 'y'")
	got := o.exch(
		stmtCmd(comStmtExecute, id, 1, 1, 0, 0, 0), // a read-only cursor
		stmtCmd(comStmtFetch, id, 1, 0, 0, 0),
		stmtCmd(comStmtFetch, id, 5, 0, 0, 0),
		stmtCmd(comStmtReset, id),
		stmtCmd(comStmtFetch, id, 1, 0, 0, 0),
	)
	o.must(got, "CURSOR_EXISTS", o.terminator(statusCursorExists))
	out := o.prepare("CALL snag_out(?)")
	show := o.prepare("SHOW VARIABLES LIKE 'autocommit'")
	explain := o.prepare("EXPLAIN SELECT 1")
	sum := o.prepare("SELECT ? + 1 AS s")
	got = o.exch(
		// The parameter is NULL in the bitmap, typed LONGLONG.
		stmtCmd(comStmtExecute, out, 0, 1, 0, 0, 0, 1, 1, 0x08, 0),
		stmtCmd(comStmtExecute, show, 0, 1, 0, 0, 0),
		stmtCmd(comStmtExecute, explain, 0, 1, 0, 0, 0),
		append(stmtCmd(comStmtExecute, sum, 0, 1, 0, 0, 0, 0, 1, 0x08, 0), binary.LittleEndian.AppendUint64(nil, 41)...),
		stmtCmd(comStmtClose, sum),
		stmtCmd(comStmtExecute, sum, 0, 1, 0, 0, 0),
	)
	o.must(got, "OUT parameters", o.terminator(0x1000))
	o.must(got, "ERR 1243 after COM_STMT_CLOSE", isErrno(1243))
}

// oracleInfile loads a local file of 300 packets, so the sequence id
// wraps, then refuses one.
func oracleInfile(o *oracle) {
	o.exch(q("CREATE TEMPORARY TABLE li (a INT, b VARCHAR(8))"))
	load := q("LOAD DATA LOCAL INFILE 'f.tsv' INTO TABLE li")
	o.write(0, load)
	if _, p := o.read(); p[0] != 0xFB {
		o.t.Fatalf("%s: LOAD DATA LOCAL got %q", o.via, p)
	}
	for i := range 300 {
		o.write(byte(2+i), []byte(strconv.Itoa(i)+"\tr\n"))
	}
	o.write(byte(2+300%256), nil)
	if _, p := o.read(); p[0] != 0x00 {
		o.t.Fatalf("%s: after the file got %q", o.via, p)
	}
	o.write(0, load)
	o.read()
	o.write(2, nil)
	o.read()
	got := o.exch(q("SELECT COUNT(*), SUM(a) FROM li"))
	o.must(got, "300 rows loaded", func(p []byte) bool { return bytes.Equal(p, mysqltest.TextRow("300", "44850")) })
}

// oracleChangeUser changes the user, which forgets prepared statements,
// then resets the connection, which does too.
func oracleChangeUser(o *oracle) {
	id := o.prepare("SELECT 1")
	cu := append([]byte("\x11"+o.m.srv.user+"\x00\x14"), liveNativeScramble(o.m.srv.pass, o.c.Greeting.Nonce)...)
	o.write(0, append(cu, o.m.srv.db+"\x00\x2d\x00mysql_native_password\x00"...))
	seq, p, err := o.c.ReadPacket()
	if err != nil {
		o.t.Fatal(err)
	}
	// An AuthSwitchRequest carries a fresh nonce.
	o.out = append(o.out, liveDesc(seq, p))
	if p[0] == 0xFE {
		nonce := bytes.TrimSuffix(p[bytes.IndexByte(p, 0)+1:], []byte{0})
		o.write(seq+1, liveNativeScramble(o.m.srv.pass, nonce))
		seq, p = o.read()
	}
	if p[0] != 0x00 {
		o.t.Fatalf("%s: COM_CHANGE_USER got %d %q", o.via, seq, p)
	}
	o.must(o.exch(stmtCmd(comStmtExecute, id, 0, 1, 0, 0, 0)), "ERR 1243 after COM_CHANGE_USER", isErrno(1243))
	id = o.prepare("SELECT 1")
	o.must(o.exch(q("SET @v = 5"), []byte{comResetConnection}, stmtCmd(comStmtExecute, id, 0, 1, 0, 0, 0)), "ERR 1243 after COM_RESET_CONNECTION", isErrno(1243))
	o.must(o.exch(q("SELECT @v")), "user variables reset", func(p []byte) bool { return bytes.Equal(p, []byte{0xFB}) })
}

// TestLiveRelayOracle runs the workloads with the scripted client, with
// and without DEPRECATE_EOF, on each server.
func TestLiveRelayOracle(t *testing.T) {
	ms := liveModes(t)
	ends := trackerEnds(t)
	for i, m := range ms {
		if i == 0 || ms[i-1].srv != m.srv {
			oracleSetup(t, m.srv)
		}
	}
	for _, m := range ms {
		oracleRuns(t, m, Options{}, ends)
	}
}

// oracleRuns runs every workload directly and through a relay with opts.
func oracleRuns(t *testing.T, m liveMode, opts Options, ends <-chan string) {
	inj := &recordInjector{}
	relay, res := startRelay(t, dialAddr(m.srv.addr), inj, opts)
	for _, w := range oracleWorkloads {
		t.Run(m.key()+"/"+w.name, func(t *testing.T) {
			caps := mysqltest.DefaultCaps | mysqltest.CapLocalFiles
			if !m.de {
				caps &^= mysqltest.CapDeprecateEOF
			}
			run := func(via, addr string) *oracle {
				t.Logf("%s:", via)
				o := &oracle{t: t, m: m, via: via, c: m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})}
				w.run(o)
				o.c.Close()
				return o
			}
			direct := run("direct", m.srv.addr)
			// Registered first, so it runs after the client closed even
			// when the workload fails.
			calls := inj.calls.Load()
			decided, _ := inj.seen()
			t.Cleanup(func() {
				relayEnded(t, res, ends, w.name)
				if n := inj.calls.Load() - calls; n != 1 {
					t.Errorf("Startup consulted %d times for one connection", n)
				}
				// Past an opaque switch nothing is inspected.
				if asked, _ := inj.seen(); (len(asked) > len(decided)) != (w.name != "opaque") {
					t.Errorf("%d statements decided", len(asked)-len(decided))
				}
			})
			via := run("relay", relay)
			if direct.c.Caps != via.c.Caps {
				t.Errorf("negotiated %#x directly, %#x through the relay", direct.c.Caps, via.c.Caps)
			}
			if i := oracleDiff(direct.out, via.out); i >= 0 {
				a, b := oracleAt(direct.out, i), oracleAt(via.out, i)
				at := 0
				for at < min(len(a), len(b)) && a[at] == b[at] {
					at++
				}
				at = max(at-40, 0)
				t.Errorf("packet %d differs (lengths %d, %d), from %d:\n direct %.300s\n  relay %.300s", i, len(a), len(b), at, a[at:], b[at:])
			}
		})
	}
}

// oracleSetup creates the procedures and the table the workloads use in
// the server's scratch database.
func oracleSetup(t *testing.T, s *liveSrv) {
	t.Helper()
	c := s.dial(t, mysqltest.Config{})
	for _, sql := range []string{
		"CREATE PROCEDURE snag_p() BEGIN SELECT 1 AS a; SELECT 'x' AS b, 2 AS c; END",
		"CREATE PROCEDURE snag_out(OUT x INT) BEGIN SELECT 1 AS r; SET x = 7; END",
		"CREATE TABLE snag_t (a INT, b VARCHAR(3) DEFAULT 'abc')",
	} {
		liveQuery(t, c, sql)
	}
}

// oracleDiff returns the first index where a and b differ, or -1.
func oracleDiff(a, b []string) int {
	for i := range max(len(a), len(b)) {
		if oracleAt(a, i) != oracleAt(b, i) {
			return i
		}
	}
	return -1
}

func oracleAt(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return "(nothing)"
}

// oracleCLI is a mysql client script: queries and a multi-statement, a
// CALL, LOAD DATA LOCAL, an error, a prepared statement and a connection
// reset. %s is the file to load.
const oracleCLI = `SELECT 1 AS a; SELECT 'b' AS b, 2 AS c;
CALL snag_p();
DELIMITER //
SELECT 3 AS x; SELECT 4 AS y; DO 1 //
DELIMITER ;
CREATE TEMPORARY TABLE li (a INT, b VARCHAR(8));
LOAD DATA LOCAL INFILE '%s' INTO TABLE li;
SELECT COUNT(*), SUM(a) FROM li;
SELECT * FROM snag_nosuch;
PREPARE s FROM 'SELECT ? + 1'; SET @v = 41; EXECUTE s USING @v;
resetconnection
SELECT @v IS NULL;
SELECT LENGTH(REPEAT('x', 100000));
`

// oraclePHP runs mysqli (multi-statements, LOAD DATA LOCAL, a read-only
// cursor, a prepared CALL with an OUT parameter, COM_STATISTICS, change
// user) and PDO with server-side prepares.
const oraclePHP = `<?php
[$_, $host, $port, $user, $pf, $db, $file] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$m = mysqli_init();
$m->options(MYSQLI_OPT_LOCAL_INFILE, true);
$m->real_connect($host, $user, $pass, $db, (int)$port);
$m->multi_query("SELECT 1 AS a; SELECT 'b', 2; CALL snag_p()");
do {
	if ($r = $m->store_result()) { echo "multi ", json_encode($r->fetch_all()), "\n"; $r->free(); }
} while ($m->more_results() && $m->next_result());
$m->query("CREATE TEMPORARY TABLE li (a INT, b VARCHAR(8))");
$m->query("LOAD DATA LOCAL INFILE '$file' INTO TABLE li");
echo "infile ", json_encode($m->query("SELECT COUNT(*), SUM(a) FROM li")->fetch_row()), "\n";
$s = $m->prepare("SELECT 'x' AS a UNION SELECT 'y'");
$s->attr_set(MYSQLI_STMT_ATTR_CURSOR_TYPE, MYSQLI_CURSOR_TYPE_READ_ONLY);
$s->execute();
$s->bind_result($a);
while ($s->fetch()) { echo "cursor $a\n"; }
$s->close();
echo "fetched ", $m->query("SHOW SESSION STATUS LIKE 'Com_stmt_fetch'")->fetch_row()[1] > 0 ? "yes" : "no", "\n";
$s = $m->prepare("CALL snag_out(?)");
$o = 0;
$s->bind_param("i", $o);
$s->execute();
do {
	if ($r = $s->get_result()) { echo "out ", json_encode($r->fetch_all()), "\n"; }
} while ($s->more_results() && $s->next_result());
$s->close();
echo "stat ", substr($m->stat(), 0, 7), "\n";
$m->query("SET @v = 1");
$m->change_user($user, $pass, $db);
echo "changed ", json_encode($m->query("SELECT @v IS NULL, DATABASE() = '$db'")->fetch_row()), "\n";
try { $m->query("SELECT * FROM snag_nosuch"); } catch (mysqli_sql_exception $e) { echo "error ", $e->getCode(), "\n"; }
$m->close();
$p = new PDO("mysql:host=$host;port=$port;dbname=$db", $user, $pass,
	[PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
$s = $p->prepare("CALL snag_p()");
$s->execute();
do { echo "pdo call ", json_encode($s->fetchAll(PDO::FETCH_NUM)), "\n"; } while ($s->nextRowset());
$s = $p->prepare("SELECT ? + 1");
$s->execute([41]);
echo "pdo prepared ", $s->fetchColumn(), "\n";
try { $p->query("SELECT * FROM snag_nosuch"); } catch (PDOException $e) { echo "pdo error ", $e->getCode(), "\n"; }
`

// TestLiveRelayOracleClients runs the mysql client and PHP directly and
// through the relay on each server and compares their output.
func TestLiveRelayOracleClients(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	ends := trackerEnds(t)
	dir := t.TempDir()
	data, script := filepath.Join(dir, "data.tsv"), filepath.Join(dir, "w.php")
	var rows strings.Builder
	for i := range 300 {
		fmt.Fprintf(&rows, "%d\tr\n", i)
	}
	for f, body := range map[string]string{data: rows.String(), script: oraclePHP} {
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			oracleSetup(t, s)
			inj := &recordInjector{}
			relay, res := startRelay(t, dialAddr(s.addr), inj, Options{})
			pw := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				name  string
				conns int // connections the client makes
				run   func(addr string) (string, error)
				want  []string
			}{
				{"mysql", 1, func(addr string) (string, error) {
					cnf := liveCnf(t, addr, s.user, s.pass, "database="+s.db, "local-infile=1")
					return liveRun(t, fmt.Sprintf(oracleCLI, data), "mysql", "--defaults-file="+cnf, "-N", "-B", "--force")
				}, []string{"1\nb\t2\n1\nx\t2\n3\n4\n", "300\t44850\n", "ERROR 1146 (42S02) at line 9", "\n42\n1\n100000"}},
				{"php", 2, func(addr string) (string, error) {
					_, port, _ := net.SplitHostPort(addr)
					return liveRun(t, "", "php", "-d", "mysqli.allow_local_infile=1", script, "127.0.0.1", port, s.user, pw, s.db, data)
				}, []string{
					`multi [["1"]]` + "\n" + `multi [["b","2"]]` + "\n" + `multi [["1"]]` + "\n" + `multi [["x","2"]]`,
					`infile ["300","44850"]`, "cursor x\ncursor y\nfetched yes\n", `out [[1]]`,
					"stat Uptime:", `changed ["1","1"]`, "error 1146", `pdo call [[1]]` + "\n" + `pdo call [["x",2]]`,
					"pdo prepared 42", "pdo error 42S02",
				}},
			} {
				t.Run(c.name, func(t *testing.T) {
					direct, err := c.run(s.addr)
					if err != nil {
						t.Fatalf("direct: %v\n%s", err, direct)
					}
					for _, w := range c.want {
						if !strings.Contains(direct, w) {
							t.Fatalf("direct output lacks %q:\n%s", w, direct)
						}
					}
					calls := inj.calls.Load()
					via, err := c.run(relay)
					if err != nil || via != direct {
						t.Errorf("through the relay: %v\n%s\nwant\n%s", err, via, direct)
					}
					for range c.conns {
						relayEnded(t, res, ends, c.name)
					}
					if n := inj.calls.Load() - calls; n != int32(c.conns) {
						t.Errorf("Startup consulted %d times for %d connections", n, c.conns)
					}
				})
			}
		})
	}
}

// TestLiveRelayCursorReexecute records how mysqld answers a
// COM_STMT_EXECUTE without a cursor of a statement that earlier opened
// one: the column definitions, then an OK in place of the rows and their
// terminator. Without DEPRECATE_EOF the OK stands where the definitions'
// EOF must be and ends the response, as directly. With DEPRECATE_EOF the
// relay cannot tell it from a binary row: it is relayed as one and the
// connection closes with the response still due.
func TestLiveRelayCursorReexecute(t *testing.T) {
	for _, m := range liveModes(t) {
		if m.srv.name != "mysqld" {
			continue // MariaDB sends the rows
		}
		t.Run(m.key(), func(t *testing.T) {
			relay, res := startRelay(t, dialAddr(m.srv.addr), nil, Options{})
			var shape []string
			for _, addr := range []string{m.srv.addr, relay} {
				c := m.srv.dialAt(t, addr, mysqltest.Config{Caps: map[bool]uint32{true: mysqltest.DefaultCaps, false: mysqltest.DefaultCaps &^ mysqltest.CapDeprecateEOF}[m.de]})
				id := livePrepare(t, c, "SELECT 'x' AS a UNION SELECT 'y'")
				liveExchange(t, c, stmtCmd(comStmtExecute, id, 1, 1, 0, 0, 0))
				if err := c.WritePacket(0, stmtCmd(comStmtExecute, id, 0, 1, 0, 0, 0)); err != nil {
					t.Fatal(err)
				}
				var got []string
				for {
					seq, p, err := c.ReadPacket()
					if err != nil {
						break
					}
					if got = append(got, liveDesc(seq, p)); len(got) == 3 {
						break
					}
				}
				if addr == m.srv.addr {
					shape = got
					if want := []string{"1:01", "2:col a", "3:00 00 00 22 00 00 00"}; !slices.Equal(got, want) {
						t.Fatalf("mysqld answered %q, want %q", got, want)
					}
					continue
				}
				if !slices.Equal(got, shape) {
					t.Errorf("through the relay %q, want %q", got, shape)
				}
				if !m.de {
					// The response is over: the next command gets its answer.
					if r := liveExchange(t, c, []byte{comPing}); len(r) != 1 || !strings.HasPrefix(r[0], "1:00 ") {
						t.Errorf("PING after it: %q", r)
					}
					c.Close()
					if err := result(t, res); err != nil {
						t.Errorf("HandleConn: %v", err)
					}
					continue
				}
				c.Close()
				if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "responses due") {
					t.Errorf("HandleConn: %v, want responses due", err)
				}
			}
		})
	}
}
