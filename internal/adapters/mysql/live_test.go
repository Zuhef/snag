package mysql

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// These tests record how real servers answer the commands whose response
// shapes the relay's tracker must know: the mysqld named by
// SNAG_TEST_MYSQL_DSN (scripts/mysql-test-server.sh start) and the MariaDB
// named by SNAG_TEST_MARIADB_DSN (scripts/mariadb-test-server.sh start).
// Each skips without its variable.

type liveSrv struct {
	name, addr, user, pass string
	db                     string // a scratch database, dropped at cleanup
}

// liveServers returns the servers whose DSN variables are set. On mysqld
// the tests log in as snag_native (mysql_native_password, same password
// as root) so that no login depends on the caching_sha2 cache.
func liveServers(t *testing.T) []*liveSrv {
	t.Helper()
	var out []*liveSrv
	for _, s := range []struct{ env, name, user string }{
		{"SNAG_TEST_MYSQL_DSN", "mysqld", "snag_native"},
		{"SNAG_TEST_MARIADB_DSN", "mariadb", ""},
	} {
		raw := os.Getenv(s.env)
		if raw == "" {
			t.Logf("%s not set; %s not tested", s.env, s.name)
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "mysql" || u.Host == "" {
			t.Fatalf("%s must be mysql://user:password@host:port/", s.env)
		}
		l := &liveSrv{name: s.name, addr: u.Host, user: s.user}
		if l.user == "" {
			l.user = u.User.Username()
		}
		l.pass, _ = u.User.Password()
		l.db = "snag_probe_" + strings.ToLower(rand.Text()[:8])
		admin := l.dial(t, mysqltest.Config{DB: "-"})
		liveQuery(t, admin, "CREATE DATABASE "+l.db)
		t.Cleanup(func() { admin.Query("DROP DATABASE " + l.db); admin.Close() })
		out = append(out, l)
	}
	if len(out) == 0 {
		t.Skip("SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN not set; run scripts/mysql-test-server.sh start and scripts/mariadb-test-server.sh start")
	}
	return out
}

// dial logs in with the scratch database selected (DB "-" selects none).
// Query attributes are never asked for, so COM_QUERY carries plain SQL.
func (l *liveSrv) dial(t *testing.T, cfg mysqltest.Config) *mysqltest.Client {
	t.Helper()
	return l.dialAt(t, l.addr, cfg)
}

// dialAt is dial with the connection made to addr, such as a relay's.
func (l *liveSrv) dialAt(t *testing.T, addr string, cfg mysqltest.Config) *mysqltest.Client {
	t.Helper()
	switch cfg.DB {
	case "":
		cfg.DB = l.db
	case "-":
		cfg.DB = ""
	}
	if cfg.Caps == 0 {
		cfg.Caps = mysqltest.DefaultCaps
	}
	cfg.Caps &^= mysqltest.CapQueryAttributes
	cfg.User, cfg.Password = l.user, l.pass
	c, err := mysqltest.Dial(addr, cfg)
	if err != nil {
		t.Fatalf("%s: %v", l.name, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func liveQuery(t *testing.T, c *mysqltest.Client, sql string) *mysqltest.Result {
	t.Helper()
	res, err := c.Query(sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return res
}

// liveDesc renders a server packet for comparison: "seq:kind detail".
// Column definitions show their name, printable strings their first word,
// AuthSwitchRequests their plugin, everything else its first 24 bytes.
func liveDesc(seq byte, p []byte) string {
	h := func(b []byte) string {
		if len(b) > 24 {
			return fmt.Sprintf("% x …+%d", b[:24], len(b)-24)
		}
		return fmt.Sprintf("% x", b)
	}
	var s string
	switch {
	case len(p) == 0:
		s = "empty"
	case bytes.HasPrefix(p, []byte("\x03def")):
		// catalog, schema, table, org_table, then the name
		col, rest := []byte(nil), p
		for range 5 {
			col, rest, _ = readLenencString(rest, len(p))
		}
		s = "col " + string(col)
	case bytes.HasPrefix(p, []byte{0xFF, 0xFF, 0xFF}): // MariaDB progress report
		s = "progress " + h(p)
	case p[0] == 0xFF && len(p) >= 9 && p[3] == '#':
		s = fmt.Sprintf("err %d %s", binary.LittleEndian.Uint16(p[1:]), p[4:9])
	case p[0] == 0xFF && len(p) >= 3:
		s = fmt.Sprintf("err %d", binary.LittleEndian.Uint16(p[1:]))
	case p[0] == 0xFE && len(p) < 9:
		s = "eof " + h(p)
	case p[0] == 0xFE && bytes.IndexByte(p, 0) > 1 && livePrintable(p[1:bytes.IndexByte(p, 0)]):
		s = "switch " + string(p[1:bytes.IndexByte(p, 0)])
	case livePrintable(p):
		s = "str " + strings.Fields(string(p))[0]
	default:
		s = h(p)
	}
	return fmt.Sprintf("%d:%s", seq, s)
}

func livePrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return len(b) > 0 && b[0] != ' '
}

// liveExchange writes cmds (each a new command, seq 0) and a sentinel query
// behind them, and returns the description of every packet the server sent
// before the sentinel's result: the response to cmds, with nothing missed
// and nothing extra.
func liveExchange(t *testing.T, c *mysqltest.Client, cmds ...[]byte) []string {
	t.Helper()
	var got []string
	for _, k := range liveExchangeRaw(t, c, cmds...) {
		got = append(got, liveDesc(k.seq, k.p))
	}
	return got
}

type livePkt struct {
	seq byte
	p   []byte
}

// liveExchangeRaw is liveExchange returning the packets themselves.
func liveExchangeRaw(t *testing.T, c *mysqltest.Client, cmds ...[]byte) []livePkt {
	t.Helper()
	for _, cmd := range append(cmds, []byte("\x03SELECT 1 AS snag_end")) {
		if err := c.WritePacket(0, cmd); err != nil {
			t.Fatal(err)
		}
	}
	var got []livePkt
	for {
		seq, p, err := c.ReadPacket()
		if err != nil {
			t.Fatalf("after %d packets: %v", len(got), err)
		}
		if liveDesc(seq, p) != "2:col snag_end" {
			got = append(got, livePkt{seq, p})
			continue
		}
		if last := len(got) - 1; last < 0 || got[last].seq != 1 || !bytes.Equal(got[last].p, []byte{1}) {
			t.Fatal("sentinel column count missing")
		}
		got = got[:len(got)-1]
		break
	}
	// The sentinel's remaining packets: [EOF] row terminator.
	n := 2
	if c.Caps&mysqltest.CapDeprecateEOF == 0 {
		n = 3
	}
	for range n {
		if _, _, err := c.ReadPacket(); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

// liveRead reads n packets of one exchange and describes them.
func liveRead(t *testing.T, c *mysqltest.Client, n int) []string {
	t.Helper()
	var got []string
	for range n {
		seq, p, err := c.ReadPacket()
		if err != nil {
			t.Fatalf("after %q: %v", got, err)
		}
		got = append(got, liveDesc(seq, p))
	}
	return got
}

func liveU32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// liveExecute builds a COM_STMT_EXECUTE with flags, a null bitmap and, when
// types is not nil, the bind flag 1 and the types; values follow raw.
func liveExecute(id uint32, flags byte, null []byte, types []byte, values []byte) []byte {
	p := append(append([]byte{0x17}, liveU32(id)...), flags, 1, 0, 0, 0)
	if null == nil {
		return p
	}
	p = append(p, null...)
	if types == nil {
		return append(append(p, 0), values...)
	}
	return append(append(append(p, 1), types...), values...)
}

func livePrepare(t *testing.T, c *mysqltest.Client, sql string) uint32 {
	t.Helper()
	st, err := c.Prepare(sql)
	if err != nil {
		t.Fatalf("prepare %s: %v", sql, err)
	}
	return st.ID
}

// liveMode names a server and a CLIENT_DEPRECATE_EOF setting.
type liveMode struct {
	srv *liveSrv
	de  bool
}

func (m liveMode) key() string {
	if m.de {
		return m.srv.name + "/de"
	}
	return m.srv.name + "/eof"
}

func (m liveMode) dial(t *testing.T, extra uint32) *mysqltest.Client {
	t.Helper()
	caps := mysqltest.DefaultCaps | extra
	if !m.de {
		caps &^= mysqltest.CapDeprecateEOF
	}
	return m.srv.dial(t, mysqltest.Config{Caps: caps})
}

func liveModes(t *testing.T) []liveMode {
	var out []liveMode
	for _, s := range liveServers(t) {
		out = append(out, liveMode{s, true}, liveMode{s, false})
	}
	return out
}

// livePick returns want[key] ("mysqld/de"), falling back to want[server],
// want["*/de"] (or "*/eof") and want["*"].
func livePick(t *testing.T, m liveMode, want map[string][]string) []string {
	t.Helper()
	for _, k := range []string{m.key(), m.srv.name, "*" + strings.TrimPrefix(m.key(), m.srv.name), "*"} {
		if w, ok := want[k]; ok {
			return w
		}
	}
	t.Fatalf("no expectation for %s", m.key())
	return nil
}

func liveCheck(t *testing.T, m liveMode, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got %q\nwant %q", m.key(), got, want)
	}
}

// TestLiveResponseShapes records the responses to the commands that each
// end with one packet, or with column definitions and a terminator.
func TestLiveResponseShapes(t *testing.T) {
	ms := liveModes(t)
	for _, tc := range []struct {
		name  string
		setup string
		cmds  [][]byte
		want  map[string][]string
	}{{
		name: "COM_STATISTICS",
		cmds: [][]byte{{0x09}},
		want: map[string][]string{"*": {"1:str Uptime:"}},
	}, {
		name:  "COM_FIELD_LIST",
		setup: "CREATE TEMPORARY TABLE fl (a INT, b VARCHAR(3))",
		cmds:  [][]byte{[]byte("\x04fl\x00")},
		// Under DEPRECATE_EOF the terminator is an OK with the 0xFE header.
		want: map[string][]string{
			"*/de":  {"1:col a", "2:col b", "3:eof fe 00 00 02 00 00 00"},
			"*/eof": {"1:col a", "2:col b", "3:eof fe 00 00 02 00"},
		},
	}, {
		name: "COM_FIELD_LIST unknown table",
		cmds: [][]byte{[]byte("\x04nope\x00")},
		want: map[string][]string{"*": {"1:err 1146 42S02"}},
	}, {
		name: "COM_SET_OPTION multi statements off and on",
		cmds: [][]byte{{0x1B, 1, 0}, {0x1B, 0, 0}},
		want: map[string][]string{
			"*/de":  {"1:eof fe 00 00 02 00 00 00", "1:eof fe 00 00 02 00 00 00"},
			"*/eof": {"1:eof fe 00 00 02 00", "1:eof fe 00 00 02 00"},
		},
	}, {
		name: "COM_SET_OPTION unknown option",
		cmds: [][]byte{{0x1B, 7, 0}},
		want: map[string][]string{"*": {"1:err 1047 08S01"}},
	}, {
		name: "COM_DEBUG",
		cmds: [][]byte{{0x0D}},
		want: map[string][]string{"*/de": {"1:eof fe 00 00 02 00 00 00"}, "*/eof": {"1:eof fe 00 00 02 00"}},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			for _, m := range ms {
				c := m.dial(t, 0)
				if tc.setup != "" {
					liveQuery(t, c, tc.setup)
				}
				liveCheck(t, m, liveExchange(t, c, tc.cmds...), livePick(t, m, tc.want))
			}
		})
	}
}

// TestLiveCursor records a COM_STMT_EXECUTE that opens a read-only cursor
// and the COM_STMT_FETCHes that drain it.
func TestLiveCursor(t *testing.T) {
	for _, m := range liveModes(t) {
		c := m.dial(t, 0)
		id := livePrepare(t, c, "SELECT 'x' AS a UNION SELECT 'y'")
		got := liveExchange(t, c, liveExecute(id, 1, nil, nil, nil))
		got = append(got, "|")
		got = append(got, liveExchange(t, c, append(append([]byte{0x1C}, liveU32(id)...), liveU32(1)...))...)
		got = append(got, "|")
		got = append(got, liveExchange(t, c, append(append([]byte{0x1C}, liveU32(id)...), liveU32(5)...))...)
		liveCheck(t, m, got, livePick(t, m, map[string][]string{
			"*/de":  {"1:01", "2:col a", "3:eof fe 00 00 62 00 00 00", "|", "1:00 00 01 78", "2:eof fe 00 00 42 00 00 00", "|", "1:00 00 01 79", "2:eof fe 00 00 82 00 00 00"},
			"*/eof": {"1:01", "2:col a", "3:eof fe 00 00 62 00", "|", "1:00 00 01 78", "2:eof fe 00 00 42 00", "|", "1:00 00 01 79", "2:eof fe 00 00 82 00"},
		}))
	}
}

// TestLiveLocalInfile records LOAD DATA LOCAL: the 0xFB request, the file
// sent as packets that continue the command's sequence and end with an
// empty one, then the server's OK. The server sends no 0xFB to a client
// without CLIENT_LOCAL_FILES.
func TestLiveLocalInfile(t *testing.T) {
	for _, m := range liveModes(t) {
		c := m.dial(t, mysqltest.CapLocalFiles)
		liveQuery(t, c, "CREATE TEMPORARY TABLE li (a INT, b VARCHAR(8))")
		load := []byte("\x03LOAD DATA LOCAL INFILE 'f.tsv' INTO TABLE li")
		if err := c.WritePacket(0, load); err != nil {
			t.Fatal(err)
		}
		got := liveRead(t, c, 1)
		if !strings.HasPrefix(got[0], "1:fb") {
			t.Fatalf("%s: LOAD DATA LOCAL got %v; the server needs local_infile on (scripts/mysql-test-server.sh starts mysqld with --local-infile=1)", m.key(), got)
		}
		for i, chunk := range []string{"1\tab\n2\tcd\n", "3\tef\n", ""} {
			if err := c.WritePacket(byte(2+i), []byte(chunk)); err != nil {
				t.Fatal(err)
			}
		}
		got = append(got, liveRead(t, c, 1)...)
		// A client that refuses the file sends only the empty packet.
		if err := c.WritePacket(0, load); err != nil {
			t.Fatal(err)
		}
		got = append(got, liveRead(t, c, 1)...)
		if err := c.WritePacket(2, nil); err != nil {
			t.Fatal(err)
		}
		got = append(got, liveRead(t, c, 1)...)
		liveCheck(t, m, got, []string{
			"1:fb 66 2e 74 73 76",
			// The info string is length-encoded.
			"5:00 03 00 02 00 00 00 2f 52 65 63 6f 72 64 73 3a 20 33 20 20 44 65 6c 65 …+31",
			"1:fb 66 2e 74 73 76",
			"3:00 00 00 02 00 00 00 2f 52 65 63 6f 72 64 73 3a 20 30 20 20 44 65 6c 65 …+31",
		})
		if res := liveQuery(t, c, "SELECT GROUP_CONCAT(b ORDER BY a) FROM li"); !bytes.Equal(res.Rows[0], mysqltest.TextRow("ab,cd,ef")) {
			t.Errorf("%s: loaded % x", m.key(), res.Rows[0])
		}
		// Without CLIENT_LOCAL_FILES the server refuses with an ERR.
		c = m.dial(t, 0)
		liveQuery(t, c, "CREATE TEMPORARY TABLE li (a INT)")
		liveCheck(t, m, liveExchange(t, c, load), livePick(t, m, map[string][]string{"mysqld": {"1:err 3948 42000"}, "mariadb": {"1:err 4166 HY000"}}))
	}
}

func liveNativeScramble(pass string, nonce []byte) []byte {
	h1 := sha1.Sum([]byte(pass))
	h2 := sha1.Sum(h1[:])
	h3 := sha1.Sum(append(append([]byte{}, nonce...), h2[:]...))
	for i := range h3 {
		h3[i] ^= h1[i]
	}
	return h3[:]
}

// TestLiveStatementsForgotten records COM_CHANGE_USER and
// COM_RESET_CONNECTION: both servers forget prepared statements, so an
// liveExecute of an earlier id fails with 1243.
func TestLiveStatementsForgotten(t *testing.T) {
	for _, m := range liveModes(t) {
		c := m.dial(t, 0)
		id := livePrepare(t, c, "SELECT 1")
		cu := append([]byte("\x11"+m.srv.user+"\x00\x14"), liveNativeScramble(m.srv.pass, c.Greeting.Nonce)...)
		cu = append(cu, m.srv.db+"\x00\x2d\x00mysql_native_password\x00"...)
		if err := c.WritePacket(0, cu); err != nil {
			t.Fatal(err)
		}
		seq, p, err := c.ReadPacket()
		if err != nil {
			t.Fatal(err)
		}
		got := []string{liveDesc(seq, p)}
		if p[0] == 0xFE { // AuthSwitchRequest with a fresh nonce
			nonce := bytes.TrimSuffix(p[bytes.IndexByte(p, 0)+1:], []byte{0})
			if err := c.WritePacket(seq+1, liveNativeScramble(m.srv.pass, nonce)); err != nil {
				t.Fatal(err)
			}
			got = append(got, liveRead(t, c, 1)...)
		}
		got = append(got, liveExchange(t, c, liveExecute(id, 0, nil, nil, nil))...)
		id = livePrepare(t, c, "SELECT 1")
		got = append(got, liveExchange(t, c, []byte{0x1F}, liveExecute(id, 0, nil, nil, nil))...)
		// Both servers answer COM_CHANGE_USER with an AuthSwitchRequest,
		// even when the plugin and scramble already match.
		liveCheck(t, m, got, []string{"1:switch mysql_native_password", "3:00 00 00 02 00 00 00", "1:err 1243 HY000", "1:00 00 00 02 00 00 00", "1:err 1243 HY000"})
	}
}

// TestLiveLongDataAfterFailedExecute records whether an execute that
// fails clears the long data sent for it (a successful one does).
func TestLiveLongDataAfterFailedExecute(t *testing.T) {
	for _, m := range liveModes(t) {
		c := m.dial(t, 0)
		liveQuery(t, c, "CREATE TEMPORARY TABLE ld (a VARCHAR(16), b INT PRIMARY KEY)")
		liveQuery(t, c, "INSERT INTO ld VALUES ('x', 1)")
		id := livePrepare(t, c, "INSERT INTO ld VALUES (?, ?)")
		longData := append(append(append([]byte{0x18}, liveU32(id)...), 0, 0), "abc"...)
		types := []byte{0xFE, 0, 0x08, 0}
		b := func(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
		// Long data for a, then a duplicate key: the execute fails.
		got := liveExchange(t, c, longData, liveExecute(id, 0, []byte{0}, types, b(1)))
		// a is NULL in the bitmap; long data, if kept, wins over it.
		got = append(got, liveExchange(t, c, liveExecute(id, 0, []byte{1}, types, b(2)))...)
		// After a successful execute the long data is gone.
		got = append(got, liveExchange(t, c, longData, liveExecute(id, 0, []byte{0}, types, b(3)), liveExecute(id, 0, []byte{1}, types, b(4)))...)
		// Control: pending long data wins over the NULL bit.
		got = append(got, liveExchange(t, c, longData, liveExecute(id, 0, []byte{1}, types, b(5)))...)
		res := liveQuery(t, c, "SELECT b, COALESCE(a, 'NULL') FROM ld ORDER BY b")
		for _, r := range res.Rows {
			got = append(got, string(r[2:]))
		}
		liveCheck(t, m, got, livePick(t, m, map[string][]string{"*": {
			"1:err 1062 23000", "1:00 01 00 02 00 00 00", "1:00 01 00 02 00 00 00", "1:00 01 00 02 00 00 00", "1:00 01 00 02 00 00 00",
			"\x01x", "\x04NULL", "\x03abc", "\x04NULL", "\x03abc",
		}}))
	}
}

// TestLiveTextRowFirstByte records the first byte of text rows whose first
// column takes each length encoding: none is 0xFF, and only a value of at
// least 16 MiB starts with 0xFE, in a packet longer than one fragment.
func TestLiveTextRowFirstByte(t *testing.T) {
	for _, m := range liveModes(t) {
		if !m.de {
			continue
		}
		c := m.dial(t, 0)
		var maxPacket uint64
		fmt.Sscan(string(liveQuery(t, c, "SELECT @@max_allowed_packet").Rows[0][1:]), &maxPacket)
		for _, tc := range []struct {
			expr string
			want string
		}{
			{"NULL", "fb"}, {"''", "00"}, {"REPEAT('x', 250)", "fa"}, {"REPEAT('x', 251)", "fc fb 00"},
			{"REPEAT('x', 65536)", "fd 00 00 01"}, {"REPEAT('x', 16777216)", "fe 00 00 00 01 00 00 00 00"},
		} {
			if strings.Contains(tc.expr, "16777216") && maxPacket < 16777216+9 {
				t.Fatalf("%s: max_allowed_packet %d is too small for a 16 MiB row (scripts/mariadb-test-server.sh starts MariaDB with --max-allowed-packet=64M)", m.key(), maxPacket)
			}
			row := liveQuery(t, c, "SELECT "+tc.expr+", 1").Rows[0]
			n := len(strings.Fields(tc.want))
			if got := fmt.Sprintf("% x", row[:n]); got != tc.want || row[0] == 0xFF {
				t.Errorf("%s %s: row starts % x", m.key(), tc.expr, row[:n])
			}
			if row[0] == 0xFE && len(row) < maxFragment {
				t.Errorf("%s: 0xFE row of %d bytes fits one fragment", m.key(), len(row))
			}
		}
	}
}

// TestLiveStatementIDMinusOne records how each server resolves statement
// id 0xFFFFFFFF in EXECUTE, SEND_LONG_DATA, RESET and CLOSE.
func TestLiveStatementIDMinusOne(t *testing.T) {
	const last = 0xFFFFFFFF
	for _, m := range liveModes(t) {
		c := m.dial(t, 0)
		livePrepare(t, c, "SELECT 'first'")
		livePrepare(t, c, "SELECT CONCAT('<', ?, '>') AS v")
		longData := append(append(append([]byte{0x18}, liveU32(last)...), 0, 0), "zz"...)
		got := liveExchange(t, c,
			longData, liveExecute(last, 0, []byte{0}, []byte{0xFE, 0}, nil), // long data only
			append([]byte{0x1A}, liveU32(last)...), // STMT_RESET
			liveExecute(last, 0, []byte{0}, []byte{0xFE, 0}, []byte("\x01y")),
			append([]byte{0x19}, liveU32(last)...), // STMT_CLOSE, no response
			liveExecute(last, 0, []byte{0}, []byte{0xFE, 0}, []byte("\x01y")),
		)
		// After a failed PREPARE, -1 names no statement.
		got = append(got, "|")
		got = append(got, liveExchange(t, c, []byte("\x16SELEC"), liveExecute(last, 0, nil, nil, nil))...)
		liveCheck(t, m, got, livePick(t, m, map[string][]string{
			"mysqld": {"1:err 1243 HY000", "1:err 1243 HY000", "1:err 1243 HY000", "1:err 1243 HY000", "|", "1:err 1064 42000", "1:err 1243 HY000"},
			"mariadb/de": {"1:01", "2:col v", "3:00 00 04 3c 7a 7a 3e", "4:eof fe 00 00 02 00 00 00", "1:00 00 00 02 00 00 00",
				"1:01", "2:col v", "3:00 00 03 3c 79 3e", "4:eof fe 00 00 02 00 00 00", "1:err 1243 HY000", "|", "1:err 1064 42000", "1:err 1243 HY000"},
			"mariadb/eof": {"1:01", "2:col v", "3:eof fe 00 00 02 00", "4:00 00 04 3c 7a 7a 3e", "5:eof fe 00 00 02 00", "1:00 00 00 02 00 00 00",
				"1:01", "2:col v", "3:eof fe 00 00 02 00", "4:00 00 03 3c 79 3e", "5:eof fe 00 00 02 00", "1:err 1243 HY000", "|", "1:err 1064 42000", "1:err 1243 HY000"},
		}))
	}
}

// TestLiveMariaDBProgress records MariaDB's progress reports: ERR packets
// with errno 0xFFFF, then a byte 1, stage, max stage, progress (int<3>, per
// mille) and a length-encoded text. They are sent only to a client that
// asked for MARIADB_CLIENT_PROGRESS, and they take sequence ids.
func TestLiveMariaDBProgress(t *testing.T) {
	for _, s := range liveServers(t) {
		if s.name != "mariadb" {
			continue
		}
		admin := s.dial(t, mysqltest.Config{})
		liveQuery(t, admin, "CREATE TABLE pr (a INT) ENGINE=InnoDB")
		liveQuery(t, admin, "INSERT INTO pr SELECT seq FROM seq_1_to_2000000")
		for i, ext := range []uint32{1, 0} {
			c := s.dial(t, mysqltest.Config{ExtCaps: ext})
			if c.ExtCaps != ext {
				t.Fatalf("progress flag not negotiated: %#x", c.ExtCaps)
			}
			liveQuery(t, c, "SET SESSION progress_report_time = 1")
			alter := []string{"ADD COLUMN b INT", "DROP COLUMN b"}[i]
			if err := c.WritePacket(0, []byte("\x03ALTER TABLE pr "+alter+", ALGORITHM=COPY")); err != nil {
				t.Fatal(err)
			}
			var got []string
			for {
				seq, p, err := c.ReadPacket()
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, liveDesc(seq, p))
				if !bytes.HasPrefix(p, []byte{0xFF, 0xFF, 0xFF}) {
					break
				}
				if len(p) < 10 || p[3] != 1 || p[4] == 0 || p[4] > p[5] || int(p[9]) != len(p)-10 {
					t.Errorf("progress report % x", p)
				}
			}
			want := fmt.Sprintf("%d:00 fd 80 84 1e 00 02 00 00 00 2c 52 65 63 6f 72 64 73 3a 20 32 30 30 30 …+31", len(got))
			if got[len(got)-1] != want || ext == 0 && len(got) != 1 || ext != 0 && len(got) < 2 {
				t.Errorf("progress flag %d: %q", ext, got)
			}
			t.Logf("progress flag %d: %q", ext, got)
		}
	}
}
