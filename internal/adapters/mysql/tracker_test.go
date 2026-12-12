package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// seedScript is what TestRecordSeeds sends after logging in: three
// queries, a prepare and an execute.
var seedScript = [][]byte{{comQuery}, {comQuery}, {comQuery}, {comStmtPrepare}, {comStmtExecute, 1, 0, 0, 0, 0}}

// feedServer splits server bytes into packets and feeds their first
// fragments to t, as the down side does; it stops at the first error.
func feedServer(t *tracker, b []byte) error {
	fr := newFrameReader(bufio.NewReader(bytes.NewReader(b)))
	for {
		n, seq, err := fr.readHeader()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		p, err := fr.br.Peek(min(n, peekMax))
		if err != nil {
			return unexpected(err)
		}
		if err := t.next(n, seq, p); err != nil {
			return err
		}
		if err := fr.discard(n); err != nil {
			return err
		}
		for fr.chainContinues {
			if n, seq, err = fr.readHeader(); err != nil {
				return err
			}
			t.frag(seq)
			if err := fr.discard(n); err != nil {
				return err
			}
		}
	}
}

// commandPhase returns the server bytes of a capture after the login OK.
func commandPhase(t testing.TB, b []byte) []byte {
	t.Helper()
	at := 0
	for first := true; at+4 <= len(b); first = false {
		n := int(b[at]) | int(b[at+1])<<8 | int(b[at+2])<<16
		ok := !first && b[at+4] == 0x00
		at += 4 + n
		if ok {
			return b[at:]
		}
	}
	t.Fatal("no login OK in the capture")
	return nil
}

// TestTrackerRecorded replays what mysqld and MariaDB sent for the seed
// script, with and without DEPRECATE_EOF: every response ends where the
// next begins, and nothing is left outstanding.
func TestTrackerRecorded(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.s2c"))
	if len(files) != 4 {
		t.Fatalf("%d captures", len(files))
	}
	for i, b := range recordedSeeds(t) {
		eff := capProtocol41 | capMultiStatements | capMultiResults | capPSMultiResults
		if strings.HasSuffix(files[i], "-de.s2c") {
			eff |= capDeprecateEOF
		}
		tr := newTracker(eff, (&Options{}).withDefaults(), false)
		tr.mode = modeCommand
		for _, c := range seedScript {
			v, err := tr.admit(len(c), 0, c)
			if err != nil || v != vPush && v != vInspect {
				t.Fatalf("%s: admit % x: %v %v", files[i], c, v, err)
			}
			heldRead(&tr, v, c)
		}
		if err := feedServer(&tr, commandPhase(t, b)); err != nil {
			t.Fatalf("%s: %v", files[i], err)
		}
		if len(tr.fifo) != 0 || tr.mode != modeCommand || tr.st != stIdle || tr.eof() != nil {
			t.Fatalf("%s: fifo %d mode %d state %d", files[i], len(tr.fifo), tr.mode, tr.st)
		}
	}
}

// ---- relay-level tests against a raw fake upstream ----

const (
	deCaps   = cliCaps                    // the mysql client: DEPRECATE_EOF and LOCAL_FILES
	eofCaps  = cliCaps &^ capDeprecateEOF // the same without DEPRECATE_EOF
	noLocal  = cliCaps &^ capLocalFiles   // without LOCAL_FILES
	testPing = comPing
)

// cmdPhase logs a client with flags in through a relay to a raw fake
// upstream and returns both ends in the command phase.
func cmdPhase(t *testing.T, opts Options, flags uint32) (cl, up net.Conn, res <-chan error) {
	t.Helper()
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, opts)
	cl = dialRelay(t, addr)
	up = accept(t, ups)
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(flags, 0))
	writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, cl)
	return cl, up, res
}

// readN reads exactly n bytes.
func readN(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read %d bytes: %v (got % x)", n, err, b)
	}
	return b
}

// exchange sends cmd from the client, checks the server receives it
// unchanged, sends reply from the server and checks the client receives
// it unchanged.
func exchange(t *testing.T, cl, up net.Conn, cmd, reply []byte) {
	t.Helper()
	writePkt(t, cl, 0, cmd)
	if seq, got := readPkt(t, up); seq != 0 || !bytes.Equal(got, cmd) {
		t.Fatalf("server got %d % x, want % x", seq, got, cmd)
	}
	if _, err := up.Write(reply); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, cl, len(reply)); !bytes.Equal(got, reply) {
		t.Fatalf("client got\n% x\nwant\n% x", got, reply)
	}
}

// quit ends a connection with COM_QUIT and the server's close, which is a
// normal end only when no response is outstanding.
func quit(t *testing.T, cl, up net.Conn, res <-chan error) {
	t.Helper()
	ping(t, cl, up)
	writePkt(t, cl, 0, []byte{comQuit})
	if _, p := readPkt(t, up); !bytes.Equal(p, []byte{comQuit}) {
		t.Fatalf("server got % x, want COM_QUIT", p)
	}
	up.Close()
	expectEOF(t, cl, "client")
	cl.Close() // ends the relay's drain of the client
	if err := result(t, res); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
}

// ping checks the relay is at a command boundary.
func ping(t *testing.T, cl, up net.Conn) {
	t.Helper()
	exchange(t, cl, up, []byte{testPing}, mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0)))
}

func col(name string) []byte { return mysqltest.Column(name, mysqltest.TypeVarString) }

func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// execute is a COM_STMT_EXECUTE of a statement of one parameter, without
// its type: a NULL bitmap of 0 and the bind flag 0.
func execute(id uint32, flags byte) []byte {
	return append(append(append([]byte{comStmtExecute}, u32(id)...), flags), 1, 0, 0, 0, 0, 0)
}

// term is the terminator of a result set or column list.
func term(de bool, status uint16) []byte {
	if de {
		return mysqltest.OKTerm(status, 0)
	}
	return mysqltest.EOF(status, 0)
}

// resultSet returns a result set's packets: count, definitions, the EOF
// without DEPRECATE_EOF, rows and the terminator.
func resultSet(de bool, status uint16, cols []string, rows ...[]byte) [][]byte {
	out := [][]byte{{byte(len(cols))}}
	for _, c := range cols {
		out = append(out, col(c))
	}
	if !de {
		out = append(out, mysqltest.EOF(2, 0))
	}
	return append(append(out, rows...), term(de, status))
}

func cat(parts ...[][]byte) [][]byte {
	var out [][]byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

const (
	stMore      = mysqltest.StatusMoreResults | 2
	stCursor    = statusCursorExists | 0x20 | 2
	stOutParams = 0x1000 | stMore
)

// TestTrackerGrammar relays every response shape of the command phase,
// with DEPRECATE_EOF on and off: the client receives each byte for byte,
// a PING then gets its own answer, and at COM_QUIT nothing is due.
func TestTrackerGrammar(t *testing.T) {
	binRow := []byte{0x00, 0x00, 0x01, 'x'}
	type row struct {
		name  string
		cmd   []byte
		reply func(de bool) [][]byte
	}
	rows := []row{
		{"query OK", []byte("\x03DO 1"), func(bool) [][]byte { return [][]byte{mysqltest.OK(1, 0, 2, 0)} }},
		{"query ERR", []byte("\x03SELEC"), func(bool) [][]byte { return [][]byte{mysqltest.Err(1064, "42000", "syntax")} }},
		{"query result set", []byte("\x03SELECT a, b"), func(de bool) [][]byte {
			return resultSet(de, 2, []string{"a", "b"}, mysqltest.TextRow("1", "2"), []byte{0xFB, 0x00})
		}},
		{"query empty result set", []byte("\x03SELECT a"), func(de bool) [][]byte { return resultSet(de, 2, []string{"a"}) }},
		{"query ERR mid-rows", []byte("\x03SELECT a"), func(de bool) [][]byte {
			rs := resultSet(de, 2, []string{"a"}, mysqltest.TextRow("1"))
			return append(rs[:len(rs)-1], mysqltest.Err(1317, "70100", "interrupted"))
		}},
		{"multi-statement", []byte("\x03DO 1; SELECT a; DO 2"), func(de bool) [][]byte {
			return cat([][]byte{mysqltest.OK(0, 0, stMore, 0)}, resultSet(de, stMore, []string{"a"}, mysqltest.TextRow("1")), [][]byte{mysqltest.OK(0, 0, 2, 0)})
		}},
		{"multi-statement ERR", []byte("\x03DO 1; SELEC"), func(bool) [][]byte {
			return [][]byte{mysqltest.OK(0, 0, stMore, 0), mysqltest.Err(1064, "42000", "syntax")}
		}},
		{"CALL with OUT params", []byte("\x03CALL p(@x)"), func(de bool) [][]byte {
			return cat(resultSet(de, stMore, []string{"a"}, mysqltest.TextRow("1")), resultSet(de, stMore, []string{"b"}), [][]byte{mysqltest.OK(0, 0, 2, 0)})
		}},
		{"prepare", []byte("\x16SELECT ?, a, b"), func(de bool) [][]byte {
			out := [][]byte{mysqltest.PrepareOK(1, 2, 1), col("?")}
			if !de {
				out = append(out, mysqltest.EOF(2, 0))
			}
			out = append(out, col("a"), col("b"))
			if !de {
				out = append(out, mysqltest.EOF(2, 0))
			}
			return out
		}},
		{"prepare no columns", []byte("\x16DO ?"), func(de bool) [][]byte {
			out := [][]byte{mysqltest.PrepareOK(1, 0, 2), col("?"), col("?")}
			if !de {
				out = append(out, mysqltest.EOF(2, 0))
			}
			return out
		}},
		{"prepare no params", []byte("\x16SELECT a"), func(de bool) [][]byte {
			out := [][]byte{mysqltest.PrepareOK(1, 1, 0), col("a")}
			if !de {
				out = append(out, mysqltest.EOF(2, 0))
			}
			return out
		}},
		{"prepare nothing", []byte("\x16DO 1"), func(bool) [][]byte { return [][]byte{mysqltest.PrepareOK(1, 0, 0)} }},
		{"prepare ERR", []byte("\x16SELEC"), func(bool) [][]byte { return [][]byte{mysqltest.Err(1064, "42000", "syntax")} }},
		{"execute OK", execute(1, 0), func(bool) [][]byte { return [][]byte{mysqltest.OK(1, 0, 2, 0)} }},
		{"execute ERR", execute(1, 0), func(bool) [][]byte { return [][]byte{mysqltest.Err(1243, "HY000", "unknown")} }},
		{"execute result set", execute(1, 0), func(de bool) [][]byte { return resultSet(de, 2, []string{"a"}, binRow, binRow) }},
		{"execute OUT params", execute(1, 0), func(de bool) [][]byte {
			return cat(resultSet(de, stMore, []string{"a"}, binRow), resultSet(de, stOutParams, []string{"x"}, binRow), [][]byte{mysqltest.OK(0, 0, 2, 0)})
		}},
		{"execute OUT params, mysqld", execute(1, 0), func(de bool) [][]byte {
			out := resultSet(de, stMore, []string{"a"}, binRow)
			if de {
				return cat(out, resultSet(de, stOutParams, []string{"x"}, binRow), [][]byte{mysqltest.OK(0, 0, 2, 0)})
			}
			// mysqld clears MORE_RESULTS in the EOF after the OUT
			// parameters; the EOF after their definitions has it.
			return cat(out, [][]byte{{1}, col("x"), mysqltest.EOF(stOutParams, 0), binRow, mysqltest.EOF(2, 0), mysqltest.OK(0, 0, 2, 0)})
		}},
		{"execute cursor", execute(1, 1), func(de bool) [][]byte {
			// The column definitions and a marker carrying CURSOR_EXISTS;
			// the rows come with COM_STMT_FETCH.
			return [][]byte{{1}, col("a"), term(de, stCursor)}
		}},
		{"execute cursor flag, no result set", execute(1, 1), func(bool) [][]byte { return [][]byte{mysqltest.OK(1, 0, 2, 0)} }},
		{"fetch", append(append([]byte{comStmtFetch}, u32(1)...), u32(5)...), func(de bool) [][]byte {
			return [][]byte{binRow, binRow, term(de, 0x82)}
		}},
		{"fetch ERR", append(append([]byte{comStmtFetch}, u32(1)...), u32(5)...), func(bool) [][]byte {
			return [][]byte{mysqltest.Err(1421, "HY000", "no cursor")}
		}},
		{"stmt reset", append([]byte{comStmtReset}, u32(1)...), func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"ping", []byte{comPing}, func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"init db", []byte("\x02db"), func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"init db ERR", []byte("\x02nope"), func(bool) [][]byte { return [][]byte{mysqltest.Err(1049, "42000", "unknown db")} }},
		{"process kill", append([]byte{comProcessKill}, u32(9)...), func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"refresh", []byte{comRefresh, 1}, func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"reset connection", []byte{comResetConnection}, func(bool) [][]byte { return [][]byte{mysqltest.OK(0, 0, 2, 0)} }},
		{"set option", []byte{comSetOption, 1, 0}, func(de bool) [][]byte { return [][]byte{term(de, 2)} }},
		{"set option ERR", []byte{comSetOption, 7, 0}, func(bool) [][]byte { return [][]byte{mysqltest.Err(1047, "08S01", "unknown")} }},
		{"debug", []byte{comDebug}, func(de bool) [][]byte { return [][]byte{term(de, 2)} }},
		{"statistics", []byte{comStatistics}, func(bool) [][]byte { return [][]byte{[]byte("Uptime: 5  Threads: 2")} }},
		{"field list", []byte("\x04t\x00"), func(de bool) [][]byte { return [][]byte{col("a"), col("b"), term(de, 2)} }},
		{"field list ERR", []byte("\x04nope\x00"), func(bool) [][]byte { return [][]byte{mysqltest.Err(1146, "42S02", "no table")} }},
	}
	for _, de := range []bool{true, false} {
		flags := uint32(deCaps)
		if !de {
			flags = eofCaps
		}
		for _, tc := range rows {
			t.Run(tc.name+map[bool]string{true: "/de", false: "/eof"}[de], func(t *testing.T) {
				cl, up, res := cmdPhase(t, Options{}, flags)
				exchange(t, cl, up, tc.cmd, mysqltest.Packets(1, tc.reply(de)...))
				// Twice: the state is reset after each response.
				exchange(t, cl, up, tc.cmd, mysqltest.Packets(1, tc.reply(de)...))
				quit(t, cl, up, res)
			})
		}
	}
}

// TestTrackerNoResponse checks that COM_STMT_CLOSE and
// COM_STMT_SEND_LONG_DATA are relayed without waiting for an answer.
func TestTrackerNoResponse(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	for _, c := range [][]byte{append([]byte{comStmtClose}, u32(1)...), append(append([]byte{comStmtSendLongData}, u32(1)...), 0, 0, 'x')} {
		writePkt(t, cl, 0, c)
		if _, p := readPkt(t, up); !bytes.Equal(p, c) {
			t.Fatalf("server got % x", p)
		}
	}
	quit(t, cl, up, res)
}

// TestTrackerPipelined relays responses to pipelined commands in order.
func TestTrackerPipelined(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	var cmds, replies []byte
	for i := range 50 {
		cmds = append(cmds, mysqltest.Packets(0, []byte("\x03SELECT "+string(rune('a'+i%26))))...)
		replies = append(replies, mysqltest.Packets(1, resultSet(true, 2, []string{"a"}, mysqltest.TextRow("1"))...)...)
	}
	if _, err := cl.Write(cmds); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, up, len(cmds)); !bytes.Equal(got, cmds) {
		t.Fatal("pipelined commands changed")
	}
	if _, err := up.Write(replies); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, cl, len(replies)); !bytes.Equal(got, replies) {
		t.Fatal("pipelined replies changed")
	}
	quit(t, cl, up, res)
}

// TestTrackerLargePackets relays a 0xFE row of 16 MiB and more, which is
// a row and not a terminator, and a command of more than one fragment,
// whose response continues the sequence after its last fragment.
func TestTrackerLargePackets(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB packets")
	}
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	_ = cl.SetDeadline(time.Now().Add(30 * time.Second))
	_ = up.SetDeadline(time.Now().Add(30 * time.Second))
	big := append([]byte{0xFE}, binary.LittleEndian.AppendUint64(nil, maxFragment)...)
	big = append(big, bytes.Repeat([]byte{'x'}, maxFragment)...)
	reply := mysqltest.Packets(1, resultSet(true, 2, []string{"a"}, big)...)
	writePkt(t, cl, 0, []byte("\x03SELECT big"))
	readPkt(t, up)
	go up.Write(reply)
	if got := readN(t, cl, len(reply)); !bytes.Equal(got, reply) {
		t.Fatal("16 MiB row changed")
	}

	// A 16 MiB + 3 query goes in fragments 0 and 1; the answer is at 2.
	q := append([]byte("\x03SELECT '"), bytes.Repeat([]byte{0x03}, maxFragment-8)...)
	q = append(q, "'--"...)
	go mysqltest.WritePacket(cl, 0, q)
	if seq, got := readPkt(t, up); seq != 0 || !bytes.Equal(got, q) {
		t.Fatalf("server got seq %d, %d bytes", seq, len(got))
	}
	ok := mysqltest.Packets(2, mysqltest.OK(0, 0, 2, 0))
	up.Write(ok)
	if got := readN(t, cl, len(ok)); !bytes.Equal(got, ok) {
		t.Fatalf("client got % x", got)
	}
	quit(t, cl, up, res)

	// A server fragment out of sequence.
	cl, up, res = cmdPhase(t, Options{}, deCaps)
	_ = up.SetDeadline(time.Now().Add(30 * time.Second))
	writePkt(t, cl, 0, []byte("\x03SELECT big"))
	readPkt(t, up)
	bad := mysqltest.Packets(1, []byte{1}, col("a"))
	bad = append(append(bad, 0xFF, 0xFF, 0xFF, 3), big[:maxFragment]...)
	go up.Write(append(bad, 0, 0, 0, 9))
	go io.Copy(io.Discard, cl)
	if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "fragment sequence id 9 after 3") {
		t.Fatalf("HandleConn: %v", err)
	}
}

// TestTrackerLocalInfile uploads a file of 300 packets, so sequence ids
// wrap and some file packets have id 0 and start with 0x03, from a client
// that sends its data only once it has read the request: the client side
// reads each packet in the mode in force when its header arrived.
func TestTrackerLocalInfile(t *testing.T) {
	for _, de := range []bool{true, false} {
		flags := uint32(deCaps)
		if !de {
			flags = eofCaps
		}
		cl, up, res := cmdPhase(t, Options{}, flags)
		writePkt(t, cl, 0, []byte("\x03LOAD DATA LOCAL INFILE 'f' INTO TABLE t"))
		readPkt(t, up)
		writePkt(t, up, 1, []byte("\xfbf"))
		if _, p := readPkt(t, cl); !bytes.Equal(p, []byte("\xfbf")) {
			t.Fatalf("client got % x", p)
		}
		time.Sleep(50 * time.Millisecond) // a slow client
		var file []byte
		seq := byte(2)
		for i := range 300 {
			chunk := append([]byte{0x03, byte(i)}, "\x00\x01\t1\n"...)
			file = append(file, mysqltest.Packets(seq, chunk)...)
			seq++
		}
		file = append(file, mysqltest.Packets(seq, nil)...)
		go cl.Write(file)
		if got := readN(t, up, len(file)); !bytes.Equal(got, file) {
			t.Fatal("file data changed")
		}
		ok := mysqltest.Packets(seq+1, mysqltest.OK(300, 0, 2, 0))
		up.Write(ok)
		if got := readN(t, cl, len(ok)); !bytes.Equal(got, ok) {
			t.Fatalf("client got % x", got)
		}
		// A refused file (only the empty packet), then more results.
		writePkt(t, cl, 0, []byte("\x03LOAD DATA LOCAL INFILE 'f' INTO TABLE t; SELECT a"))
		readPkt(t, up)
		writePkt(t, up, 1, []byte("\xfbf"))
		readPkt(t, cl)
		writePkt(t, cl, 2, nil)
		if seq, p := readPkt(t, up); seq != 2 || len(p) != 0 {
			t.Fatalf("server got %d % x", seq, p)
		}
		more := mysqltest.Packets(3, append([][]byte{mysqltest.OK(0, 0, stMore, 0)}, resultSet(de, 2, []string{"a"})...)...)
		up.Write(more)
		if got := readN(t, cl, len(more)); !bytes.Equal(got, more) {
			t.Fatalf("client got % x", got)
		}
		quit(t, cl, up, res)
	}
}

// TestTrackerChangeUser runs COM_CHANGE_USER with an authentication
// switch the client answers, then with a query pipelined behind it that
// reaches the server only once the exchange ended, then refused. The
// connection stays usable throughout.
func TestTrackerChangeUser(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	cu := []byte("\x11bob\x00\x14" + strings.Repeat("s", 20) + "\x00\x2d\x00mysql_native_password\x00")
	writePkt(t, cl, 0, cu)
	if _, p := readPkt(t, up); !bytes.Equal(p, cu) {
		t.Fatalf("server got % x", p)
	}
	switchReq := append([]byte("\xfemysql_native_password\x00"), strings.Repeat("n", 20)+"\x00"...)
	writePkt(t, up, 1, switchReq)
	if seq, p := readPkt(t, cl); seq != 1 || !bytes.Equal(p, switchReq) {
		t.Fatalf("client got %d % x", seq, p)
	}
	writePkt(t, cl, 2, bytes.Repeat([]byte{'a'}, 20))
	if seq, p := readPkt(t, up); seq != 2 || len(p) != 20 {
		t.Fatalf("server got %d % x", seq, p)
	}
	writePkt(t, up, 3, mysqltest.OK(0, 0, 2, 0))
	if seq, _ := readPkt(t, cl); seq != 3 {
		t.Fatalf("OK at seq %d", seq)
	}
	ping(t, cl, up)

	// Pipelined: the query is held until the server ended the exchange.
	query := []byte("\x03SELECT CURRENT_USER()")
	cl.Write(append(mysqltest.Packets(0, cu), mysqltest.Packets(0, query)...))
	if _, p := readPkt(t, up); !bytes.Equal(p, cu) {
		t.Fatalf("server got % x", p)
	}
	_ = up.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := up.Read(make([]byte, 1)); err == nil {
		t.Fatal("the pipelined query passed the authentication exchange")
	}
	_ = up.SetDeadline(time.Now().Add(testIO))
	writePkt(t, up, 1, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, cl)
	if _, p := readPkt(t, up); !bytes.Equal(p, query) {
		t.Fatalf("server got % x", p)
	}
	reply := mysqltest.Packets(1, resultSet(true, 2, []string{"u"}, mysqltest.TextRow("bob@%"))...)
	up.Write(reply)
	readN(t, cl, len(reply))

	// Refused at once.
	exchange(t, cl, up, cu, mysqltest.Packets(1, mysqltest.Err(1045, "28000", "denied")))
	quit(t, cl, up, res)
}

// TestTrackerChangeUserSwitchPipelined: a query pipelined behind a
// COM_CHANGE_USER that the server answers with an authentication switch
// holds the client's answer to the switch behind it, so the exchange waits
// until the server gives up.
func TestTrackerChangeUserSwitchPipelined(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	cu := []byte("\x11bob\x00\x14" + strings.Repeat("s", 20) + "\x00\x2d\x00mysql_native_password\x00")
	cl.Write(append(mysqltest.Packets(0, cu), mysqltest.Packets(0, []byte("\x03SELECT 1"))...))
	if _, p := readPkt(t, up); !bytes.Equal(p, cu) {
		t.Fatalf("server got % x", p)
	}
	writePkt(t, up, 1, append([]byte("\xfemysql_native_password\x00"), strings.Repeat("n", 20)+"\x00"...))
	if seq, _ := readPkt(t, cl); seq != 1 {
		t.Fatalf("switch at %d", seq)
	}
	writePkt(t, cl, 2, bytes.Repeat([]byte{'a'}, 20))
	_ = up.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if b, err := up.Read(make([]byte, 64)); err == nil {
		t.Fatalf("server got %d bytes during the switch", b)
	}
	up.Close()
	expectEOF(t, cl, "client")
	cl.Close()
	result(t, res)
}

// TestTrackerChangeUserTLS runs COM_CHANGE_USER over a TLS upstream, where
// the connection phase was renumbered: the command phase is not.
func TestTrackerChangeUserTLS(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{UpstreamTLS: cliCfg})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	tc, br, _ := tlsLogin(t, cl, up, srvCfg, testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0), sslRequest(cliCaps&mysqldCaps&capAllow|capSSL, 0))
	writePkt(t, tc, 3, mysqltest.OK(0, 0, 2, 0))
	if seq, _ := readPkt(t, cl); seq != 2 {
		t.Fatalf("OK at %d", seq)
	}
	cu := []byte("\x11bob\x00\x00\x00\x2d\x00mysql_native_password\x00")
	writePkt(t, cl, 0, cu)
	if seq, p := readPkt(t, br); seq != 0 || !bytes.Equal(p, cu) {
		t.Fatalf("server got %d % x", seq, p)
	}
	writePkt(t, tc, 1, []byte("\xfemysql_native_password\x00"+strings.Repeat("n", 20)+"\x00"))
	if seq, _ := readPkt(t, cl); seq != 1 {
		t.Fatalf("switch at %d", seq)
	}
	writePkt(t, cl, 2, []byte("pw"))
	if seq, _ := readPkt(t, br); seq != 2 {
		t.Fatalf("auth reply at %d", seq)
	}
	writePkt(t, tc, 3, mysqltest.OK(0, 0, 2, 0))
	if seq, _ := readPkt(t, cl); seq != 3 {
		t.Fatalf("OK at %d", seq)
	}
	writePkt(t, cl, 0, []byte{comQuit})
	readPkt(t, br)
	tc.Close()
	expectEOF(t, cl, "client")
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// TestTrackerOpaque switches to an uninspected relay at an unmodelled
// command: the responses to earlier commands are relayed first, then
// every byte in both directions, including server bytes read together
// with the last modelled response.
func TestTrackerOpaque(t *testing.T) {
	for _, cmd := range [][]byte{{0x12, 1, 2, 3}, {0x00}, {0xFA, 1}, nil} {
		cl, up, res := cmdPhase(t, Options{}, deCaps)
		after := []byte("\x07\x00\x00\x00anything")
		cmds := append(append(mysqltest.Packets(0, []byte{comPing}), mysqltest.Packets(0, cmd)...), after...)
		if _, err := cl.Write(cmds); err != nil {
			t.Fatal(err)
		}
		if got := readN(t, up, len(cmds)); !bytes.Equal(got, cmds) {
			t.Fatalf("server got % x", got)
		}
		raw := append(mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0)), "\x01\x02\x03 not a packet"...)
		up.Write(raw)
		if got := readN(t, cl, len(raw)); !bytes.Equal(got, raw) {
			t.Fatalf("client got % x", got)
		}
		cl.Write([]byte("more"))
		if got := readN(t, up, 4); string(got) != "more" {
			t.Fatalf("server got % x", got)
		}
		up.Close()
		expectEOF(t, cl, "client")
		if err := result(t, res); err != nil {
			t.Fatalf("% x: %v", cmd, err)
		}
	}
}

// TestTrackerOpaqueNoReply switches for a command the server does not
// answer: client bytes keep flowing.
func TestTrackerOpaqueNoReply(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	cmd := mysqltest.Packets(0, []byte{0x15, 9})
	cl.Write(append(cmd, "abc"...))
	if got := readN(t, up, len(cmd)+3); !bytes.Equal(got, append(cmd, "abc"...)) {
		t.Fatalf("server got % x", got)
	}
	cl.Close()
	expectEOF(t, up, "server")
	up.Close()
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// TestTrackerUnsolicited covers an error the server sends before closing:
// with nothing outstanding (mysqld's idle timeout at seq 0, older
// servers' at seq 2) and at the head of a command that got no answer yet.
// The error reaches the client unchanged and the end is normal.
func TestTrackerUnsolicited(t *testing.T) {
	idle := mysqltest.Err(4031, "HY000", "The client was disconnected by the server because of inactivity.")
	for _, tc := range []struct {
		name    string
		pending bool
		seq     byte
		bare    bool
	}{{"idle seq 0", false, 0, false}, {"idle seq 2", false, 2, false}, {"at head", true, 0, false}, {"bare EOF", false, 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cl, up, res := cmdPhase(t, Options{}, deCaps)
			if tc.pending {
				writePkt(t, cl, 0, []byte("\x03SELECT SLEEP(10)"))
				readPkt(t, up)
			}
			if !tc.bare {
				pkt := mysqltest.Packets(tc.seq, idle)
				up.Write(pkt)
				if got := readN(t, cl, len(pkt)); !bytes.Equal(got, pkt) {
					t.Fatalf("client got % x", got)
				}
			}
			up.Close()
			expectEOF(t, cl, "client")
			if err := result(t, res); err != nil {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// TestTrackerHalfClose sends two pipelined queries and half-closes: the
// server answers both, then sends its read error at seq 0 and closes, and
// all of it reaches the client.
func TestTrackerHalfClose(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	cmds := append(mysqltest.Packets(0, []byte("\x03SELECT 1")), mysqltest.Packets(0, []byte("\x03SELECT 2"))...)
	cl.Write(cmds)
	cl.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(up); err != nil || !bytes.Equal(got, cmds) {
		t.Fatalf("server got % x %v", got, err)
	}
	reply := mysqltest.Packets(1, resultSet(true, 2, []string{"1"}, mysqltest.TextRow("1"))...)
	reply = append(reply, mysqltest.Packets(1, resultSet(true, 2, []string{"2"}, mysqltest.TextRow("2"))...)...)
	reply = append(reply, mysqltest.Packets(0, mysqltest.Err(1158, "08S01", "Got an error reading communication packets"))...)
	up.Write(reply)
	up.Close()
	if got, err := io.ReadAll(cl); !bytes.Equal(got, reply) {
		t.Fatalf("client got % x (%v)", got, err)
	}
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// TestTrackerHalfCloseInLogin half-closes the client right after its
// handshake response: the server's answer to the login still reaches it.
func TestTrackerHalfCloseInLogin(t *testing.T) {
	dial, ups := fakeUpstream(t)
	addr, res := startRelay(t, dial, nil, Options{})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(deCaps, 0))
	cl.(*net.TCPConn).CloseWrite()
	expectEOF(t, up, "server")
	ok := mysqltest.Packets(2, mysqltest.OK(0, 0, 2, 0))
	up.Write(ok)
	up.Close()
	if got, err := io.ReadAll(cl); !bytes.Equal(got, ok) {
		t.Fatalf("client got % x (%v), want % x", got, err, ok)
	}
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// TestTrackerCursorReexecute: without DEPRECATE_EOF, mysqld answers a
// COM_STMT_EXECUTE without a cursor, of a statement that earlier opened
// one, with the column definitions and then an OK where their EOF
// belongs; nothing follows. That OK ends the response.
func TestTrackerCursorReexecute(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, eofCaps)
	exchange(t, cl, up, execute(1, 1), mysqltest.Packets(1, []byte{1}, col("a"), term(false, stCursor)))
	exchange(t, cl, up, execute(1, 0), mysqltest.Packets(1, []byte{1}, col("a"), mysqltest.OK(0, 0, 0x22, 0)))
	quit(t, cl, up, res)
}

// TestTrackerLinger has the server send its error and close while the
// client is sending a command: the relay's write fails, and the error
// still reaches the client.
func TestTrackerLinger(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	pkt := mysqltest.Packets(0, mysqltest.Err(4031, "HY000", "inactivity"))
	up.Write(pkt)
	up.(*net.TCPConn).SetLinger(0)
	up.Close()
	time.Sleep(20 * time.Millisecond)
	go cl.Write(mysqltest.Packets(0, append([]byte{comQuery}, bytes.Repeat([]byte{'x'}, 4<<20)...)))
	if got := readN(t, cl, len(pkt)); !bytes.Equal(got, pkt) {
		t.Fatalf("client got % x", got)
	}
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// brokenConn is an upstream whose writes fail with EPIPE once broken is
// set, as when the server stopped reading, while its reads go on.
type brokenConn struct {
	net.Conn
	broken atomic.Bool
	failed chan struct{} // closed at the first failed write
	once   sync.Once
}

func (c *brokenConn) Write(p []byte) (int, error) {
	if c.broken.Load() {
		c.once.Do(func() { close(c.failed) })
		return 0, syscall.EPIPE
	}
	return c.Conn.Write(p)
}

// TestTrackerLingerWriteFailed: once a write to the server fails, the
// relay keeps reading the server for a while, so the error the server
// sends after it stopped reading still reaches the client.
func TestTrackerLingerWriteFailed(t *testing.T) {
	dial, ups := fakeUpstream(t)
	bc := &brokenConn{failed: make(chan struct{})}
	inj := &recordInjector{}
	addr, res := startRelay(t, func(ctx context.Context) (net.Conn, error) {
		c, err := dial(ctx)
		bc.Conn = c
		return bc, err
	}, inj, Options{})
	cl := dialRelay(t, addr)
	up := accept(t, ups)
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(deCaps, 0))
	writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, cl)
	bc.broken.Store(true)
	writePkt(t, cl, 0, q("SELECT 1"))
	select {
	case <-bc.failed:
	case <-time.After(testIO):
		t.Fatal("the relay wrote nothing to the server")
	}
	time.Sleep(100 * time.Millisecond) // well past an immediate close
	bye := mysqltest.Err(4031, "HY000", "inactivity")
	writePkt(t, up, 0, bye)
	up.Close()
	expectPkt(t, cl, 0, bye)
	expectEOF(t, cl, "client")
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
	if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"2/false/0/"}) {
		t.Fatalf("outcomes %q", outcomesOf(outs))
	}
}

// TestTrackerBackpressure checks that at MaxOutstanding commands without
// an answer the relay stops reading the client.
func TestTrackerBackpressure(t *testing.T) {
	for _, max := range []int{3, 1024} {
		cl, up, res := cmdPhase(t, Options{MaxOutstanding: max}, deCaps)
		ping := mysqltest.Packets(0, []byte{comPing})
		go cl.Write(bytes.Repeat(ping, max+5))
		readN(t, up, max*len(ping))
		_ = up.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _ := up.Read(make([]byte, 1)); n != 0 {
			t.Fatalf("max %d: command %d was forwarded", max, max+1)
		}
		_ = up.SetDeadline(time.Now().Add(testIO))
		// Each answer lets one more command through.
		ok := mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0))
		for i := range max + 5 {
			up.Write(ok)
			if i < 5 {
				readN(t, up, len(ping))
			}
		}
		readN(t, cl, (max+5)*len(ok))
		quit(t, cl, up, res)
	}
}

// TestTrackerViolations closes the connection on every protocol
// violation: the offending packet is not relayed and HandleConn reports
// it.
func TestTrackerViolations(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		cmd   []byte // sent at seq 0 unless cmdSeq
		seq   byte
		reply []byte
		want  string
	}{
		{"command seq", deCaps, []byte{comPing}, 1, nil, "client command with sequence id 1"},
		{"execute with parameter count", deCaps, execute(1, paramCountAvailable), 0, nil, "parameter count"},
		{"server packet with nothing due", deCaps, nil, 0, mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0)), "no command outstanding"},
		{"response seq", deCaps, []byte{comPing}, 0, mysqltest.Packets(2, mysqltest.OK(0, 0, 2, 0)), "sequence id 2, want 1"},
		{"column count 0", deCaps, []byte("\x03SELECT"), 0, mysqltest.Packets(1, []byte{0xFC, 0, 0}), "column count"},
		{"column count 65536", deCaps, []byte("\x03SELECT"), 0, mysqltest.Packets(1, []byte{0xFD, 0, 0, 1}), "column count"},
		{"progress report", deCaps, []byte("\x03ALTER"), 0, mysqltest.Packets(1, []byte{0xFF, 0xFF, 0xFF, 1, 1, 2, 0, 0, 0, 0}), "progress report"},
		{"short ERR", deCaps, []byte("\x03X"), 0, mysqltest.Packets(1, []byte{0xFF, 0x01}), "error packet"},
		{"short OK", deCaps, []byte("\x03X"), 0, mysqltest.Packets(1, []byte{0x00}), "OK packet"},
		{"infile without LOCAL_FILES", noLocal, []byte("\x03LOAD DATA LOCAL"), 0, mysqltest.Packets(1, []byte("\xfbf")), "LOCAL INFILE request"},
		{"infile for execute", deCaps, execute(1, 0), 0, mysqltest.Packets(1, []byte("\xfbf")), "column count"},
		{"missing EOF", eofCaps, []byte("\x03SELECT"), 0, mysqltest.Packets(1, []byte{1}, col("a"), mysqltest.TextRow("1")), "EOF after the column definitions"},
		{"OK for EOF after a query", eofCaps, []byte("\x03SELECT"), 0, mysqltest.Packets(1, []byte{1}, col("a"), mysqltest.OK(0, 0, 2, 0)), "EOF after the column definitions"},
		{"malformed OK for EOF", eofCaps, execute(1, 0), 0, mysqltest.Packets(1, []byte{1}, col("a"), []byte{0x00, 0x00}), "malformed OK"},
		{"binary row", deCaps, execute(1, 0), 0, mysqltest.Packets(1, []byte{1}, col("a"), []byte{0x01, 0x78}), "binary row"},
		{"prepare", deCaps, []byte("\x16X"), 0, mysqltest.Packets(1, []byte{5, 0}), "COM_STMT_PREPARE"},
		{"short prepare OK", deCaps, []byte("\x16X"), 0, mysqltest.Packets(1, []byte{0, 1, 0}), "COM_STMT_PREPARE"},
		{"one packet", deCaps, []byte{comPing}, 0, mysqltest.Packets(1, []byte("hello")), "answer"},
		{"after closing error", deCaps, nil, 0, append(mysqltest.Packets(0, mysqltest.Err(4031, "HY000", "x")), mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0))...), "after its closing error"},
		{"empty auth packet", deCaps, []byte("\x11bob\x00"), 0, mysqltest.Packets(1, nil), "authentication packet"},
		{"EOF with a response due", deCaps, []byte("\x03SELECT"), 0, mysqltest.Packets(1, []byte{1}, col("a")), "responses due"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl, up, res := cmdPhase(t, Options{}, tc.flags)
			if tc.cmd != nil {
				writePkt(t, cl, tc.seq, tc.cmd)
			}
			if tc.reply != nil || strings.Contains(tc.want, "due") {
				if tc.cmd != nil {
					readPkt(t, up)
				}
				up.Write(tc.reply)
				if strings.Contains(tc.want, "due") {
					up.Close()
				}
			}
			err := result(t, res)
			if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("HandleConn: %v, want %q", err, tc.want)
			}
			if strings.HasPrefix(err.Error(), "mysql: ") {
				t.Fatalf("error %q has a package prefix", err)
			}
			got, _ := io.ReadAll(cl)
			if bad := tc.reply; len(bad) > 4 && !strings.Contains(tc.want, "due") && !strings.Contains(tc.want, "closing") && bytes.Contains(got, bad[4:]) {
				t.Fatalf("client got the offending packet % x", got)
			}
			if tc.reply == nil && tc.cmd != nil {
				// A refused command never reaches the server.
				if b, _ := io.ReadAll(up); len(b) > 0 {
					t.Fatalf("server got % x", b)
				}
			}
		})
	}
}

// TestTrackerPipelinedIntoInfile closes the connection when a client sent
// a command behind a query that turned out to load a local file: the
// server reads those bytes as file data.
func TestTrackerPipelinedIntoInfile(t *testing.T) {
	cl, up, res := cmdPhase(t, Options{}, deCaps)
	cl.Write(append(mysqltest.Packets(0, []byte("\x03LOAD DATA LOCAL INFILE 'f' INTO TABLE t")), mysqltest.Packets(0, []byte{comPing})...))
	readPkt(t, up)
	readPkt(t, up)
	writePkt(t, up, 1, []byte("\xfbf"))
	if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "pipelined") {
		t.Fatalf("HandleConn: %v", err)
	}
	expectEOF(t, cl, "client")
}

// TestTrackerLeaks runs 1000 connections that end in every way (COM_QUIT,
// a close before the greeting, a close with a response due, a startup
// fault) and checks that no goroutine is left behind.
func TestTrackerLeaks(t *testing.T) {
	srv := &mysqltest.Server{
		Users: map[string]mysqltest.User{"u": {Password: "p"}},
		Script: []mysqltest.Step{{
			Cmd:   []byte("\x03SELECT 1"),
			Reply: mysqltest.Packets(1, resultSet(true, 2, []string{"1"}, mysqltest.TextRow("1"))...),
		}},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr, res := startRelay(t, dialAddr(srv.Addr()), nil, Options{})
	faultAddr, faultRes := startRelay(t, dialAddr(srv.Addr()), &recordInjector{f: &Fault{Error: &ErrorSpec{Errno: 1040, Message: "Too many connections"}}}, Options{})
	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for i := range 1000 {
		wg.Go(func() {
			switch i % 4 {
			case 0:
				c, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p", Timeout: testIO})
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := c.Query("SELECT 1"); err != nil {
					t.Error(err)
				}
				c.Close()
			case 1:
				if c, err := net.Dial("tcp", addr); err == nil {
					c.Close()
				}
			case 2:
				c, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p", Timeout: testIO})
				if err != nil {
					t.Error(err)
					return
				}
				c.WritePacket(0, []byte("\x03SELECT 1"))
				c.Close()
			case 3:
				if _, err := mysqltest.Dial(faultAddr, mysqltest.Config{User: "u", Password: "p", Timeout: testIO}); err == nil || !strings.Contains(err.Error(), "1040") {
					t.Error("the startup fault let the login through")
				}
			}
		})
		if i%50 == 49 {
			wg.Wait()
		}
	}
	wg.Wait()
	for i := range 1000 {
		if err := result(t, map[bool]<-chan error{true: faultRes, false: res}[i%4 == 3]); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
	}
	if err := srv.Err(); err != nil {
		t.Fatal(err)
	}
	for i := 0; runtime.NumGoroutine() > base; i++ {
		if i == 300 {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), base)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTrackerEarlyAnswer covers a server that answers a command it has
// not fully read while the relay is still writing it: an error is passed
// on as the server's last word, anything else is a violation, and either
// way the relay does not hang on the unread command.
func TestTrackerEarlyAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		want  string
	}{
		{"error", mysqltest.Err(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"), ""},
		{"OK", mysqltest.OK(0, 0, 2, 0), "before the client's command was complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl, up, res := cmdPhase(t, Options{}, deCaps)
			// A small window, so the relay's writes of the command block.
			_ = up.(*net.TCPConn).SetReadBuffer(64 << 10)
			go mysqltest.WritePacket(cl, 0, append([]byte{comQuery}, bytes.Repeat([]byte{'x'}, 2*maxFragment)...))
			readN(t, up, 1<<20)                // part of the first fragment; the rest stays unread
			time.Sleep(300 * time.Millisecond) // until the relay's writes block
			pkt := mysqltest.Packets(1, tc.reply)
			up.Write(pkt)
			if tc.want == "" {
				up.Close() // the server closes after such an error
			}
			err := result(t, res)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
				if got := readN(t, cl, len(pkt)); !bytes.Equal(got, pkt) {
					t.Fatalf("client got % x", got)
				}
				return
			}
			if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("HandleConn: %v, want %q", err, tc.want)
			}
		})
	}
}

// TestTrackerMoreViolations covers the violations that need a client
// action first: after LOCAL INFILE data, and in a COM_CHANGE_USER
// exchange.
func TestTrackerMoreViolations(t *testing.T) {
	load := []byte("\x03LOAD DATA LOCAL INFILE 'f' INTO TABLE t")
	for _, tc := range []struct {
		name  string
		run   func(t *testing.T, cl, up net.Conn)
		want  string
		drain bool // the server does not read what the client sends
	}{
		{"no OK after the file", func(t *testing.T, cl, up net.Conn) {
			exchange(t, cl, up, load, mysqltest.Packets(1, []byte("\xfbf")))
			writePkt(t, cl, 2, nil)
			readPkt(t, up)
			writePkt(t, up, 3, []byte{1})
		}, "no OK after the LOCAL INFILE data", false},
		{"sequence after the file", func(t *testing.T, cl, up net.Conn) {
			exchange(t, cl, up, load, mysqltest.Packets(1, []byte("\xfbf")))
			writePkt(t, cl, 2, nil)
			readPkt(t, up)
			writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
		}, "sequence id 2, want 3", false},
		{"error among definitions", func(t *testing.T, cl, up net.Conn) {
			writePkt(t, cl, 0, []byte("\x03SELECT a, b"))
			readPkt(t, up)
			up.Write(mysqltest.Packets(1, []byte{2}, col("a"), mysqltest.Err(1064, "42000", "x")))
		}, "among column definitions", false},
		{"large server auth packet", func(t *testing.T, cl, up net.Conn) {
			writePkt(t, cl, 0, []byte("\x11bob\x00\x00"))
			readPkt(t, up)
			go mysqltest.WritePacket(up, 1, append([]byte{0x01}, make([]byte, maxAuthPacket)...))
		}, "authentication packet of 1048577 bytes", false},
		{"large client auth packet", func(t *testing.T, cl, up net.Conn) {
			writePkt(t, cl, 0, []byte("\x11bob\x00\x00"))
			readPkt(t, up)
			writePkt(t, up, 1, []byte("\xfemysql_native_password\x00"))
			readPkt(t, cl)
			go mysqltest.WritePacket(cl, 2, make([]byte, maxAuthPacket+1))
		}, "client authentication packet of 1048577 bytes", true},
		{"client continuation sequence", func(t *testing.T, cl, up net.Conn) {
			go func() {
				cl.Write(append([]byte{0xFF, 0xFF, 0xFF, 0, comQuery}, make([]byte, maxFragment-1)...))
				cl.Write([]byte{1, 0, 0, 5, 'x'})
			}()
		}, "fragment sequence id 5 after 0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl, up, res := cmdPhase(t, Options{}, deCaps)
			_ = cl.SetDeadline(time.Now().Add(20 * time.Second))
			_ = up.SetDeadline(time.Now().Add(20 * time.Second))
			tc.run(t, cl, up)
			if tc.drain {
				// Only now: run reads the server side itself first.
				go io.Copy(io.Discard, up)
			}
			select {
			case err := <-res:
				if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("HandleConn: %v, want %q", err, tc.want)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("HandleConn did not return")
			}
		})
	}
}
