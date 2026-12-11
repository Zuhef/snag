package mysql

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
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

// injPhase is cmdPhase with inj consulted and a greeting offering caps
// (mariadbCaps makes it a MariaDB greeting).
func injPhase(t *testing.T, inj Injector, caps uint32, opts Options, flags uint32) (cl, up net.Conn, res <-chan error) {
	t.Helper()
	return injPhaseCtx(t, context.Background(), inj, caps, opts, flags)
}

func injPhaseCtx(t *testing.T, ctx context.Context, inj Injector, caps uint32, opts Options, flags uint32) (cl, up net.Conn, res <-chan error) {
	t.Helper()
	dial, ups := fakeUpstream(t)
	addr, res := startRelayCtx(t, ctx, dial, inj, opts)
	cl = dialRelay(t, addr)
	up = accept(t, ups)
	login(t, cl, up, testGreeting(caps, mariadbExt), testResponse(flags, 0))
	writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, cl)
	return cl, up, res
}

func prep(sql string) []byte { return append([]byte{comStmtPrepare}, sql...) }

// prepared answers a PREPARE of one parameter and one column, with
// DEPRECATE_EOF.
func prepared(id uint32) []byte {
	return mysqltest.Packets(1, mysqltest.PrepareOK(id, 1, 1), col("?"), col("a"))
}

func okPkt(status uint16) []byte { return mysqltest.Packets(1, mysqltest.OK(0, 0, status, 0)) }

// expectNothing checks that c receives nothing for d.
func expectNothing(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	var b [1]byte
	if n, err := c.Read(b[:]); n > 0 || !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
		t.Fatalf("received % x (%v), want nothing yet", b[:n], err)
	}
	_ = c.SetReadDeadline(time.Now().Add(testIO))
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type asked struct {
	sql, cmd, skip, class string
	inTx                  bool
}

func askedOf(st []StatementInfo) []asked {
	var out []asked
	for _, s := range st {
		out = append(out, asked{s.SQL, s.Command, s.Skip, s.Class, s.InTx})
	}
	return out
}

// TestStatementDecisions: every inspected COM_QUERY and every execute of a
// known statement is consulted once, with its text, class and the
// transaction state of the last OK; nothing else is.
func TestStatementDecisions(t *testing.T) {
	inj := &recordInjector{}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{MaxInspectBytes: 40}, deCaps)
	exchange(t, cl, up, q("BEGIN"), okPkt(3))
	exchange(t, cl, up, q("COMMIT"), okPkt(2))
	exchange(t, cl, up, q("SELECT 'longer than forty bytes, not inspected'"), okPkt(2))
	exchange(t, cl, up, prep("SELECT ?"), prepared(7))
	exchange(t, cl, up, execute(7, 0), okPkt(2))
	exchange(t, cl, up, execute(8, 0), mysqltest.Packets(1, mysqltest.Err(1243, "HY000", "unknown")))
	exchange(t, cl, up, stmtCmd(comStmtFetch, 7, 1, 0, 0, 0), mysqltest.Packets(1, mysqltest.OKTerm(2, 0)))
	exchange(t, cl, up, stmtCmd(comStmtReset, 7), okPkt(2))
	writePkt(t, cl, 0, stmtCmd(comStmtSendLongData, 7, 0, 0, 'x'))
	writePkt(t, cl, 0, stmtCmd(comStmtClose, 7))
	for _, want := range [][]byte{stmtCmd(comStmtSendLongData, 7, 0, 0, 'x'), stmtCmd(comStmtClose, 7)} {
		if _, got := readPkt(t, up); !bytes.Equal(got, want) {
			t.Fatalf("server got % x, want % x", got, want)
		}
	}
	exchange(t, cl, up, execute(7, 0), mysqltest.Packets(1, mysqltest.Err(1243, "HY000", "unknown")))
	quit(t, cl, up, res)
	got, outs := inj.seen()
	want := []asked{
		{"BEGIN", "query", "", "implicit", false},
		{"COMMIT", "query", "", "commit", true},
		{"SELECT ?", "execute", "", "other", false},
	}
	if a := askedOf(got); !slices.Equal(a, want) {
		t.Fatalf("asked %+v\nwant %+v", a, want)
	}
	for _, o := range outs {
		if o.Kind != OutcomeReplied || o.NotApplied || o.Dur <= 0 {
			t.Errorf("outcome %+v", o)
		}
	}
}

// TestStatementMultiFragmentQuery: a COM_QUERY of 16 MiB or more is
// relayed uninspected.
func TestStatementMultiFragmentQuery(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB")
	}
	inj := &recordInjector{}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	big := append([]byte{comQuery}, bytes.Repeat([]byte{'z'}, maxFragment)...)
	go mysqltest.WritePacket(cl, 0, big)
	if _, got := readPkt(t, up); !bytes.Equal(got, big) {
		t.Fatal("the big query was not relayed unchanged")
	}
	// The response continues from the last fragment's sequence id.
	up.Write(mysqltest.Packets(2, mysqltest.OK(0, 0, 2, 0)))
	readPkt(t, cl)
	quit(t, cl, up, res)
	if got, _ := inj.seen(); len(got) != 0 {
		t.Fatalf("asked %+v", askedOf(got))
	}
}

// TestStatementLongData: an execute after SEND_LONG_DATA carries the skip
// reason and gets no error; the next one is clean again, and so is one
// after COM_STMT_RESET.
func TestStatementLongData(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	inj := faultAll(&Fault{Error: &spec})
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	k := uint64(0)
	faulted := func() {
		t.Helper()
		writePkt(t, cl, 0, execute(3, 0))
		k++
		expectCmd(t, up, sigCmd(spec, k))
		up.Write(errReply(1213, "40001", "m"))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
	}
	exchange(t, cl, up, prep("SELECT ?"), prepared(3))
	longData := stmtCmd(comStmtSendLongData, 3, 0, 0, 'b', 'l', 'o', 'b')
	writePkt(t, cl, 0, longData)
	readPkt(t, up)
	exchange(t, cl, up, execute(3, 0), okPkt(2))
	faulted()
	writePkt(t, cl, 0, longData)
	readPkt(t, up)
	exchange(t, cl, up, stmtCmd(comStmtReset, 3), okPkt(2))
	faulted()
	quit(t, cl, up, res)
	got, outs := inj.seen()
	clean := asked{"SELECT ?", "execute", "", "other", false}
	if a := askedOf(got); !slices.Equal(a, []asked{{"SELECT ?", "execute", "long_data", "other", false}, clean, clean}) {
		t.Fatalf("asked %+v", a)
	}
	if o := outcomesOf(outs); !slices.Equal(o, []string{"1/true/0/", "4/false/1213/40001", "4/false/1213/40001"}) {
		t.Fatalf("outcomes %q", o)
	}
}

// TestStatementMariaDBLastPrepared: on MariaDB, statement id -1 names the
// statement prepared last. A pipelined PREPARE + SEND_LONG_DATA(-1) +
// EXECUTE(-1) + CLOSE(-1) waits for the PREPARE's answer, then sets long
// data on, executes and closes the real statement; after a failed PREPARE
// id -1 names nothing. On mysqld id -1 is just an unknown id.
func TestStatementMariaDBLastPrepared(t *testing.T) {
	const last = 0xFFFFFFFF
	longData := stmtCmd(comStmtSendLongData, last, 0, 0, 'x')
	pipeline := [][]byte{prep("SELECT ?"), longData, execute(last, 0), stmtCmd(comStmtClose, last)}
	for _, mariadb := range []bool{true, false} {
		inj := &recordInjector{}
		caps := mysqldCaps
		if mariadb {
			caps = mariadbCaps
		}
		cl, up, res := injPhase(t, inj, caps, Options{}, deCaps)
		var all []byte
		for _, p := range pipeline {
			all = append(all, mysqltest.Packets(0, p)...)
		}
		if _, err := cl.Write(all); err != nil {
			t.Fatal(err)
		}
		if _, got := readPkt(t, up); !bytes.Equal(got, pipeline[0]) {
			t.Fatalf("server got % x", got)
		}
		if mariadb {
			// The relay holds the rest until the PREPARE is answered.
			expectNothing(t, up, 200*time.Millisecond)
		}
		if _, err := up.Write(prepared(5)); err != nil {
			t.Fatal(err)
		}
		for _, want := range pipeline[1:] {
			if _, got := readPkt(t, up); !bytes.Equal(got, want) {
				t.Fatalf("server got % x, want % x", got, want)
			}
		}
		up.Write(okPkt(2))
		readN(t, cl, len(prepared(5))+len(okPkt(2)))
		// On MariaDB CLOSE(-1) closed statement 5.
		exchange(t, cl, up, execute(5, 0), mysqltest.Packets(1, mysqltest.Err(1243, "HY000", "unknown")))
		exchange(t, cl, up, prep("SELEC"), mysqltest.Packets(1, mysqltest.Err(1064, "42000", "syntax")))
		exchange(t, cl, up, execute(last, 0), mysqltest.Packets(1, mysqltest.Err(1243, "HY000", "unknown")))
		quit(t, cl, up, res)
		want := []asked{{"SELECT ?", "execute", "", "other", false}}
		if mariadb {
			want = []asked{{"SELECT ?", "execute", "long_data", "other", false}}
		}
		if got, _ := inj.seen(); !slices.Equal(askedOf(got), want) {
			t.Fatalf("mariadb %v: asked %+v, want %+v", mariadb, askedOf(got), want)
		}
	}
}

// TestStatementTableBounds: past MaxStatements the least recently used
// statement is forgotten and its executes are not inspected; statements
// holding long data are never forgotten, and a new statement is not kept
// when only those remain.
func TestStatementTableBounds(t *testing.T) {
	inj := &recordInjector{}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{MaxStatements: 2}, deCaps)
	for id := uint32(1); id <= 2; id++ {
		exchange(t, cl, up, prep("SELECT "+string(rune('0'+id))), prepared(id))
	}
	exchange(t, cl, up, execute(1, 0), okPkt(2)) // 2 is now the least recently used
	exchange(t, cl, up, prep("SELECT 3"), prepared(3))
	for id := uint32(1); id <= 3; id++ {
		exchange(t, cl, up, execute(id, 0), okPkt(2))
	}
	for _, id := range []uint32{1, 3} {
		writePkt(t, cl, 0, stmtCmd(comStmtSendLongData, id, 0, 0, 'x'))
		readPkt(t, up)
	}
	exchange(t, cl, up, prep("SELECT 4"), prepared(4))
	exchange(t, cl, up, execute(4, 0), okPkt(2))
	exchange(t, cl, up, execute(3, 0), okPkt(2))
	exchange(t, cl, up, execute(1, 0), okPkt(2))
	quit(t, cl, up, res)
	got, _ := inj.seen()
	var sqls []string
	for _, a := range askedOf(got) {
		sqls = append(sqls, a.sql+"/"+a.skip)
	}
	want := []string{"SELECT 1/", "SELECT 1/", "SELECT 3/", "SELECT 3/long_data", "SELECT 1/long_data"}
	if !slices.Equal(sqls, want) {
		t.Fatalf("asked %q, want %q", sqls, want)
	}
}

// TestStmtTable checks the table's bounds directly: entries and bytes,
// least recently used first, pins never evicted.
func TestStmtTable(t *testing.T) {
	tb := newStmtTable(3, 10, 8)
	tb.put(1, "aaaa", "", true, 0)
	tb.put(2, "bbbb", "", true, 0)
	if !tb.makeRoom(2, 0) || tb.bytes != 8 {
		t.Fatalf("room for 2 bytes: %d held", tb.bytes)
	}
	tb.get(1)
	if !tb.makeRoom(4, 0) || tb.get(2) != nil || tb.get(1) == nil || tb.bytes != 4 {
		t.Fatalf("makeRoom did not evict the least recently used: %d held", tb.bytes)
	}
	tb.setLongData(1, true)
	if tb.makeRoom(7, 0) || tb.get(1) == nil {
		t.Fatal("makeRoom evicted a pinned statement")
	}
	if tb.makeRoom(3, 4) {
		t.Fatal("pending bytes not counted")
	}
	tb.put(2, "", "", false, 0)
	tb.put(3, "cc", "", true, 0)
	tb.put(4, "d", "", true, 0) // evicts 2
	if tb.get(2) != nil || len(tb.m) != 3 {
		t.Fatalf("%d entries", len(tb.m))
	}
	tb.setLongData(3, true)
	tb.setLongData(4, true)
	tb.put(5, "e", "", true, 0) // only pins: not kept
	if tb.get(5) != nil || len(tb.m) != 3 || tb.bytes != 7 {
		t.Fatalf("a statement was kept with only pins left: %d entries, %d bytes", len(tb.m), tb.bytes)
	}
	tb.setLongData(4, false)
	tb.put(5, "e", "", true, 0) // evicts 4
	if tb.get(4) != nil || tb.get(5) == nil {
		t.Fatal("an unpinned statement did not return to the eviction order")
	}
	tb.del(1)
	tb.del(1)
	if tb.bytes != 3 || len(tb.m) != 2 || tb.lru.Len() != 1 {
		t.Fatalf("after del: %d bytes, %d entries, %d evictable", tb.bytes, len(tb.m), tb.lru.Len())
	}
	tb.clear()
	if tb.bytes != 0 || len(tb.m) != 0 || tb.lru.Len() != 0 {
		t.Fatal("clear left entries")
	}
	// A request that cannot fit even with every unpinned statement gone
	// forgets none of them.
	tb.put(1, "aaa", "", true, 0)
	tb.put(2, "bbb", "", true, 0)
	tb.put(3, "ccc", "", true, 0)
	tb.setLongData(3, true)
	if tb.makeRoom(8, 0) || tb.makeRoom(5, 3) || len(tb.m) != 3 {
		t.Fatalf("an impossible request evicted: %d entries left", len(tb.m))
	}
	if !tb.makeRoom(7, 0) || len(tb.m) != 1 || tb.get(3) == nil {
		t.Fatalf("a possible request: %d entries left", len(tb.m))
	}
}

// TestStmtTableTypes: saved types pin a statement within the type budget
// and never the last free slot, and every way of dropping them (used up,
// replaced, the statement closed, all forgotten) releases pin and bytes.
func TestStmtTableTypes(t *testing.T) {
	tb := newStmtTable(3, 100, 6)
	check := func(what string, pins, typeBytes, evictable int) {
		t.Helper()
		n, b, tbytes := 0, 0, 0
		for _, s := range tb.m {
			if s.pinned() {
				n++
				b += len(s.sql)
			}
			tbytes += len(s.types)
		}
		if tb.pins != pins || n != pins || tb.pinnedBytes != b || tb.typeBytes != typeBytes || tbytes != typeBytes || tb.lru.Len() != evictable {
			t.Fatalf("%s: %d pins (%d counted), %d type bytes (%d counted), %d evictable; want %d, %d, %d",
				what, n, tb.pins, tbytes, tb.typeBytes, tb.lru.Len(), pins, typeBytes, evictable)
		}
	}
	tb.put(1, "a", "", true, 2)
	tb.put(2, "b", "", true, 1)
	if !tb.canSave(1, 4) || tb.canSave(9, 2) {
		t.Fatal("canSave")
	}
	tb.setTypes(1, []byte{1, 0, 2, 0})
	check("saved", 1, 4, 1)
	if tb.canSave(2, 4) || !tb.canSave(2, 2) || !tb.canSave(1, 6) {
		t.Fatal("the type budget is not kept")
	}
	tb.put(3, "c", "", true, 1)
	tb.setLongData(3, true)
	if tb.canSave(2, 2) || !tb.canSave(3, 2) {
		t.Fatal("saving would pin the last free slot")
	}
	tb.setLongData(3, false)
	tb.setLongData(1, true) // a second reason to pin
	tb.setTypes(1, nil)
	check("used up, long data left", 1, 0, 2)
	tb.setLongData(1, false)
	check("released", 0, 0, 3)
	tb.setTypes(1, []byte{1, 0, 2, 0})
	tb.setTypes(1, []byte{3, 0, 4, 0})
	check("replaced", 1, 4, 2)
	tb.del(1)
	check("closed", 0, 0, 2)
	tb.setTypes(2, []byte{5, 0})
	tb.clear()
	check("forgotten", 0, 0, 0)
	if tb.setTypes(2, []byte{5, 0}) {
		t.Fatal("types kept for a forgotten statement")
	}
}

// TestStatementsForgotten: COM_RESET_CONNECTION and COM_CHANGE_USER make
// the server forget its statements and transaction, and so does the
// relay; a failed reset forgets nothing. A statement command pipelined
// behind a reset waits for its answer.
func TestStatementsForgotten(t *testing.T) {
	const last = 0xFFFFFFFF
	for _, tc := range []struct {
		name  string
		end   func(t *testing.T, cl, up net.Conn)
		asked []asked
	}{
		{"reset", func(t *testing.T, cl, up net.Conn) {
			exchange(t, cl, up, []byte{comResetConnection}, okPkt(2))
		}, []asked{{"SELECT 1", "query", "", "other", false}}},
		{"failed reset", func(t *testing.T, cl, up net.Conn) {
			exchange(t, cl, up, []byte{comResetConnection}, mysqltest.Packets(1, mysqltest.Err(1047, "08S01", "x")))
		}, []asked{{"SELECT ?", "execute", "long_data", "other", true}, {"SELECT ?", "execute", "", "other", false}, {"SELECT 1", "query", "", "other", false}}},
		{"change user", func(t *testing.T, cl, up net.Conn) {
			exchange(t, cl, up, []byte("\x11bob\x00\x00"), okPkt(2))
		}, []asked{{"SELECT 1", "query", "", "other", false}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inj := &recordInjector{}
			cl, up, res := injPhase(t, inj, mariadbCaps, Options{}, deCaps)
			exchange(t, cl, up, prep("SELECT ?"), prepared(4))
			writePkt(t, cl, 0, stmtCmd(comStmtSendLongData, 4, 0, 0, 'x'))
			readPkt(t, up)
			// A transaction is open.
			exchange(t, cl, up, []byte{comPing}, okPkt(3))
			tc.end(t, cl, up)
			exchange(t, cl, up, execute(4, 0), okPkt(2))
			exchange(t, cl, up, execute(last, 0), okPkt(2))
			exchange(t, cl, up, q("SELECT 1"), okPkt(2))
			quit(t, cl, up, res)
			if got, _ := inj.seen(); !slices.Equal(askedOf(got), tc.asked) {
				t.Fatalf("asked %+v\nwant %+v", askedOf(got), tc.asked)
			}
		})
	}
	t.Run("pipelined", func(t *testing.T) {
		for _, id := range []uint32{4, last} {
			inj := &recordInjector{}
			cl, up, res := injPhase(t, inj, mariadbCaps, Options{}, deCaps)
			exchange(t, cl, up, prep("SELECT ?"), prepared(4))
			cl.Write(append(mysqltest.Packets(0, []byte{comResetConnection}), mysqltest.Packets(0, execute(id, 0))...))
			readPkt(t, up)
			expectNothing(t, up, 200*time.Millisecond)
			up.Write(okPkt(2))
			if _, got := readPkt(t, up); !bytes.Equal(got, execute(id, 0)) {
				t.Fatalf("server got % x", got)
			}
			up.Write(mysqltest.Packets(1, mysqltest.Err(1243, "HY000", "unknown")))
			readN(t, cl, len(okPkt(2)))
			readPkt(t, cl)
			quit(t, cl, up, res)
			if got, _ := inj.seen(); len(got) != 0 {
				t.Fatalf("id %#x: asked %+v", id, askedOf(got))
			}
		}
	})
}

// retained is the statement text and saved parameter types the tracker
// holds: in its table and in the PREPAREs whose answer is due.
func retained(tr *tracker) int {
	n, types := 0, 0
	for _, s := range tr.stmts.m {
		n += len(s.sql)
		types += len(s.types)
	}
	for _, e := range tr.fifo {
		n += len(e.sql)
	}
	if n != tr.stmts.bytes+tr.pending || types != tr.stmts.typeBytes {
		panic("statement byte accounting is off")
	}
	return n + types
}

// TestPendingPrepareCost: 1024 pipelined PREPAREs of up to 16 MiB keep
// the statement text held within MaxStatementBytes; those that do not fit
// are kept without their text, and their executes are not inspected.
func TestPendingPrepareCost(t *testing.T) {
	o := (&Options{}).withDefaults()
	tr := newTracker(capDeprecateEOF, o, false)
	tr.mode = modeCommand
	sizes := []int{maxFragment, o.MaxInspectBytes, 1 << 20, 3 << 20, 100}
	big := strings.Repeat("s", o.MaxInspectBytes)
	for i := range 1024 {
		n := sizes[i%len(sizes)]
		v, err := tr.admit(n, 0, []byte{comStmtPrepare})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case v == vInspect:
			tr.last().sql = big[:n-1]
			tr.forwarding(true)
		case n == maxFragment:
			tr.cont(1, true)
		}
		if r := retained(&tr); r > o.MaxStatementBytes {
			t.Fatalf("PREPARE %d: %d bytes held", i, r)
		}
	}
	known := map[uint32]bool{}
	for id := uint32(1); id <= 1024; id++ {
		known[id] = tr.fifo[0].known
		ok := mysqltest.PrepareOK(id, 0, 0)
		if err := tr.next(len(ok), tr.fifo[0].seq+1, ok); err != nil {
			t.Fatal(err)
		}
		if r := retained(&tr); r > o.MaxStatementBytes {
			t.Fatalf("answer %d: %d bytes held", id, r)
		}
	}
	inspected := 0
	for id := uint32(1); id <= 1024; id++ {
		p := execute(id, 0)
		v, err := tr.admit(len(p), 0, p[:6])
		if err != nil {
			t.Fatal(err)
		}
		if (v == vInspect) != (known[id] && tr.stmts.m[id] != nil) {
			t.Fatalf("execute %d: verdict %d, text known %v", id, v, known[id])
		}
		if v == vInspect {
			inspected++
			tr.forwarding(true)
		}
		ok := mysqltest.OK(0, 0, 2, 0)
		if err := tr.next(len(ok), 1, ok); err != nil {
			t.Fatal(err)
		}
	}
	if inspected == 0 || inspected == 1024 {
		t.Fatalf("%d executes inspected", inspected)
	}
}

// TestStatementDelay: a delay holds the command, and everything pipelined
// behind it, before it is relayed; DelayActive dropping or the context's
// cancellation cut it short within one check interval.
func TestStatementDelay(t *testing.T) {
	t.Run("served", func(t *testing.T) {
		inj := &recordInjector{fault: func(st StatementInfo) *Fault {
			if st.SQL == "SELECT 'slow'" {
				return &Fault{Delay: 300 * time.Millisecond}
			}
			return nil
		}}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		start := time.Now()
		cl.Write(append(mysqltest.Packets(0, q("SELECT 'slow'")), mysqltest.Packets(0, q("SELECT 2"))...))
		readPkt(t, up)
		if d := time.Since(start); d < 300*time.Millisecond {
			t.Fatalf("relayed after %v", d)
		}
		readPkt(t, up)
		up.Write(append(okPkt(2), okPkt(2)...))
		readN(t, cl, 2*len(okPkt(2)))
		quit(t, cl, up, res)
		if _, outs := inj.seen(); len(outs) != 2 || outs[0].Kind != OutcomeReplied || outs[0].Dur < 300*time.Millisecond {
			t.Fatalf("outcomes %+v", outs)
		}
	})
	t.Run("rule gone", func(t *testing.T) {
		var gone atomic.Bool
		inj := &recordInjector{
			fault:  func(StatementInfo) *Fault { return &Fault{Delay: time.Minute} },
			active: func() time.Duration { return map[bool]time.Duration{false: time.Minute}[gone.Load()] },
		}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		time.Sleep(100 * time.Millisecond)
		gone.Store(true)
		at := time.Now()
		readPkt(t, up)
		if d := time.Since(at); d > delayCheck+30*time.Millisecond {
			t.Fatalf("relayed %v after the rule went", d)
		}
		up.Write(okPkt(2))
		readPkt(t, cl)
		cl.Close()
		up.Close()
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		inj := &recordInjector{fault: func(StatementInfo) *Fault { return &Fault{Delay: time.Minute, Terminate: true} }}
		cl, up, res := injPhaseCtx(t, ctx, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		time.Sleep(100 * time.Millisecond)
		at := time.Now()
		cancel()
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(at); d > delayCheck {
			t.Fatalf("HandleConn returned %v after the cancellation", d)
		}
		expectEOF(t, up, "server")
		if _, outs := inj.seen(); len(outs) != 1 || outs[0].Kind != OutcomeClosed || !outs[0].NotApplied {
			t.Fatalf("outcomes %+v", outs)
		}
	})
	t.Run("server closes", func(t *testing.T) {
		// The delayed command was never sent, so nothing is due.
		inj := &recordInjector{fault: func(StatementInfo) *Fault { return &Fault{Delay: time.Minute} }}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		time.Sleep(100 * time.Millisecond)
		up.Close()
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		expectEOF(t, cl, "client")
	})
	t.Run("server answers first", func(t *testing.T) {
		inj := &recordInjector{fault: func(StatementInfo) *Fault { return &Fault{Delay: time.Minute} }}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		time.Sleep(100 * time.Millisecond)
		up.Write(okPkt(2))
		if err := result(t, res); !errors.Is(err, ErrProtocol) {
			t.Fatalf("HandleConn: %v, want a protocol violation", err)
		}
		expectEOF(t, cl, "client")
	})
}

// TestStatementTerminate: both connections close at the decision, nothing
// is written to the client, the command never reaches the server, and
// the commands before it end closed.
func TestStatementTerminate(t *testing.T) {
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		return &Fault{Terminate: st.SQL == "SELECT 'end'"}
	}}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	exchange(t, cl, up, q("SELECT 0"), okPkt(2))
	cl.Write(append(mysqltest.Packets(0, q("SELECT 1")), mysqltest.Packets(0, q("SELECT 'end'"))...))
	if _, got := readPkt(t, up); !bytes.Equal(got, q("SELECT 1")) {
		t.Fatalf("server got %q", got)
	}
	expectEOF(t, up, "server")
	expectEOF(t, cl, "client")
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
	_, outs := inj.seen()
	var kinds []OutcomeKind
	for _, o := range outs {
		kinds = append(kinds, o.Kind)
	}
	if !slices.Equal(kinds, []OutcomeKind{OutcomeReplied, OutcomeClosed, OutcomeTerminated}) || outs[2].NotApplied {
		t.Fatalf("outcomes %+v", outs)
	}
}

// TestStatementLeaks runs 1000 connections with random faults on random
// workloads (queries of each transaction class, pipelined queries,
// prepared statements executed with and without their types, long data)
// against a server that refuses some preludes, and checks that no
// goroutine is left behind; the checking injector sees every token
// settled once.
func TestStatementLeaks(t *testing.T) {
	var mu sync.Mutex
	rnd := rand.New(rand.NewPCG(1, 2))
	intn := func(n int) int {
		mu.Lock()
		defer mu.Unlock()
		return rnd.IntN(n)
	}
	srv := &mysqltest.Server{Users: map[string]mysqltest.User{"u": {Password: "p"}}, Respond: func(cmd []byte) []byte {
		switch {
		case cmd[0] == comStmtPrepare:
			return mysqltest.Packets(1, mysqltest.PrepareOK(1, 0, 1), col("?"))
		case cmd[0] == comStmtSendLongData || cmd[0] == comStmtClose:
			return nil
		case bytes.HasPrefix(cmd, q("SIGNAL")):
			return mysqltest.Packets(1, mysqltest.Err(1213, "40001", "m"))
		case (bytes.Equal(cmd, q(preludeRollback)) || bytes.Equal(cmd, q(preludeCommit))) && intn(4) == 0:
			return mysqltest.Packets(1, mysqltest.Err(1399, "XAE07", "XAER_RMFAIL"))
		}
		return mysqltest.Packets(1, mysqltest.OK(0, 0, 2, 0))
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	inj := &recordInjector{fault: func(StatementInfo) *Fault {
		e := &ErrorSpec{Errno: 1213, SQLState: "40001"}
		switch intn(8) {
		case 0:
			return &Fault{Delay: time.Duration(intn(3)) * time.Millisecond}
		case 1:
			return &Fault{Terminate: true}
		case 2:
			return &Fault{Delay: time.Millisecond, Error: e}
		case 3:
			e.Rollback = true
			return &Fault{Error: e}
		case 4:
			e.Close = true
			return &Fault{Error: e}
		case 5:
			return &Fault{Error: e}
		}
		return nil
	}}
	addr, res := startRelay(t, dialAddr(srv.Addr()), inj, Options{})
	base := runtime.NumGoroutine()
	queries := []string{"SELECT 1", "COMMIT", "CREATE TABLE t (a INT)", "INSERT INTO t VALUES (1)"}
	var wg sync.WaitGroup
	for i := range 1000 {
		wg.Go(func() {
			c, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p", Timeout: testIO})
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			var st *mysqltest.Stmt
			// An injected error leaves the connection usable; a closed
			// connection ends the workload.
			usable := func(err error) bool { return err == nil || errors.As(err, new(*mysqltest.ServerError)) }
			for range 1 + i%6 {
				switch intn(5) {
				case 0, 1:
					if _, err := c.Query(queries[intn(len(queries))]); !usable(err) {
						return
					}
				case 2:
					// Pipelined: every answer is one packet.
					n := 2 + intn(3)
					for range n {
						if c.WritePacket(0, q(queries[intn(len(queries))])) != nil {
							return
						}
					}
					for range n {
						if _, _, err := c.ReadPacket(); err != nil {
							return
						}
					}
				case 3:
					if st == nil {
						if st, err = c.Prepare("SELECT ?"); err != nil {
							return
						}
					}
					if _, err := c.Execute(st, i); !usable(err) {
						return
					}
				case 4:
					if st == nil {
						continue
					}
					if c.WritePacket(0, append(append(binary.LittleEndian.AppendUint32([]byte{comStmtSendLongData}, st.ID), 0, 0), "v"...)) != nil {
						return
					}
					if _, err := c.Execute(st, "w"); !usable(err) {
						return
					}
				}
			}
		})
		if i%50 == 49 {
			wg.Wait()
		}
	}
	wg.Wait()
	for range 1000 {
		if err := result(t, res); err != nil && !errors.Is(err, ErrRollbackRefused) {
			t.Fatalf("HandleConn: %v", err)
		}
	}
	for i := 0; runtime.NumGoroutine() > base; i++ {
		if i == 300 {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), base)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, outs := inj.seen(); len(outs) < 1000 {
		t.Fatalf("%d outcomes", len(outs))
	}
	if err := srv.Err(); err != nil {
		t.Fatal(err)
	}
}
