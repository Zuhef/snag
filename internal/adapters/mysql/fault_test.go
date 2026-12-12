package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	sqlmysql "github.com/zuhef/snag/internal/sqllex/mysql"
)

// TestApplicable: an Error is applied only when the server will raise
// exactly it and nothing depends on the replaced statement.
func TestApplicable(t *testing.T) {
	ok := ErrorSpec{Errno: 1213, SQLState: "40001"}
	other := StatementInfo{Class: sqlmysql.Other}
	for _, c := range []struct {
		name string
		e    ErrorSpec
		st   StatementInfo
		want bool
	}{
		{"plain", ok, other, true},
		{"errno 1", ErrorSpec{Errno: 1, SQLState: "40001"}, other, true},
		{"errno 65534", ErrorSpec{Errno: 65534, SQLState: "40001"}, other, true},
		{"class 02", ErrorSpec{Errno: 1213, SQLState: "02000"}, other, true},
		{"letters", ErrorSpec{Errno: 1213, SQLState: "HY0Z9"}, other, true},
		{"errno 0", ErrorSpec{SQLState: "40001"}, other, false},
		{"errno 65535", ErrorSpec{Errno: 65535, SQLState: "40001"}, other, false},
		{"class 00", ErrorSpec{Errno: 1213, SQLState: "00000"}, other, false},
		{"class 01", ErrorSpec{Errno: 1213, SQLState: "01000"}, other, false},
		{"short", ErrorSpec{Errno: 1213, SQLState: "4000"}, other, false},
		{"long", ErrorSpec{Errno: 1213, SQLState: "400011"}, other, false},
		{"lower case", ErrorSpec{Errno: 1213, SQLState: "4000a"}, other, false},
		{"quote", ErrorSpec{Errno: 1213, SQLState: "4000'"}, other, false},
		{"empty", ErrorSpec{Errno: 1213}, other, false},
		{"long data", ok, StatementInfo{Class: sqlmysql.Other, Skip: skipLongData}, false},
		{"bind budget", ok, StatementInfo{Class: sqlmysql.Other, Skip: skipBindBudget}, false},
		{"unclassified", ok, StatementInfo{Class: sqlmysql.Unclassified}, false},
		{"unclassified with rollback", ErrorSpec{Errno: 1213, SQLState: "40001", Rollback: true}, StatementInfo{Class: sqlmysql.Unclassified}, true},
		{"unclassified closing", ErrorSpec{Errno: 1213, SQLState: "40001", Close: true}, StatementInfo{Class: sqlmysql.Unclassified}, false},
	} {
		if got := applicable(&c.e, c.st); got != c.want {
			t.Errorf("%s: applicable %v, want %v", c.name, got, c.want)
		}
	}
}

// TestPreludeChoice: every statement class gets its transaction step
// before the SIGNAL, or the error is not applied ("skip").
func TestPreludeChoice(t *testing.T) {
	const skip = "skip"
	for _, c := range []struct {
		sql             string
		plain, rollback string
	}{
		{"COMMIT", preludeRollback, preludeRollback},
		{"commit work and no chain", preludeRollback, preludeRollback},
		{"/* c */ COMMIT", preludeRollback, preludeRollback},
		{"-- c\nCOMMIT", preludeRollback, preludeRollback},
		{"XA COMMIT 'x'", "", preludeRollback},
		{"CREATE TABLE t (a INT)", preludeCommit, preludeRollback},
		{"DROP TABLE t", preludeCommit, preludeRollback},
		{"ALTER TABLE t ADD c INT", preludeCommit, preludeRollback},
		{"TRUNCATE TABLE t", preludeCommit, preludeRollback},
		{"BEGIN", preludeCommit, preludeRollback},
		{"START TRANSACTION", preludeCommit, preludeRollback},
		{"LOCK TABLES t READ", preludeCommit, preludeRollback},
		{"GRANT SELECT ON *.* TO u", preludeCommit, preludeRollback},
		{"CREATE TEMPORARY TABLE t (a INT)", "", preludeRollback},
		{"DROP TEMPORARY TABLE t", "", preludeRollback},
		{"BEGIN NOT ATOMIC SELECT 1; END", "", preludeRollback},
		{"SELECT 1", "", preludeRollback},
		{"INSERT INTO t VALUES (1)", "", preludeRollback},
		{"CALL p()", "", preludeRollback},
		{"ROLLBACK", "", preludeRollback},
		{"SET autocommit = 1", "", preludeRollback},
		{"SELECT 1; COMMIT", "", preludeRollback},
		{"/*!50000 COMMIT */", skip, preludeRollback},
		{"/*M! COMMIT */", skip, preludeRollback},
		{"COMMIT; SELECT 1", skip, preludeRollback},
		{"CREATE TABLE t (a INT); SELECT 1", skip, preludeRollback},
		{"", skip, preludeRollback},
	} {
		st := StatementInfo{SQL: c.sql, Class: sqlmysql.Classify(c.sql)}
		for _, rb := range []bool{false, true} {
			e := ErrorSpec{Errno: 1213, SQLState: "40001", Rollback: rb}
			got := skip
			if applicable(&e, st) {
				got = prelude(st.Class, rb)
			}
			want := map[bool]string{false: c.plain, true: c.rollback}[rb]
			if got != want {
				t.Errorf("%q (class %s, rollback %v): prelude %q, want %q", c.sql, st.Class, rb, got, want)
			}
		}
	}
}

// TestSignalText: the message travels as a hex literal of at most 128
// characters, cut at a character boundary, and the counter numbers it.
func TestSignalText(t *testing.T) {
	four := strings.Repeat("\U0001F600", 130) // 4-byte characters
	for _, c := range []struct {
		msg, want string
	}{
		{"", ""},
		{"éab", "éab"},
		{strings.Repeat("a", 200), strings.Repeat("a", 128)},
		{four, strings.Repeat("\U0001F600", 128)},
		{"a\xffb", "a\uFFFDb"},
		{"it's \\ \"x\" */ --", "it's \\ \"x\" */ --"},
	} {
		got := signal(&ErrorSpec{Errno: 1213, SQLState: "40001", Message: c.msg}, 7)
		want := "SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = _utf8mb4 X'" + hex.EncodeToString([]byte(c.want)) + "' /* snag 7 */"
		if got != want {
			t.Errorf("message %q:\n got %s\nwant %s", c.msg, got, want)
		}
		if len(got) > 1200 {
			t.Errorf("SIGNAL of %d bytes", len(got))
		}
	}
}

// pattern is the value byte at position i of an execute's values: every
// position differs from its neighbours, so a shifted byte shows.
func pattern(i int) byte { return byte(i ^ i>>8 ^ i>>16 ^ 0x5a) }

// execStream is a COM_STMT_EXECUTE's fragments: prefix p, then values
// made by pattern, in fragments of the given lengths with sequence ids
// from 0, cut after cut bytes when cut > 0. It allocates nothing.
type execStream struct {
	p     []byte
	frags []int
	cut   int
	i     int // fragment
	off   int // offset in the fragment, -4..-1 within its header
	pos   int // logical position
	read  int
}

func (s *execStream) Read(b []byte) (int, error) {
	n := 0
	for n < len(b) && s.i < len(s.frags) && (s.cut == 0 || s.read < s.cut) {
		l := s.frags[s.i]
		switch {
		case s.off < 0:
			b[n] = [4]byte{byte(l), byte(l >> 8), byte(l >> 16), byte(s.i)}[s.off+4]
		case s.pos < len(s.p):
			b[n] = s.p[s.pos]
			s.pos++
		default:
			b[n] = pattern(s.pos)
			s.pos++
		}
		n++
		s.read++
		if s.off++; s.off == l {
			s.i, s.off = s.i+1, -4
		}
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// fragCheck parses the rewritten execute and checks every byte: want is
// its first bytes (prefix, flag, types), the rest the values shifted by k.
type fragCheck struct {
	t     *testing.T
	want  []byte
	k     int
	hdr   []byte
	left  int // body bytes left in the fragment
	frags []int
	seqs  []byte
	pos   int
	bad   bool
}

func (c *fragCheck) Write(b []byte) (int, error) {
	for _, x := range b {
		if c.left == 0 && len(c.hdr) < 4 {
			c.hdr = append(c.hdr, x)
			if len(c.hdr) == 4 {
				c.left = int(c.hdr[0]) | int(c.hdr[1])<<8 | int(c.hdr[2])<<16
				c.frags, c.seqs = append(c.frags, c.left), append(c.seqs, c.hdr[3])
				if c.left > 0 {
					c.hdr = c.hdr[:0]
				}
			}
			continue
		}
		want := pattern(c.pos - c.k)
		if c.pos < len(c.want) {
			want = c.want[c.pos]
		}
		if x != want && !c.bad {
			c.bad = true
			c.t.Errorf("byte %d is %02x, want %02x", c.pos, x, want)
		}
		c.pos++
		if c.left--; c.left == 0 {
			c.hdr = c.hdr[:0]
		}
	}
	return len(b), nil
}

// rewrite reads an execute of nparams parameters from the fragments of
// s, checks its prefix and replays it with types through a fragCheck.
func rewrite(t *testing.T, s *execStream, nparams int, types []byte) (*fragCheck, []byte, error) {
	fr := newFrameReader(bufio.NewReaderSize(s, 64<<10))
	n, _, err := fr.readHeader()
	if err != nil {
		return nil, nil, err
	}
	p, err := readExecPrefix(fr, n, nparams)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(p, s.p) {
		t.Fatalf("prefix % x, want % x", p, s.p)
	}
	want := append(bytes.Clone(p), types...)
	want[len(p)-1] = 1
	c := &fragCheck{t: t, want: want, k: len(types)}
	var outs []byte
	err = replayExecute(c, fr, p, types, n, func(out, in byte, last bool) {
		if len(outs) > 0 && last != (len(outs) == 0) && outs[len(outs)-1] == 0xFF {
			t.Fatal("a fragment after the last")
		}
		// Output fragment i is written while input fragment i, or the
		// last one, is read: out-in is how far the response's sequence
		// ids move.
		if i := len(outs); out != byte(i) || in != byte(min(i, len(s.frags)-1)) {
			t.Fatalf("output fragment %d reported as %d, input %d (of %d)", i, out, in, len(s.frags))
		}
		outs = append(outs, out)
		if last {
			outs = append(outs, 0xFF)
		}
	})
	return c, outs, err
}

// execPrefix builds an execute prefix without types: id, flags, iteration
// count, NULL bitmap and the bind flag 0.
func execPrefix(nparams int, bitmap byte) []byte {
	p := append(binary.LittleEndian.AppendUint32([]byte{comStmtExecute}, 9), 0, 1, 0, 0, 0)
	if nparams > 0 {
		p = append(append(p, bytes.Repeat([]byte{bitmap}, (nparams+7)/8)...), 0)
	}
	return p
}

// checkRewrite checks a rewritten chain of an execute of total bytes:
// every fragment but the last full, sequence ids from 0, every byte as
// planned, frag called once per fragment in order with the last flagged.
func checkRewrite(t *testing.T, c *fragCheck, outs []byte, total int) {
	t.Helper()
	if c.pos != total || c.left != 0 {
		t.Fatalf("%d bytes rewritten (%d left in a fragment), want %d", c.pos, c.left, total)
	}
	for i, l := range c.frags {
		if c.seqs[i] != byte(i) {
			t.Fatalf("fragment %d has sequence id %d", i, c.seqs[i])
		}
		if last := i == len(c.frags)-1; last != (l < maxFragment) {
			t.Fatalf("fragment %d of %d bytes (last %v)", i, l, last)
		}
	}
	if len(outs) != len(c.frags)+1 || outs[len(outs)-1] != 0xFF {
		t.Fatalf("frag saw %v for %d fragments", outs, len(c.frags))
	}
}

// TestReplayExecute adds saved types to executes around the 16 MiB
// fragment boundaries, including values that end exactly at one (an empty
// last fragment follows) and one byte either side.
func TestReplayExecute(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB executes")
	}
	types := []byte{0xfe, 0, 8, 0x80} // two parameters
	p := execPrefix(2, 0)
	k := len(types)
	for _, c := range []struct {
		name  string
		frags []int
		outs  int
	}{
		{"small", []int{len(p) + 3}, 1},
		{"no values", []int{len(p)}, 1},
		{"just short of a fragment", []int{maxFragment - k - 1}, 1},
		{"exactly a fragment", []int{maxFragment - k}, 2},
		{"just over a fragment", []int{maxFragment - k + 1}, 2},
		{"two fragments", []int{maxFragment, 100}, 2},
		{"two to three", []int{maxFragment, maxFragment - k}, 3},
		{"two to three plus one", []int{maxFragment, maxFragment - k + 1}, 3},
		{"empty last", []int{maxFragment, 0}, 2},
		{"three", []int{maxFragment, maxFragment, 7}, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			total := k
			for _, l := range c.frags {
				total += l
			}
			cw, outs, err := rewrite(t, &execStream{p: p, frags: c.frags, off: -4}, 2, types)
			if err != nil {
				t.Fatal(err)
			}
			checkRewrite(t, cw, outs, total)
			if len(cw.frags) != c.outs {
				t.Fatalf("%d fragments, want %d", len(cw.frags), c.outs)
			}
		})
	}
	t.Run("truncated", func(t *testing.T) {
		_, _, err := rewrite(t, &execStream{p: p, frags: []int{maxFragment, 50}, off: -4, cut: maxFragment + 2}, 2, types)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("replay of a cut execute: %v", err)
		}
	})
}

// TestReadExecPrefix: the prefix is read through the types, and an execute
// too short for the prefix it announces is a protocol violation.
func TestReadExecPrefix(t *testing.T) {
	read := func(body []byte, nparams int) ([]byte, error) {
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(append(testHdr(len(body), 0), body...))))
		n, _, _ := fr.readHeader()
		return readExecPrefix(fr, n, nparams)
	}
	p := execPrefix(3, 0)
	withTypes := append(append(bytes.Clone(p[:len(p)-1]), 1), 1, 0, 2, 0, 3, 0)
	for _, c := range []struct {
		name    string
		body    []byte
		nparams int
		want    []byte
	}{
		{"no parameters", append(execPrefix(0, 0), 'v'), 0, execPrefix(0, 0)},
		{"without types", append(bytes.Clone(p), 'v', 'w'), 3, p},
		{"with types", append(bytes.Clone(withTypes), 'v'), 3, withTypes},
		{"bind flag 2", append(append(bytes.Clone(p[:len(p)-1]), 2), 1, 0, 2, 0, 3, 0), 3, append(append(bytes.Clone(p[:len(p)-1]), 2), 1, 0, 2, 0, 3, 0)},
	} {
		got, err := read(c.body, c.nparams)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s: % x, %v; want % x", c.name, got, err, c.want)
		}
	}
	for _, c := range []struct {
		name    string
		body    []byte
		nparams int
	}{
		{"short of the bitmap", execPrefix(0, 0), 3},
		{"short of the flag", p[:len(p)-1], 3},
		{"short of the types", withTypes[:len(withTypes)-1], 3},
		{"short of the iteration count", execPrefix(0, 0)[:9], 0},
	} {
		if _, err := read(c.body, c.nparams); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v, want a protocol violation", c.name, err)
		}
	}
}

// ---- errors applied through the relay, against a raw fake upstream ----

// faultAll answers every statement with f.
func faultAll(f *Fault) *recordInjector {
	return &recordInjector{fault: func(StatementInfo) *Fault { return f }}
}

// sigCmd is the COM_QUERY raising e, numbered k.
func sigCmd(e ErrorSpec, k uint64) []byte { return q(signal(&e, k)) }

// expectCmd reads one command on the server side and checks it.
func expectCmd(t *testing.T, up net.Conn, want []byte) {
	t.Helper()
	if seq, got := readPkt(t, up); seq != 0 || !bytes.Equal(got, want) {
		t.Fatalf("server got %d %q, want %q", seq, got, want)
	}
}

// expectPkt reads one packet on the client side and checks it.
func expectPkt(t *testing.T, cl net.Conn, seq byte, want []byte) {
	t.Helper()
	if s, got := readPkt(t, cl); s != seq || !bytes.Equal(got, want) {
		t.Fatalf("client got %d %q, want %d %q", s, got, seq, want)
	}
}

func errReply(code uint16, state, msg string) []byte {
	return mysqltest.Packets(1, mysqltest.Err(code, state, msg))
}

// outcomesOf summarises outcomes as kind/notApplied/errno/state.
func outcomesOf(outs []Outcome) []string {
	var s []string
	for _, o := range outs {
		s = append(s, fmt.Sprintf("%d/%v/%d/%s", o.Kind, o.NotApplied, o.Errno, o.SQLState))
	}
	return s
}

// TestErrorSubstitution: the server gets the SIGNAL instead of the
// statement, with the message cut to 128 characters at a character
// boundary, and the client gets the error with the whole message (up to
// 512 bytes) as the statement's response: for a COM_QUERY, an execute and
// a 20 MiB execute in two fragments, answered after its last one.
func TestErrorSubstitution(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: strings.Repeat("\U0001F600", 130)}
	sent := strings.Repeat("\U0001F600", 128)
	inj := faultAll(&Fault{Error: &spec})
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	writePkt(t, cl, 0, q("SELECT 1"))
	expectCmd(t, up, sigCmd(spec, 1))
	up.Write(errReply(1213, "40001", sent))
	expectPkt(t, cl, 1, errPacket(1213, "40001", sent)) // 512 bytes: the whole message that fits

	exchange(t, cl, up, prep("SELECT ?"), prepared(4))
	writePkt(t, cl, 0, execute(4, 0))
	expectCmd(t, up, sigCmd(spec, 2))
	up.Write(errReply(1213, "40001", sent))
	expectPkt(t, cl, 1, errPacket(1213, "40001", sent))
	// A query after an execute is not read as one.
	writePkt(t, cl, 0, q("SELECT 2"))
	expectCmd(t, up, sigCmd(spec, 3))
	up.Write(errReply(1213, "40001", sent))
	expectPkt(t, cl, 1, errPacket(1213, "40001", sent))

	if !testing.Short() {
		big := append(execute(4, 0), bytes.Repeat([]byte{'v'}, 20<<20)...)
		go mysqltest.WritePacket(cl, 0, big)
		expectCmd(t, up, sigCmd(spec, 4))
		up.Write(errReply(1213, "40001", sent))
		expectPkt(t, cl, 2, errPacket(1213, "40001", sent))
	}
	quit(t, cl, up, res)
	_, outs := inj.seen()
	for _, o := range outs {
		if o.Kind != OutcomeErrored || o.NotApplied || o.Errno != 1213 || o.SQLState != "40001" {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	}
}

// TestErrorPreludes: the transaction step for the statement's class goes
// before the SIGNAL; its OK never reaches the client but its status does
// reach the next decision.
func TestErrorPreludes(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	rb := spec
	rb.Rollback = true
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		switch {
		case st.SQL == "BEGIN":
			return nil
		case strings.HasPrefix(st.SQL, "SELECT"):
			return &Fault{Error: &rb}
		}
		return &Fault{Error: &spec}
	}}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	k := uint64(0)
	for _, c := range []struct {
		sql, prelude string
	}{
		{"COMMIT", preludeRollback},
		{"CREATE TABLE t (a INT)", preludeCommit},
		{"SELECT 1", preludeRollback},
		{"INSERT INTO t VALUES (1)", ""},
	} {
		exchange(t, cl, up, q("BEGIN"), okPkt(3))
		writePkt(t, cl, 0, q(c.sql))
		if c.prelude != "" {
			expectCmd(t, up, q(c.prelude))
		}
		k++
		expectCmd(t, up, sigCmd(spec, k))
		if c.prelude != "" {
			up.Write(okPkt(2)) // the transaction ended
		}
		up.Write(errReply(1213, "40001", "m"))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		writePkt(t, cl, 0, q("INSERT INTO t VALUES (2)"))
		k++
		expectCmd(t, up, sigCmd(spec, k))
		up.Write(errReply(1213, "40001", "m"))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
	}
	quit(t, cl, up, res)
	asked, outs := inj.seen()
	var inTx []bool
	for _, a := range asked {
		if a.SQL == "INSERT INTO t VALUES (2)" {
			inTx = append(inTx, a.InTx)
		}
	}
	if want := []bool{false, false, false, true}; !slices.Equal(inTx, want) {
		t.Fatalf("InTx after the preludes %v, want %v", inTx, want)
	}
	for _, o := range outs {
		if o.Kind != OutcomeReplied && (o.Kind != OutcomeErrored || o.NotApplied) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	}
}

// TestErrorPipelined: a substitute pipelined between two queries, all
// answered in one write, gives each command its own answer in order.
func TestErrorPipelined(t *testing.T) {
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		if st.SQL == "COMMIT" {
			return &Fault{Error: &convSpec}
		}
		return nil
	}}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	var cmds []byte
	for _, sql := range []string{"SELECT 1", "COMMIT", "SELECT 3"} {
		cmds = append(cmds, mysqltest.Packets(0, q(sql))...)
	}
	cl.Write(cmds)
	for _, want := range [][]byte{q("SELECT 1"), q(preludeRollback), sigCmd(convSpec, 1), q("SELECT 3")} {
		expectCmd(t, up, want)
	}
	up.Write(slices.Concat(okPkt(3), okPkt(2), errReply(1213, "40001", "m"), okPkt(2)))
	expectPkt(t, cl, 1, mysqltest.OK(0, 0, 3, 0))
	expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
	expectPkt(t, cl, 1, mysqltest.OK(0, 0, 2, 0))
	quit(t, cl, up, res)
	if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"1/false/0/", "4/false/1213/40001", "1/false/0/"}) {
		t.Fatalf("outcomes %q", outcomesOf(outs))
	}
}

// TestErrorPreludeRefused: a refused ROLLBACK asked for with Rollback
// still gives the client the error, then closes with ErrRollbackRefused;
// a refused step chosen by the statement's class gives the client the
// server's error in its place, and the connection carries on.
func TestErrorPreludeRefused(t *testing.T) {
	xa := errReply(1399, "XAE07", "XAER_RMFAIL")
	t.Run("rollback", func(t *testing.T) {
		spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m", Rollback: true}
		inj := faultAll(&Fault{Error: &spec})
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("INSERT INTO t VALUES (1)"))
		expectCmd(t, up, q(preludeRollback))
		expectCmd(t, up, sigCmd(spec, 1))
		up.Write(append(xa, errReply(1213, "40001", "m")...))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		expectEOF(t, cl, "client")
		expectEOF(t, up, "server")
		if err := result(t, res); !errors.Is(err, ErrRollbackRefused) {
			t.Fatalf("HandleConn: %v, want ErrRollbackRefused", err)
		}
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"4/true/1213/40001"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
	t.Run("nothing sent after the error", func(t *testing.T) {
		// The client's next command, written as soon as the error
		// arrives, must not reach the server while the relay is slow to
		// close.
		testHookRefused = func() { time.Sleep(50 * time.Millisecond) }
		defer func() { testHookRefused = nil }()
		spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m", Rollback: true}
		inj := faultAll(&Fault{Error: &spec})
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("INSERT INTO t VALUES (1)"))
		expectCmd(t, up, q(preludeRollback))
		expectCmd(t, up, sigCmd(spec, 1))
		up.Write(append(xa, errReply(1213, "40001", "m")...))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		writePkt(t, cl, 0, q("SELECT 2"))
		expectEOF(t, up, "server")
		expectEOF(t, cl, "client")
		if err := result(t, res); !errors.Is(err, ErrRollbackRefused) {
			t.Fatalf("HandleConn: %v, want ErrRollbackRefused", err)
		}
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"4/true/1213/40001"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
	t.Run("by class", func(t *testing.T) {
		spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
		inj := faultAll(&Fault{Error: &spec})
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("COMMIT"))
		expectCmd(t, up, q(preludeRollback))
		expectCmd(t, up, sigCmd(spec, 1))
		up.Write(append(xa, errReply(1213, "40001", "m")...))
		expectPkt(t, cl, 1, mysqltest.Err(1399, "XAE07", "XAER_RMFAIL"))
		quit(t, cl, up, res)
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"4/true/1399/XAE07"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
	t.Run("result set", func(t *testing.T) {
		spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
		cl, up, res := injPhase(t, faultAll(&Fault{Error: &spec}), mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("COMMIT"))
		readPkt(t, up)
		readPkt(t, up)
		up.Write(mysqltest.Packets(1, []byte{1}))
		if err := result(t, res); !errors.Is(err, ErrProtocol) {
			t.Fatalf("HandleConn: %v, want a protocol violation", err)
		}
		expectEOF(t, cl, "client")
	})
}

// TestErrorServerOwnError: another error where the SIGNAL's belongs (a shutdown, the
// expired-password sandbox) reaches the client unchanged and the
// connection carries on; an OK or a result set there means the server ran
// something, which closes with a protocol violation; the error a server
// closes with is relayed as such.
func TestErrorServerOwnError(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	for _, c := range []struct {
		name  string
		reply []byte
	}{
		{"shutdown", mysqltest.Err(1053, "08S01", "Server shutdown in progress")},
		{"expired password", mysqltest.Err(1820, "HY000", "You must reset your password using ALTER USER statement before executing this statement.")},
		{"same errno, other state", mysqltest.Err(1213, "HY000", "m")},
	} {
		t.Run(c.name, func(t *testing.T) {
			inj := faultAll(&Fault{Error: &spec})
			cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
			writePkt(t, cl, 0, q("SELECT 1"))
			expectCmd(t, up, sigCmd(spec, 1))
			up.Write(mysqltest.Packets(1, c.reply))
			expectPkt(t, cl, 1, c.reply)
			quit(t, cl, up, res)
			code, state := errInfo(c.reply)
			if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{fmt.Sprintf("4/true/%d/%s", code, state)}) {
				t.Fatalf("outcomes %q", outcomesOf(outs))
			}
		})
	}
	for _, c := range []struct {
		name  string
		reply []byte
	}{
		{"ok", okPkt(2)},
		{"result set", mysqltest.Packets(1, []byte{1}, col("a"), []byte{1, 'x'}, mysqltest.OKTerm(2, 0))},
		{"oversized error", errReply(1213, "40001", strings.Repeat("x", maxSubErr))},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl, up, res := injPhase(t, faultAll(&Fault{Error: &spec}), mysqldCaps, Options{}, deCaps)
			writePkt(t, cl, 0, q("SELECT 1"))
			readPkt(t, up)
			up.Write(c.reply)
			if err := result(t, res); !errors.Is(err, ErrProtocol) {
				t.Fatalf("HandleConn: %v, want a protocol violation", err)
			}
			expectEOF(t, cl, "client")
		})
	}
	t.Run("server closes", func(t *testing.T) {
		inj := faultAll(&Fault{Error: &spec})
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		readPkt(t, up)
		bye := mysqltest.Err(4031, "HY000", "The client was disconnected by the server because of inactivity.")
		writePkt(t, up, 0, bye)
		up.Close()
		expectPkt(t, cl, 0, bye)
		expectEOF(t, cl, "client")
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"2/true/0/"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
}

// TestErrorSubstituteEnds: a connection that ends while the server's
// answer to a substitute is only partly read writes nothing more to the
// client and reports the statement closed, not errored.
func TestErrorSubstituteEnds(t *testing.T) {
	for _, c := range []struct {
		name     string
		rollback bool
		partial  []byte // what the server sends of its answer
		reset    bool   // the client resets instead of snag shutting down
	}{
		{"cancel after the prelude", true, okPkt(2), false},
		{"reset after the prelude", true, okPkt(2), true},
		{"cancel inside a header", false, []byte{0x20, 0}, false},
		{"cancel inside the prelude's OK", true, []byte{7, 0, 0, 1, 0, 0, 0, 2, 0}, false},
		{"cancel inside the error", false, []byte{0x20, 0, 0, 1, 0xFF, 0xBD}, false},
		{"reset inside the error", false, []byte{0x20, 0, 0, 1, 0xFF, 0xBD}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := ErrorSpec{Errno: 1213, SQLState: "40001", Rollback: c.rollback}
			inj := faultAll(&Fault{Error: &spec})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cl, up, res := injPhaseCtx(t, ctx, inj, mysqldCaps, Options{}, deCaps)
			writePkt(t, cl, 0, q("SELECT 1"))
			if c.rollback {
				readPkt(t, up)
			}
			readPkt(t, up)
			up.Write(c.partial)
			time.Sleep(50 * time.Millisecond)
			if c.reset {
				cl.(*net.TCPConn).SetLinger(0)
				cl.Close()
			} else {
				cancel()
			}
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
			if !c.reset {
				expectEOF(t, cl, "client")
			}
			if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"2/true/0/"}) {
				t.Fatalf("outcomes %q", outcomesOf(outs))
			}
		})
	}
	t.Run("cancel inside a relayed OK", func(t *testing.T) {
		inj := &recordInjector{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cl, up, res := injPhaseCtx(t, ctx, inj, mysqldCaps, Options{}, deCaps)
		writePkt(t, cl, 0, q("SELECT 1"))
		readPkt(t, up)
		up.Write([]byte{7, 0, 0, 1, 0, 0, 0, 2, 0})
		time.Sleep(50 * time.Millisecond)
		cancel()
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		expectEOF(t, cl, "client")
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"2/false/0/"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
}

// TestErrorNotApplied: an Error the server would not raise as given, or
// that the statement rules out, is not applied: the statement is relayed
// untouched and its outcome says so.
func TestErrorNotApplied(t *testing.T) {
	for _, c := range []struct {
		name string
		spec ErrorSpec
		sql  string
	}{
		{"errno 0", ErrorSpec{SQLState: "40001"}, "SELECT 1"},
		{"errno 65535", ErrorSpec{Errno: 65535, SQLState: "40001"}, "SELECT 1"},
		{"class 00", ErrorSpec{Errno: 1213, SQLState: "00000"}, "SELECT 1"},
		{"class 01", ErrorSpec{Errno: 1213, SQLState: "01000"}, "SELECT 1"},
		{"bad sqlstate", ErrorSpec{Errno: 1213, SQLState: "4000'"}, "SELECT 1"},
		{"unclassified", ErrorSpec{Errno: 1213, SQLState: "40001"}, "/*!50000 COMMIT */"},
		{"unclassified closing", ErrorSpec{Errno: 1213, SQLState: "40001", Close: true}, "/*!50000 COMMIT */"},
	} {
		t.Run(c.name, func(t *testing.T) {
			inj := faultAll(&Fault{Error: &c.spec})
			cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
			exchange(t, cl, up, q(c.sql), okPkt(2))
			quit(t, cl, up, res)
			if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"1/true/0/"}) {
				t.Fatalf("outcomes %q", outcomesOf(outs))
			}
		})
	}
}

// TestErrorClose: with Close the statement and everything after it stay
// with the relay; the responses before it reach the client first, then
// its error, then both connections close.
func TestErrorClose(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m", Close: true}
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		if st.SQL == "SELECT 4" {
			return &Fault{Error: &spec}
		}
		return nil
	}}
	t.Run("behind three", func(t *testing.T) {
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		var all []byte
		for i := 1; i <= 5; i++ {
			all = append(all, mysqltest.Packets(0, q(fmt.Sprintf("SELECT %d", i)))...)
		}
		cl.Write(all)
		for i := 1; i <= 3; i++ {
			expectCmd(t, up, q(fmt.Sprintf("SELECT %d", i)))
		}
		expectNothing(t, cl, 100*time.Millisecond)
		for range 3 {
			up.Write(okPkt(2))
			expectPkt(t, cl, 1, mysqltest.OK(0, 0, 2, 0))
		}
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		expectEOF(t, cl, "client")
		expectEOF(t, up, "server")
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"1/false/0/", "1/false/0/", "1/false/0/", "4/false/1213/40001"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
	t.Run("idle server", func(t *testing.T) {
		cl, up, res := injPhase(t, &recordInjector{fault: inj.fault}, mysqldCaps, Options{}, deCaps)
		exchange(t, cl, up, q("SELECT 1"), okPkt(2))
		time.Sleep(50 * time.Millisecond) // down waits for the server
		at := time.Now()
		writePkt(t, cl, 0, q("SELECT 4"))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		if d := time.Since(at); d > 500*time.Millisecond {
			t.Fatalf("answered after %v", d)
		}
		expectEOF(t, up, "server")
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("client half-closes", func(t *testing.T) {
		cl, up, res := injPhase(t, &recordInjector{fault: inj.fault}, mysqldCaps, Options{}, deCaps)
		cl.Write(append(mysqltest.Packets(0, q("SELECT 1")), mysqltest.Packets(0, q("SELECT 4"))...))
		expectCmd(t, up, q("SELECT 1"))
		cl.(*net.TCPConn).CloseWrite()
		time.Sleep(50 * time.Millisecond)
		up.Write(okPkt(2))
		expectPkt(t, cl, 1, mysqltest.OK(0, 0, 2, 0))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
		expectEOF(t, cl, "client")
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("client resets", func(t *testing.T) {
		// The server never answers the command before the error; the
		// client giving up ends the connection.
		inj := &recordInjector{fault: inj.fault}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		cl.Write(append(mysqltest.Packets(0, q("SELECT 1")), mysqltest.Packets(0, q("SELECT 4"))...))
		expectCmd(t, up, q("SELECT 1"))
		expectNothing(t, cl, 50*time.Millisecond)
		cl.(*net.TCPConn).SetLinger(0)
		cl.Close()
		expectEOF(t, up, "server")
		if err := result(t, res); err != nil {
			t.Fatal(err)
		}
		if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"2/false/0/", "2/true/0/"}) {
			t.Fatalf("outcomes %q", outcomesOf(outs))
		}
	})
	t.Run("violation before", func(t *testing.T) {
		cl, up, res := injPhase(t, &recordInjector{fault: inj.fault}, mysqldCaps, Options{}, deCaps)
		cl.Write(append(mysqltest.Packets(0, q("SELECT 1")), mysqltest.Packets(0, q("SELECT 4"))...))
		expectCmd(t, up, q("SELECT 1"))
		up.Write(mysqltest.Packets(1, []byte{0xFE, 0, 0}))
		if err := result(t, res); !errors.Is(err, ErrProtocol) {
			t.Fatalf("HandleConn: %v, want the protocol violation before the error", err)
		}
	})
}

// TestErrorCloseBesideServerError: the server sends the error it closes
// with while the relay decides a Close error, and up makes it the head of
// the FIFO just after down saw the server's bytes. The server's error is
// relayed as the one it closes with, then the injected one, and both
// connections close; the server's error is never taken for the answer to
// a substitute that was never sent.
func TestErrorCloseBesideServerError(t *testing.T) {
	spec := ErrorSpec{Errno: 1053, SQLState: "08S01", Message: "m", Close: true}
	closing := mysqltest.Err(4031, "HY000", "inactive")
	for _, seq := range []byte{0, 1, 2} {
		t.Run(fmt.Sprintf("seq %d", seq), func(t *testing.T) {
			asked, release := make(chan struct{}), make(chan struct{})
			inj := &recordInjector{fault: func(StatementInfo) *Fault {
				close(asked)
				<-release
				return &Fault{Error: &spec}
			}}
			var once sync.Once
			testHookPick = func() {
				once.Do(func() {
					close(release)
					time.Sleep(50 * time.Millisecond) // up makes the entry local
				})
			}
			defer func() { testHookPick = nil }()
			cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
			writePkt(t, cl, 0, q("SELECT 4"))
			<-asked
			writePkt(t, up, seq, closing)
			expectPkt(t, cl, seq, closing)
			expectPkt(t, cl, 1, errPacket(1053, "08S01", "m"))
			expectEOF(t, cl, "client")
			if err := result(t, res); err != nil {
				t.Fatal(err)
			}
			if _, outs := inj.seen(); !slices.Equal(outcomesOf(outs), []string{"4/false/1053/08S01"}) {
				t.Fatalf("outcomes %q", outcomesOf(outs))
			}
		})
	}
}

// TestErrorOpaque: a command the relay does not model, sent while a
// substitute's answer is due or parameter types are saved, closes the
// connection instead of relaying the rest uninspected.
func TestErrorOpaque(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001"}
	t.Run("substitute due", func(t *testing.T) {
		cl, _, res := injPhase(t, faultAll(&Fault{Error: &spec}), mysqldCaps, Options{}, deCaps)
		cl.Write(append(mysqltest.Packets(0, q("SELECT 1")), mysqltest.Packets(0, []byte{0x05})...))
		if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "unsupported command 0x05 while a fault was in flight") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
	t.Run("types saved", func(t *testing.T) {
		n := 0
		inj := &recordInjector{fault: func(StatementInfo) *Fault {
			if n++; n == 1 {
				return &Fault{Error: &spec}
			}
			return nil
		}}
		cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
		exchange(t, cl, up, prep("SELECT ?"), prepared(4))
		writePkt(t, cl, 0, executeTypes(4, []byte{mysqltest.TypeVarString, 0}, 'v'))
		readPkt(t, up)
		up.Write(errReply(1213, "40001", "snag: injected error"))
		readPkt(t, cl)
		writePkt(t, cl, 0, []byte{0x05})
		if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "while a fault was in flight") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
}

// executeTypes is a COM_STMT_EXECUTE of a statement of len(types)/2
// parameters with their types (bind flag 1) and values.
func executeTypes(id uint32, types []byte, values ...byte) []byte {
	p := append(append(binary.LittleEndian.AppendUint32([]byte{comStmtExecute}, id), 0, 1, 0, 0, 0), make([]byte, (len(types)/2+7)/8)...)
	return append(append(append(p, 1), types...), values...)
}

// executeBare is the same execute without types (bind flag 0).
func executeBare(id uint32, nparams int, values ...byte) []byte {
	p := append(append(binary.LittleEndian.AppendUint32([]byte{comStmtExecute}, id), 0, 1, 0, 0, 0), make([]byte, (nparams+7)/8)...)
	return append(append(p, 0), values...)
}

// prepared2 answers a PREPARE of two parameters and one column.
func prepared2(id uint32) []byte {
	return mysqltest.Packets(1, mysqltest.PrepareOK(id, 1, 2), col("?"), col("?"), col("a"))
}

// TestBindReplay: the parameter types of a replaced execute are added to
// the next execute that comes without them, and only to it; an execute
// with its own types drops them; a replaced execute keeps them for the
// next; keeping them beyond the budget leaves the error unapplied.
func TestBindReplay(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	t1 := []byte{mysqltest.TypeVarString, 0, 8, 0x80}
	t2 := []byte{8, 0, 8, 0}
	var faults []bool // per execute, in order
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		if st.Command != commandExecute || len(faults) == 0 {
			return nil
		}
		f := faults[0]
		faults = faults[1:]
		if f {
			return &Fault{Error: &spec}
		}
		return nil
	}}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	k := uint64(0)
	substituted := func(cmd []byte) {
		t.Helper()
		writePkt(t, cl, 0, cmd)
		k++
		expectCmd(t, up, sigCmd(spec, k))
		up.Write(errReply(1213, "40001", "m"))
		expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
	}
	relayed := func(cmd, want []byte) {
		t.Helper()
		writePkt(t, cl, 0, cmd)
		expectCmd(t, up, want)
		up.Write(okPkt(2))
		expectPkt(t, cl, 1, mysqltest.OK(0, 0, 2, 0))
	}
	exchange(t, cl, up, prep("SELECT ?, ?"), prepared2(6))
	faults = []bool{true, false, false, true, true, false, true, false, false}
	substituted(executeTypes(6, t1, 'a'))
	relayed(executeBare(6, 2, 'b', 'c'), executeTypes(6, t1, 'b', 'c'))
	relayed(executeBare(6, 2, 'd'), executeBare(6, 2, 'd'))
	substituted(executeTypes(6, t1, 'e'))
	substituted(executeBare(6, 2, 'f')) // replaced again: the types stay
	relayed(executeBare(6, 2, 'g'), executeTypes(6, t1, 'g'))
	substituted(executeTypes(6, t1, 'h'))
	relayed(executeTypes(6, t2, 'i'), executeTypes(6, t2, 'i')) // its own types: the saved ones go
	relayed(executeBare(6, 2, 'j'), executeBare(6, 2, 'j'))
	quit(t, cl, up, res)

	// The skip is known before the Fault, so it rules out Close too.
	closing := spec
	closing.Close = true
	for _, o := range []Options{{MaxSavedTypeBytes: 3}, {MaxStatements: 1}} {
		for _, e := range []ErrorSpec{spec, closing} {
			inj := faultAll(&Fault{Error: &e})
			cl, up, res := injPhase(t, inj, mysqldCaps, o, deCaps)
			exchange(t, cl, up, prep("SELECT ?, ?"), prepared2(6))
			exchange(t, cl, up, executeTypes(6, t1, 'a'), okPkt(2))
			quit(t, cl, up, res)
			asked, outs := inj.seen()
			if len(asked) != 1 || asked[0].Skip != skipBindBudget || !slices.Equal(outcomesOf(outs), []string{"1/true/0/"}) {
				t.Fatalf("%+v close=%v: asked %+v, outcomes %q", o, e.Close, askedOf(asked), outcomesOf(outs))
			}
		}
	}
}

// TestBindReplayFragments: an execute that grows past a 16 MiB fragment
// boundary with the saved types gains a fragment, and the client gets
// the response with the sequence ids it expects.
func TestBindReplayFragments(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB executes")
	}
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	types := []byte{mysqltest.TypeVarString, 0, 8, 0x80}
	for _, c := range []struct {
		name      string
		size      int // the client's execute
		clientSeq byte
		serverSeq byte
	}{
		{"just under 16 MiB", maxFragment - 1, 1, 2},
		{"16 MiB less the types", maxFragment - len(types), 1, 2}, // an empty fragment ends it
		{"just over 16 MiB", maxFragment + 1, 2, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := 0
			inj := &recordInjector{fault: func(StatementInfo) *Fault {
				if n++; n == 1 {
					return &Fault{Error: &spec}
				}
				return nil
			}}
			cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
			exchange(t, cl, up, prep("SELECT ?, ?"), prepared2(6))
			writePkt(t, cl, 0, executeTypes(6, types, 'a'))
			expectCmd(t, up, sigCmd(spec, 1))
			up.Write(errReply(1213, "40001", "m"))
			readPkt(t, cl)
			bare := executeBare(6, 2)
			values := make([]byte, c.size-len(bare))
			for i := range values {
				values[i] = pattern(i)
			}
			go mysqltest.WritePacket(cl, 0, append(bare, values...))
			seq, got := readPkt(t, up)
			if want := append(executeTypes(6, types), values...); seq != 0 || !bytes.Equal(got, want) {
				t.Fatalf("server got %d bytes, want %d with the types", len(got), len(want))
			}
			up.Write(mysqltest.Packets(c.serverSeq, mysqltest.OK(0, 0, 2, 0)))
			expectPkt(t, cl, c.clientSeq, mysqltest.OK(0, 0, 2, 0))
			quit(t, cl, up, res)
		})
	}
}

// TestErrorSessionTrack: the OK of a prelude, with whatever session
// state it carries, never reaches the client, so a client tracking the
// transaction state does not see the prelude end the transaction.
func TestErrorSessionTrack(t *testing.T) {
	spec := ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}
	tracked := func(state string) []byte {
		ok := mysqltest.OK(0, 0, 0x4002, 0) // SERVER_SESSION_STATE_CHANGED
		ok = append(ok, 0)                  // no info
		block := append([]byte{5, byte(len(state) + 1), byte(len(state))}, state...)
		return mysqltest.Packets(1, append(append(ok, byte(len(block))), block...))
	}
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		if st.SQL == "COMMIT" {
			return &Fault{Error: &spec}
		}
		return nil
	}}
	cl, up, res := injPhase(t, inj, mysqldCaps, Options{}, deCaps)
	exchange(t, cl, up, q("BEGIN"), tracked("T_______"))
	writePkt(t, cl, 0, q("COMMIT"))
	expectCmd(t, up, q(preludeRollback))
	expectCmd(t, up, sigCmd(spec, 1))
	up.Write(append(tracked("________"), errReply(1213, "40001", "m")...))
	expectPkt(t, cl, 1, errPacket(1213, "40001", "m"))
	// The next OK is relayed as the server sends it: its state block only
	// says what changed since the prelude.
	exchange(t, cl, up, q("SELECT 1"), okPkt(2))
	quit(t, cl, up, res)
}
