package mysql

import (
	"encoding/binary"
	"fmt"
)

// Command bytes (my_command.h).
const (
	comQuit             = 0x01
	comInitDB           = 0x02
	comQuery            = 0x03
	comFieldList        = 0x04
	comRefresh          = 0x07
	comStatistics       = 0x09
	comProcessKill      = 0x0C
	comDebug            = 0x0D
	comPing             = 0x0E
	comChangeUser       = 0x11
	comStmtPrepare      = 0x16
	comStmtExecute      = 0x17
	comStmtSendLongData = 0x18
	comStmtClose        = 0x19
	comStmtReset        = 0x1A
	comSetOption        = 0x1B
	comStmtFetch        = 0x1C
	comResetConnection  = 0x1F
)

const (
	statusMoreResults  = 0x0008
	statusCursorExists = 0x0040
	statusPSOutParams  = 0x1000
	// paramCountAvailable is the COM_STMT_EXECUTE flag that puts a
	// parameter count in front of the parameters. Only query attributes
	// allow it, and the relay never offers them, so servers would misread
	// such an execute.
	paramCountAvailable = 0x08
	// peekMax is the most of a server packet the relay looks at: enough
	// for OK and EOF status flags, PREPARE_OK and length-encoded counts.
	peekMax = 64
)

// Modes of the client side, set under the session lock.
const (
	modeAuth    = iota // authentication packets: relayed, a new command waits
	modeCommand        // each packet is a new command
	modeInfile         // LOCAL INFILE data, up to an empty packet
)

// States of the response to the command at the head of the FIFO.
const (
	stIdle     = iota // no packet of the response read yet
	stResult          // OK, ERR, a LOCAL INFILE request or a column count
	stDefs            // column or parameter definitions
	stDefsEOF         // the EOF after definitions (without DEPRECATE_EOF)
	stRows            // rows (or column definitions) up to a terminator
	stInfile          // OK or ERR after the client's file
	stPrepare         // PREPARE_OK or ERR
	stOne             // one OK, EOF or ERR
	stAny             // one packet of any kind
	stAuth            // COM_CHANGE_USER's authentication exchange
	stPrepCols        // after a PREPARE's parameter definitions
	stDone            // the response is complete
)

// What the client side does with a packet.
const (
	vForward = iota // relay it
	vPush           // relay it; it is a command queued for its response
	vWait           // wait for the server side to change the state, then look again
	vOpaque         // relay it, then relay everything uninspected
	vQuit           // relay it, then stop reading the client
)

// entry is a command whose response is due.
type entry struct {
	cmd byte
	// seq is the sequence id of the command's last fragment and sent
	// whether that fragment was reached: the response continues from it.
	seq    byte
	sent   bool
	opaque bool // an unmodelled command: the rest is relayed uninspected
}

// tracker follows the command phase: the commands whose responses are
// due and where each response ends. It is the relay's model of the
// conversation; both sides of the session use it under the session lock.
type tracker struct {
	de, localFiles bool
	max            int
	mode           int
	infileEnd      int // sequence id of the client's empty file packet, -1 while uploading
	fifo           []entry

	// The response to fifo[0].
	st      int
	seq     byte // sequence id expected next
	n       int  // definitions left
	cols    int  // a PREPARE's column definitions, after its parameters
	after   int  // the state after the definitions
	outMore bool // OUT parameters announced more results (see stDefsEOF)
	closing bool // the server sent the error it closes with
}

func newTracker(eff uint32, max int) tracker {
	return tracker{de: eff&capDeprecateEOF != 0, localFiles: eff&capLocalFiles != 0, max: max, mode: modeAuth}
}

func violation(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrProtocol}, args...)...)
}

// modelled reports whether the relay knows the response grammar of cmd.
func modelled(cmd byte) bool {
	switch cmd {
	case comInitDB, comQuery, comFieldList, comRefresh, comStatistics, comProcessKill, comDebug, comPing,
		comChangeUser, comStmtPrepare, comStmtExecute, comStmtReset, comSetOption, comStmtFetch, comResetConnection:
		return true
	}
	return false
}

// admit decides what the client side does with the packet whose header
// (body length n, sequence id seq) and first body bytes p (at most 6) have
// arrived. It is called only then, so the packet is read in the mode in
// force when it arrived. A queued command is in the FIFO before any byte
// of it is relayed.
func (t *tracker) admit(n int, seq byte, p []byte) (int, error) {
	switch t.mode {
	case modeAuth:
		if seq == 0 {
			// A new command: it waits for the end of the exchange.
			return vWait, nil
		}
		if n > maxAuthPacket {
			return 0, violation("client authentication packet of %d bytes", n)
		}
		return vForward, nil
	case modeInfile:
		if n == 0 {
			t.mode, t.infileEnd = modeCommand, int(seq)
		}
		return vForward, nil
	}
	if seq != 0 {
		return 0, violation("client command with sequence id %d", seq)
	}
	var cmd byte // an empty packet is COM_SLEEP (0) to the server
	if n > 0 {
		cmd = p[0]
	}
	switch cmd {
	case comQuit:
		return vQuit, nil
	case comStmtClose, comStmtSendLongData:
		return vForward, nil // no response
	case comStmtExecute:
		if len(p) > 5 && p[5]&paramCountAvailable != 0 {
			return 0, violation("client sent COM_STMT_EXECUTE with a parameter count, which needs query attributes the relay does not offer")
		}
	}
	if len(t.fifo) >= t.max {
		return vWait, nil
	}
	e := entry{cmd: cmd, sent: n < maxFragment, opaque: !modelled(cmd)}
	t.fifo = append(t.fifo, e)
	switch {
	case e.opaque:
		return vOpaque, nil
	case cmd == comChangeUser:
		t.mode = modeAuth
	}
	return vPush, nil
}

// cont records a continuation fragment of the command admit queued last.
func (t *tracker) cont(seq byte, last bool) {
	if n := len(t.fifo); n > 0 {
		t.fifo[n-1].seq, t.fifo[n-1].sent = seq, last
	}
}

// opaque reports whether the head of the FIFO is an unmodelled command,
// and removes it: everything from here is relayed uninspected.
func (t *tracker) opaque() bool {
	if len(t.fifo) > 0 && t.fifo[0].opaque && t.st == stIdle {
		t.pop()
		return true
	}
	return false
}

func (t *tracker) pop() {
	if len(t.fifo) == 1 {
		t.fifo = t.fifo[:0] // reuse the array once the FIFO drains
	} else {
		t.fifo = t.fifo[1:]
	}
	t.st, t.outMore = stIdle, false
}

// eof reports whether an upstream end at a packet boundary is a normal
// end: nothing is due, or the server said why it closes.
func (t *tracker) eof() error {
	if t.closing || len(t.fifo) == 0 || t.fifo[0].opaque && t.st == stIdle {
		return nil
	}
	return violation("upstream closed the connection with %d responses due", len(t.fifo))
}

// frag records a continuation fragment of the server packet last passed
// to next.
func (t *tracker) frag(seq byte) { t.seq = seq + 1 }

// next classifies the first fragment of a server packet: n is its body
// length, seq its sequence id and p its first min(n, peekMax) bytes. A
// state change that decides how the client side reads the client's next
// packet is made here, before the packet is relayed to the client.
func (t *tracker) next(n int, seq byte, p []byte) error {
	if t.closing {
		return violation("upstream sent a packet after its closing error")
	}
	if len(t.fifo) == 0 || t.st == stIdle && seq == 0 && t.fifo[0].seq != 0xFF && n > 0 && p[0] == 0xFF {
		// The server ends the connection (idle timeout, shutdown) with an
		// error nobody asked for, at seq 0 or, before MySQL 8.0.27, 2. A
		// response starts at 1 unless the command's sequence wrapped.
		if n == 0 || p[0] != 0xFF {
			return violation("upstream sent a packet with no command outstanding")
		}
		t.closing = true
		return nil
	}
	e := &t.fifo[0]
	if t.st == stIdle {
		t.seq = e.seq + 1
		switch e.cmd {
		case comQuery, comStmtExecute:
			t.st = stResult
		case comStmtPrepare:
			t.st = stPrepare
		case comStmtFetch, comFieldList:
			t.st = stRows
		case comStatistics:
			t.st = stAny
		case comChangeUser:
			t.st = stAuth
		default:
			t.st = stOne
		}
	}
	if !e.sent || t.st == stInfile && t.mode == modeInfile {
		// The server answered before it had the whole command or file:
		// only an error it closes with can come now.
		if n > 0 && p[0] == 0xFF {
			t.closing = true
			return nil
		}
		return violation("upstream answered before the client's command was complete")
	}
	if t.st == stInfile {
		t.seq = byte(t.infileEnd) + 1
	}
	if t.st == stAuth {
		// Relayed by first byte only, like the login.
		if n == 0 || n > maxAuthPacket {
			return violation("upstream authentication packet of %d bytes", n)
		}
		if p[0] == 0x00 || p[0] == 0xFF {
			t.mode = modeCommand
			t.pop()
		}
		return nil
	}
	if seq != t.seq {
		return violation("upstream response with sequence id %d, want %d", seq, t.seq)
	}
	t.seq++
	if n > 0 && p[0] == 0xFF {
		if n < 3 {
			return violation("upstream sent a short error packet")
		}
		if binary.LittleEndian.Uint16(p[1:]) == 0xFFFF {
			return violation("upstream sent a progress report the client was not offered")
		}
		if t.st == stDefs || t.st == stDefsEOF {
			return violation("upstream sent an error packet among column definitions")
		}
		t.pop()
		return nil
	}
	st, err := t.step(e, n, p)
	if err != nil {
		return err
	}
	if st == stDone {
		t.pop()
	} else {
		t.st = st
	}
	return nil
}

// step returns the state after the packet that is not an error packet.
func (t *tracker) step(e *entry, n int, p []byte) (int, error) {
	switch t.st {
	case stResult:
		if n > 0 && p[0] == 0x00 {
			return t.okThen(p, true)
		}
		if n > 0 && p[0] == 0xFB && e.cmd == comQuery {
			if !t.localFiles {
				return 0, violation("upstream sent a LOCAL INFILE request the client was not offered")
			}
			if len(t.fifo) > 1 {
				return 0, violation("client pipelined commands into a LOCAL INFILE exchange")
			}
			t.mode, t.infileEnd = modeInfile, -1
			return stInfile, nil
		}
		v, m, ok := readLenenc(p)
		if !ok || m != n || v == 0 || v > 0xFFFF {
			return 0, violation("upstream sent a bad column count")
		}
		return t.defs(int(v), stRows), nil
	case stDefs:
		if t.n--; t.n > 0 {
			return stDefs, nil
		}
		if !t.de {
			return stDefsEOF, nil
		}
		return t.then(t.after), nil
	case stDefsEOF:
		if n > 0 && p[0] == 0x00 && e.cmd == comStmtExecute {
			// mysqld's answer to a cursorless execute of a statement that
			// once opened a cursor: this OK ends it.
			return t.okThen(p, true)
		}
		if !isEOF(n, p) {
			return 0, violation("upstream sent no EOF after the column definitions")
		}
		status := eofStatus(n, p)
		if t.after == stRows && e.cmd == comStmtExecute && status&statusCursorExists != 0 {
			return stDone, nil // a cursor: the rows come with COM_STMT_FETCH
		}
		// mysqld clears MORE_RESULTS in the EOF after the rows of OUT
		// parameters, yet the CALL's OK follows; this EOF has the flag.
		t.outMore = status&(statusPSOutParams|statusMoreResults) == statusPSOutParams|statusMoreResults
		return t.then(t.after), nil
	case stRows:
		if n > 0 && p[0] == 0xFE && (n < 9 || t.de && n < maxFragment) {
			status := eofStatus(n, p)
			if t.de {
				var err error
				if status, err = okStatus(p); err != nil {
					return 0, err
				}
			}
			if (status&statusMoreResults != 0 || t.outMore) && (e.cmd == comQuery || e.cmd == comStmtExecute) {
				return stResult, nil
			}
			return stDone, nil
		}
		if (e.cmd == comStmtExecute || e.cmd == comStmtFetch) && (n == 0 || p[0] != 0x00) {
			return 0, violation("upstream sent a binary row without its 0x00 header")
		}
		return stRows, nil
	case stInfile:
		if n > 0 && p[0] == 0x00 {
			return t.okThen(p, true)
		}
		return 0, violation("upstream sent no OK after the LOCAL INFILE data")
	case stPrepare:
		if n < 9 || p[0] != 0x00 {
			return 0, violation("upstream sent a bad answer to COM_STMT_PREPARE")
		}
		t.cols = int(binary.LittleEndian.Uint16(p[5:]))
		return t.defs(int(binary.LittleEndian.Uint16(p[7:])), stPrepCols), nil
	case stOne:
		if n > 0 && p[0] == 0x00 {
			return t.okThen(p, false)
		}
		if n > 0 && p[0] == 0xFE && (n < 9 || t.de && n < maxFragment) {
			return stDone, nil
		}
		return 0, violation("upstream sent an impossible answer to command 0x%02x", e.cmd)
	}
	return stDone, nil // stAny
}

// okThen checks an OK packet: with more results announced and allowed,
// another result follows.
func (t *tracker) okThen(p []byte, more bool) (int, error) {
	status, err := okStatus(p)
	if err != nil {
		return 0, err
	}
	if more && status&statusMoreResults != 0 {
		return stResult, nil
	}
	return stDone, nil
}

// defs expects n definitions, then the state then resolves.
func (t *tracker) defs(n, after int) int {
	if n == 0 {
		return t.then(after)
	}
	t.n, t.after = n, after
	return stDefs
}

// then resolves the state after a block of definitions.
func (t *tracker) then(after int) int {
	if after == stPrepCols {
		return t.defs(t.cols, stDone)
	}
	return after
}

// isEOF reports whether a packet is an EOF packet: a 0xFE header and
// fewer than 9 bytes, which no length-encoded integer can be.
func isEOF(n int, p []byte) bool { return n > 0 && n < 9 && p[0] == 0xFE }

// eofStatus is the status of an EOF packet (warnings, then status).
func eofStatus(n int, p []byte) uint16 {
	if n < 5 {
		return 0
	}
	return binary.LittleEndian.Uint16(p[3:])
}

// okStatus is the status of an OK packet, also with the 0xFE header.
func okStatus(p []byte) (uint16, error) {
	at := 1
	for range 2 {
		_, m, ok := readLenenc(p[min(at, len(p)):])
		if !ok {
			return 0, violation("upstream sent a malformed OK packet")
		}
		at += m
	}
	if len(p) < at+2 {
		return 0, violation("upstream sent a malformed OK packet")
	}
	return binary.LittleEndian.Uint16(p[at:]), nil
}
