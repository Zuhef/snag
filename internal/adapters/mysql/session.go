package mysql

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	sqlmysql "github.com/zuhef/snag/internal/sqllex/mysql"
)

const (
	// replyWait bounds the wait for the server's last responses after the
	// client stopped sending (a half-close): the server answers what it
	// read, then closes.
	replyWait = 30 * time.Second
	// delayCheck is how often a delay asks whether its rules still hold.
	delayCheck = 50 * time.Millisecond
)

// errEnded is returned by the client side when a fault ended the
// connection on purpose.
var errEnded = errors.New("connection ended by a fault")

// testHookEnd, when set by tests, sees the tracker of each session after
// both of its sides ended.
var testHookEnd func(t *tracker)

// testHookPick, when set by tests, runs in down between seeing upstream
// bytes buffered and deciding how to read them.
var testHookPick func()

// testHookRefused, when set by tests, runs in down after it gave the
// client the error of a refused rollback.
var testHookRefused func()

// session is one relayed client connection after its handshake response.
//
// The up goroutine reads the client and is the only writer to the
// upstream; the down side reads the server and is the only writer to the
// client. They share the tracker: up queues each command before relaying
// any byte of it, so a response never arrives before its entry, and down
// publishes each state change that decides how up reads the client's
// next packet before it relays the server packet that allows that packet.
type session struct {
	r        *Relay
	id       uint64 // the connection ID for the Injector
	ctx      context.Context
	client   net.Conn
	upstream net.Conn
	stopU    func() bool // releases the context hook that closes upstream

	cbr *bufio.Reader // up only
	cr  *frameReader  // up only
	uw  *bufio.Writer // up only (and connect, before up starts)
	uc  connWriter    // up only: the upstream as uw writes to it
	ur  *frameReader  // down only
	ubr *bufio.Reader // down only
	cw  *bufio.Writer // down only
	dw  connWriter    // down only: the client as cw writes to it

	// shift is 1 when snag's own SSLRequest took a sequence id from the
	// connection phase: server ids are one higher than the client's.
	shift byte

	subs uint64 // up only: substitutes sent, numbering them

	mu sync.Mutex
	t  tracker
	// idle is set while down waits for upstream bytes with nothing
	// buffered; woken when up cut that wait short with a read deadline,
	// to have down answer a command the relay answers itself.
	idle, woken bool
	wake        chan struct{} // down changed the tracker: up looks again
	authDone    chan struct{} // closed when the connection phase ends
	downDone    chan struct{} // closed when down returns
	timer       *time.Timer   // run only
}

func newSession(ctx context.Context, r *Relay, client net.Conn, cbr *bufio.Reader, cfr *flushReader, upstream net.Conn, stopU func() bool, shift byte, eff uint32, mariadb bool, deadline time.Time) *session {
	_ = upstream.SetReadDeadline(deadline)
	s := &session{
		r: r, ctx: ctx, client: client, upstream: upstream, stopU: stopU,
		cbr: cbr, cr: newFrameReader(cbr),
		uc: connWriter{Conn: upstream}, dw: connWriter{Conn: client},
		shift: shift, t: newTracker(eff, r.opts, mariadb),
		wake: make(chan struct{}, 1), authDone: make(chan struct{}), downDone: make(chan struct{}),
	}
	s.uw = bufio.NewWriterSize(&s.uc, bufSize)
	s.cw = bufio.NewWriterSize(&s.dw, bufSize)
	// Each side passes on what it holds for the other before it waits for
	// more input. connect left nothing unread on the upstream.
	cfr.w = s.uw
	s.ubr = bufio.NewReaderSize(&flushReader{r: upstream, w: s.cw}, bufSize)
	s.ur = newFrameReader(s.ubr)
	return s
}

// run relays until both sides are done and closes both connections.
func (s *session) run() error {
	defer s.stopU()
	stop := context.AfterFunc(s.ctx, func() { s.upstream.Close() })
	defer stop()
	ddone := make(chan error, 1)
	go func() {
		err := s.down()
		_ = s.cw.Flush()
		close(s.downDone)
		// Nothing more can be answered: stop reading the client, and
		// writing to a server that may have stopped reading.
		_ = s.client.SetReadDeadline(time.Unix(1, 0))
		s.upstream.Close()
		ddone <- err
	}()
	uerr := s.up()
	switch {
	case uerr == errEnded:
		// Only answers are left to relay: a client that resets ends the
		// wait for them; one that half-closes gets them within replyWait.
		if _, err := io.Copy(io.Discard, s.client); err != nil {
			s.upstream.Close()
		} else {
			s.timer = time.AfterFunc(replyWait, func() { s.client.Close(); s.upstream.Close() })
		}
	case uerr == nil || errors.Is(uerr, io.EOF):
		// The client is done sending: pass the half-close on and let the
		// server's remaining responses through.
		s.finishSending()
	case s.uc.failed:
		// The server stopped reading, usually after the error it closes
		// with: let what it sent reach the client, for a short while.
		drain := time.AfterFunc(lingerTimeout, func() { s.upstream.Close() })
		defer drain.Stop()
		_ = s.client.SetWriteDeadline(time.Now().Add(lingerTimeout))
	default:
		s.upstream.Close()
		// If the client also stopped reading, down must not block on it.
		_ = s.client.SetWriteDeadline(time.Now().Add(lingerTimeout))
	}
	derr := <-ddone
	if s.timer != nil {
		s.timer.Stop()
	}
	if h := testHookEnd; h != nil {
		h(&s.t)
	}
	// Written bytes still reach the client after the half-close; draining
	// what it sends meanwhile keeps a reset from destroying them.
	lingerClose(s.client)
	s.upstream.Close()
	for _, e := range append(s.t.retired, s.t.fifo...) {
		switch {
		case !e.decided:
		case e.terminated:
			s.done(&e, OutcomeTerminated)
		default:
			s.done(&e, OutcomeClosed)
		}
	}
	switch {
	case uerr != errEnded && !benign(uerr):
		return uerr
	case !benign(derr):
		return derr
	}
	return nil
}

// finishSending half-closes the upstream after the client's last packet
// and bounds the wait for the responses still due.
func (s *session) finishSending() {
	_ = s.uw.Flush()
	closeWrite(s.upstream)
	s.timer = time.AfterFunc(replyWait, func() { s.client.Close(); s.upstream.Close() })
}

// ---- up: client -> upstream ----

// up relays the client's side: authentication packets, renumbered by
// shift, then commands, each queued before it is relayed.
func (s *session) up() error {
	if err := s.upAuth(); err != nil {
		// A client that half-closed still gets the server's answer.
		if !errors.Is(err, io.EOF) {
			s.upstream.Close()
		}
		return err
	}
	for {
		hdr, err := s.cbr.Peek(4)
		if err != nil {
			return err
		}
		t0 := time.Now()
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		head, err := s.cbr.Peek(4 + min(n, 6))
		if err != nil {
			return unexpected(err)
		}
		s.mu.Lock()
		v, err := s.t.admit(n, head[3], head[4:])
		x := s.t.exec
		s.mu.Unlock()
		switch {
		case err != nil:
			return err
		case v == vInspect:
			if err := s.inspect(n, head[4], x, t0); err != nil {
				return err
			}
			continue
		case v == vWait:
			// What was relayed must reach the server before waiting for
			// its answer.
			if err := s.uw.Flush(); err != nil {
				return err
			}
			if err := s.waitDown(); err != nil {
				return err
			}
			continue
		}
		if err := s.forward(v == vPush); err != nil {
			return err
		}
		switch v {
		case vQuit:
			// The server closes after COM_QUIT; what follows is not read.
			return io.EOF
		case vOpaque:
			// Relay the rest uninspected, starting with the bytes read.
			if err := s.uw.Flush(); err != nil {
				return err
			}
			if _, err := s.cbr.WriteTo(&s.uc); err != nil {
				return err
			}
			return io.EOF
		}
	}
}

// inspect reads the held command cmd that admit queued last, of n bytes,
// consults the Injector when it is a statement (x describes an execute's)
// and acts on the Fault before relaying the command.
func (s *session) inspect(n int, cmd byte, x execInfo, t0 time.Time) error {
	if _, _, err := s.cr.readHeader(); err != nil {
		return err
	}
	var text string   // a COM_QUERY or PREPARE read whole, command byte first
	var prefix []byte // an execute's part before its parameter values
	st := StatementInfo{Command: commandExecute, SQL: x.sql, Skip: x.skip, Class: x.class}
	if cmd == comStmtExecute {
		var err error
		if prefix, err = readExecPrefix(s.cr, n, x.nparams); err != nil {
			return err
		}
		s.mu.Lock()
		if st.Skip == "" && binds(prefix, x.nparams) && !s.t.stmts.canSave(x.id, 2*x.nparams) {
			st.Skip = skipBindBudget
		}
		s.mu.Unlock()
	} else {
		var b strings.Builder
		if err := s.cr.copyBody(&b, n); err != nil {
			return err
		}
		text = b.String()
		if cmd == comStmtPrepare {
			class := sqlmysql.Classify(text[1:])
			s.mu.Lock()
			s.t.last().sql, s.t.last().class = text[1:], class
			s.t.forwarding(true)
			s.mu.Unlock()
			return s.writeText(n, text)
		}
		st, x = StatementInfo{Command: commandQuery, SQL: text[1:], Class: sqlmysql.Classify(text[1:])}, execInfo{} // x is an earlier execute's
	}
	s.mu.Lock()
	st.InTx = s.t.inTx
	s.mu.Unlock()
	f, tok := s.r.inj.Statement(s.id, st)
	terminal := f != nil && (f.Terminate || f.Error != nil)
	s.mu.Lock()
	e := s.t.last()
	e.decided, e.tok, e.t0, e.notApplied = true, tok, t0, terminal
	s.mu.Unlock()
	if f != nil && f.Delay > 0 {
		if err := s.delay(f.Delay, tok); err != nil {
			return err
		}
	}
	if f != nil && f.Terminate {
		s.mu.Lock()
		e := s.t.last()
		e.terminated, e.notApplied = true, false
		s.mu.Unlock()
		s.terminate()
		return errEnded
	}
	if f != nil && f.Error != nil && applicable(f.Error, st) {
		left := 0 // body bytes of the first fragment not read yet
		if text == "" {
			left = n - len(prefix)
		}
		if ok, err := s.substitute(*f.Error, st.Class, left, prefix, x); ok || err != nil {
			return err
		}
	}
	if text != "" {
		s.mu.Lock()
		s.t.forwarding(true)
		s.mu.Unlock()
		return s.writeText(n, text)
	}
	return s.forwardExecute(n, prefix, x)
}

// forwardExecute relays the execute admit held last, of n bytes in its
// first fragment, whose prefix was read: unchanged, or with the parameter
// types saved for it when it comes without them.
func (s *session) forwardExecute(n int, prefix []byte, x execInfo) error {
	if x.types != nil {
		// The client's types replace the saved ones; without them the
		// saved ones are used up.
		s.mu.Lock()
		s.t.stmts.setTypes(x.id, nil)
		s.mu.Unlock()
		if !binds(prefix, x.nparams) {
			return replayExecute(s.uw, s.cr, prefix, x.types, n, func(out, in byte, last bool) {
				s.mu.Lock()
				e := s.t.last()
				e.held, e.seq, e.sent, e.shift = false, out, last, out-in
				s.mu.Unlock()
			})
		}
	}
	s.mu.Lock()
	s.t.forwarding(n < maxFragment)
	s.mu.Unlock()
	return s.relayChain(n, 0, prefix, true)
}

// substitute answers the command admit held last, whose first fragment
// has left bytes unread, with e instead of relaying it: it reads the rest
// of the command, then has down answer it alone (Close) or sends the
// server the prelude for class and a SIGNAL raising e. It reports false,
// having read nothing more, when e cannot be applied after all: the
// statement whose types it must save was forgotten.
func (s *session) substitute(e ErrorSpec, class string, left int, prefix []byte, x execInfo) (bool, error) {
	if !e.Close && binds(prefix, x.nparams) {
		// The server never sees these types, and the client sends the
		// next execute without them.
		s.mu.Lock()
		ok := s.t.stmts.setTypes(x.id, prefix[len(prefix)-2*x.nparams:])
		s.mu.Unlock()
		if !ok {
			return false, nil
		}
	}
	// Drop the command: what is left of an execute is its values.
	seq, err := byte(0), error(nil)
	for err == nil {
		if err = s.cr.discard(left); err != nil || !s.cr.chainContinues {
			break
		}
		left, seq, err = s.cr.readHeader()
	}
	if err != nil {
		return true, err
	}
	if e.Message == "" {
		e.Message = "snag: injected error"
	}
	pre := prelude(class, e.Rollback)
	s.mu.Lock()
	h := s.t.last()
	h.held, h.spec, h.reply = false, &e, seq+1
	if e.Close {
		h.local = true
		if s.idle && !s.woken {
			// down waits for the server, which owes nothing more.
			s.woken = true
			_ = s.upstream.SetReadDeadline(time.Unix(1, 0))
		}
		s.mu.Unlock()
		// The commands before it still reach the server.
		if err := s.uw.Flush(); err != nil {
			return true, err
		}
		return true, errEnded
	}
	h.prelude, h.seq, h.sent = pre != "", 0, true
	s.mu.Unlock()
	if pre != "" {
		if _, err := writePacket(s.uw, 0, append([]byte{comQuery}, pre...)); err != nil {
			return true, err
		}
	}
	s.subs++
	_, err = writePacket(s.uw, 0, append([]byte{comQuery}, signal(&e, s.subs)...))
	return true, err
}

// writeText relays a command read whole: one fragment of n bytes.
func (s *session) writeText(n int, text string) error {
	if err := writeHeader(s.uw, n, 0); err != nil {
		return err
	}
	_, err := s.uw.WriteString(text)
	return err
}

// delay holds the statement for d, less once its rules stop being in
// force, after relaying what was read before it. The connection's end cuts
// it short.
func (s *session) delay(d time.Duration, tok Token) error {
	if err := s.uw.Flush(); err != nil {
		return err
	}
	begin := time.Now()
	for {
		left := time.Until(begin.Add(min(d, s.r.inj.DelayActive(tok))))
		if left <= 0 {
			return nil
		}
		t := time.NewTimer(min(left, delayCheck))
		select {
		case <-t.C:
		case <-s.ctx.Done():
			t.Stop()
			return s.ctx.Err()
		case <-s.downDone:
			t.Stop()
			return net.ErrClosed
		}
	}
}

// terminate closes both connections at once, writing nothing to the
// client. The commands relayed before still reach the server.
func (s *session) terminate() {
	_ = s.upstream.SetWriteDeadline(time.Now().Add(lingerTimeout))
	_ = s.uw.Flush()
	c := s.client
	if tc, ok := c.(tlsClientConn); ok {
		c = tc.NetConn() // tls.Conn.Close would send a close_notify
	}
	c.Close()
	s.upstream.Close()
}

// done settles e's token.
func (s *session) done(e *entry, k OutcomeKind) {
	s.r.inj.Done(e.tok, Outcome{Kind: k, Dur: time.Since(e.t0), NotApplied: e.notApplied, Errno: e.errno, SQLState: e.state})
}

// waitDown waits until down changed the tracker or ended.
func (s *session) waitDown() error {
	select {
	case <-s.wake:
		return nil
	case <-s.downDone:
		return net.ErrClosed
	}
}

// forward relays one logical packet of the client. With queued set it is
// the command admit queued last, whose response continues from its last
// fragment.
func (s *session) forward(queued bool) error {
	n, seq, err := s.cr.readHeader()
	if err != nil {
		return err
	}
	return s.relayChain(n, seq, nil, queued)
}

// relayChain is forward for a packet whose first header (n, seq) and
// first body bytes, head, were read.
func (s *session) relayChain(n int, seq byte, head []byte, queued bool) error {
	for {
		if err := writeHeader(s.uw, n, seq); err != nil {
			return err
		}
		if _, err := s.uw.Write(head); err != nil {
			return err
		}
		if err := s.cr.copyBody(s.uw, n-len(head)); err != nil || !s.cr.chainContinues {
			return err
		}
		head = nil
		var err error
		if n, seq, err = s.cr.readHeader(); err != nil {
			return err
		}
		if queued {
			s.mu.Lock()
			s.t.cont(seq, n < maxFragment)
			s.mu.Unlock()
		}
	}
}

// upAuth forwards client packets of the connection phase until the mode
// turns to command at a packet boundary.
func (s *session) upAuth() error {
	for {
		hdr, err := s.cbr.Peek(4)
		if err != nil {
			return err
		}
		s.mu.Lock()
		mode := s.t.mode
		s.mu.Unlock()
		if mode == modeCommand {
			return nil
		}
		if hdr[3] == 0 {
			// A command sent before the login finished waits for it.
			select {
			case <-s.authDone:
				s.mu.Lock()
				mode = s.t.mode
				s.mu.Unlock()
				if mode != modeCommand {
					return net.ErrClosed // the login failed: the connection is closing
				}
				continue
			case <-s.ctx.Done():
				return s.ctx.Err()
			}
		}
		n, seq, err := s.cr.readHeader()
		if err != nil {
			return err
		}
		if n > maxAuthPacket {
			return fmt.Errorf("%w: client authentication packet of %d bytes", ErrProtocol, n)
		}
		p, err := s.cr.readBody(n)
		if err != nil {
			return err
		}
		if _, err := writePacket(s.uw, seq+s.shift, p); err != nil {
			return err
		}
		if err := s.uw.Flush(); err != nil {
			return err
		}
	}
}

// ---- down: upstream -> client ----

// down relays the server's side: the rest of the connection phase, then
// each response packet as the tracker places it.
func (s *session) down() error {
	if over, err := s.authenticate(); over {
		return err
	}
	for {
		s.mu.Lock()
		local := len(s.t.fifo) > 0 && s.t.fifo[0].local
		var e entry
		if local {
			e = s.t.take()
		}
		s.mu.Unlock()
		if local {
			return s.answerLocal(&e)
		}
		if s.ubr.Buffered() == 0 {
			if err := s.waitReply(); err != nil {
				return s.downEnd(err, true)
			}
			continue
		}
		if h := testHookPick; h != nil {
			h()
		}
		s.mu.Lock()
		opaque := s.t.opaque()
		// A head made local since the check above was never sent: the
		// tracker places these bytes, then the loop answers it.
		sub := !opaque && !s.t.closing && len(s.t.fifo) > 0 && s.t.fifo[0].spec != nil && !s.t.fifo[0].local
		s.mu.Unlock()
		var err error
		switch {
		case opaque:
			return s.rawDown()
		case sub:
			err = s.substituted()
		default:
			err = s.relayPacket()
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		retired := s.t.retired
		s.t.retired = nil
		s.mu.Unlock()
		for i := range retired {
			s.done(&retired[i], OutcomeReplied)
		}
	}
}

// waitReply waits until the upstream has bytes or up queued a command the
// relay answers alone. Only this wait is cut short with a read deadline:
// nothing is buffered and no packet is half read.
func (s *session) waitReply() error {
	s.mu.Lock()
	if len(s.t.fifo) > 0 && s.t.fifo[0].local {
		s.mu.Unlock()
		return nil
	}
	s.idle = true
	s.mu.Unlock()
	_, err := s.ubr.Peek(1)
	s.mu.Lock()
	s.idle = false
	if s.woken {
		s.woken = false
		_ = s.upstream.SetReadDeadline(time.Time{})
		// The upstream's end can beat the wake: the queued command is
		// answered first, and a read still needed fails again.
		err = nil
	}
	s.mu.Unlock()
	return err
}

// answerLocal answers e, an Error with Close at the head of the FIFO, and
// ends the connection: every response before it was relayed.
func (s *session) answerLocal(e *entry) error {
	e.errno, e.state = e.spec.Errno, e.spec.SQLState
	_, err := writePacket(s.cw, e.reply, errPacket(e.spec.Errno, e.spec.SQLState, e.spec.Message))
	if err == nil {
		err = s.cw.Flush()
	}
	k := OutcomeErrored
	if err != nil {
		k = OutcomeClosed
	} else {
		e.notApplied = false
	}
	s.done(e, k)
	return nil
}

// substituted reads the server's answers to the prelude and the SIGNAL
// sent in place of the command at the head of the FIFO, and answers the
// client: with the Error when the SIGNAL raised it, with the server's own
// error when the prelude or the SIGNAL failed otherwise. A refused
// ROLLBACK that Rollback asked for ends the connection.
func (s *session) substituted() error {
	s.mu.Lock()
	e := s.t.fifo[0]
	s.mu.Unlock()
	var pre []byte // the prelude's error
	if e.prelude {
		p, closing, err := s.subAnswer(true, true)
		if closing || err != nil {
			return err
		}
		pre = p
	}
	sig, closing, err := s.subAnswer(!e.prelude, false)
	if closing || err != nil {
		return err
	}
	refused := pre != nil && e.spec.Rollback
	if refused {
		// Nothing the client sends once it sees the error may reach the
		// server: stop reading it and close the upstream first.
		_ = s.client.SetReadDeadline(time.Unix(1, 0))
		s.upstream.Close()
	}
	s.mu.Lock()
	e = s.t.take()
	s.t.refused = refused
	s.mu.Unlock()
	s.wakeUp()
	out := sig
	code, state := errInfo(sig)
	switch {
	case refused, pre == nil && code == e.spec.Errno && state == e.spec.SQLState:
		out = errPacket(e.spec.Errno, e.spec.SQLState, e.spec.Message)
		e.notApplied = refused
	case pre != nil:
		// The server refused the transaction step the statement implies,
		// as its real failure would show.
		out = pre
	default:
		s.r.opts.Logger.Debug("mysql: the server answered an error substitute with its own error", "errno", errno(sig))
	}
	e.errno, e.state = errInfo(out)
	k := OutcomeErrored
	if _, err = writePacket(s.cw, e.reply, out); err != nil {
		k, e.notApplied = OutcomeClosed, true
	}
	s.done(&e, k)
	switch {
	case err != nil:
		return s.downEnd(err, false)
	case refused:
		_ = s.cw.Flush()
		if h := testHookRefused; h != nil {
			h()
		}
		return ErrRollbackRefused
	}
	return nil
}

// subAnswer reads the server's answer to a substitute command: an OK
// (allowed for a prelude, its status kept) or an error packet, which it
// returns. With first set, an error at sequence id 0 is the one a server
// closes with, unasked: it is relayed as such and closing reported.
func (s *session) subAnswer(first, prelude bool) (errPkt []byte, closing bool, err error) {
	// A read that fails ends the answer: the entry stays for run to settle.
	n, seq, err := s.ur.readHeader()
	if err != nil {
		return nil, true, s.downEnd(err, false)
	}
	p, err := s.ubr.Peek(min(n, peekMax))
	if err != nil {
		return nil, true, s.downEnd(unexpected(err), false)
	}
	switch {
	case first && seq == 0 && n > 0 && p[0] == 0xFF && n < maxFragment:
		s.mu.Lock()
		s.t.closing = true
		s.mu.Unlock()
		if err := writeHeader(s.cw, n, seq); err != nil {
			return nil, true, s.downEnd(err, false)
		}
		return nil, true, s.downFailed(s.ur.copyBody(s.cw, n))
	case seq != 1:
		return nil, false, violation("upstream answered a substitute with sequence id %d, want 1", seq)
	case prelude && n > 0 && p[0] == 0x00 && n < maxFragment:
		status, err := okStatus(p)
		if err != nil {
			return nil, false, err
		}
		s.mu.Lock()
		s.t.status(status)
		s.mu.Unlock()
		if err := s.ur.discard(n); err != nil {
			return nil, true, s.downEnd(err, false)
		}
		return nil, false, nil
	case n >= 3 && n <= maxSubErr && p[0] == 0xFF:
		if errno(p) == 0xFFFF {
			return nil, false, violation("upstream sent a progress report the client was not offered")
		}
		b, err := s.ur.readBody(n)
		if err != nil {
			return nil, true, s.downEnd(err, false)
		}
		return b, false, nil
	}
	return nil, false, violation("substitute was not rejected: upstream answered it with % x", p[:min(len(p), 1)])
}

// errInfo is the error number and SQLSTATE of an error packet payload.
func errInfo(p []byte) (uint16, string) {
	if len(p) < 9 || p[3] != '#' {
		return uint16(errno(p)), ""
	}
	return uint16(errno(p)), string(p[4:9])
}

// wakeUp tells up that the tracker changed.
func (s *session) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// relayPacket relays one logical server packet after the tracker placed
// its first fragment.
func (s *session) relayPacket() error {
	n, seq, err := s.ur.readHeader()
	if err != nil {
		return s.downEnd(err, false)
	}
	p, err := s.ubr.Peek(min(n, peekMax))
	if err != nil {
		return s.downEnd(unexpected(err), false)
	}
	s.mu.Lock()
	var shift byte // the client's sequence ids are this much lower
	if len(s.t.fifo) > 0 {
		shift = s.t.fifo[0].shift
	}
	err = s.t.next(n, seq, p)
	if s.t.closing {
		shift = 0
	}
	s.mu.Unlock()
	s.wakeUp()
	if err != nil {
		return err
	}
	for {
		if err := writeHeader(s.cw, n, seq-shift); err != nil {
			return s.downEnd(err, false)
		}
		if err := s.ur.copyBody(s.cw, n); err != nil {
			return s.downEnd(err, false)
		}
		if !s.ur.chainContinues {
			return nil
		}
		if n, seq, err = s.ur.readHeader(); err != nil {
			return s.downEnd(err, false)
		}
		s.mu.Lock()
		s.t.frag(seq)
		s.mu.Unlock()
	}
}

// downEnd turns an error of the down side into what HandleConn returns.
// The client leaving and snag closing the upstream are normal ends; so is
// the server closing at a packet boundary with nothing due or after the
// error it closes with.
func (s *session) downEnd(err error, boundary bool) (end error) {
	if !boundary {
		defer func() {
			if end == nil {
				// What is left of a broken packet must not be read as the
				// next one.
				_, _ = s.ubr.Discard(s.ubr.Buffered())
			}
		}()
	}
	switch {
	case errors.Is(err, ErrProtocol):
		return err
	case s.dw.failed || s.ctx.Err() != nil || errors.Is(err, net.ErrClosed):
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.t.closing:
		return nil
	case boundary && benign(err):
		return s.t.eof()
	}
	return fmt.Errorf("%w: upstream connection failed with a response due: %v", ErrProtocol, err)
}

// downFailed is downEnd inside a packet, nil when err is.
func (s *session) downFailed(err error) error {
	if err == nil {
		return nil
	}
	return s.downEnd(err, false)
}

// rawDown relays the server's bytes to the client uninspected, starting
// with those already read: the client sent a command the relay does not
// model.
func (s *session) rawDown() error {
	s.r.opts.Logger.Debug("mysql: unmodelled command; relaying the rest of the connection uninspected")
	if err := s.cw.Flush(); err != nil {
		return nil
	}
	_, err := s.ubr.WriteTo(&s.dw)
	if s.dw.failed || benign(err) {
		return nil
	}
	return fmt.Errorf("%w: upstream connection failed: %v", ErrProtocol, err)
}

// flushReader passes on what w holds before each read from r, which may
// block.
type flushReader struct {
	r io.Reader
	w *bufio.Writer // nil until the session starts
}

func (f *flushReader) Read(p []byte) (int, error) {
	if f.w != nil && f.w.Buffered() > 0 {
		if err := f.w.Flush(); err != nil {
			return 0, err
		}
	}
	return f.r.Read(p)
}

// connWriter is a connection as one side writes to it: it records whether
// a write failed, which tells a peer that stopped reading from other
// errors.
type connWriter struct {
	net.Conn
	failed bool
}

func (w *connWriter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if err != nil {
		w.failed = true
	}
	return n, err
}
