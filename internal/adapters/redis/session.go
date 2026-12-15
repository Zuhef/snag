package redis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

const (
	// maxPending bounds the inspected commands awaiting their reply. Over
	// it, commands are forwarded uninspected (merged into run entries)
	// rather than blocking a client that writes a long pipeline before
	// reading, so the FIFO holds at most 2*maxPending+2 entries.
	maxPending = 1024
	// delayCheck is how often a delay asks whether its rules still hold.
	delayCheck = 50 * time.Millisecond
	// nameWait is how long an uninspected stream's tail that could begin
	// the substitute's name waits for more bytes before it is passed on.
	nameWait = 50 * time.Millisecond
)

// entryKind is what the backend does when it reaches a FIFO entry.
type entryKind uint8

const (
	// entRun: n uninspected commands; relay n replies untouched.
	entRun entryKind = iota
	// entCmd: one inspected command; read one reply and act on mode.
	entCmd
	// entClose: write line and close both connections. It needs no reply.
	entClose
	// entOpaque: a forwarded passthrough trigger; relay the rest of the
	// connection raw. It needs no reply.
	entOpaque
)

// mode is what the backend does with the reply of an entCmd entry.
type mode uint8

const (
	modeForward     mode = iota // relay the reply
	modeSwapErr                 // reply to snag.<nonce>: replace with line
	modeSwapDiscard             // reply to DISCARD sent for exec/discard: replace with line
	modeWatchAbort              // reply to DISCARD sent for exec: replace with the aborted-EXEC null
	modeDropAfter               // discard the reply and close both connections
)

// entry is one expected position in the server's reply stream.
type entry struct {
	kind  entryKind
	mode  mode
	class resp.Class // hello or reset: the reply sets the protocol version; exec or discard for modeSwapDiscard
	seq   uint64     // push order, to find the entry of the request being read
	n     int        // entRun: replies still due
	// protoUnknown: an entRun holds a hello or reset, so the protocol
	// version is unknown once it is reached.
	protoUnknown bool
	hasTok       bool // entCmd always; entOpaque and entClose when inspected
	notApplied   bool // the Fault's terminal action is not carried out
	terminal     bool // a terminal action was decided for the command
	tok          Token
	t0           time.Time // first byte of the command
	line         []byte    // entClose: the line written on close
	// err is the error written in place of the reply (modeSwapErr and
	// modeSwapDiscard), rendered only then so a pending entry holds none.
	err    *rules.RedisErrorAction
	reason string // entOpaque: the passthrough reason
}

// session is one relayed client connection.
//
// The frontend goroutine reads client requests, decides, and is the only
// writer to the upstream. The backend goroutine reads replies and is the
// only writer to the client. They share the FIFO of expected replies: the
// frontend pushes an entry before it writes any byte of its request, so a
// reply never arrives before its entry, and the backend matches replies
// to entries by position.
type session struct {
	ctx      context.Context // ends with the session; cuts delays short
	cancel   context.CancelFunc
	inj      Injector
	opts     *Options
	id       uint64
	client   net.Conn
	upstream net.Conn

	in *stampReader        // frontend only: the client side of cr
	cr *resp.CommandReader // frontend only
	uw *bufio.Writer       // frontend only: writes to up
	up upstreamWriter      // frontend only
	rr *resp.ReplyReader   // backend only
	cw *bufio.Writer       // backend only

	nonce resp.Nonce
	sub   []byte // the request for the unknown command snag.<nonce>
	name  []byte // "snag.<nonce>", which the server's error for it echoes

	proto int // backend only: protocol version 2 or 3, 0 when unknown

	mu        sync.Mutex
	fifo      []entry
	cmds      int    // entCmd entries in fifo
	seq       uint64 // last push
	raw       bool   // the connection is relayed uninspected
	rawReason string
	idle      bool // the backend waits for upstream bytes with nothing buffered
	woken     bool // the frontend cut that wait short with a read deadline
	timer     *time.Timer
	err       error // the proxy error that ended the connection
	reported  bool  // Injector.Error was called: the connection's one error
	closed    bool  // terminate or the guard closed both connections
}

func newSession(ctx context.Context, r *Relay, id uint64, client net.Conn, in *stampReader, cr *resp.CommandReader, upstream net.Conn) *session {
	ctx, cancel := context.WithCancel(ctx)
	s := &session{
		ctx:      ctx,
		cancel:   cancel,
		inj:      r.inj,
		opts:     &r.opts,
		id:       id,
		client:   client,
		upstream: upstream,
		in:       in,
		cr:       cr,
		cw:       bufio.NewWriterSize(client, resp.BufferSize),
		proto:    2,
		up:       upstreamWriter{Conn: upstream},
	}
	s.uw = bufio.NewWriterSize(&s.up, resp.BufferSize)
	in.w = s.uw
	s.rr = resp.NewReplyReader(&flushReader{r: upstream, w: s.cw})
	_, _ = rand.Read(s.nonce[:])
	s.sub = s.nonce.Command()
	s.name = []byte("snag." + s.nonce.Hex())
	return s
}

// run relays until either side ends, tears both connections down and
// settles every token still in the FIFO.
func (s *session) run() error {
	defer s.cancel()
	stop := context.AfterFunc(s.ctx, func() { s.upstream.Close() })
	defer stop()
	bdone := make(chan error, 1)
	go func() {
		err := s.backend()
		_ = s.cw.Flush()
		s.cancel()
		// Without a backend nothing more can be answered: stop reading
		// the client now.
		_ = s.client.SetReadDeadline(time.Unix(1, 0))
		bdone <- err
	}()
	ferr := s.frontend()
	if ferr == nil || errors.Is(ferr, io.EOF) {
		// The client is done sending: pass the half-close on and let the
		// server's remaining replies through, as Redis answers what it
		// read before the end of the stream.
		s.finishSending()
	} else {
		_ = s.uw.Flush()
		if !errors.Is(ferr, errEnded) && s.up.failed {
			// The server answered what it read and closed without reading
			// the rest, as Redis does after a bad request in a stream
			// relayed uninspected: the replies it sent still go to the
			// client, for a short while.
			drain := time.AfterFunc(lingerTimeout, func() { s.upstream.Close() })
			defer drain.Stop()
		} else {
			s.upstream.Close()
		}
		// If the client also stopped reading, a backend blocked writing
		// to it must not wait forever.
		_ = s.client.SetWriteDeadline(time.Now().Add(lingerTimeout))
	}
	berr := <-bdone
	lingerClose(s.client)
	s.upstream.Close()
	s.mu.Lock()
	if s.timer != nil {
		s.timer.Stop()
	}
	rest := s.takeAllLocked()
	err, reported := s.err, s.reported
	s.mu.Unlock()
	switch {
	case reported:
		err = nil
	case err != nil:
	case !benign(ferr):
		err = ferr
	case !benign(berr):
		err = berr
	}
	if err != nil {
		// A proxy error ended the connection before a pending redis_drop
		// was reached.
		for i := range rest {
			if rest[i].mode == modeDropAfter {
				rest[i].notApplied = true
			}
		}
	}
	s.settle(rest, OutcomeClosed, "")
	return err
}

// finishSending half-closes the upstream after the client's last request
// and bounds the wait for the replies still due.
func (s *session) finishSending() {
	_ = s.uw.Flush()
	if hc, ok := s.upstream.(interface{ CloseWrite() error }); !ok || hc.CloseWrite() != nil {
		s.upstream.Close()
	}
	s.armTimer()
}

// armTimer bounds the wait for the replies still due by ReplyWait.
func (s *session) armTimer() {
	s.mu.Lock()
	if s.timer == nil {
		s.timer = time.AfterFunc(s.opts.ReplyWait, s.closeConns)
	}
	s.mu.Unlock()
}

func (s *session) closeConns() {
	s.client.Close()
	s.upstream.Close()
}

// report records a proxy error after which the connection carries on
// uninspected. It is the connection's one error: whatever ends the
// connection later is not reported again.
func (s *session) report(detail string) {
	s.mu.Lock()
	// After terminate or the guard closed both connections, the bytes
	// still buffered answer nothing and are not reported.
	open := !s.closed
	s.reported = s.reported || open
	s.mu.Unlock()
	if open {
		s.inj.Error(s.id, detail)
	}
}

// fail records the proxy error that ends the connection; the first wins.
func (s *session) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

// ---- FIFO ----

// push queues e unless the connection is already relayed uninspected; it
// then returns false and why. The caller writes e's bytes only after a
// successful push.
func (s *session) push(e entry) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raw {
		return false, s.rawReason
	}
	s.pushLocked(e)
	return true, ""
}

func (s *session) pushLocked(e entry) {
	s.seq++
	e.seq = s.seq
	switch e.kind {
	case entCmd:
		s.cmds++
	case entRun:
		if n := len(s.fifo); n > 0 && s.fifo[n-1].kind == entRun {
			t := &s.fifo[n-1]
			t.n++
			t.protoUnknown = t.protoUnknown || e.protoUnknown
			t.seq = e.seq
			return
		}
		e.n = 1
	case entClose, entOpaque:
		// These need no reply: wake a backend waiting for one.
		if s.idle && !s.woken {
			s.woken = true
			_ = s.upstream.SetReadDeadline(time.Unix(1, 0))
		}
	}
	s.fifo = append(s.fifo, e)
}

func (s *session) popLocked() entry {
	e := s.fifo[0]
	if e.kind == entCmd {
		s.cmds--
	}
	if len(s.fifo) == 1 {
		s.fifo = s.fifo[:0]
	} else {
		s.fifo[0] = entry{}
		s.fifo = s.fifo[1:]
	}
	return e
}

func (s *session) takeAllLocked() []entry {
	rest := s.fifo
	s.fifo, s.cmds = nil, 0
	return rest
}

// done settles e's token.
func (s *session) done(e *entry, k OutcomeKind, reason string) {
	s.inj.Done(e.tok, Outcome{Kind: k, Dur: time.Since(e.t0), NotApplied: e.notApplied, Passthrough: reason})
}

// settle settles the tokens of entries no reply will come for: k is
// OutcomeClosed when the connection ended, OutcomePassthrough with reason
// when it became uninspected.
func (s *session) settle(rest []entry, k OutcomeKind, reason string) {
	for i := range rest {
		e := &rest[i]
		switch {
		case !e.hasTok:
		case e.kind == entCmd && e.mode == modeDropAfter && k == OutcomeClosed && !e.notApplied:
			s.done(e, OutcomeDropped, "")
		case e.kind == entOpaque && k == OutcomePassthrough:
			s.done(e, k, e.reason)
		default:
			s.done(e, k, reason)
		}
	}
}

// closeAll closes both connections at once and returns the entries left
// unanswered (redis_terminate and the cross-protocol guard). The commands
// already forwarded still reach the server and run, as there; their
// replies are lost. Once the connection is relayed uninspected it closes
// nothing and returns false.
func (s *session) closeAll() ([]entry, bool) {
	s.mu.Lock()
	if s.raw {
		s.mu.Unlock()
		return nil, false
	}
	s.closed = true
	rest := s.takeAllLocked()
	s.mu.Unlock()
	_ = s.upstream.SetWriteDeadline(time.Now().Add(lingerTimeout))
	_ = s.uw.Flush()
	s.closeConns()
	return rest, true
}

// ---- frontend: client -> upstream ----

func (s *session) frontend() error {
	for {
		s.mu.Lock()
		raw := s.raw
		s.mu.Unlock()
		if raw {
			return s.rawUp(nil)
		}
		// t0 is when the request's first byte arrived: with bytes
		// buffered, at the latest read; otherwise at the next one.
		var t0 time.Time
		if s.cr.Reader().Buffered() > 0 {
			t0 = s.in.last
		}
		s.in.first = time.Time{}
		kind, err := s.cr.Next()
		if err != nil {
			return s.readFailed(err)
		}
		if t0.IsZero() {
			t0 = s.in.first
		}
		switch kind {
		case resp.Inline:
			return s.inline(t0)
		case resp.Multibulk:
			if err := s.command(t0); err != nil {
				return err
			}
		}
	}
}

// readFailed handles an error from reading a request before any of it was
// forwarded.
func (s *session) readFailed(err error) error {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		s.mu.Lock()
		raw := s.raw
		s.mu.Unlock()
		if raw {
			// Uninspected since: the unfinished request goes verbatim too.
			return s.rawUp(s.cr.Window())
		}
		// Nothing of the unfinished request went upstream: as for a client
		// that stopped after its last request, the replies due still come.
		return io.EOF
	}
	var pe *resp.ProtocolError
	if !errors.As(err, &pe) {
		return err
	}
	if ok, _ := s.push(entry{kind: entClose, line: resp.ErrorLine("ERR", pe.Error())}); !ok {
		return s.rawUp(s.cr.Window())
	}
	s.fail(clientProtocolError(pe))
	s.armTimer()
	return s.discardClient()
}

// inline relays an inline request and everything after it uninspected:
// snag does not split inline arguments, so the server's own parser and
// guards apply unchanged.
func (s *session) inline(t0 time.Time) error {
	tok := s.inj.Passthrough(s.id, resp.PassInline)
	e := entry{kind: entOpaque, hasTok: true, tok: tok, t0: t0, reason: resp.PassInline}
	if ok, reason := s.push(e); !ok {
		s.done(&e, OutcomePassthrough, reason)
	}
	return s.rawUp(nil)
}

func (s *session) command(t0 time.Time) error {
	info, err := resp.Classify(s.cr)
	if err != nil {
		return s.readFailed(err)
	}
	if info.Guard {
		rest, ok := s.closeAll()
		if !ok {
			// Relayed uninspected: the server applies its own guard.
			return s.rawUp(s.cr.Window())
		}
		s.settle(rest, OutcomeClosed, "")
		s.fail(errGuard)
		return errEnded
	}
	s.mu.Lock()
	raw, full := s.raw, s.cmds >= maxPending
	s.mu.Unlock()
	if raw {
		return s.rawUp(s.cr.Window())
	}
	if full {
		return s.uninspected(info)
	}
	if err := info.Examine(s.cr); err != nil {
		return s.readFailed(err)
	}
	keys := make([]string, len(info.Keys))
	for i, p := range info.Keys {
		keys[i] = string(s.cr.Arg(p))
	}
	f, tok := s.inj.Command(s.id, info, keys)
	return s.act(info, f, tok, t0)
}

// uninspected forwards a command over the cap without consulting the
// Injector. Passthrough triggers still make the connection raw, and HELLO
// or RESET make the protocol version unknown.
func (s *session) uninspected(info *resp.CommandInfo) error {
	e := entry{kind: entRun, protoUnknown: info.Class == resp.ClassHello || info.Class == resp.ClassReset}
	if info.Passthrough != "" {
		e = entry{kind: entOpaque, reason: info.Passthrough}
	}
	if ok, _ := s.push(e); !ok {
		return s.rawUp(s.cr.Window())
	}
	if err := s.forward(); err != nil {
		return err
	}
	if e.kind == entOpaque {
		return s.rawUp(nil)
	}
	return nil
}

// act serves f's delay and carries out its terminal action.
func (s *session) act(info *resp.CommandInfo, f *Fault, tok Token, t0 time.Time) error {
	e := entry{kind: entCmd, hasTok: true, tok: tok, t0: t0}
	var kind rules.ActionKind
	if f != nil {
		if f.Delay > 0 {
			if err := s.delay(f.Delay, tok); err != nil {
				e.notApplied = f.Kind != ""
				s.done(&e, OutcomeClosed, "")
				return err
			}
		}
		kind = f.Kind
		if kind != "" && !applicable(f, info) {
			kind, e.notApplied = "", true
		}
	}
	e.terminal = kind != ""
	switch kind {
	case rules.KindRedisTerminate:
		rest, ok := s.closeAll()
		if !ok {
			// Uninspected since the decision: queue fails and abandons it.
			_, err := s.queue(e)
			return err
		}
		s.settle(rest, OutcomeClosed, "")
		s.done(&e, OutcomeTerminated, "")
		return errEnded
	case rules.KindRedisError:
		e.mode, e.err = modeSwapErr, f.Error
		if info.Class == resp.ClassExec || info.Class == resp.ClassDiscard {
			// The server really leaves MULTI, as the client now believes.
			e.mode, e.class = modeSwapDiscard, info.Class
			return s.substitute(e, []byte(resp.DiscardCommand))
		}
		return s.substitute(e, s.sub)
	case rules.KindRedisWatchAbort:
		e.mode = modeWatchAbort
		return s.substitute(e, []byte(resp.DiscardCommand))
	case rules.KindRedisMiss:
		if ok, err := s.queue(e); !ok {
			return err
		}
		if err := s.writeMiss(info); err != nil {
			return err
		}
		return s.rest(s.uw)
	case rules.KindRedisDrop:
		e.mode = modeDropAfter
		if ok, err := s.queue(e); !ok {
			return err
		}
		s.armTimer()
		if err := s.forward(); err != nil {
			return err
		}
		return s.discardClient()
	}
	if info.Passthrough != "" {
		e.kind, e.reason = entOpaque, info.Passthrough
	} else {
		e.class = info.Class
	}
	if ok, err := s.queue(e); !ok {
		return err
	}
	if err := s.forward(); err != nil {
		return err
	}
	if e.kind == entOpaque {
		return s.rawUp(nil)
	}
	return nil
}

// applicable reports whether the relay can carry out f's terminal action
// on the command.
func applicable(f *Fault, info *resp.CommandInfo) bool {
	switch f.Kind {
	case rules.KindRedisError:
		return f.Error != nil
	case rules.KindRedisMiss:
		return info.MissAllowed
	case rules.KindRedisWatchAbort:
		return info.Class == resp.ClassExec
	case rules.KindRedisDrop:
		return info.Passthrough == ""
	case rules.KindRedisTerminate:
		return true
	}
	return false
}

// queue pushes e. When the connection became uninspected while the
// command was decided, the decision is abandoned: e's token is settled as
// passthrough (a decided terminal action is reported NotApplied) and
// the request and everything after it are relayed verbatim; queue then
// returns false and the relay's result.
func (s *session) queue(e entry) (bool, error) {
	ok, reason := s.push(e)
	if ok {
		return true, nil
	}
	e.notApplied = e.notApplied || e.terminal
	s.done(&e, OutcomePassthrough, reason)
	return false, s.rawUp(s.cr.Window())
}

// substitute drops the client's remaining arguments and sends sub in
// place of the command, only once the command has arrived whole.
func (s *session) substitute(e entry, sub []byte) error {
	if ok, err := s.queue(e); !ok {
		return err
	}
	if err := s.rest(io.Discard); err != nil {
		return err
	}
	_, err := s.uw.Write(sub)
	return err
}

// writeMiss writes the windowed part of the command with every examined
// key renamed to one that cannot exist.
func (s *session) writeMiss(info *resp.CommandInfo) error {
	win := s.cr.Window()
	suffix := s.nonce.MissSuffix()
	var hdr [24]byte
	prev := 0
	for _, p := range info.Keys {
		h, start, end := s.cr.ArgOffsets(p)
		if _, err := s.uw.Write(win[prev:h]); err != nil {
			return err
		}
		if _, err := s.uw.Write(resp.AppendBulkHeader(hdr[:0], end-start+len(suffix))); err != nil {
			return err
		}
		if _, err := s.uw.Write(win[start:end]); err != nil {
			return err
		}
		if _, err := s.uw.WriteString(suffix); err != nil {
			return err
		}
		prev = end
	}
	_, err := s.uw.Write(win[prev:])
	return err
}

// forward sends the command verbatim: the windowed part, then the rest.
func (s *session) forward() error {
	if _, err := s.uw.Write(s.cr.Window()); err != nil {
		return err
	}
	return s.rest(s.uw)
}

// rest streams the arguments past the window to w (the upstream, or
// io.Discard before a substitute). A bad byte, or the end of the client's
// stream, there ends the connection once the replies before the command
// are delivered.
func (s *session) rest(w io.Writer) error {
	err := s.cr.WriteRest(w)
	var pe *resp.ProtocolError
	cut := errors.Is(err, io.ErrUnexpectedEOF)
	if err == nil || !cut && !errors.As(err, &pe) {
		return err
	}
	s.mu.Lock()
	if s.raw {
		// Everything before the bad byte has been relayed; relay the rest.
		s.mu.Unlock()
		return s.rawUp(nil)
	}
	c := entry{kind: entClose}
	if !cut {
		c.line = resp.ErrorLine("ERR", pe.Error())
	}
	if n := len(s.fifo); n > 0 && s.fifo[n-1].seq == s.seq {
		// The server holds at most a partial command and will never
		// answer it: its entry becomes the closing point, after the
		// replies before it, and the upstream connection is not reused.
		t := &s.fifo[n-1]
		switch t.kind {
		case entRun:
			if t.n--; t.n == 0 {
				s.fifo = s.fifo[:n-1]
			}
		default:
			if t.kind == entCmd {
				s.cmds--
			}
			c.hasTok, c.tok, c.t0, c.notApplied = t.hasTok, t.tok, t.t0, t.notApplied || t.terminal
			s.fifo = s.fifo[:n-1]
		}
	}
	s.pushLocked(c)
	s.mu.Unlock()
	if cut {
		return io.EOF
	}
	s.fail(clientProtocolError(pe))
	s.armTimer()
	return s.discardClient()
}

// delay holds the command for d, less once its rules stop being in force.
func (s *session) delay(d time.Duration, tok Token) error {
	if err := s.uw.Flush(); err != nil {
		return err
	}
	begin := time.Now()
	for {
		left := time.Until(begin.Add(min(d, s.inj.DelayActive(tok))))
		if left <= 0 {
			return nil
		}
		if err := sleepCtx(s.ctx, min(left, delayCheck)); err != nil {
			return err
		}
	}
}

// discardClient reads and drops client input while the replies before a
// drop or a protocol error are delivered. A client that stops sending is
// treated as after its last request: the half-close goes to the server
// and those replies still arrive, within the wait already armed. A client
// reset, or the backend ending the session, ends it at once; a broken
// client TLS stream also ends it and is reported.
func (s *session) discardClient() error {
	if err := s.uw.Flush(); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, s.cr.Reader())
	switch {
	case err == nil:
		return io.EOF
	case errors.Is(err, errClientTLSStream):
		s.fail(err)
	}
	return errEnded
}

// rawUp writes prefix and then relays the client's bytes to the upstream
// uninspected, starting with those already buffered.
func (s *session) rawUp(prefix []byte) error {
	if _, err := s.uw.Write(prefix); err != nil {
		return err
	}
	if err := s.uw.Flush(); err != nil {
		return err
	}
	if _, err := io.Copy(&s.up, s.cr.Reader()); err != nil {
		return err
	}
	return io.EOF
}

// ---- backend: upstream -> client ----

func (s *session) backend() error {
	for {
		s.mu.Lock()
		var e entry
		took := len(s.fifo) > 0 && s.fifo[0].kind >= entClose
		if took {
			e = s.popLocked()
			if e.kind == entOpaque {
				s.raw, s.rawReason = true, e.reason
			}
		}
		s.mu.Unlock()
		if took {
			return s.noReply(&e)
		}
		if s.rr.Reader().Buffered() == 0 {
			if err := s.waitReply(); err != nil {
				return err
			}
			continue
		}
		rep, err := s.rr.Next()
		if err != nil {
			return s.upstreamFailed(err, nil)
		}
		if err := s.reply(rep); err != nil {
			return err
		}
	}
}

// waitReply waits until the upstream has bytes or the frontend pushed an
// entry that needs no reply. Only this wait is cut short with a read
// deadline: it happens with nothing buffered and outside the reply
// reader, so neither the buffered reader nor the reply reader keeps the
// timeout.
func (s *session) waitReply() error {
	s.mu.Lock()
	if len(s.fifo) > 0 && s.fifo[0].kind >= entClose {
		s.mu.Unlock()
		return nil
	}
	s.idle = true
	s.mu.Unlock()
	_, err := s.rr.Reader().Peek(1)
	s.mu.Lock()
	s.idle = false
	if s.woken {
		s.woken = false
		_ = s.upstream.SetReadDeadline(time.Time{})
		// The upstream's end can beat the wake: act on the pushed entry
		// first; a reply still needed then fails the read again.
		err = nil
	}
	s.mu.Unlock()
	return err
}

// noReply acts on an entry that needs no reply.
func (s *session) noReply(e *entry) error {
	if e.kind == entOpaque {
		if e.hasTok {
			s.done(e, OutcomePassthrough, e.reason)
		}
		return s.rawDown(nil)
	}
	if e.hasTok {
		s.done(e, OutcomeClosed, "")
	}
	_, _ = s.cw.Write(e.line)
	_ = s.cw.Flush()
	return errEnded
}

// reply acts on the top-level frame rep at the head of the stream.
func (s *session) reply(rep resp.Reply) error {
	s.mu.Lock()
	if s.closed {
		// Terminate or the guard is closing: the replies lost there are
		// not relayed, nor is the upstream closed before the commands
		// forwarded have reached it.
		s.mu.Unlock()
		if err := s.rr.Copy(io.Discard); err != nil {
			return errEnded
		}
		return nil
	}
	if rep.Type == '>' {
		// A push answers no command.
		s.mu.Unlock()
		return s.relayFrame()
	}
	if rep.Type == '|' {
		// An attribute decorates the next frame: drop it with a reply
		// that is not relayed.
		drop := len(s.fifo) > 0 && s.fifo[0].kind == entCmd && s.fifo[0].mode != modeForward
		s.mu.Unlock()
		if drop {
			return s.discardFrame(nil)
		}
		return s.relayFrame()
	}
	if len(s.fifo) == 0 {
		s.raw, s.rawReason = true, passUnsolicited
		s.mu.Unlock()
		if s.carriesNonce(rep) {
			return errEnded
		}
		s.report(unsolicitedDetail)
		return s.rawDown(s.rr.Copy)
	}
	head := &s.fifo[0]
	switch head.kind {
	case entRun:
		if head.protoUnknown {
			s.proto, head.protoUnknown = 0, false
		}
		if head.n--; head.n == 0 {
			s.popLocked()
		}
		s.mu.Unlock()
		return s.forwardReply(rep, nil)
	case entCmd:
		e := s.popLocked()
		s.mu.Unlock()
		return s.cmdReply(rep, &e)
	}
	// An entry that needs no reply was pushed while this frame arrived,
	// so the frame answers no command.
	e := s.popLocked()
	if e.kind == entOpaque {
		s.raw, s.rawReason = true, e.reason
		s.mu.Unlock()
		if e.hasTok {
			s.done(&e, OutcomePassthrough, e.reason)
		}
		if s.carriesNonce(rep) {
			return errEnded
		}
		return s.rawDown(s.rr.Copy)
	}
	s.mu.Unlock()
	_ = s.rr.Copy(io.Discard)
	return s.noReply(&e)
}

// carriesNonce reports, and fails the connection, when a reply that answers
// no substitute names the substitute: a reply has moved position.
func (s *session) carriesNonce(rep resp.Reply) bool {
	if rep.IsError() && bytes.Contains(rep.Text, s.name) {
		s.fail(errOrderLost)
		return true
	}
	return false
}

// forwardReply relays the reply of a run entry (e nil) or a forwarded
// command, unless it carries the nonce: then a reply has moved position.
func (s *session) forwardReply(rep resp.Reply, e *entry) error {
	if s.carriesNonce(rep) {
		if e != nil {
			s.done(e, OutcomeClosed, "")
		}
		return errEnded
	}
	if e != nil && e.class == resp.ClassHello {
		switch {
		case rep.Type == '%':
			s.proto = 3
		case rep.Type == '*':
			s.proto = 2
		case !rep.IsError():
			// +QUEUED: inside MULTI the switch happens, or fails, at EXEC.
			s.proto = 0
		}
	}
	if e != nil && e.class == resp.ClassReset && rep.Type == '+' && string(rep.Text) == "RESET" {
		s.proto = 2
	}
	w := io.Writer(s.cw)
	if rep.IsError() && len(rep.Text) == resp.MaxErrorText {
		// The text runs past what was checked: look for the name as it
		// streams, so it never reaches the client.
		w = &nonceFilter{s: s}
	}
	if err := s.rr.Copy(w); err != nil {
		if errors.Is(err, errEnded) {
			if e != nil {
				s.done(e, OutcomeClosed, "")
			}
			return err
		}
		if f, ok := w.(*nonceFilter); ok {
			// The bytes before a framing error go out as read; a name
			// cannot run on past the CR or LF that broke the frame.
			_, _ = s.cw.Write(f.held())
		}
		return s.upstreamFailed(err, e)
	}
	if e != nil {
		s.done(e, OutcomeReplied, "")
	}
	return nil
}

// cmdReply acts on the reply to an inspected command's entry e, which the
// backend has taken from the FIFO and must settle.
func (s *session) cmdReply(rep resp.Reply, e *entry) error {
	switch e.mode {
	case modeForward:
		return s.forwardReply(rep, e)
	case modeDropAfter:
		_ = s.rr.Copy(io.Discard)
		s.done(e, OutcomeDropped, "")
		return errEnded
	}
	var ok bool
	var out []byte
	switch e.mode {
	case modeSwapErr:
		ok = rep.IsError() && bytes.Contains(rep.Text, s.name)
	case modeSwapDiscard:
		// A refused DISCARD standing in for EXEC may leave MULTI open,
		// which the client must not be told is over; the client's own
		// DISCARD would have been refused the same way. An error naming
		// the nonce answered a substitute: a reply has moved position.
		ok = isOK(rep) || rep.IsError() && !bytes.Contains(rep.Text, s.name) && (e.class == resp.ClassDiscard || noMulti(rep))
	case modeWatchAbort:
		switch {
		case isOK(rep):
			ok = true
			switch s.proto {
			case 2:
				out = []byte(resp.NullArray)
			case 3:
				out = []byte(resp.Null)
			default:
				e.notApplied = true
				s.done(e, OutcomeClosed, "")
				s.fail(errProtocolUnknown)
				return errEnded
			}
		case rep.IsError() && string(rep.Text) == discardWithoutMulti:
			// No MULTI was open: answer as the server answers EXEC then.
			ok, out, e.notApplied = true, []byte(resp.ExecWithoutMulti), true
		case rep.Type == '-' && bytes.HasPrefix(rep.Text, noAuth):
			// Before AUTH the server aborts EXEC with the error that
			// refused it; a simple error's text holds no CR or LF.
			ok, e.notApplied = true, true
			out = resp.ErrorLine("EXECABORT", "Transaction discarded because of: "+string(rep.Text))
		}
	}
	if !ok {
		// The aborted EXEC reached neither the server nor the client.
		e.notApplied = e.notApplied || e.mode == modeWatchAbort
		s.done(e, OutcomeClosed, "")
		s.fail(errMismatch)
		return errEnded
	}
	if err := s.discardFrame(e); err != nil {
		return err
	}
	if e.err != nil {
		out = resp.ErrorLine(e.err.Code, e.err.Message)
	}
	if _, err := s.cw.Write(out); err != nil {
		s.done(e, OutcomeClosed, "")
		return err
	}
	s.done(e, OutcomeSwapped, "")
	return nil
}

func isOK(rep resp.Reply) bool { return rep.Type == '+' && string(rep.Text) == "OK" }

// noMulti reports whether an error answering DISCARD shows that no MULTI
// is open: DISCARD without MULTI, or NOAUTH, as a connection that has not
// authenticated cannot have opened one. Other refusals, such as NOPERM,
// leave an open MULTI open.
func noMulti(rep resp.Reply) bool {
	return rep.IsError() && (string(rep.Text) == discardWithoutMulti || bytes.HasPrefix(rep.Text, noAuth))
}

const discardWithoutMulti = "ERR DISCARD without MULTI"

var noAuth = []byte("NOAUTH ")

// relayFrame relays a frame that answers no command.
func (s *session) relayFrame() error {
	if err := s.rr.Copy(s.cw); err != nil {
		return s.upstreamFailed(err, nil)
	}
	return nil
}

// discardFrame drops the frame at the head of the stream; e is the entry
// it belongs to, settled on failure.
func (s *session) discardFrame(e *entry) error {
	if err := s.rr.Copy(io.Discard); err != nil {
		return s.upstreamFailed(err, e)
	}
	return nil
}

// upstreamFailed handles a reply-reader error. owned is the entry whose
// reply was being read, if any; it is settled here. A framing error makes
// the connection raw when no substituted reply, drop or close is pending,
// and closes it otherwise.
func (s *session) upstreamFailed(err error, owned *entry) error {
	var fe *resp.FrameError
	if !errors.As(err, &fe) {
		if owned != nil {
			s.done(owned, OutcomeClosed, "")
		}
		return err
	}
	s.mu.Lock()
	if s.closed {
		// Terminate or the guard is closing: nothing more is relayed.
		s.mu.Unlock()
		if owned != nil {
			s.done(owned, OutcomeClosed, "")
		}
		return errEnded
	}
	pending := owned != nil && owned.mode != modeForward
	for i := range s.fifo {
		if k := s.fifo[i].kind; k == entClose || k == entCmd && s.fifo[i].mode != modeForward {
			pending = true
		}
	}
	if pending {
		s.mu.Unlock()
		if owned != nil {
			s.done(owned, OutcomeClosed, "")
		}
		s.fail(errors.New(framingDetail(fe.Reason, true)))
		return errEnded
	}
	s.raw, s.rawReason = true, passFraming
	rest := s.takeAllLocked()
	s.mu.Unlock()
	if owned != nil {
		s.done(owned, OutcomePassthrough, passFraming)
	}
	s.settle(rest, OutcomePassthrough, passFraming)
	s.report(framingDetail(fe.Reason, false))
	return s.rawDown(nil)
}

// rawDown relays the upstream's bytes to the client uninspected from now
// on. first, when set, relays the frame Next described first; bytes it
// cannot frame are relayed raw like the rest.
func (s *session) rawDown(first func(io.Writer) error) error {
	w := &nonceFilter{s: s}
	if first != nil {
		var fe *resp.FrameError
		if err := first(w); err != nil && !errors.As(err, &fe) {
			return err
		}
	}
	if err := s.cw.Flush(); err != nil {
		return err
	}
	r := s.rr.Reader()
	for {
		if len(w.held()) > 0 && r.Buffered() == 0 {
			// Nothing says the stream ends its last message in CRLF (a
			// full resync payload does not): do not hold a tail for long.
			_ = s.upstream.SetReadDeadline(time.Now().Add(nameWait))
			_, err := r.Peek(1)
			_ = s.upstream.SetReadDeadline(time.Time{})
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if err := w.release(); err != nil {
					return err
				}
			}
		}
		if _, err := r.Peek(1); err != nil {
			if w.release() == nil && errors.Is(err, io.EOF) {
				return io.EOF
			}
			return err
		}
		p, _ := r.Peek(r.Buffered())
		if _, err := w.Write(p); err != nil {
			return err
		}
		_, _ = r.Discard(len(p))
	}
}

// nonceFilter passes the raw upstream stream to the client and ends the
// connection where it names the substitute command, which only a server
// out of step with its requests can send there. It holds back a tail of
// each write that could begin the name until later bytes rule it out or
// release passes it on; a released tail is still matched, so the client
// never receives the whole name.
type nonceFilter struct {
	s    *session
	buf  []byte // the tail that could begin the name
	sent int    // how much of buf release has passed on
}

func (f *nonceFilter) Write(p []byte) (int, error) {
	name := f.s.name
	f.buf = append(f.buf, p...)
	if bytes.Contains(f.buf, name) {
		f.s.fail(errOrderLost)
		return 0, errEnded
	}
	keep := min(len(f.buf), len(name)-1)
	for keep > 0 && !bytes.HasPrefix(name, f.buf[len(f.buf)-keep:]) {
		keep--
	}
	cut := len(f.buf) - keep
	if cut > f.sent {
		if _, err := f.s.cw.Write(f.buf[f.sent:cut]); err != nil {
			return 0, err
		}
		f.sent = cut
	}
	f.sent -= cut
	f.buf = f.buf[:copy(f.buf, f.buf[cut:])]
	return len(p), f.s.cw.Flush()
}

// held returns the bytes held back.
func (f *nonceFilter) held() []byte { return f.buf[f.sent:] }

// release passes on the bytes held back.
func (f *nonceFilter) release() error {
	if _, err := f.s.cw.Write(f.held()); err != nil {
		return err
	}
	f.sent = len(f.buf)
	return f.s.cw.Flush()
}

// upstreamWriter is the upstream connection as the frontend writes to it:
// it records whether a write failed, which tells a server that stopped
// reading from a client that failed.
type upstreamWriter struct {
	net.Conn
	failed bool
}

func (w *upstreamWriter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if err != nil {
		w.failed = true
	}
	return n, err
}
