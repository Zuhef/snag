package pg

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// Frontend and backend message types the relay looks at.
const (
	msgQuery        = 'Q'
	msgParse        = 'P'
	msgBind         = 'B'
	msgExecute      = 'E'
	msgClose        = 'C'
	msgSync         = 'S'
	msgTerminate    = 'X'
	msgFunctionCall = 'F'
	msgReady        = 'Z'
	msgError        = 'E'
	msgComplete     = 'C'
	msgNotice       = 'N'
	msgNotify       = 'A'
	msgParamStatus  = 'S'
	msgAuth         = 'R'
)

const (
	// bindPrefixLen is how much of a Bind message is read to find the
	// portal and statement names; the rest (parameters) is streamed.
	bindPrefixLen = 8 << 10
	// maxBackendInspect is the largest backend message the relay buffers
	// to inspect; larger ones stream straight through.
	maxBackendInspect = 1 << 20
	// maxPending bounds outstanding substitutions per connection. A
	// pipeline can queue many faulted segments before the server answers
	// any, so live entries are never evicted: once the bound is reached,
	// further statements are forwarded without consulting the injector
	// until responses drain the queue.
	maxPending = 1024
)

// pendingFault is a substituted statement whose upstream error will be
// replaced by a synthetic one.
type pendingFault struct {
	nonce  uint64 // the nonce's sequence number (see nextNonce)
	errMsg []byte // encoded synthetic ErrorResponse
	commit bool   // substitute was "ROLLBACK; SELECT '<nonce>'::int4"
	// seg is the ordinal of the ReadyForQuery that closes the
	// substitute's segment. Once that ReadyForQuery has been seen, the
	// substitute either raised its error or was skipped by the server.
	seg uint64
}

// session is one relayed client connection after the startup packet.
//
// Two goroutines run per session. The frontend goroutine reads client
// messages and is the only writer to the upstream. The backend goroutine
// reads upstream messages and is the main writer to the client; the
// frontend writes to the client only to end the session (FATAL errors),
// under cwmu.
type session struct {
	ctx      context.Context // ends with the session
	cancel   context.CancelFunc
	inj      Injector
	opts     *Options
	log      *slog.Logger
	id       uint64
	client   net.Conn
	upstream net.Conn

	cr         *frameReader  // client reader, frontend goroutine only
	uw         *bufio.Writer // upstream writer, frontend goroutine only
	ur         *frameReader  // upstream reader, backend goroutine only
	cw         *bufio.Writer // client writer, guarded by cwmu
	cwmu       sync.Mutex
	clientDone bool // guarded by cwmu: a FATAL was sent, write nothing more

	ready  atomic.Bool   // first ReadyForQuery seen: authentication is over
	status atomic.Uint32 // last ReadyForQuery transaction status byte

	pmu     sync.Mutex
	pending []pendingFault // in the order the server answers them
	commits int            // entries with commit set

	// Frontend goroutine state.
	stmts       *sqlCache // prepared statement name -> SQL
	portals     *sqlCache // portal name -> SQL
	discarding  bool      // after a substituted Execute: drop until Sync
	noncePrefix string
	nonceSeq    uint64
	// rfqSent counts the ReadyForQuery messages the server will send for
	// what has been forwarded: one for the login, one per Query, Sync and
	// FunctionCall.
	rfqSent uint64

	// Backend goroutine state: a CommandComplete "ROLLBACK" held back
	// while a COMMIT substitution is outstanding, and the number of
	// ReadyForQuery messages received.
	held    []byte
	rfqSeen uint64

	// Backend goroutine state for explaining a SCRAM channel binding
	// failure: authTLS is set on a TLS client leg until AuthenticationOk,
	// saslPlus once the server offered SCRAM-SHA-256-PLUS, bindingFailed
	// once an ErrorResponse 28000 followed.
	authTLS       bool
	saslPlus      bool
	bindingFailed bool
}

func newSession(ctx context.Context, r *Relay, id uint64, cl *clientLeg, upstream net.Conn) *session {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	ctx, cancel := context.WithCancel(ctx)
	s := &session{
		ctx:         ctx,
		cancel:      cancel,
		inj:         r.inj,
		opts:        &r.opts,
		log:         r.opts.Logger.With("conn_id", id),
		id:          id,
		client:      cl.conn,
		upstream:    upstream,
		cr:          cl.cr,
		cw:          cl.cw,
		authTLS:     cl.tls,
		uw:          bufio.NewWriterSize(upstream, 32<<10),
		ur:          newFrameReader(bufio.NewReaderSize(upstream, 32<<10)),
		stmts:       newSQLCache(r.opts.MaxStatements, r.opts.MaxStatementBytes),
		portals:     newSQLCache(r.opts.MaxStatements, r.opts.MaxStatementBytes),
		noncePrefix: "snag_" + hex.EncodeToString(rnd[:]) + "_",
		rfqSent:     1,
	}
	s.status.Store('I')
	return s
}

// errFaultClosed reports that an injected fault closed the session.
var errFaultClosed = errors.New("pg: session closed by injected fault")

// errChannelBinding explains a login that failed because the client bound
// SCRAM to the relay's certificate (see session.onAuth).
var errChannelBinding = errors.New("authentication failed; the server offers SCRAM-SHA-256-PLUS, whose channel binding cannot pass TLS termination (client: channel_binding=disable)")

// run relays until either side ends, then tears both connections down.
func (s *session) run() error {
	defer s.cancel()
	bdone := make(chan error, 1)
	go func() {
		err := s.backend()
		s.flushClient()
		// The upstream is gone or unusable: end delays in progress, fail
		// pending upstream writes, and unblock the frontend if the client
		// keeps the connection open.
		s.cancel()
		s.upstream.Close()
		_ = s.client.SetReadDeadline(deadlineSoon())
		bdone <- err
	}()
	ferr := s.frontend()
	_ = s.uw.Flush()
	s.upstream.Close()
	// The client is done sending. If it also stopped reading, a backend
	// blocked writing to it must not wait forever.
	_ = s.client.SetWriteDeadline(deadlineSoon())
	berr := <-bdone
	lingerClose(s.client)
	if s.bindingFailed {
		return errChannelBinding
	}
	if !benign(ferr) {
		return ferr
	}
	if !benign(berr) {
		return berr
	}
	return nil
}

// benign reports whether err is an ordinary end of a connection.
func benign(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// ---- frontend: client -> upstream ----

func (s *session) frontend() error {
	for {
		if !s.cr.buffered() {
			if err := s.uw.Flush(); err != nil {
				return err
			}
		}
		typ, n, err := s.cr.next()
		if err != nil {
			if errors.Is(err, errFrameLength) {
				s.fatal(ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "invalid message length"})
			}
			return err
		}
		// Count the ReadyForQuery messages the forwarded traffic will
		// produce. Messages dropped while discarding produce none; a Sync
		// is always forwarded.
		if typ == msgSync || (typ == msgQuery || typ == msgFunctionCall) && !s.discarding {
			s.rfqSent++
		}
		if !s.ready.Load() {
			// Authentication: relay untouched and uninspected.
			if err := s.forward(typ, n); err != nil {
				return err
			}
			continue
		}
		if s.discarding {
			switch typ {
			case msgSync:
				s.discarding = false
				err = s.forward(typ, n)
			case msgTerminate:
				return s.forward(typ, n)
			default:
				err = s.cr.discard(n)
			}
			if err != nil {
				return err
			}
			continue
		}
		switch typ {
		case msgQuery:
			err = s.onQuery(n)
		case msgParse:
			err = s.onParse(n)
		case msgBind:
			err = s.onBind(n)
		case msgExecute:
			err = s.onExecute(n)
		case msgClose:
			err = s.onClose(n)
		case msgTerminate:
			return s.forward(typ, n)
		default:
			err = s.forward(typ, n)
		}
		if err != nil {
			return err
		}
	}
}

// forward streams the current client message to the upstream unchanged.
func (s *session) forward(typ byte, n int) error {
	if err := writeHeader(s.uw, typ, n); err != nil {
		return err
	}
	return s.cr.copyBody(s.uw, n)
}

func (s *session) onQuery(n int) error {
	if n > s.opts.MaxInspectBytes {
		return s.forward(msgQuery, n)
	}
	body, err := s.cr.readBody(n)
	if err != nil {
		return err
	}
	sql, _, ok := cstring(body)
	if !ok || s.pendingFull() {
		return writeMessage(s.uw, msgQuery, body)
	}
	f, err := s.consult(sql)
	if err != nil {
		return err
	}
	if f == nil || f.Error == nil {
		return writeMessage(s.uw, msgQuery, body)
	}
	nonce, seq := s.nextNonce()
	if isCommit(sql) {
		// A failed COMMIT ends the transaction. Roll back for real and
		// make the error come from a statement after the ROLLBACK, so the
		// server ends idle exactly as it would after a failed commit.
		s.addPending(pendingFault{nonce: seq, errMsg: encodeError(*f.Error, "ERROR"), commit: true, seg: s.rfqSent})
		return s.sendQuery("ROLLBACK; SELECT '" + nonce + "'::pg_catalog.int4")
	}
	// A lone unknown identifier is a syntax error raised before any
	// execution, in every transaction state, naming the nonce.
	s.addPending(pendingFault{nonce: seq, errMsg: encodeError(*f.Error, "ERROR"), seg: s.rfqSent})
	return s.sendQuery(nonce)
}

func (s *session) onParse(n int) error {
	if n > s.opts.MaxInspectBytes {
		prefix, err := s.forwardPrefix(msgParse, n)
		if err != nil {
			return err
		}
		if name, _, ok := cstring(prefix); ok {
			s.stmts.del(name)
		}
		return nil
	}
	body, err := s.cr.readBody(n)
	if err != nil {
		return err
	}
	if name, rest, ok := cstring(body); ok {
		if sql, _, ok := cstring(rest); ok {
			s.stmts.put(name, sql)
		} else {
			s.stmts.del(name)
		}
	}
	return writeMessage(s.uw, msgParse, body)
}

func (s *session) onBind(n int) error {
	prefix, err := s.forwardPrefix(msgBind, n)
	if err != nil {
		return err
	}
	portal, rest, ok := cstring(prefix)
	if !ok {
		return nil
	}
	stmt, _, ok := cstring(rest)
	if !ok {
		s.portals.del(portal)
		return nil
	}
	if sql, ok := s.stmts.get(stmt); ok {
		s.portals.put(portal, sql)
	} else {
		s.portals.del(portal)
	}
	return nil
}

func (s *session) onClose(n int) error {
	if n > maxBackendInspect {
		return s.forward(msgClose, n)
	}
	body, err := s.cr.readBody(n)
	if err != nil {
		return err
	}
	if len(body) > 0 {
		if name, _, ok := cstring(body[1:]); ok {
			switch body[0] {
			case 'S':
				s.stmts.del(name)
			case 'P':
				s.portals.del(name)
			}
		}
	}
	return writeMessage(s.uw, msgClose, body)
}

func (s *session) onExecute(n int) error {
	if n > maxBackendInspect {
		return s.forward(msgExecute, n)
	}
	body, err := s.cr.readBody(n)
	if err != nil {
		return err
	}
	portal, _, ok := cstring(body)
	sql, known := s.portals.get(portal)
	if !ok || !known {
		return writeMessage(s.uw, msgExecute, body)
	}
	// One decision per statement execution: further row-limited Executes
	// of the same portal continue that execution and are not consulted.
	s.portals.del(portal)
	if s.pendingFull() {
		return writeMessage(s.uw, msgExecute, body)
	}
	f, err := s.consult(sql)
	if err != nil {
		return err
	}
	if f == nil || f.Error == nil {
		return writeMessage(s.uw, msgExecute, body)
	}
	// Executing a portal that does not exist fails at exactly this
	// position in the pipeline, in every transaction state, and the error
	// names the nonce. The server then skips to Sync, aborting the
	// implicit or explicit transaction like a real failure would; the
	// relay drops the client's messages up to Sync so none of them run.
	nonce, seq := s.nextNonce()
	// The segment ends at the client's next Sync.
	s.addPending(pendingFault{nonce: seq, errMsg: encodeError(*f.Error, "ERROR"), seg: s.rfqSent + 1})
	b, err := (&pgproto3.Execute{Portal: nonce}).Encode(nil)
	if err != nil {
		return err
	}
	if _, err := s.uw.Write(b); err != nil {
		return err
	}
	s.discarding = true
	return nil
}

// consult asks the injector about a statement and applies delay and
// session-ending faults. The statement is to be replaced by an error when
// the returned fault has Error set, and forwarded otherwise. A non-nil
// error means the session must end.
func (s *session) consult(sql string) (*Fault, error) {
	st := byte(s.status.Load())
	f := s.inj.Statement(s.id, sql, st == 'T' || st == 'E')
	if f == nil {
		return nil, nil
	}
	if f.Delay > 0 {
		if err := s.uw.Flush(); err != nil {
			return nil, err
		}
		if err := sleepCtx(s.ctx, f.Delay); err != nil {
			return nil, err
		}
	}
	if f.Terminate {
		s.fatal(adminShutdown())
		return nil, errFaultClosed
	}
	if f.Error != nil && isFatalSeverity(f.Error.Severity) {
		s.fatal(*f.Error)
		return nil, errFaultClosed
	}
	return f, nil
}

func isFatalSeverity(sev string) bool {
	return strings.EqualFold(sev, "FATAL") || strings.EqualFold(sev, "PANIC")
}

// fatal sends a FATAL error to the client, after which nothing else is
// written to it, and tells the upstream the session is over.
func (s *session) fatal(spec ErrorSpec) {
	if spec.Severity == "" || !isFatalSeverity(spec.Severity) {
		spec.Severity = "FATAL"
	}
	s.cwmu.Lock()
	if !s.clientDone {
		_, _ = s.cw.Write(encodeError(spec, "FATAL"))
		_ = s.cw.Flush()
		s.clientDone = true
	}
	s.cwmu.Unlock()
	_ = writeMessage(s.uw, msgTerminate, nil)
	_ = s.uw.Flush()
}

func (s *session) sendQuery(sql string) error {
	b, err := (&pgproto3.Query{String: sql}).Encode(nil)
	if err != nil {
		return err
	}
	_, err = s.uw.Write(b)
	return err
}

// forwardPrefix reads up to bindPrefixLen bytes of the current message,
// forwards the whole message and returns the prefix.
func (s *session) forwardPrefix(typ byte, n int) ([]byte, error) {
	prefix, err := s.cr.readBody(min(n, bindPrefixLen))
	if err != nil {
		return nil, err
	}
	if err := writeHeader(s.uw, typ, n); err != nil {
		return nil, err
	}
	if _, err := s.uw.Write(prefix); err != nil {
		return nil, err
	}
	return prefix, s.cr.copyBody(s.uw, n-len(prefix))
}

// nextNonce returns a fresh nonce. The trailing "z" terminates the
// sequence number so no nonce is a prefix of another, which lets the
// relay find it in error messages without relying on the quote
// characters of the server's message language. It also returns the
// sequence number, which identifies the nonce in the pending queue.
func (s *session) nextNonce() (string, uint64) {
	s.nonceSeq++
	return s.noncePrefix + strconv.FormatUint(s.nonceSeq, 10) + "z", s.nonceSeq
}

// pendingFull reports whether no further substitution can be tracked
// right now; the statement is then forwarded without consulting the
// injector.
func (s *session) pendingFull() bool {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return len(s.pending) >= maxPending
}

func (s *session) addPending(p pendingFault) {
	s.pmu.Lock()
	s.pending = append(s.pending, p)
	if p.commit {
		s.commits++
	}
	s.pmu.Unlock()
}

// dropPendingLocked removes the first n entries. Caller holds pmu.
func (s *session) dropPendingLocked(n int) {
	for _, p := range s.pending[:n] {
		if p.commit {
			s.commits--
		}
	}
	rest := copy(s.pending, s.pending[n:])
	clear(s.pending[rest:])
	s.pending = s.pending[:rest]
}

// takePending removes and returns the oldest pending fault whose nonce
// appears in msg. Older entries are dropped too: the server answers in
// order, so they were skipped and will never surface.
//
// msg (up to maxBackendInspect bytes, and its content partly chosen by
// the client) is scanned once for the nonce prefix; each nonce found is
// looked up by sequence number in the queue, which is in nonce order
// because only the frontend goroutine adds to it, in the order it draws
// nonces. The cost is linear in len(msg), whatever the queue length.
func (s *session) takePending(msg string) (pendingFault, bool) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	best := -1
	for off := 0; best != 0; {
		i := strings.Index(msg[off:], s.noncePrefix)
		if i < 0 {
			break
		}
		start := off + i + len(s.noncePrefix)
		off += i + 1
		seq, ok := parseNonceSeq(msg[start:])
		if !ok {
			continue
		}
		k, found := slices.BinarySearchFunc(s.pending, seq, func(p pendingFault, seq uint64) int {
			return cmp.Compare(p.nonce, seq)
		})
		if found && (best < 0 || k < best) {
			best = k
		}
	}
	if best < 0 {
		return pendingFault{}, false
	}
	p := s.pending[best]
	s.dropPendingLocked(best + 1)
	return p, true
}

// parseNonceSeq parses the sequence number that follows the nonce prefix
// in s: decimal digits as strconv.FormatUint writes them (no leading
// zero), terminated by "z".
func parseNonceSeq(s string) (uint64, bool) {
	n := 0
	for n < len(s) && n <= 20 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n == 0 || n >= len(s) || s[n] != 'z' || s[0] == '0' {
		return 0, false
	}
	seq, err := strconv.ParseUint(s[:n], 10, 64)
	return seq, err == nil
}

// prunePending drops substitutes whose segment the server has closed
// with ReadyForQuery number seen without raising their error.
func (s *session) prunePending(seen uint64) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	n := 0
	for n < len(s.pending) && s.pending[n].seg <= seen {
		n++
	}
	if n > 0 {
		s.dropPendingLocked(n)
	}
}

func (s *session) commitPending() bool {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return s.commits > 0
}

// ---- backend: upstream -> client ----

func (s *session) backend() error {
	for {
		if !s.ur.buffered() {
			s.flushClient()
		}
		typ, n, err := s.ur.next()
		if err != nil {
			if errors.Is(err, errFrameLength) {
				s.log.Warn("pg: invalid message from upstream", "err", err)
			}
			return err
		}
		switch {
		case s.authTLS && !s.ready.Load() && (typ == msgAuth || typ == msgError && s.saslPlus && n <= maxBackendInspect):
			if err := s.onAuth(typ, n); err != nil {
				return err
			}
		case typ == msgReady && n == 1:
			body, err := s.ur.readBody(n)
			if err != nil {
				return err
			}
			s.status.Store(uint32(body[0]))
			s.ready.Store(true)
			s.rfqSeen++
			s.prunePending(s.rfqSeen)
			err = s.toClient(func(w *bufio.Writer) error {
				if err := s.releaseHeld(w); err != nil {
					return err
				}
				return writeMessage(w, typ, body)
			})
			if err != nil {
				return err
			}
		case typ == msgError && n <= maxBackendInspect && s.ready.Load():
			body, err := s.ur.readBody(n)
			if err != nil {
				return err
			}
			if err := s.onUpstreamError(body); err != nil {
				return err
			}
		case typ == msgComplete && n <= maxBackendInspect && s.commitPending():
			body, err := s.ur.readBody(n)
			if err != nil {
				return err
			}
			hold := string(body) == "ROLLBACK\x00"
			err = s.toClient(func(w *bufio.Writer) error {
				if err := s.releaseHeld(w); err != nil {
					return err
				}
				if hold {
					s.held = append(s.held[:0], body...)
					return nil
				}
				return writeMessage(w, typ, body)
			})
			if err != nil {
				return err
			}
		case typ == msgNotice || typ == msgNotify || typ == msgParamStatus:
			// Asynchronous messages may pass a held CommandComplete.
			if err := s.toClient(func(w *bufio.Writer) error { return s.streamTo(w, typ, n) }); err != nil {
				return err
			}
		default:
			err := s.toClient(func(w *bufio.Writer) error {
				if err := s.releaseHeld(w); err != nil {
					return err
				}
				return s.streamTo(w, typ, n)
			})
			if err != nil {
				return err
			}
		}
	}
}

// maxSASLList is the largest AuthenticationSASL mechanism list read.
const maxSASLList = 1 << 10

// onAuth relays an authentication message of a TLS client leg. It reads
// only the authentication code, the mechanism list of AuthenticationSASL
// and the SQLSTATE of an ErrorResponse: a 28000 after the server offered
// SCRAM-SHA-256-PLUS is the server rejecting a channel binding made to the
// relay's certificate. SASL data in either direction is never read.
func (s *session) onAuth(typ byte, n int) error {
	if typ == msgError {
		body, err := s.ur.readBody(n)
		if err != nil {
			return err
		}
		var er pgproto3.ErrorResponse
		s.bindingFailed = s.bindingFailed || er.Decode(body) == nil && er.Code == "28000"
		return s.toClient(func(w *bufio.Writer) error { return writeMessage(w, typ, body) })
	}
	if b, err := s.ur.peek(min(n, 4)); err == nil && len(b) == 4 {
		switch binary.BigEndian.Uint32(b) {
		case 0: // AuthenticationOk: later errors are not about the binding
			s.authTLS = false
		case 10: // AuthenticationSASL
			if n <= 4+maxSASLList {
				if b, err := s.ur.peek(n); err == nil {
					s.saslPlus = saslOffersPlus(b[4:])
				}
			}
		}
	}
	return s.toClient(func(w *bufio.Writer) error { return s.streamTo(w, typ, n) })
}

// saslOffersPlus reports whether list, an AuthenticationSASL mechanism
// list (NUL-terminated names, then an empty one), names
// SCRAM-SHA-256-PLUS. A list over maxSASLList bytes or malformed counts
// as no.
func saslOffersPlus(list []byte) bool {
	if len(list) > maxSASLList {
		return false
	}
	plus := false
	for {
		i := bytes.IndexByte(list, 0)
		switch {
		case i < 0:
			return false
		case i == 0:
			return plus && len(list) == 1
		}
		plus = plus || string(list[:i]) == "SCRAM-SHA-256-PLUS"
		list = list[i+1:]
	}
}

// onUpstreamError swaps the error raised by a substitute statement for
// the synthetic one and forwards every other error unchanged.
func (s *session) onUpstreamError(body []byte) error {
	var er pgproto3.ErrorResponse
	var p pendingFault
	matched := false
	if er.Decode(body) == nil && er.Message != "" {
		p, matched = s.takePending(er.Message)
	}
	return s.toClient(func(w *bufio.Writer) error {
		if matched {
			if p.commit && s.held != nil {
				// The ROLLBACK's CommandComplete belongs to the substitute.
				s.held = nil
			}
			if err := s.releaseHeld(w); err != nil {
				return err
			}
			_, err := w.Write(p.errMsg)
			return err
		}
		if err := s.releaseHeld(w); err != nil {
			return err
		}
		return writeMessage(w, msgError, body)
	})
}

// releaseHeld writes a held CommandComplete. Caller holds cwmu.
func (s *session) releaseHeld(w *bufio.Writer) error {
	if s.held == nil {
		return nil
	}
	err := writeMessage(w, msgComplete, s.held)
	s.held = nil
	return err
}

func (s *session) streamTo(w *bufio.Writer, typ byte, n int) error {
	if err := writeHeader(w, typ, n); err != nil {
		return err
	}
	return s.ur.copyBody(w, n)
}

// toClient runs fn with the client writer locked. Once the session sent a
// FATAL error, upstream output is consumed and dropped.
func (s *session) toClient(fn func(w *bufio.Writer) error) error {
	s.cwmu.Lock()
	defer s.cwmu.Unlock()
	if s.clientDone {
		return fn(bufio.NewWriterSize(io.Discard, 16))
	}
	return fn(s.cw)
}

func (s *session) flushClient() {
	s.cwmu.Lock()
	if !s.clientDone {
		_ = s.cw.Flush()
	}
	s.cwmu.Unlock()
}

// ---- helpers ----

// isCommit reports whether sql starts with COMMIT or END (but not COMMIT
// PREPARED), skipping whitespace and comments.
func isCommit(sql string) bool {
	w, rest := firstWord(sql)
	switch strings.ToLower(w) {
	case "end":
		return true
	case "commit":
		next, _ := firstWord(rest)
		return !strings.EqualFold(next, "prepared")
	}
	return false
}

// firstWord returns the first keyword of sql and the text after it.
func firstWord(sql string) (word, rest string) {
	i := 0
	for i < len(sql) {
		c := sql[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			j := strings.IndexByte(sql[i:], '\n')
			if j < 0 {
				return "", ""
			}
			i += j + 1
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			// PostgreSQL block comments nest.
			depth := 0
			for i < len(sql) {
				if strings.HasPrefix(sql[i:], "/*") {
					depth++
					i += 2
				} else if strings.HasPrefix(sql[i:], "*/") {
					depth--
					i += 2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
			if depth != 0 {
				return "", ""
			}
		default:
			j := i
			for j < len(sql) && (sql[j] >= 'a' && sql[j] <= 'z' || sql[j] >= 'A' && sql[j] <= 'Z' || sql[j] == '_') {
				j++
			}
			return sql[i:j], sql[j:]
		}
	}
	return "", ""
}

// sqlCache is a bounded name -> SQL map. When full, arbitrary entries are
// evicted; an evicted statement is simply no longer matched by rules.
type sqlCache struct {
	m          map[string]string
	bytes      int
	maxEntries int
	maxBytes   int
}

func newSQLCache(maxEntries, maxBytes int) *sqlCache {
	return &sqlCache{m: make(map[string]string), maxEntries: maxEntries, maxBytes: maxBytes}
}

func (c *sqlCache) get(k string) (string, bool) {
	v, ok := c.m[k]
	return v, ok
}

func (c *sqlCache) del(k string) {
	if v, ok := c.m[k]; ok {
		c.bytes -= len(k) + len(v)
		delete(c.m, k)
	}
}

func (c *sqlCache) put(k, v string) {
	c.del(k)
	size := len(k) + len(v)
	if size > c.maxBytes {
		return
	}
	for len(c.m) > 0 && (len(c.m) >= c.maxEntries || c.bytes+size > c.maxBytes) {
		for k2 := range c.m {
			c.del(k2)
			break
		}
	}
	c.m[k] = v
	c.bytes += size
}

// deadlineSoon is the read deadline that ends a frontend left waiting on
// a client after the upstream closed.
func deadlineSoon() time.Time { return time.Now().Add(lingerTimeout) }
