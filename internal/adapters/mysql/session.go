package mysql

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// replyWait bounds the wait for the server's last responses after the
// client stopped sending (a half-close): the server answers what it read,
// then closes.
const replyWait = 30 * time.Second

// testHookEnd, when set by tests, sees the tracker of each session after
// both of its sides ended.
var testHookEnd func(t *tracker)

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

	mu       sync.Mutex
	t        tracker
	wake     chan struct{} // down changed the tracker: up looks again
	authDone chan struct{} // closed when the connection phase ends
	downDone chan struct{} // closed when down returns
	timer    *time.Timer   // run only
}

func newSession(ctx context.Context, r *Relay, client net.Conn, cbr *bufio.Reader, cfr *flushReader, upstream net.Conn, stopU func() bool, shift byte, eff uint32, deadline time.Time) *session {
	_ = upstream.SetReadDeadline(deadline)
	s := &session{
		r: r, ctx: ctx, client: client, upstream: upstream, stopU: stopU,
		cbr: cbr, cr: newFrameReader(cbr),
		uc: connWriter{Conn: upstream}, dw: connWriter{Conn: client},
		shift: shift, t: newTracker(eff, r.opts.MaxOutstanding),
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
	switch {
	case !benign(uerr):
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
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		head, err := s.cbr.Peek(4 + min(n, 6))
		if err != nil {
			return unexpected(err)
		}
		s.mu.Lock()
		v, err := s.t.admit(n, head[3], head[4:])
		s.mu.Unlock()
		switch {
		case err != nil:
			return err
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
	for err == nil {
		if err = writeHeader(s.uw, n, seq); err != nil {
			break
		}
		if err = s.cr.copyBody(s.uw, n); err != nil || !s.cr.chainContinues {
			break
		}
		if n, seq, err = s.cr.readHeader(); err == nil && queued {
			s.mu.Lock()
			s.t.cont(seq, n < maxFragment)
			s.mu.Unlock()
		}
	}
	return err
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
		if _, err := s.ubr.Peek(1); err != nil {
			return s.downEnd(err, true)
		}
		s.mu.Lock()
		opaque := s.t.opaque()
		s.mu.Unlock()
		if opaque {
			return s.rawDown()
		}
		if err := s.relayPacket(); err != nil {
			return err
		}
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
	err = s.t.next(n, seq, p)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	if err != nil {
		return err
	}
	for {
		if err := writeHeader(s.cw, n, seq); err != nil {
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
func (s *session) downEnd(err error, boundary bool) error {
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
