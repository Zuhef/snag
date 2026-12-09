package l4

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// Pipe relays bytes between client and upstream, shaping client -> upstream
// bytes with the Up parameters and upstream -> client bytes with the Down
// parameters. src is consulted for every chunk, so parameter changes apply
// to the open connection.
//
// Pipe blocks until the relay ends and always closes both connections
// before returning. A clean end on both sides, or an end caused by a fault
// (reset, data limit, stall timeout), returns a nil error; the reason is in
// Stats.End. Canceling ctx closes both connections and returns ctx.Err().
// An I/O error on either connection is returned as is.
//
// When one side reaches EOF, queued data is delivered first and the other
// side is half-closed with CloseWrite. If the other side does not support
// CloseWrite, both connections are closed.
//
// A read error on one side (for example a TCP reset) is forwarded as an
// abort: the data read from that side before the error is delivered first,
// shaped like the data before an EOF, and then both connections are closed
// with a reset (SetLinger(0), also through wrappers such as *tls.Conn that
// expose NetConn; the wrapped connection is closed first, so a *tls.Conn
// sends no close_notify). The other peer thus sees a reset rather than a
// clean end of stream. Any other I/O error (a failed write or half-close,
// except on the side whose abort is being forwarded) ends the relay at
// once, also with a reset of both connections. Bytes still in the local
// socket send buffer when the reset is sent can be lost, as with any TCP
// reset.
//
// Between two *net.TCPConn, a direction with no shaping writes reads that
// do not fill the read buffer without the internal queue (see fast.go);
// shaping set later applies to the next bytes as it does on the queue.
func Pipe(ctx context.Context, client, upstream net.Conn, src ParamsSource, opts Options) (Stats, error) {
	if client == nil || upstream == nil {
		if client != nil {
			_ = client.Close()
		}
		if upstream != nil {
			_ = upstream.Close()
		}
		return Stats{End: EndError}, errors.New("l4: Pipe needs two connections")
	}
	s := newSession(ctx, client, upstream, src, opts)
	up := s.addLane(Up)
	down := s.addLane(Down)
	up.enableFast(client, upstream, "upstream")
	down.enableFast(upstream, client, "client")
	s.watchContext()

	st := stops{done: s.done}
	var wg sync.WaitGroup
	wg.Add(4)
	go s.pumpIn(&wg, client, up, st, "client")
	go s.pumpOut(&wg, up, upstream, st, "upstream")
	go s.pumpIn(&wg, upstream, down, st, "upstream")
	go s.pumpOut(&wg, down, client, st, "client")
	s.run(&wg)
	up.release()
	down.release()

	stats := s.stats()
	switch s.reason {
	case EndError:
		return stats, s.err
	case EndCanceled:
		return stats, ctx.Err()
	default:
		return stats, nil
	}
}

// pumpIn reads from src and feeds l until EOF, an error or the session end.
func (s *session) pumpIn(wg *sync.WaitGroup, src net.Conn, l *lane, st stops, name string) {
	defer wg.Done()
	rbuf := getBuf(chunkSize)
	defer func() { putBuf(rbuf) }()
	for {
		n, err := src.Read(*rbuf)
		if n > 0 && n < len(*rbuf) {
			if direct, werr := l.writeDirect((*rbuf)[:n]); direct {
				if werr != nil {
					s.connFailed(l.fast.dst, fmt.Errorf("l4: write to %s: %w", l.fast.dstName, werr))
					return
				}
				n = 0
			}
		}
		if n > 0 {
			// Hand over the read buffer itself, or a right-sized copy of a
			// small read so the read buffer can be reused.
			out := rbuf
			if n <= sizeClasses[len(sizeClasses)-2] {
				out = getBuf(n)
				copy(*out, (*rbuf)[:n])
			} else {
				rbuf = getBuf(chunkSize)
			}
			if e := l.enqueue(out, n, st); e != nil {
				putBuf(out)
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				l.closeProducer()
				return
			}
			rerr := fmt.Errorf("l4: read from %s: %w", name, err)
			if s.b == nil {
				s.end(EndError, rerr)
				return
			}
			// A Pipe forwards the abort like an end of stream: the bytes
			// read before it are delivered first, then the session ends and
			// finalize resets the other connection (see pumpOut).
			if !isClosed(s.done) && s.markFailed(src) {
				l.abort = rerr
				l.closeProducer()
			}
			return
		}
	}
}

// pumpOut writes the shaped output of l to dst.
func (s *session) pumpOut(wg *sync.WaitGroup, l *lane, dst net.Conn, st stops, name string) {
	defer wg.Done()
	for {
		piece, err := l.next(st)
		if err != nil {
			switch {
			case errors.Is(err, io.EOF) && l.abort != nil:
				// Everything read before the source failed was delivered.
				s.end(EndError, l.abort)
			case errors.Is(err, io.EOF):
				s.laneEOF(l, dst, st)
			case errors.Is(err, errLimitReached):
				s.limitHit(l.dir)
			}
			return
		}
		n, werr := dst.Write(piece)
		lerr := l.consumed(n)
		if werr != nil {
			s.connFailed(dst, fmt.Errorf("l4: write to %s: %w", name, werr))
			return
		}
		if lerr != nil {
			s.limitHit(l.dir)
			return
		}
	}
}

// laneEOF propagates the end of one direction to dst.
func (s *session) laneEOF(l *lane, dst net.Conn, st stops) {
	if s.b == nil {
		s.connWriteEOF(l, dst, st)
		return
	}
	cw, ok := dst.(closeWriter)
	if !ok {
		s.end(EndEOF, nil)
		return
	}
	if dst == s.a {
		s.applySlowClose(l.timer, st)
		if st.check() != nil {
			return
		}
	}
	if err := cw.CloseWrite(); err != nil {
		s.connFailed(dst, fmt.Errorf("l4: half-close: %w", err))
		return
	}
	if s.lanesDone.Add(1) == 2 {
		s.end(EndEOF, nil)
	}
}

// connWriteEOF handles the end of a wrapped Conn's write direction: either
// the owner closed the Conn (finish the session) or called CloseWrite.
func (s *session) connWriteEOF(l *lane, dst net.Conn, st stops) {
	s.closeMu.Lock()
	closing := s.closeReq
	s.closeMu.Unlock()
	if closing {
		s.end(EndClosed, nil)
		return
	}
	if cw, ok := dst.(closeWriter); ok {
		s.applySlowClose(l.timer, st)
		if st.check() != nil {
			return
		}
		if err := cw.CloseWrite(); err != nil {
			s.end(EndError, fmt.Errorf("l4: half-close: %w", err))
			return
		}
	}
	s.closeMu.Lock()
	s.writeDone = true
	closing = s.closeReq
	s.closeMu.Unlock()
	if closing {
		s.end(EndClosed, nil)
	}
}

// side returns the value that identifies c, a connection of a Pipe, in
// session.failed.
func (s *session) side(c net.Conn) int32 {
	if c == s.b {
		return 2
	}
	return 1
}

// markFailed records src, a connection of a Pipe whose read failed, as the
// failed connection unless another one was recorded first. It reports
// whether src is the recorded connection.
func (s *session) markFailed(src net.Conn) bool {
	side := s.side(src)
	return s.failed.CompareAndSwap(0, side) || s.failed.Load() == side
}

// connFailed handles a write or half-close error on c. In a Pipe, a
// failure of the connection whose abort is already being forwarded leaves
// the session running until the bytes read before the abort are delivered;
// any other failure is recorded and ends the session with err.
func (s *session) connFailed(c net.Conn, err error) {
	if s.b != nil && !isClosed(s.done) {
		side := s.side(c)
		if !s.failed.CompareAndSwap(0, side) && s.failed.Load() == side {
			return
		}
	}
	s.end(EndError, err)
}
