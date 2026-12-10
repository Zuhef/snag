package l4

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Conn is a net.Conn whose reads and writes are shaped. It is created by
// WrapConn; L7 adapters use it to parse a protocol on top of a shaped
// client connection.
//
// Writes are buffered: Write returns once the data is queued, and errors
// from the underlying connection surface on later calls. Close flushes the
// queued writes in the background (bounded by Options.CloseTimeout) and
// then closes the underlying connection; Done reports when that finished.
type Conn struct {
	s  *session
	c  net.Conn
	rl *lane
	wl *lane

	rmu sync.Mutex // serialises Read and owns the read lane consumer
	wmu sync.Mutex // serialises Write and owns the write lane producer

	wclosed   bool // guarded by wmu
	rdl, wdl  *deadline
	closed    chan struct{}
	closeOnce sync.Once
}

var _ net.Conn = (*Conn)(nil)

// WrapConn shapes c. Bytes read from c are shaped with the dirRead
// parameters and bytes written to c with the dirWrite parameters; for a
// client-facing connection that is WrapConn(ctx, c, src, Up, Down, opts).
// Reset and slow-close faults act on c.
//
// The returned Conn owns c, which must not be nil. Canceling ctx closes it
// immediately. The caller must call Close to release its resources.
func WrapConn(ctx context.Context, c net.Conn, src ParamsSource, dirRead, dirWrite Direction, opts Options) *Conn {
	s := newSession(ctx, c, nil, src, opts)
	wc := &Conn{
		s:      s,
		c:      c,
		rl:     s.addLane(dirRead),
		wl:     s.addLane(dirWrite),
		rdl:    newDeadline(),
		wdl:    newDeadline(),
		closed: make(chan struct{}),
	}
	s.watchContext()

	st := stops{done: s.done}
	var wg sync.WaitGroup
	wg.Add(2)
	go s.pumpIn(&wg, c, wc.rl, st, "client")
	go s.pumpOut(&wg, wc.wl, c, st, "client")
	go func() {
		s.run(&wg)
		// The read lane consumer is the owner's Read; only drain its
		// queue here, the current chunk is left to the garbage collector.
		wc.wl.release()
		wc.rl.q.drain()
	}()
	return wc
}

// Read reads shaped bytes from the underlying connection.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	st := stops{done: c.s.done, closed: c.closed, dl: c.rdl.wait()}
	if err := st.check(); err != nil {
		return 0, c.mapErr(err)
	}
	if len(p) == 0 {
		return 0, nil
	}
	piece, err := c.rl.next(st)
	if err != nil {
		if errors.Is(err, errLimitReached) {
			c.s.limitHit(c.rl.dir)
		}
		return 0, c.mapErr(err)
	}
	n := copy(p, piece)
	if c.rl.consumed(n) != nil {
		// Deliver these bytes; the next call reports the closed connection.
		c.s.limitHit(c.rl.dir)
	}
	return n, nil
}

// Write queues p for shaped delivery to the underlying connection.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return 0, net.ErrClosed
	}
	st := stops{done: c.s.done, closed: c.closed, dl: c.wdl.wait()}
	if err := st.check(); err != nil {
		return 0, c.mapErr(err)
	}
	written := 0
	for len(p) > 0 {
		buf := getBuf(min(len(p), chunkSize))
		n := copy(*buf, p)
		if err := c.wl.enqueue(buf, n, st); err != nil {
			putBuf(buf)
			return written, c.mapErr(err)
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite half-closes the connection after the queued writes were
// delivered. The underlying connection is half-closed if it supports it.
func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	if !c.wclosed {
		c.wclosed = true
		c.wl.closeProducer()
	}
	return nil
}

// Close closes the Conn. Pending Read and Write calls return
// net.ErrClosed. Queued writes are still delivered before the underlying
// connection is closed, within Options.CloseTimeout.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		// Request the close before ending the write stream: the writer
		// never sees a write stream ended by Close with the close request
		// unset, which it would take for a CloseWrite and answer with a
		// FIN ahead of the close the owner asked for.
		s := c.s
		s.closeMu.Lock()
		s.closeReq = true
		flushed := s.writeDone
		if !flushed && !isClosed(s.done) {
			s.closeTimer = time.AfterFunc(s.opts.CloseTimeout, func() {
				s.end(EndClosed, nil)
			})
		}
		s.closeMu.Unlock()
		c.wmu.Lock()
		if !c.wclosed {
			c.wclosed = true
			c.wl.closeProducer()
		}
		c.wmu.Unlock()
		if flushed {
			s.end(EndClosed, nil)
		}
	})
	return nil
}

// Done returns a channel that is closed once the underlying connection was
// closed and all internal goroutines exited.
func (c *Conn) Done() <-chan struct{} { return c.s.exited }

// Stats returns a snapshot of the connection statistics.
func (c *Conn) Stats() Stats { return c.s.stats() }

// NetConn returns the underlying connection.
func (c *Conn) NetConn() net.Conn { return c.c }

// LocalAddr returns the local address of the underlying connection.
func (c *Conn) LocalAddr() net.Addr { return c.c.LocalAddr() }

// RemoteAddr returns the remote address of the underlying connection.
func (c *Conn) RemoteAddr() net.Addr { return c.c.RemoteAddr() }

// SetDeadline sets the read and write deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	c.rdl.set(t)
	c.wdl.set(t)
	return nil
}

// SetReadDeadline sets the deadline for Read calls.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.rdl.set(t)
	return nil
}

// SetWriteDeadline sets the deadline for queueing data in Write calls.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.wdl.set(t)
	return nil
}

// mapErr converts internal wait outcomes to the errors a net.Conn user
// expects.
func (c *Conn) mapErr(err error) error {
	switch {
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, errLocalClosed):
		return net.ErrClosed
	case errors.Is(err, errStopped), errors.Is(err, errLimitReached):
		<-c.s.done
		switch c.s.reason {
		case EndReset:
			return ErrReset
		case EndLimit:
			return ErrLimit
		case EndStallTimeout:
			return ErrStallTimeout
		case EndError:
			return c.s.err
		default:
			return net.ErrClosed
		}
	default:
		return err
	}
}
