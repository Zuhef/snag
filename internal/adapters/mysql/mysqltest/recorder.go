package mysqltest

import (
	"bytes"
	"net"
	"sync"
	"time"
)

// Capture is what one relayed connection carried in each direction.
type Capture struct {
	ClientToServer, ServerToClient []byte
	// Truncated is set when a direction passed the capture limit; relaying
	// went on, the capture stops there.
	Truncated bool
}

// Recorder relays TCP connections to an upstream and records the bytes of
// each direction, at most MaxPacket per direction and connection. A
// half-close is passed on, so trailing server packets are recorded too.
type Recorder struct {
	upstream string
	limit    int
	ln       net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	caps     []*Capture
	conns    map[net.Conn]struct{}
	closed   bool
}

// NewRecorder listens on a free port of 127.0.0.1 and relays every
// connection to upstream.
func NewRecorder(upstream string) (*Recorder, error) { return newRecorder(upstream, MaxPacket) }

func newRecorder(upstream string, limit int) (*Recorder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &Recorder{upstream: upstream, limit: limit, ln: ln, conns: map[net.Conn]struct{}{}}
	r.wg.Add(1)
	go r.accept()
	return r, nil
}

// Addr returns the listening address.
func (r *Recorder) Addr() string { return r.ln.Addr().String() }

// Captures returns a copy of the captures, in accept order.
func (r *Recorder) Captures() []Capture {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Capture, len(r.caps))
	for i, c := range r.caps {
		out[i] = Capture{bytes.Clone(c.ClientToServer), bytes.Clone(c.ServerToClient), c.Truncated}
	}
	return out
}

// Close stops listening, closes every relayed connection and waits for
// the relays to end.
func (r *Recorder) Close() error {
	r.mu.Lock()
	r.closed = true
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.ln.Close()
	r.wg.Wait()
	return nil
}

// track registers conns for Close; it reports false once closed.
func (r *Recorder) track(conns ...net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range conns {
		if r.closed {
			c.Close()
			continue
		}
		r.conns[c] = struct{}{}
	}
	return !r.closed
}

func (r *Recorder) untrack(conns ...net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range conns {
		c.Close()
		delete(r.conns, c)
	}
}

func (r *Recorder) accept() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		if !r.track(c) {
			return
		}
		up, err := net.DialTimeout("tcp", r.upstream, 10*time.Second)
		if err != nil || !r.track(up) {
			r.untrack(c)
			if up != nil {
				r.untrack(up)
			}
			continue
		}
		cp := &Capture{}
		r.mu.Lock()
		r.caps = append(r.caps, cp)
		r.mu.Unlock()
		var done sync.WaitGroup
		done.Add(2)
		r.wg.Add(3)
		go func() { defer r.wg.Done(); r.pipe(up, c, cp, &cp.ClientToServer); done.Done() }()
		go func() { defer r.wg.Done(); r.pipe(c, up, cp, &cp.ServerToClient); done.Done() }()
		go func() { defer r.wg.Done(); done.Wait(); r.untrack(c, up) }()
	}
}

// pipe copies src to dst, recording into buf, then half-closes dst.
func (r *Recorder) pipe(dst, src net.Conn, cp *Capture, buf *[]byte) {
	b := make([]byte, 32<<10)
	for {
		n, err := src.Read(b)
		if n > 0 {
			r.mu.Lock()
			room := r.limit - len(*buf)
			if n > room {
				cp.Truncated = true
			}
			*buf = append(*buf, b[:min(n, max(room, 0))]...)
			r.mu.Unlock()
			if _, werr := dst.Write(b[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if tc, ok := dst.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
