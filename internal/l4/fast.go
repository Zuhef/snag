package l4

import (
	"net"
	"time"
)

// Fast path of Pipe.
//
// When a direction has no shaping at all (its DirParams are zero) and none
// of its earlier chunks is still on its way through the lane, the producer
// goroutine writes a read that did not fill the read buffer (a message
// rather than bulk data) to the destination itself instead of handing it
// to the consumer goroutine. That saves the hand-over between the two
// goroutines on every message, which dominates the cost of small
// request/response traffic. Reads that fill the buffer keep the lane, so
// bulk data is read and written by two goroutines in parallel as before.
// The fast path is taken only between two *net.TCPConn, so test fakes and
// TLS upstreams keep the queued path.
//
// The parameters are checked exactly where the queued path checks them,
// after every read, so a rule that starts shaping the direction applies to
// the next bytes read, as on the queued path, and an idle connection
// notices it on its next byte. A direct write carries at most one chunk,
// like the one write of one piece the queued path can have in progress,
// so a rule never waits behind more. Forwarded bytes are counted in the
// same counters, and in fastSent, which the consumer adds to its own count
// for limit_data, so a data limit set later counts from the start of the
// connection.

// fastPath is the per-direction state of the fast path. It is used only by
// the lane's producer goroutine.
type fastPath struct {
	dst     *net.TCPConn
	dstName string
}

// testHookFast, when set by tests, is called after the fast path forwarded
// n bytes in direction dir.
var testHookFast func(dir Direction, n int64)

// enableFast turns on the fast path of l, which carries src -> dst, when
// both are plain TCP connections.
func (l *lane) enableFast(src, dst net.Conn, dstName string) {
	_, ok1 := src.(*net.TCPConn)
	d, ok2 := dst.(*net.TCPConn)
	if !ok1 || !ok2 {
		return
	}
	l.fast = &fastPath{dst: d, dstName: dstName}
}

// fastOK reports whether the direction may bypass the lane now: the
// session is running, the direction has no shaping parameters and every
// chunk queued earlier was delivered. Only the producer calls it; since it
// is also the only one that queues chunks, the answer stays true until it
// queues one.
func (l *lane) fastOK() bool {
	if l.inflight.Load() != 0 || isClosed(l.s.done) {
		// After the session ended the queued path refuses new data too.
		return false
	}
	p := l.s.refresh(time.Now())
	return *p.Dir(l.dir) == DirParams{}
}

// writeDirect writes data, a read that did not fill the read buffer, to
// the destination when the fast path may be taken. It reports whether it
// took it; err is a write error, after which the session has ended.
func (l *lane) writeDirect(data []byte) (bool, error) {
	if l.fast == nil || !l.fastOK() {
		return false, nil
	}
	n, err := l.fast.dst.Write(data)
	if n > 0 {
		l.s.c.bytes[l.dir].Add(int64(n))
		l.fastSent.Add(int64(n))
		if h := testHookFast; h != nil {
			h(l.dir, int64(n))
		}
	}
	return true, err
}
