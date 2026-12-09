package l4

import (
	"errors"
	"io"
	"math/rand/v2"
	"sync/atomic"
	"time"
)

// errLimitReached is returned by the consumer side of a lane when the
// direction's data limit has been forwarded.
var errLimitReached = errors.New("l4: data limit reached")

// item is one chunk travelling through a lane.
type item struct {
	buf *[]byte
	n   int
	at  time.Time // release time; zero means immediately
}

// lane carries the bytes of one direction: a single producer timestamps
// and enqueues chunks, a single consumer releases them as shaped pieces.
type lane struct {
	s   *session
	dir Direction
	q   *queue

	// inflight counts chunks queued and not yet fully consumed; the fast
	// path may bypass the lane only when it is 0.
	inflight atomic.Int64
	// fastSent counts the bytes the fast path forwarded past the lane.
	fastSent atomic.Int64

	// abort, when set, is the read error that ended the stream of a Pipe
	// direction; the consumer reports it instead of an end of stream. It is
	// written by the producer before closeProducer and read by the consumer
	// after the queue reported the end, which orders the two.
	abort error

	// Producer-owned state.
	fast         *fastPath // nil: no fast path
	prng         *rand.Rand
	lastAt       time.Time
	notedLatency bool

	// Consumer-owned state.
	crng       *rand.Rand
	timer      *time.Timer
	cur        item
	off        int
	pend       []byte
	planned    bool
	planSize   int
	planAt     time.Time
	planLimit  int64
	sent       int64
	bucket     bucket
	notedBW    bool
	notedSlice bool
	seenFast   int64 // fastSent when the bucket was last reset for it
}

func newLane(s *session, dir Direction, budget int64, seed uint64) *lane {
	return &lane{
		s:     s,
		dir:   dir,
		q:     newQueue(budget),
		prng:  rand.New(rand.NewPCG(seed, uint64(dir)<<1)),
		crng:  rand.New(rand.NewPCG(seed, uint64(dir)<<1|1)),
		timer: newStoppedTimer(),
	}
}

// closeProducer marks the end of the stream. It must be called by the
// producer after its final enqueue returned. The end of stream travels
// through the latency like a chunk does, so a FIN is delayed as well and
// never overtakes data.
func (l *lane) closeProducer() {
	now := time.Now()
	p := l.s.refresh(now)
	var at time.Time
	if d := l.delay(p.Dir(l.dir)); d > 0 {
		at = now.Add(d)
	}
	if at.Before(l.lastAt) {
		at = l.lastAt
	}
	l.lastAt = at
	l.q.close(at)
}

// delay draws the latency for one chunk.
func (l *lane) delay(dp *DirParams) time.Duration {
	base := msDur(dp.LatencyMS)
	jit := msDur(dp.JitterMS)
	if jit == 0 {
		return base
	}
	var off float64
	if dp.Dist == DistNormal {
		off = l.prng.NormFloat64() * float64(jit)
	} else {
		off = (l.prng.Float64()*2 - 1) * float64(jit)
	}
	d := float64(base) + off
	if d <= 0 {
		return 0
	}
	if d > float64(msDur(maxMS)) {
		return msDur(maxMS)
	}
	return time.Duration(d)
}

// enqueue hands buf[:n] to the lane, taking ownership of buf on success.
// On error the caller keeps ownership.
func (l *lane) enqueue(buf *[]byte, n int, st stops) error {
	now := time.Now()
	p := l.s.refresh(now)
	dp := p.Dir(l.dir)
	data := (*buf)[:n]

	if prob := corruptProb(dp.CorruptPercent); prob > 0 && n > 0 && (prob >= 1 || l.prng.Float64() < prob) {
		i := l.prng.IntN(n)
		data[i] ^= byte(1 + l.prng.IntN(255))
		l.s.c.corrupted.Add(1)
		l.s.fault(FaultCorrupt, l.dir, now)
	}

	var at time.Time
	if d := l.delay(dp); d > 0 {
		at = now.Add(d)
		l.s.c.delayed.Add(1)
		if !l.notedLatency {
			l.notedLatency = true
			l.s.fault(FaultLatency, l.dir, now)
		}
	}
	// Preserve order: a chunk never overtakes its predecessor.
	if at.Before(l.lastAt) {
		at = l.lastAt
	}
	l.lastAt = at

	l.inflight.Add(1)
	if err := l.q.push(item{buf: buf, n: n, at: at}, st); err != nil {
		l.inflight.Add(-1)
		return err
	}
	return nil
}

// next returns the next shaped piece, blocking for latency, stalls, slicing
// and bandwidth. The piece stays valid until consumed is called; calling
// next again before that returns the unconsumed remainder. It returns
// io.EOF once the producer finished and everything was delivered.
func (l *lane) next(st stops) ([]byte, error) {
	if len(l.pend) > 0 {
		return l.pend, nil
	}
	if l.cur.buf == nil {
		if err := l.recv(st); err != nil {
			return nil, err
		}
	}
	if !l.cur.at.IsZero() {
		if err := st.sleep(l.timer, time.Until(l.cur.at)); err != nil {
			return nil, err
		}
	}
	if !l.planned {
		if err := l.plan(st); err != nil {
			return nil, err
		}
	}
	if !l.planAt.IsZero() {
		if err := st.sleep(l.timer, time.Until(l.planAt)); err != nil {
			return nil, err
		}
	}
	l.planned = false
	l.pend = (*l.cur.buf)[l.off : l.off+l.planSize]
	return l.pend, nil
}

// recv loads the next queued chunk into l.cur.
func (l *lane) recv(st stops) error {
	it, err := l.q.pop(st)
	if errors.Is(err, io.EOF) {
		// The end of stream is delayed by latency, and a stall also holds
		// it back.
		if !it.at.IsZero() {
			if err := st.sleep(l.timer, time.Until(it.at)); err != nil {
				return err
			}
		}
		if err := l.waitUnstalled(st); err != nil {
			return err
		}
		return io.EOF
	}
	if err != nil {
		return err
	}
	l.load(it)
	return nil
}

func (l *lane) load(it item) {
	l.cur = it
	l.off = 0
	l.planned = false
}

// plan decides the size and release time of the next piece of l.cur.
func (l *lane) plan(st stops) error {
	now := time.Now()
	p := l.s.refresh(now)
	dp := p.Dir(l.dir)
	if l.s.stalled(l.dir, dp, now) {
		if err := l.waitUnstalled(st); err != nil {
			return err
		}
		now = time.Now()
		p = l.s.refresh(now)
		dp = p.Dir(l.dir)
	}

	// Bytes the fast path forwarded passed with no bandwidth cap, which
	// resets the bucket like a chunk planned without a cap does.
	fastSent := l.fastSent.Load()
	if fastSent != l.seenFast {
		l.seenFast = fastSent
		l.bucket = bucket{}
	}

	remaining := l.cur.n - l.off
	size := remaining
	l.planLimit = dp.LimitBytes
	if dp.LimitBytes > 0 {
		left := dp.LimitBytes - l.sent - fastSent
		if left <= 0 {
			return errLimitReached
		}
		if int64(size) > left {
			size = int(left)
		}
	}

	var at time.Time
	if sl := dp.Slicer; sl.AvgBytes > 0 {
		avg := min(sl.AvgBytes, chunkSize)
		sz := avg
		if v := min(sl.VarBytes, chunkSize); v > 0 {
			sz += l.crng.IntN(2*v+1) - v
		}
		sz = max(sz, 1)
		if sz < size {
			size = sz
		}
		if l.off == 0 && size < remaining {
			l.s.c.sliced.Add(1)
			if !l.notedSlice {
				l.notedSlice = true
				l.s.fault(FaultSlicer, l.dir, now)
			}
		}
		if l.off > 0 {
			at = now.Add(usDur(sl.DelayUS))
		}
	}

	if rate := bytesPerSec(dp.BandwidthKbps); rate > 0 {
		size = min(size, bucketPiece(rate))
		if w := l.bucket.reserve(size, now, rate); w > 0 {
			if t := now.Add(w); t.After(at) {
				at = t
			}
			l.s.c.throttled.Add(1)
			if !l.notedBW {
				l.notedBW = true
				l.s.fault(FaultBandwidth, l.dir, now)
			}
		}
	} else {
		l.bucket = bucket{}
	}

	l.planned = true
	l.planSize = size
	l.planAt = at
	return nil
}

// waitUnstalled blocks while the direction is stalled.
func (l *lane) waitUnstalled(st stops) error {
	for {
		now := time.Now()
		p := l.s.refresh(now)
		if !l.s.stalled(l.dir, p.Dir(l.dir), now) {
			return nil
		}
		if err := st.sleep(l.timer, l.s.opts.PollInterval); err != nil {
			return err
		}
	}
}

// consumed records that n bytes of the current piece were delivered. It
// returns errLimitReached when the direction's limit is now exhausted.
func (l *lane) consumed(n int) error {
	if n <= 0 {
		return nil
	}
	l.pend = l.pend[n:]
	if len(l.pend) == 0 {
		l.pend = nil
	}
	l.off += n
	l.sent += int64(n)
	l.s.c.bytes[l.dir].Add(int64(n))
	finished := l.off >= l.cur.n
	if finished {
		putBuf(l.cur.buf)
		l.cur = item{}
	}
	limited := l.pend == nil && l.planLimit > 0 && l.sent+l.fastSent.Load() >= l.planLimit
	if finished {
		// Last: once this reaches 0 the producer may write to the
		// destination itself, so every write of this chunk must be done.
		l.inflight.Add(-1)
	}
	if limited {
		return errLimitReached
	}
	return nil
}

// release returns buffers still held by the consumer and the queue. It is
// called after both producer and consumer stopped.
func (l *lane) release() {
	if l.cur.buf != nil {
		putBuf(l.cur.buf)
		l.cur = item{}
		l.pend = nil
	}
	l.q.drain()
}

// bucket is a token bucket measured in bytes. It starts empty and holds at
// most one piece, so bursts after idle periods stay small.
type bucket struct {
	tokens float64
	last   time.Time
	rate   float64
}

// bucketPiece is the largest write released at once for rate bytes/s:
// about 50ms worth of data, between 1 byte and one chunk.
func bucketPiece(rate float64) int {
	p := rate / 20
	if p < 1 {
		return 1
	}
	if p > chunkSize {
		return chunkSize
	}
	return int(p)
}

// reserve takes n tokens and returns how long to wait before sending.
func (b *bucket) reserve(n int, now time.Time, rate float64) time.Duration {
	capacity := float64(bucketPiece(rate))
	if !b.last.IsZero() {
		if el := now.Sub(b.last); el > 0 {
			b.tokens += el.Seconds() * b.rate
		}
	}
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.rate = rate
	if now.After(b.last) {
		b.last = now
	}
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / rate * float64(time.Second))
}
