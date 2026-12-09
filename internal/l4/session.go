package l4

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// session is the state shared by both directions of one shaped connection.
type session struct {
	ctx  context.Context
	opts Options
	src  ParamsSource
	// static is set when src can never change (a Static), so waits need
	// not poll it.
	static bool
	// a is the client-facing connection: the target of reset_peer and
	// slow_close. b is the upstream connection (nil for a wrapped Conn).
	a, b  net.Conn
	start time.Time
	c     counters
	lanes []*lane

	done    chan struct{}
	exited  chan struct{}
	endOnce sync.Once
	reason  EndReason // written once before done is closed
	err     error     // written once before done is closed
	endAt   time.Time // written once before done is closed
	stopCtx func() bool
	kick    chan struct{}

	// Timed-fault arming. Values are offsets from start plus one, so that
	// zero means disarmed; they use the monotonic clock.
	armMu      sync.Mutex
	armed      atomic.Bool
	seenVer    atomic.Uint64
	stallArmed [2]atomic.Int64
	resetArmed atomic.Int64

	slowApplied atomic.Bool
	lanesDone   atomic.Int32
	// failed records which connection of a Pipe failed first with an I/O
	// error: 0 none, 1 a, 2 b. finalize then closes both with a reset, so
	// the peer of the failed side sees an abort rather than a clean end.
	failed atomic.Int32

	// Close coordination for wrapped Conns, guarded by closeMu.
	closeMu    sync.Mutex
	closeReq   bool
	writeDone  bool
	closeTimer *time.Timer
}

func newSession(ctx context.Context, a, b net.Conn, src ParamsSource, opts Options) *session {
	if ctx == nil {
		ctx = context.Background()
	}
	if src == nil {
		src = Static{}
	}
	opts = opts.withDefaults()
	if opts.Seed == 0 {
		opts.Seed = rand.Uint64() | 1
	}
	_, static := src.(Static)
	s := &session{
		ctx:    ctx,
		opts:   opts,
		src:    src,
		static: static,
		a:      a,
		b:      b,
		start:  time.Now(),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
		kick:   make(chan struct{}, 1),
	}
	s.refresh(s.start)
	return s
}

func (s *session) addLane(dir Direction) *lane {
	if dir != Down {
		dir = Up // treat out-of-range values as Up instead of indexing past the counters
	}
	l := newLane(s, dir, s.opts.QueueBytes, s.opts.Seed)
	s.lanes = append(s.lanes, l)
	return l
}

// watchContext ends the session when ctx is canceled.
func (s *session) watchContext() {
	s.stopCtx = context.AfterFunc(s.ctx, func() {
		s.end(EndCanceled, s.ctx.Err())
	})
}

// rel returns the monotonic offset of now from the session start, plus one.
func (s *session) rel(now time.Time) int64 {
	return int64(now.Sub(s.start)) + 1
}

// refresh returns the current parameters and re-arms timed faults when
// their version changed.
func (s *session) refresh(now time.Time) Params {
	p, ver := s.src.Params()
	if s.armed.Load() && ver == s.seenVer.Load() {
		return p
	}
	s.armMu.Lock()
	defer s.armMu.Unlock()
	// Re-read under the lock so concurrent callers converge on the newest
	// version.
	p, ver = s.src.Params()
	if s.armed.Load() && ver == s.seenVer.Load() {
		return p
	}
	r := s.rel(now)
	for d := Up; d <= Down; d++ {
		arm(&s.stallArmed[d], p.Dir(d).Stall.Enabled, r)
	}
	arm(&s.resetArmed, p.Reset.Enabled, r)
	s.seenVer.Store(ver)
	s.armed.Store(true)
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return p
}

func arm(v *atomic.Int64, enabled bool, r int64) {
	if !enabled {
		v.Store(0)
		return
	}
	if v.Load() == 0 {
		v.Store(r)
	}
}

// stalled reports whether direction dir is stalled at now.
func (s *session) stalled(dir Direction, dp *DirParams, now time.Time) bool {
	if !dp.Stall.Enabled {
		return false
	}
	a := s.stallArmed[dir].Load()
	if a == 0 {
		return false
	}
	return s.rel(now) >= a+int64(msDur(dp.Stall.AfterMS))
}

// end ends the session; only the first call has an effect. It reports
// whether this call ended the session.
func (s *session) end(reason EndReason, err error) bool {
	ended := false
	s.endOnce.Do(func() {
		s.reason = reason
		s.err = err
		s.endAt = time.Now()
		close(s.done)
		ended = true
	})
	return ended
}

func (s *session) fault(kind FaultKind, dir Direction, now time.Time) {
	if s.opts.OnFault != nil {
		s.opts.OnFault(FaultEvent{Kind: kind, Direction: dir, Time: now})
	}
}

// limitHit ends the session because dir reached its data limit.
func (s *session) limitHit(dir Direction) {
	if s.end(EndLimit, nil) {
		s.c.limits.Add(1)
		s.fault(FaultLimit, dir, time.Now())
	}
}

// run evaluates timed faults until the session ends, then tears it down
// and waits for the pump goroutines in wg.
func (s *session) run(wg *sync.WaitGroup) {
	s.control()
	s.finalize()
	if s.stopCtx != nil {
		s.stopCtx()
	}
	s.closeMu.Lock()
	if s.closeTimer != nil {
		s.closeTimer.Stop()
	}
	s.closeMu.Unlock()
	wg.Wait()
	close(s.exited)
}

// control fires reset and stall timers, including on idle connections.
func (s *session) control() {
	t := newStoppedTimer()
	defer t.Stop()
	var counted [2]int64
	for {
		wait := s.evalTimers(time.Now(), &counted)
		t.Reset(max(wait, time.Millisecond))
		select {
		case <-s.done:
			return
		case <-t.C:
		case <-s.kick:
			t.Stop()
		}
	}
}

// evalTimers fires due timed faults and returns the time until the next
// evaluation. counted remembers which stall arming was already counted.
func (s *session) evalTimers(now time.Time, counted *[2]int64) time.Duration {
	p := s.refresh(now)
	r := s.rel(now)
	wait := s.opts.PollInterval
	if s.static {
		// Static parameters never change; wake only for armed timers.
		wait = time.Hour
	}
	if p.Reset.Enabled {
		if a := s.resetArmed.Load(); a != 0 {
			at := a + int64(msDur(p.Reset.AfterMS))
			if r >= at {
				if s.end(EndReset, nil) {
					s.c.resets.Add(1)
					s.fault(FaultReset, Down, now)
				}
				return wait
			}
			wait = min(wait, time.Duration(at-r))
		}
	}
	for d := Up; d <= Down; d++ {
		sp := p.Dir(d).Stall
		a := s.stallArmed[d].Load()
		if !sp.Enabled || a == 0 {
			counted[d] = 0
			continue
		}
		stallAt := a + int64(msDur(sp.AfterMS))
		if r < stallAt {
			wait = min(wait, time.Duration(stallAt-r))
			continue
		}
		if counted[d] != a {
			counted[d] = a
			s.c.stalls.Add(1)
			s.fault(FaultStall, d, now)
		}
		if sp.CloseAfterMS > 0 {
			closeAt := stallAt + int64(msDur(sp.CloseAfterMS))
			if r >= closeAt {
				if s.end(EndStallTimeout, nil) {
					s.c.stallTimeouts.Add(1)
					s.fault(FaultStallTimeout, d, now)
				}
				return wait
			}
			wait = min(wait, time.Duration(closeAt-r))
		}
	}
	return wait
}

// pollWait bounds a wait of d that must notice parameter changes: to the
// poll interval, unless the parameters can never change.
func (s *session) pollWait(d time.Duration) time.Duration {
	if s.static {
		return d
	}
	return min(d, s.opts.PollInterval)
}

// applySlowClose delays a close of the client connection once per session.
// The delay follows live parameter changes: lowering or clearing
// slow_close (panic mode, a rule delete) ends a delay already under way
// within the poll interval.
func (s *session) applySlowClose(t *time.Timer, st stops) {
	start := time.Now()
	p := s.refresh(start)
	d := msDur(p.SlowCloseMS)
	if d <= 0 || s.slowApplied.Swap(true) {
		return
	}
	s.c.slowCloses.Add(1)
	s.fault(FaultSlowClose, Down, start)
	for {
		now := time.Now()
		if c := msDur(s.refresh(now).SlowCloseMS); c < d {
			d = c
		}
		wait := start.Add(d).Sub(now)
		if wait <= 0 {
			return
		}
		if st.sleep(t, s.pollWait(wait)) != nil {
			return
		}
	}
}

// finalize closes both connections according to the end reason.
func (s *session) finalize() {
	switch s.reason {
	case EndReset:
		resetConn(s.a)
	case EndCanceled:
	default:
		t := newStoppedTimer()
		s.applySlowClose(t, stops{done: s.ctx.Done()})
		t.Stop()
	}
	if s.b != nil && s.failed.Load() != 0 {
		abortConn(s.a)
		abortConn(s.b)
	}
	_ = s.a.Close()
	if s.b != nil {
		_ = s.b.Close()
	}
}

// resetConn makes the next Close send a TCP RST where possible, unwrapping
// TLS and other wrappers that expose NetConn. It returns the connection it
// set the linger on, or nil.
func resetConn(c net.Conn) net.Conn {
	for range 8 {
		if l, ok := c.(interface{ SetLinger(int) error }); ok {
			_ = l.SetLinger(0)
			return c
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		c = u.NetConn()
		if c == nil {
			return nil
		}
	}
	return nil
}

// abortConn resets c like resetConn and, when c wraps the reset
// connection, closes that one at once, so that closing the wrapper cannot
// send anything first (a *tls.Conn would send close_notify, which its peer
// reads as a clean end of stream).
func abortConn(c net.Conn) {
	if raw := resetConn(c); raw != nil && raw != c {
		_ = raw.Close()
	}
}

// stats returns a snapshot of the session counters.
func (s *session) stats() Stats {
	st := s.c.snapshot()
	select {
	case <-s.done:
		st.End = s.reason
		st.Duration = s.endAt.Sub(s.start)
	default:
		st.Duration = time.Since(s.start)
	}
	return st
}

// closeWriter is implemented by connections that support half-close.
type closeWriter interface {
	CloseWrite() error
}
