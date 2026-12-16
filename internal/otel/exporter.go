package otel

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Bounds and timing of the exporter. None of them is configurable.
const (
	maxBatchSpans = 512
	maxBatchBytes = 4 << 20
	// batchReserve is what a request needs besides its spans: resource,
	// scope and framing.
	batchReserve = 4 << 10
	// maxQueueMem bounds the bytes the queue and the batch in flight keep
	// alive together (see mem).
	maxQueueMem = 16 << 20

	exportBudget   = 10 * time.Second // one batch, all attempts included
	backoffInitial = 250 * time.Millisecond
	backoffMax     = 5 * time.Second
	coolMax        = 5 * time.Second  // cool-down after failed batches
	raCoolMax      = 60 * time.Second // cool-down a Retry-After may ask for
	maxFailShift   = 6

	removeFlush   = 2 * time.Second // last export after the block is removed
	shutdownFlush = 5 * time.Second
	warnEvery     = time.Minute

	// The encode buffer is dropped after bufIdle without a batch once a
	// batch grew it past bufKeep.
	bufKeep = 1 << 20
	bufIdle = time.Minute
)

// Exporter states (events.OTelStats.State).
const (
	stateOff     = "off"
	stateIdle    = "idle"
	stateOK      = "ok"
	stateFailing = "failing"
	stateRefused = "refused"
)

var (
	errBudget   = errors.New("otel: export budget spent")
	errShutdown = errors.New("otel: exporter shut down")
)

// instanceID is service.instance.id: chosen once per process.
var instanceID = func() string {
	id := NewTraceID()
	return hex.EncodeToString(id[:])
}()

// Settings are the exporter's part of a committed otel block.
type Settings struct {
	Endpoint      string
	ServiceName   string
	BatchTimeout  time.Duration
	MaxQueueSpans int
	Seed          uint64 // the rule set's seed, sent as snag.seed
}

// SettingsFrom returns the exporter settings of cfg, a config with
// defaults applied, or nil when it has no otel block.
func SettingsFrom(cfg *rules.Config) *Settings {
	o := cfg.OTel
	if o == nil {
		return nil
	}
	return &Settings{Endpoint: o.Endpoint, ServiceName: o.ServiceName, BatchTimeout: o.BatchTimeout.D(),
		MaxQueueSpans: o.MaxQueueSpans, Seed: cfg.Seed}
}

// ExporterOptions configures an Exporter.
type ExporterOptions struct {
	Clock   clock.Clock // nil: clock.Real
	Logger  *slog.Logger
	Version string // the build version: service.version and the User-Agent
	// Remote are the non-loopback destinations the operator allowed.
	Remote []rules.HostPort
	// OwnAddrs returns the addresses snag's proxies are bound to now; the
	// exporter never connects to one of them. It is called with no
	// exporter lock held.
	OwnAddrs func() []netip.AddrPort
}

// config is a Settings value with its checked destination.
type config struct {
	Settings
	dest *dest
	err  error // why the destination is refused; dest is nil then
}

// record is one queued span: a shallow copy of its event, sharing the
// bus's immutable strings and pointed-to records.
type record struct {
	ev   events.Event
	seed uint64
	mem  int       // see mem
	enc  int       // see encBound
	at   time.Time // when it was queued
}

// Exporter sends the spans of sampled requests to an OTLP/HTTP receiver.
// It is the bus's tap: Offer queues spans, one worker goroutine batches and
// posts them. It reports only through Stats and the logger, never through
// the bus.
type Exporter struct {
	clk      clock.Clock
	log      *slog.Logger
	version  string
	remote   []rules.HostPort
	ownAddrs func() []netip.AddrPort

	// Seams, replaced by tests.
	resolve func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dialer  func(ctx context.Context, network, addr string) (net.Conn, error)
	jitter  func(max time.Duration) time.Duration
	onWait  func(d time.Duration) // the worker armed a wait of d (-1: until woken)
	onDone  func()                // the worker ended an export
	onEnc   func()                // the worker is encoding a batch
	limit   int                   // largest request body sent

	testing atomic.Bool // a Test is running

	ctx  context.Context // cancelled when Shutdown gives up waiting, and when it returns
	stop context.CancelCauseFunc
	kick chan struct{}
	done chan struct{}

	// mu guards the fields below. It is taken under the bus lock (Offer)
	// and the engine lock (Reconfigure), so it is held only to move record
	// headers and never around I/O, waits or logging.
	mu        sync.Mutex
	started   bool
	closing   bool
	set       *config // nil: no block
	last      *config // the removed block's settings, for its final export
	q         []record
	head      int // q[head:] is queued
	mem       int // of the queued records and the batch in flight
	inflight  int // records in the batch in flight
	fails     int // consecutive failed batches to the current endpoint
	coolUntil time.Time
	deadline  time.Time // the end of a final export (block removed, shutdown)
	cutTimer  clock.Timer
	cur       context.CancelCauseFunc // cancels the export in flight

	// qlen and qcap mirror the queue (with the batch in flight) and its
	// capacity for Stats, which takes no exporter lock.
	qlen, qcap atomic.Int64

	queued, exported, rejected, exports, exportErrors, retries         atomic.Uint64
	dropQueueFull, dropFailed, dropTooLarge, dropRefused, dropShutdown atomic.Uint64

	smu        sync.Mutex // leaf lock of the status below
	state      string
	endpoint   string
	lastError  string
	lastExport time.Time
	lastWarn   time.Time

	// Worker-only state.
	batch      []record
	spans      []Span
	buf        []byte
	bufUsed    time.Time
	bodies     atomic.Int32 // request bodies the transport has not closed yet
	client     *http.Client
	clientDest *dest
}

// NewExporter returns an idle exporter: it queues nothing until
// Reconfigure gives it settings, and sends nothing until Start.
func NewExporter(opts ExporterOptions) *Exporter {
	x := &Exporter{
		clk:      opts.Clock,
		log:      opts.Logger,
		version:  opts.Version,
		remote:   opts.Remote,
		ownAddrs: opts.OwnAddrs,
		resolve:  net.DefaultResolver.LookupNetIP,
		dialer:   (&net.Dialer{}).DialContext,
		jitter:   func(max time.Duration) time.Duration { return rand.N(max + 1) },
		limit:    maxBatchBytes,
		kick:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		state:    stateOff,
	}
	if x.clk == nil {
		x.clk = clock.Real
	}
	if x.log == nil {
		x.log = slog.New(slog.DiscardHandler)
	}
	if x.version == "" {
		x.version = "dev"
	}
	x.ctx, x.stop = context.WithCancelCause(context.Background())
	return x
}

// Start starts the worker. Later calls, and calls after Shutdown, do
// nothing.
func (x *Exporter) Start() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.started || x.closing {
		return
	}
	x.started = true
	go x.run()
}

// Offer queues the span of e when Accept takes it, a block is set and
// Shutdown has not begun. It runs under the bus lock: arithmetic, one
// shallow copy and a non-blocking wake-up, nothing else.
func (x *Exporter) Offer(e *events.Event) {
	if x.qcap.Load() == 0 || !Accept(e) { // no block: skip the lock (rechecked under it)
		return
	}
	m, n, now := mem(e), encBound(e), x.clk.Now()
	x.mu.Lock()
	if x.set == nil || x.closing {
		x.mu.Unlock()
		return
	}
	if len(x.q)-x.head+x.inflight >= x.set.MaxQueueSpans || x.mem+m > maxQueueMem {
		x.mu.Unlock()
		x.dropQueueFull.Add(1)
		return
	}
	x.q = append(x.q, record{ev: *e, seed: x.set.Seed, mem: m, enc: n, at: now})
	x.q[len(x.q)-1].ev.Body = nil
	x.mem += m
	x.qlen.Add(1)
	k := len(x.q) - x.head
	x.mu.Unlock()
	x.queued.Add(1)
	if k == 1 || k == maxBatchSpans {
		x.wake()
	}
}

// Reconfigure applies the settings of a commit; nil turns export off.
// Identical settings change nothing. It does no I/O and never blocks. A
// smaller queue drops its newest spans; a removed block gets one final
// export of what is queued, bounded by removeFlush.
func (x *Exporter) Reconfigure(s *Settings) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s == nil {
		if x.set == nil {
			return
		}
		x.last, x.set = x.set, nil
		x.qcap.Store(0)
		x.setStatus(stateOff, "")
		x.armDeadlineLocked(removeFlush)
		x.wake()
		return
	}
	if x.set != nil && x.set.Settings == *s {
		return
	}
	c := &config{Settings: *s}
	if x.set != nil && x.set.Endpoint == s.Endpoint {
		c.dest, c.err = x.set.dest, x.set.err
	} else {
		c.dest, c.err = newDest(s.Endpoint, x.remote)
		ep := s.Endpoint
		if c.dest != nil {
			ep = c.dest.url
		}
		x.setStatus(stateIdle, ep)
		x.fails, x.coolUntil = 0, time.Time{} // a new endpoint owes nothing to the old one
	}
	if x.set == nil && !x.closing {
		x.deadline, x.last = time.Time{}, nil // a final export in progress goes on as a normal one
	}
	x.set = c
	x.qcap.Store(int64(s.MaxQueueSpans))
	for over := len(x.q) - x.head + x.inflight - s.MaxQueueSpans; over > 0 && len(x.q) > x.head; over-- {
		i := len(x.q) - 1
		x.mem -= x.q[i].mem
		x.qlen.Add(-1)
		x.q[i] = record{}
		x.q = x.q[:i]
		x.dropQueueFull.Add(1)
	}
	x.wake()
}

// Shutdown exports what is queued, for at most shutdownFlush or until ctx
// is done, then stops the worker. Spans left are counted as shutdown. It
// is idempotent. A Test in flight is cancelled when it returns.
func (x *Exporter) Shutdown(ctx context.Context) {
	defer x.stop(errShutdown) // after the worker: the final flush keeps x.ctx
	x.mu.Lock()
	if !x.closing {
		x.closing = true
		x.armDeadlineLocked(shutdownFlush)
	}
	started := x.started
	x.mu.Unlock()
	if !started {
		return
	}
	x.wake()
	select {
	case <-x.done:
	case <-ctx.Done():
		x.mu.Lock()
		x.deadline = x.clk.Now()
		x.mu.Unlock()
		x.stop(errShutdown)
		<-x.done
	}
}

// Stats returns the exporter's status and counters.
func (x *Exporter) Stats() events.OTelStats {
	x.smu.Lock()
	st := events.OTelStats{State: x.state, Endpoint: x.endpoint, LastError: x.lastError, LastExport: x.lastExport}
	x.smu.Unlock()
	st.QueueSpans, st.QueueCap = int(x.qlen.Load()), int(x.qcap.Load())
	st.Queued, st.Exported, st.Rejected = x.queued.Load(), x.exported.Load(), x.rejected.Load()
	st.Exports, st.ExportErrors, st.Retries = x.exports.Load(), x.exportErrors.Load(), x.retries.Load()
	st.Dropped = map[string]uint64{
		events.OTelDropQueueFull:    x.dropQueueFull.Load(),
		events.OTelDropExportFailed: x.dropFailed.Load(),
		events.OTelDropTooLarge:     x.dropTooLarge.Load(),
		events.OTelDropRefused:      x.dropRefused.Load(),
		events.OTelDropShutdown:     x.dropShutdown.Load(),
	}
	return st
}

func (x *Exporter) wake() {
	select {
	case x.kick <- struct{}{}:
	default:
	}
}

// armDeadlineLocked ends the final export d from now: then the export in
// flight is cancelled (or, when shutting down, everything) and what is
// still queued is dropped. The caller holds x.mu.
func (x *Exporter) armDeadlineLocked(d time.Duration) {
	dl := x.clk.Now().Add(d)
	if !x.deadline.IsZero() && x.deadline.Before(dl) {
		return
	}
	x.deadline = dl
	if x.cutTimer != nil {
		x.cutTimer.Stop()
	}
	x.cutTimer = x.clk.AfterFunc(d, x.cutoff)
}

func (x *Exporter) cutoff() {
	x.mu.Lock()
	if x.deadline.IsZero() || x.clk.Now().Before(x.deadline) {
		x.mu.Unlock()
		return
	}
	cur, closing := x.cur, x.closing
	x.mu.Unlock()
	if closing {
		x.stop(errShutdown)
	} else if cur != nil {
		cur(errShutdown)
	}
	x.wake()
}

// setStatus sets the state and, unless empty, the endpoint. The caller
// may hold x.mu (smu is a leaf).
func (x *Exporter) setStatus(state, endpoint string) {
	x.smu.Lock()
	x.state = state
	if endpoint != "" || state == stateOff {
		x.endpoint = endpoint
	}
	x.smu.Unlock()
}

func (x *Exporter) run() {
	defer close(x.done)
	for {
		b, c, deadline, ok := x.next()
		if !ok {
			break
		}
		x.export(b, c, deadline)
		if x.onDone != nil {
			x.onDone()
		}
	}
	x.mu.Lock()
	if x.cutTimer != nil {
		x.cutTimer.Stop()
	}
	x.mu.Unlock()
	if x.client != nil {
		x.client.CloseIdleConnections()
	}
}

// next waits for the next batch: 512 spans queued, batch_timeout after the
// oldest, the end of a cool-down, or at once during a final export. ok is
// false when the worker should stop. deadline is the end of a final export
// (zero: none).
func (x *Exporter) next() (b []record, c *config, deadline time.Time, ok bool) {
	// The timer is kept across wake-ups that leave its time unchanged.
	var (
		armed time.Time // zero: no timer
		timer clock.Timer
		fired chan struct{}
		idle  bool // waiting without a timer has been reported
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		x.mu.Lock()
		now := x.clk.Now()
		if !x.deadline.IsZero() && !now.Before(x.deadline) {
			x.dropQueuedLocked()
			if x.closing {
				x.mu.Unlock()
				return nil, nil, time.Time{}, false
			}
			x.deadline, x.last = time.Time{}, nil
		}
		c = x.set
		final := c == nil || x.closing
		if c == nil {
			c = x.last
		}
		n := len(x.q) - x.head
		var wake time.Time
		switch {
		case n > 0 && c == nil: // cannot happen: spans are queued only with settings
			x.dropQueuedLocked()
		case n > 0:
			due := x.q[x.head].at.Add(c.BatchTimeout)
			if final || n >= maxBatchSpans {
				due = now
			}
			if !final && x.coolUntil.After(due) {
				due = x.coolUntil
			}
			if !now.Before(due) {
				b, deadline = x.popLocked(), x.deadline
				x.mu.Unlock()
				return b, c, deadline, true
			}
			wake = due
		default:
			if x.closing {
				x.mu.Unlock()
				return nil, nil, time.Time{}, false
			}
			if final {
				x.deadline, x.last = time.Time{}, nil
			}
		}
		if !x.deadline.IsZero() && (wake.IsZero() || x.deadline.Before(wake)) {
			wake = x.deadline
		}
		x.mu.Unlock()
		if cap(x.buf) > bufKeep {
			if idle := x.bufUsed.Add(bufIdle); !now.Before(idle) {
				x.buf = nil
			} else if wake.IsZero() || idle.Before(wake) {
				wake = idle
			}
		}
		if !wake.Equal(armed) || wake.IsZero() && !idle {
			if timer != nil {
				timer.Stop()
				timer, fired = nil, nil
			}
			armed, idle = wake, wake.IsZero()
			d := time.Duration(-1)
			if !wake.IsZero() {
				d = wake.Sub(now)
				f := make(chan struct{})
				timer, fired = x.clk.AfterFunc(d, func() { close(f) }), f
				// The clock may have reached wake since now was read; the
				// timer, relative to the later time, would then be late.
				if !x.clk.Now().Before(wake) {
					timer.Stop()
					armed, timer, fired = time.Time{}, nil, nil
					continue
				}
			}
			if x.onWait != nil {
				x.onWait(d)
			}
		}
		select {
		case <-fired:
			armed, timer, fired = time.Time{}, nil, nil
		case <-x.kick:
		case <-x.ctx.Done():
			idle = false // re-checked at the top; the deadline ends the loop
		}
	}
}

// popLocked moves the next batch out of the queue: up to maxBatchSpans
// records of one seed whose encodings fit maxBatchBytes. Its records stay
// accounted until export ends. The caller holds x.mu.
func (x *Exporter) popLocked() []record {
	q := x.q[x.head:]
	size, n := batchReserve, 0
	for n < len(q) && n < maxBatchSpans && q[n].seed == q[0].seed && size+q[n].enc <= maxBatchBytes {
		size += q[n].enc
		n++
	}
	n = max(n, 1) // a record alone always fits: encBound is far below the limit
	x.batch = append(x.batch[:0], q[:n]...)
	clear(q[:n])
	x.head += n
	x.inflight = n
	switch {
	case x.head == len(x.q) && cap(x.q) > 4*maxBatchSpans:
		// Known limit: a burst's backing array (up to max_queue_spans records,
		// about 2x what mem counts) is freed only once the queue empties;
		// shrink on a low-water mark if a queue that never drains shows up.
		x.q, x.head = nil, 0
	case x.head == len(x.q):
		x.q, x.head = x.q[:0], 0
	case x.head >= len(x.q)/2:
		m := copy(x.q, x.q[x.head:])
		clear(x.q[m:])
		x.q, x.head = x.q[:m], 0
	}
	return x.batch
}

// dropQueuedLocked drops every queued record as shutdown. The caller
// holds x.mu.
func (x *Exporter) dropQueuedLocked() {
	q := x.q[x.head:]
	for i := range q {
		x.mem -= q[i].mem
	}
	x.dropShutdown.Add(uint64(len(q)))
	x.qlen.Add(-int64(len(q)))
	clear(q)
	x.q, x.head = x.q[:0], 0
}

// backoff waits d on the clock before the next attempt. It returns early
// when a final export begins (block removed, shutdown), so the next attempt
// is the last; ok is false when ctx ended.
func (x *Exporter) backoff(ctx context.Context, d time.Duration) (final, ok bool) {
	at := x.clk.Now().Add(d)
	for first := true; ; first = false {
		now := x.clk.Now()
		if !now.Before(at) {
			return false, ctx.Err() == nil
		}
		x.mu.Lock()
		final = !x.deadline.IsZero()
		x.mu.Unlock()
		if final {
			return true, ctx.Err() == nil
		}
		fired := make(chan struct{})
		t := x.clk.AfterFunc(at.Sub(now), func() { close(fired) })
		if !x.clk.Now().Before(at) { // reached while arming: see next
			t.Stop()
			continue
		}
		if x.onWait != nil && first {
			x.onWait(d) // once: a wake-up re-arms for the same time
		}
		select {
		case <-fired:
		case <-x.kick:
		case <-ctx.Done():
		}
		t.Stop()
		if ctx.Err() != nil {
			return false, false
		}
	}
}

// outcome is the result of one attempt.
type outcome struct {
	ok       bool
	rejected int64
	retry    bool
	class    string
	code     int       // the HTTP status; 0 without a response
	policy   bool      // the destination policy refused the connection
	shutdown bool      // cancelled by a final export's deadline
	retryAt  time.Time // from Retry-After; zero: none
}

// export sends one batch, retrying within one exportBudget counted from
// the first attempt. A final export (deadline set) is tried once.
func (x *Exporter) export(b []record, c *config, deadline time.Time) {
	defer x.finish(b)
	if c.err != nil {
		x.failed(c, len(b), outcome{class: classAddressClass, policy: true}, 0)
		return
	}
	body := x.encode(b, c)
	if len(body) > x.limit {
		x.dropTooLarge.Add(uint64(len(b)))
		return
	}
	// A final export (block removed, shutdown) gets one attempt, ended by
	// the final deadline when that comes before the budget.
	final := !deadline.IsZero()
	start := x.clk.Now()
	end, cause := start.Add(exportBudget), errBudget
	if final && !deadline.After(end) {
		end, cause = deadline, errShutdown
	}
	ctx, cancel := context.WithCancelCause(x.ctx)
	t := x.clk.AfterFunc(end.Sub(start), func() { cancel(cause) })
	x.mu.Lock()
	x.cur = cancel
	x.mu.Unlock()
	defer func() {
		t.Stop()
		x.mu.Lock()
		x.cur = nil
		x.mu.Unlock()
		cancel(nil)
	}()
	cl := x.clientFor(c.dest)
	for attempt := 0; ; attempt++ {
		o := x.post(ctx, cl, c.dest.url, body)
		if o.ok {
			x.succeeded(len(b), o.rejected)
			return
		}
		if !o.retry || final {
			x.failed(c, len(b), o, 0)
			return
		}
		now := x.clk.Now()
		var d time.Duration
		if !o.retryAt.IsZero() {
			if !o.retryAt.Before(end) {
				// The collector asks for more than the budget leaves:
				// give up now and stay away as asked, up to raCoolMax.
				x.failed(c, len(b), o, min(o.retryAt.Sub(now), raCoolMax))
				return
			}
			// Retry-After: 0 still waits the first backoff step.
			d = max(o.retryAt.Sub(now), backoffInitial)
		} else {
			d = x.jitter(min(backoffMax, backoffInitial<<min(attempt, 5)))
		}
		if !now.Add(d).Before(end) {
			x.failed(c, len(b), o, 0) // the budget ends before the next attempt
			return
		}
		x.retries.Add(1)
		var live bool
		if final, live = x.backoff(ctx, d); !live {
			x.failed(c, len(b), cancelled(ctx), 0)
			return
		}
	}
}

// cancelled is the outcome of an attempt ctx ended.
func cancelled(ctx context.Context) outcome {
	if errors.Is(context.Cause(ctx), errBudget) {
		return outcome{class: classTimeout}
	}
	return outcome{class: classTimeout, shutdown: true}
}

// finish releases a batch from the accounting.
func (x *Exporter) finish(b []record) {
	x.mu.Lock()
	for i := range b {
		x.mem -= b[i].mem
	}
	x.qlen.Add(-int64(len(b)))
	x.inflight = 0
	x.mu.Unlock()
	clear(b)
}

// encode encodes a batch into the reusable buffer.
func (x *Exporter) encode(b []record, c *config) []byte {
	if x.onEnc != nil {
		x.onEnc()
	}
	if x.bodies.Load() > 0 {
		x.buf = nil // the transport may still be reading an earlier body from it
	}
	for i := range b {
		x.spans = append(x.spans, toSpan(&b[i].ev))
	}
	r := newRequest(&Resource{ServiceName: c.ServiceName, Version: x.version, InstanceID: instanceID, Seed: b[0].seed}, x.spans)
	x.buf = AppendRequest(x.buf[:0], &r)
	clear(x.spans)
	x.spans = x.spans[:0]
	x.bufUsed = x.clk.Now()
	body := x.buf
	if cap(x.buf) > maxBatchBytes {
		x.buf = nil
	}
	return body
}

// clientFor returns the client of d, replacing the client of an earlier
// destination.
func (x *Exporter) clientFor(d *dest) *http.Client {
	if x.clientDest != d {
		if x.client != nil {
			x.client.CloseIdleConnections()
		}
		x.client = x.newClient(d)
		x.clientDest = d
	}
	return x.client
}

// reqBody counts the request bodies the transport still holds.
type reqBody struct {
	*bytes.Reader
	open   *atomic.Int32
	closed atomic.Bool
}

func (r *reqBody) Close() error {
	if r.closed.CompareAndSwap(false, true) {
		r.open.Add(-1)
	}
	return nil
}

// newClient returns a client of d: its transport dials only what the
// policy allows and it follows no redirect.
func (x *Exporter) newClient(d *dest) *http.Client {
	return &http.Client{Transport: x.newTransport(d), CheckRedirect: noRedirect}
}

// post makes one attempt.
func (x *Exporter) post(ctx context.Context, cl *http.Client, url string, body []byte) (o outcome) {
	x.bodies.Add(1)
	rb := &reqBody{Reader: bytes.NewReader(body), open: &x.bodies}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, attemptKey{}, ctx), http.MethodPost, url, rb)
	if err != nil {
		rb.Close()
		return outcome{class: classConnFailed}
	}
	req.ContentLength = int64(len(body))
	req.Header = http.Header{"Content-Type": {"application/x-protobuf"}, "User-Agent": {"snag/" + x.version}}
	resp, err := cl.Do(req)
	if err != nil {
		return transportOutcome(ctx, err)
	}
	defer resp.Body.Close()
	defer func() { o.code = resp.StatusCode }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		o := outcome{ok: true}
		if code == http.StatusOK && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/x-protobuf") {
			if rej, _, ok := decodePartialSuccess(data); ok {
				o.rejected = rej
			}
		}
		return o
	case code >= 300 && code < 400:
		return outcome{class: classRedirect}
	case code == 408, code == 429, code == 502, code == 503, code == 504:
		o := outcome{class: "http " + strconv.Itoa(code), retry: true}
		if at, ok := rules.ParseRetryAfter(resp.Header.Values("Retry-After"), x.clk.Now()); ok {
			o.retryAt = at
		}
		return o
	default:
		return outcome{class: "http " + strconv.Itoa(code)}
	}
}

// transportOutcome classifies a failed round trip. Policy refusals and
// cancellations are final; other network errors are retried.
func transportOutcome(ctx context.Context, err error) outcome {
	if ctx.Err() != nil {
		return cancelled(ctx)
	}
	var pe *policyError
	if errors.As(err, &pe) {
		return outcome{class: pe.class, policy: true}
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return outcome{class: classRefused, retry: true}
	case errors.As(err, &ne) && ne.Timeout():
		return outcome{class: classTimeout, retry: true}
	}
	return outcome{class: classConnFailed, retry: true}
}

func (x *Exporter) succeeded(n int, rejected int64) {
	rej := uint64(min(max(rejected, 0), int64(n)))
	x.exported.Add(uint64(n) - rej)
	x.rejected.Add(rej)
	x.exports.Add(1)
	x.mu.Lock()
	x.fails, x.coolUntil = 0, time.Time{}
	x.mu.Unlock()
	now := x.clk.Now()
	x.smu.Lock()
	recovered := x.state == stateFailing || x.state == stateRefused
	if x.state != stateOff {
		x.state = stateOK
	}
	x.lastExport = now
	x.smu.Unlock()
	if recovered {
		x.log.Info("otel export recovered")
	}
}

// failed drops a batch and starts the cool-down: batch_timeout doubled
// per consecutive failure up to coolMax, or raCool when that is longer.
func (x *Exporter) failed(c *config, n int, o outcome, raCool time.Duration) {
	if o.shutdown {
		x.dropShutdown.Add(uint64(n))
		return
	}
	state := stateFailing
	if o.policy {
		state = stateRefused
		x.dropRefused.Add(uint64(n))
	} else {
		x.dropFailed.Add(uint64(n))
	}
	x.exportErrors.Add(1)
	now := x.clk.Now()
	x.mu.Lock()
	// A batch to an endpoint the block no longer names does not delay the
	// new one.
	if x.set != nil && x.set.Endpoint == c.Endpoint {
		x.fails = min(x.fails+1, maxFailShift)
		x.coolUntil = now.Add(max(min(coolMax, c.BatchTimeout<<x.fails), raCool))
	}
	x.mu.Unlock()
	x.smu.Lock()
	warn := false
	if x.state != stateOff {
		warn = x.state != stateFailing && x.state != stateRefused || now.Sub(x.lastWarn) >= warnEvery
		x.state = state
	}
	x.lastError = o.class
	if warn {
		x.lastWarn = now
	}
	x.smu.Unlock()
	if warn {
		x.log.Warn("otel export failing", "class", o.class, "dropped", x.dropFailed.Load()+x.dropRefused.Load())
	}
}
