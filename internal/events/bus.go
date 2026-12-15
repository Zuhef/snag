package events

import (
	"errors"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Default sizes used when the corresponding Options field is zero or
// negative.
const (
	DefaultRingSize         = 10000
	DefaultSubscriberBuffer = 1024
	// DefaultRecentLimit is the number of events Recent returns when
	// Query.Limit is zero or negative.
	DefaultRecentLimit = 200
)

// Caps Publish applies to request fields that can come from a client, so
// that the ring, subscriber buffers and sink queue stay bounded in bytes
// (captured bodies have their own budgets, see MaxRingBodyBytes, and
// Applied is cut to MaxApplied entries).
// Over-long values are cut on a UTF-8 boundary and end in "…"; control
// characters become spaces and invalid UTF-8 becomes U+FFFD, as in
// TruncateDetail.
const (
	// MaxPathBytes bounds Event.Path.
	MaxPathBytes = 2048
	// MaxFieldBytes bounds Event.Method, Event.SQLState and the MySQLInfo
	// strings, and TLSInfo.Version, ALPN and ClientCert.
	MaxFieldBytes = 256
	// MaxSNIBytes bounds TLSInfo.SNI, the longest DNS name.
	MaxSNIBytes = 253
	// MaxRedisKeyBytes bounds RedisInfo.Key, the length EscapeKey
	// produces at most.
	MaxRedisKeyBytes = 200
	// MaxRedisFieldBytes bounds RedisInfo.Error, Reply and Passthrough.
	MaxRedisFieldBytes = 32
	// MaxRedisKeys bounds RedisInfo.Keys (and is the most keys a Redis
	// command has examined).
	MaxRedisKeys = 64
)

// Byte budgets for captured bodies (the length of BodyDiff.Before plus
// After). Each holder of events keeps the newest bodies that fit its
// budget and replaces older ones by a placeholder (empty Before and After,
// Truncated set): the ring buffer, each Subscription's channel and the
// file sink's queue. A holder with no other body accepts one body larger
// than its budget, so a holder retains at most its budget plus one body.
// The defaults leave every body in place at the default
// log.max_body_bytes (4096), even for base64-encoded bodies.
const (
	// MaxRingBodyBytes bounds the bodies kept in the ring buffer.
	MaxRingBodyBytes = 128 << 20
	// MaxSubscriberBodyBytes bounds the bodies buffered for one
	// Subscription.
	MaxSubscriberBodyBytes = 16 << 20
	// MaxSinkBodyBytes bounds the bodies waiting for the JSONL file
	// writer.
	MaxSinkBodyBytes = 64 << 20
)

// MaxDurMS is the largest DurMS Publish keeps (one year in milliseconds).
// Larger values are clamped so that histogram sums stay finite.
const MaxDurMS = 365 * 24 * 3600 * 1000.0

// sinkQueueSize bounds the number of events waiting for the JSONL file
// writer. When the queue is full, events are dropped for the file only and
// counted in Snapshot.SinkDropped.
const sinkQueueSize = 4096

// Options configures a Bus. The zero value is valid.
type Options struct {
	// RingSize is the number of recent events kept for Recent.
	// Default DefaultRingSize.
	RingSize int
	// SubscriberBuffer is the channel capacity of each Subscription.
	// Default DefaultSubscriberBuffer.
	SubscriberBuffer int
	// File, when not empty, is a JSONL file every event is appended to.
	// It is created with mode 0600 if missing. On Unix it must not be a
	// symbolic link, and must be os.DevNull or a regular file owned by
	// the current user with a single hard link; NewBus fails otherwise.
	File string
	// Now is the clock. Default time.Now. Tests inject a fake clock to
	// drive the rate window deterministically.
	Now func() time.Time
}

// Filter selects events for a Subscription. Empty fields match anything.
// Rule matches Event.Rule or the rule of any Event.Applied entry (only
// the first MaxApplied entries are kept, see Publish). Scenario matches
// Event.Scenario or the scenario of any kept Event.Applied entry. TraceID
// matches Event.TraceID.
type Filter struct {
	Proxy    string `json:"proxy,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Scenario string `json:"scenario,omitempty"`
	TraceID  string `json:"trace_id,omitempty"`
}

func (f Filter) match(e *Event) bool {
	if f.Proxy != "" && f.Proxy != e.Proxy {
		return false
	}
	if f.Kind != "" && f.Kind != e.Kind {
		return false
	}
	if f.TraceID != "" && f.TraceID != e.TraceID {
		return false
	}
	if f.Rule != "" && !hasRule(e, f.Rule) {
		return false
	}
	if f.Scenario != "" && f.Scenario != e.Scenario && !slices.ContainsFunc(e.Applied, func(a Applied) bool { return a.Scenario == f.Scenario }) {
		return false
	}
	return true
}

func hasRule(e *Event, rule string) bool {
	if e.Rule == rule {
		return true
	}
	for i := range e.Applied {
		if e.Applied[i].Rule == rule {
			return true
		}
	}
	return false
}

// Query selects events from the ring buffer for Recent.
type Query struct {
	// Limit is the maximum number of events returned. Zero or negative
	// means DefaultRecentLimit; it is capped at the ring size.
	Limit int
	// Proxy, Rule, Kind, Scenario and TraceID filter like Filter.
	Proxy    string
	Rule     string
	Kind     string
	Scenario string
	TraceID  string
	// SinceSeq, when non-zero, restricts the result to events with
	// Seq > SinceSeq.
	SinceSeq uint64
}

// Tap receives every published event after capping and Seq/Time
// assignment, with the Bus lock held. Offer must not block, must not call
// back into the Bus, and must treat the event (including Applied and the
// pointer fields) as read-only; the pointer is valid only during the call.
type Tap interface{ Offer(e *Event) }

// ErrTapInUse is SetTap's error when the bus already has another tap.
var ErrTapInUse = errors.New("events: bus already has a tap")

// Bus fans events out to a ring buffer, subscribers, statistics and an
// optional JSONL file. Every method is safe for concurrent use and Publish
// never blocks on a consumer.
type Bus struct {
	now     func() time.Time
	subBuf  int
	ringCap int

	mu     sync.Mutex
	closed bool
	seq    uint64
	ring   []Event // circular; len == ringCap once full
	head   int     // index of the next write
	count  int     // number of valid events in ring
	subs   map[*Subscription]struct{}
	stats  *statsState
	sink   *fileSink // nil when no file
	tap    Tap

	// created is when the bus was made; carried aggregates the statistics
	// of every period before the last ResetStats, and resets counts the
	// ResetStats calls. Together with stats they give Lifetime.
	created time.Time
	carried *statsState
	resets  uint64

	// Captured-body accounting for the ring: ringBody is the body bytes it
	// holds; every ring event with Seq < bodyCursor has no body left.
	ringBody    int64
	bodyCursor  uint64
	ringBodyMax int64
	subBodyMax  int64

	closeOnce sync.Once
	closeErr  error
}

// NewBus creates a Bus. It fails only when Options.File cannot be opened
// or is refused (see Options.File).
func NewBus(opts Options) (*Bus, error) {
	b := &Bus{
		now:     opts.Now,
		subBuf:  opts.SubscriberBuffer,
		ringCap: opts.RingSize,
		subs:    make(map[*Subscription]struct{}),

		ringBodyMax: MaxRingBodyBytes,
		subBodyMax:  MaxSubscriberBodyBytes,
	}
	if b.now == nil {
		b.now = time.Now
	}
	if b.subBuf <= 0 {
		b.subBuf = DefaultSubscriberBuffer
	}
	if b.ringCap <= 0 {
		b.ringCap = DefaultRingSize
	}
	b.ring = make([]Event, b.ringCap)
	b.created = b.now()
	b.stats = newStatsState(b.created)
	b.carried = newStatsState(b.created)
	if opts.File != "" {
		s, err := openFileSink(opts.File, sinkQueueSize)
		if err != nil {
			return nil, err
		}
		b.sink = s
	}
	return b, nil
}

// Publish records e. It never blocks: it assigns the next Seq (always,
// overriding any caller value, so Seq is strictly increasing), sets Time
// to the bus clock when zero, truncates and cleans Detail with
// TruncateDetail, caps and cleans Path, Method and SQLState the same way
// (see MaxPathBytes and MaxFieldBytes), sanitizes DurMS (NaN or negative
// become 0, values above MaxDurMS, including +Inf, become MaxDurMS),
// caps and cleans the RedisInfo strings the same way (MaxRedisKeyBytes,
// MaxRedisFieldBytes) and clamps its Keys to [0, MaxRedisKeys], caps
// and cleans the MySQLInfo strings to MaxFieldBytes and the TLSInfo
// strings to MaxFieldBytes (SNI to MaxSNIBytes), clears the trace
// IDs unless TraceID and SpanID are 32 and 16 lowercase hex digits, not
// all zero (and ParentSpanID alone unless it is 16 such digits), stores
// the event in the ring,
// hands it to the tap (see SetTap), updates statistics, delivers it to
// every matching subscriber whose buffer has room (others count a drop)
// and queues it for the file sink. Proxy and Protocol are kept as given.
// Captured bodies count against byte budgets (see MaxRingBodyBytes): a
// holder over its budget gets a placeholder instead of an older body.
// Applied is cut to its first MaxApplied entries and AppliedOmitted set to
// the number removed (any caller value is replaced); statistics still
// count every entry, but filters only see the kept ones.
//
// Publish copies e.Applied, e.Body, e.Redis, e.MySQL and e.TLS, so the
// caller may reuse them; e.RetryAfter and e.SSE are kept as given and must
// not be modified afterwards. The event delivered to subscribers and returned
// by Recent is shared and must be treated as read-only. Publish after
// Close does nothing.
func (b *Bus) Publish(e Event) {
	e.Detail = TruncateDetail(e.Detail)
	e.Path = truncateClean(e.Path, MaxPathBytes)
	e.Method = truncateClean(e.Method, MaxFieldBytes)
	e.SQLState = truncateClean(e.SQLState, MaxFieldBytes)
	switch {
	case math.IsNaN(e.DurMS) || e.DurMS < 0:
		e.DurMS = 0
	case e.DurMS > MaxDurMS: // includes +Inf
		e.DurMS = MaxDurMS
	}
	capScenario(&e)
	full := e.Applied // statistics count every entry
	e.AppliedOmitted = 0
	if len(e.Applied) > MaxApplied {
		e.AppliedOmitted = len(e.Applied) - MaxApplied
		e.Applied = e.Applied[:MaxApplied]
	}
	if len(e.Applied) > 0 {
		e.Applied = append(make([]Applied, 0, len(e.Applied)), e.Applied...)
	} else {
		e.Applied = nil
	}
	if e.Body != nil {
		bd := *e.Body
		e.Body = &bd
	}
	if e.Redis != nil {
		ri := *e.Redis
		ri.Keys = min(max(ri.Keys, 0), MaxRedisKeys)
		ri.Key = truncateClean(ri.Key, MaxRedisKeyBytes)
		ri.Error = truncateClean(ri.Error, MaxRedisFieldBytes)
		ri.Reply = truncateClean(ri.Reply, MaxRedisFieldBytes)
		ri.Passthrough = truncateClean(ri.Passthrough, MaxRedisFieldBytes)
		e.Redis = &ri
	}
	if e.MySQL != nil {
		mi := *e.MySQL
		mi.Command = truncateClean(mi.Command, MaxFieldBytes)
		mi.Skipped = truncateClean(mi.Skipped, MaxFieldBytes)
		e.MySQL = &mi
	}
	if e.TLS != nil {
		ti := *e.TLS
		ti.Version = truncateClean(ti.Version, MaxFieldBytes)
		ti.ALPN = truncateClean(ti.ALPN, MaxFieldBytes)
		ti.SNI = truncateClean(ti.SNI, MaxSNIBytes)
		ti.ClientCert = truncateClean(ti.ClientCert, MaxFieldBytes)
		e.TLS = &ti
	}
	// A span needs both IDs; a bad parent alone makes it a root.
	if !isLowerHex(e.TraceID, 32) || !isLowerHex(e.SpanID, 16) {
		e.TraceID, e.SpanID, e.ParentSpanID = "", "", ""
	} else if !isLowerHex(e.ParentSpanID, 16) {
		e.ParentSpanID = ""
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	now := b.now()
	if e.Time.IsZero() {
		e.Time = now
	}
	b.seq++
	e.Seq = b.seq

	sz := bodySize(e.Body)
	b.ringBody -= bodySize(b.ring[b.head].Body)
	b.ring[b.head] = e
	b.ringBody += sz
	if b.tap != nil {
		// The ring slot, not &e: handing the local to an interface would
		// move every published event to the heap.
		b.tap.Offer(&b.ring[b.head])
	}
	b.head++
	if b.head == b.ringCap {
		b.head = 0
	}
	if b.count < b.ringCap {
		b.count++
	}
	b.trimRingBodies()

	se := e
	if e.AppliedOmitted > 0 {
		se.Applied = full
	}
	b.stats.observe(&se, now)

	var stub *BodyDiff
	for s := range b.subs {
		if !s.filter.match(&e) {
			continue
		}
		ev, n := e, sz
		s.syncBodies()
		if n > 0 && s.bodyBytes > 0 && s.bodyBytes+n > b.subBodyMax {
			if stub == nil {
				stub = droppedBody()
			}
			ev.Body, n = stub, 0
		}
		select {
		case s.ch <- ev:
			s.pushBody(n)
		default:
			s.dropped.Add(1)
		}
	}
	if b.sink != nil {
		b.sink.enqueue(e)
	}
}

// trimRingBodies replaces the oldest bodies in the ring by placeholders
// until the ring is within ringBodyMax or only the newest event's body is
// left. Called with b.mu held, after the newest event (b.seq) is stored.
func (b *Bus) trimRingBodies() {
	if b.ringBody <= b.ringBodyMax {
		return
	}
	newest := b.seq
	if oldest := newest - uint64(b.count) + 1; b.bodyCursor < oldest {
		b.bodyCursor = oldest
	}
	for b.ringBody > b.ringBodyMax && b.bodyCursor < newest {
		i := b.head - 1 - int(newest-b.bodyCursor)
		if i < 0 {
			i += b.ringCap
		}
		if ev := &b.ring[i]; ev.Body != nil {
			// Replace the pointer: the BodyDiff itself is shared with
			// subscribers, the sink and Recent callers.
			b.ringBody -= bodySize(ev.Body)
			ev.Body = droppedBody()
		}
		b.bodyCursor++
	}
}

// bodySize is the number of captured body bytes bd holds.
func bodySize(bd *BodyDiff) int64 {
	if bd == nil {
		return 0
	}
	return int64(len(bd.Before)) + int64(len(bd.After))
}

// droppedBody returns the placeholder that replaces a body over a budget.
func droppedBody() *BodyDiff { return &BodyDiff{Truncated: true} }

// LimitBodies keeps the bodies of the newest events of es (ordered oldest
// first) within max bytes and replaces older ones by the placeholder
// Publish uses (see MaxRingBodyBytes). The newest body is always kept.
// It replaces Body pointers and never modifies a BodyDiff, which may be
// shared.
func LimitBodies(es []Event, max int64) {
	var total int64
	for i := len(es) - 1; i >= 0; i-- {
		n := bodySize(es[i].Body)
		if n == 0 {
			continue
		}
		if total > 0 && total+n > max {
			es[i].Body = droppedBody()
			continue
		}
		total += n
	}
}

// Subscription receives published events matching its Filter on a bounded
// channel. When the channel is full the event is dropped for this
// subscriber only and counted; see Dropped. The bodies buffered in the
// channel are bounded by MaxSubscriberBodyBytes.
type Subscription struct {
	bus     *Bus
	filter  Filter
	ch      chan Event
	dropped atomic.Uint64
	closed  bool // guarded by bus.mu

	// Body sizes of the events sent and not yet known to be received,
	// oldest first (circular, len == cap(ch)), and their sum. The channel
	// holds the last len(ch) events sent, so syncBodies can tell how many
	// the consumer took. Guarded by bus.mu.
	sizes     []int64
	sizeHead  int
	sizeN     int
	bodyBytes int64
}

// syncBodies forgets the sizes of the events the consumer has received.
func (s *Subscription) syncBodies() { s.keepSizes(len(s.ch)) }

// keepSizes forgets the oldest sizes until at most n are left.
func (s *Subscription) keepSizes(n int) {
	for ; s.sizeN > max(n, 0); s.sizeN-- {
		s.bodyBytes -= s.sizes[s.sizeHead]
		s.sizeHead++
		if s.sizeHead == len(s.sizes) {
			s.sizeHead = 0
		}
	}
}

// pushBody records the body size of an event just sent on s.ch. The
// consumer may have received events since the last syncBodies (which is
// how a send to a channel that looked full can succeed), so the sizes of
// all but the len(s.ch)-1 newest are forgotten first.
func (s *Subscription) pushBody(n int64) {
	s.keepSizes(len(s.ch) - 1)
	i := s.sizeHead + s.sizeN
	if i >= len(s.sizes) {
		i -= len(s.sizes)
	}
	s.sizes[i] = n
	s.sizeN++
	s.bodyBytes += n
}

// Subscribe registers a subscriber for events matching f. Events published
// before Subscribe are not delivered (use Recent for history). After the
// Bus is closed, Subscribe returns a Subscription whose channel is already
// closed.
func (b *Bus) Subscribe(f Filter) *Subscription {
	s := &Subscription{bus: b, filter: f, ch: make(chan Event, b.subBuf), sizes: make([]int64, b.subBuf)}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		s.closed = true
		close(s.ch)
		return s
	}
	b.subs[s] = struct{}{}
	return s
}

// C returns the event channel. It is closed by Close or by Bus.Close.
func (s *Subscription) C() <-chan Event { return s.ch }

// Dropped returns the number of events lost because the channel was full
// since the previous call, and resets the count.
func (s *Subscription) Dropped() uint64 { return s.dropped.Swap(0) }

// Close unregisters the subscription and closes its channel. Events still
// buffered can be drained. Safe to call more than once and concurrently
// with Publish and Bus.Close.
func (s *Subscription) Close() {
	b := s.bus
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	delete(b.subs, s)
	close(s.ch)
}

// Recent returns events from the ring buffer that match q, oldest first.
// Without SinceSeq it returns the newest q.Limit matching events. With
// SinceSeq it returns the oldest q.Limit matching events newer than
// SinceSeq, so a poller that passes the last Seq it saw never skips
// events that are still in the ring.
func (b *Bus) Recent(q Query) []Event {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultRecentLimit
	}
	if limit > b.ringCap {
		limit = b.ringCap
	}
	f := Filter{Proxy: q.Proxy, Rule: q.Rule, Kind: q.Kind, Scenario: q.Scenario, TraceID: q.TraceID}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.count == 0 {
		return []Event{}
	}
	oldest := b.head - b.count
	if oldest < 0 {
		oldest += b.ringCap
	}
	at := func(i int) *Event { // i-th oldest, 0 <= i < count
		j := oldest + i
		if j >= b.ringCap {
			j -= b.ringCap
		}
		return &b.ring[j]
	}

	if q.SinceSeq > 0 {
		// Seqs in the ring are consecutive; find the first one > SinceSeq.
		first := at(0).Seq
		start := 0
		if q.SinceSeq >= first {
			d := q.SinceSeq - first + 1
			if d >= uint64(b.count) {
				return []Event{}
			}
			start = int(d)
		}
		out := make([]Event, 0, min(limit, b.count-start))
		for i := start; i < b.count && len(out) < limit; i++ {
			if e := at(i); f.match(e) {
				out = append(out, *e)
			}
		}
		return out
	}

	out := make([]Event, 0, min(limit, b.count))
	for i := b.count - 1; i >= 0 && len(out) < limit; i-- {
		if e := at(i); f.match(e) {
			out = append(out, *e)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// SetTap installs t, which then sees every published event (see Tap). It
// fails with ErrTapInUse when a different tap is installed; setting the
// installed tap again does nothing. t must be comparable (a pointer).
func (b *Bus) SetTap(t Tap) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tap != nil && b.tap != t {
		return ErrTapInUse
	}
	b.tap = t
	return nil
}

// ClearTap removes t if it is the installed tap; otherwise it does
// nothing.
func (b *Bus) ClearTap(t Tap) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tap == t {
		b.tap = nil
	}
}

// Stats returns a point-in-time copy of the aggregated statistics.
func (b *Bus) Stats() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.stats.snapshot(b.now())
	s.Seq = b.seq
	s.Resets = b.resets
	if b.sink != nil {
		s.SinkDropped = b.sink.dropped.Load()
		s.SinkErrors = b.sink.errors.Load()
	}
	return s
}

// Lifetime returns statistics since the bus was created, which ResetStats
// never clears: the counters, histograms and per-rule records of every
// period, merged (each map stays within MaxStatsKeys, the excess under
// OtherKey). Since is the creation time, Rates are zero (a window average
// means nothing over a whole lifetime), ConnsActive is the current gauge
// and Resets counts the resets. It costs O(keys).
func (b *Bus) Lifetime() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	all := newStatsState(b.created)
	all.fold(b.carried, false)
	all.fold(b.stats, true)
	s := all.snapshot(b.now())
	for name, p := range s.Proxies {
		p.Rates = Rates{}
		s.Proxies[name] = p
	}
	s.Seq = b.seq
	s.Resets = b.resets
	if b.sink != nil {
		s.SinkDropped = b.sink.dropped.Load()
		s.SinkErrors = b.sink.errors.Load()
	}
	return s
}

// ResetStats clears every counter, histogram, rate window and per-rule
// record. The active-connection gauge of each proxy is kept, because those
// connections are still open. Seq, the ring buffer and the sink counters
// are not affected. The cleared statistics are kept for Lifetime.
func (b *Bus) ResetStats() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.carried.fold(b.stats, false)
	b.stats.reset(b.now())
	b.resets++
}

// Close stops the bus: later Publish calls are no-ops, every subscriber
// channel is closed, and the file sink drains its queue, flushes and
// closes the file. Close is idempotent; every call returns the result of
// the first.
func (b *Bus) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		for s := range b.subs {
			s.closed = true
			close(s.ch)
		}
		clear(b.subs)
		sink := b.sink
		b.mu.Unlock()
		if sink != nil {
			b.closeErr = sink.close()
		}
	})
	return b.closeErr
}
