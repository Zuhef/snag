package httpx

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/sse"
)

// Event-stream stage limits.
const (
	// sseReadSize is the size of the splitter's upstream reads.
	sseReadSize = 32 << 10
	// sseBudgetBytes bounds the event buffers of all streams of the
	// process; streams that cannot grow their buffer pass through.
	sseBudgetBytes = 64 << 20
	// sseSleepSlice is the longest uninterrupted part of an event delay:
	// after each slice, the last one included, the stage looks for rule
	// changes and panic mode.
	sseSleepSlice = 100 * time.Millisecond
)

// sseBudget is shared by every HTTP proxy of the process.
var sseBudget = sse.NewBudget(sseBudgetBytes)

// sseTimers counts the disconnect timers of the process that are armed:
// neither fired nor stopped.
var sseTimers atomic.Int64

// Pass-through reasons (events.SSEInfo.Passthrough).
const (
	ssePassEncoded  = "encoded"
	ssePassOversize = "oversize"
	ssePassBudget   = "budget"
	ssePassPanic    = "panic"
	ssePassInactive = "rule_inactive"
)

// sseState is the event-stream part of a request's state.
type sseState struct {
	steps []*step    // fired sse_* steps, in rule then action order
	r     *sseReader // the engaged stage, or nil
	info  *events.SSEInfo
	// wake is closed by the disconnect timer when it cuts the stream.
	wake     chan struct{}
	wakeOnce sync.Once
	timerMu  sync.Mutex
	timer    *time.Timer
}

// addSSEStep records a fired sse_* step of the request.
func (st *reqState) addSSEStep(s *step) {
	if st.sse == nil {
		st.sse = &sseState{wake: make(chan struct{})}
	}
	st.sse.steps = append(st.sse.steps, s)
}

// hasSSE reports whether an sse_* action fired for the request.
func (st *reqState) hasSSE() bool { return st.sse != nil && len(st.sse.steps) > 0 }

// sseEngaged reports whether the event-stream stage works on the body.
func (st *reqState) sseEngaged() bool { return st.sse != nil && st.sse.r != nil }

// sseCleanup stops the disconnect timer and releases the event buffer. It
// runs when ServeHTTP returns, on every path.
func (st *reqState) sseCleanup() {
	if st.sse == nil {
		return
	}
	st.sse.stopTimer()
	if r := st.sse.r; r != nil {
		r.sp.Release()
	}
}

func (s *sseState) stopTimer() {
	s.timerMu.Lock()
	if s.timer != nil && s.timer.Stop() {
		sseTimers.Add(-1)
	}
	s.timerMu.Unlock()
}

// finishSSE completes the event-stream step notes and returns the
// terminal event's sse field and the stage's own notes.
func (st *reqState) finishSSE() (*events.SSEInfo, []string) {
	if st.sse == nil {
		return nil, nil
	}
	if r := st.sse.r; r != nil {
		r.finalize()
		info := r.info
		return &info, r.notes
	}
	return st.sse.info, nil
}

// identityOnly reports whether every Content-Encoding value (split on
// commas) is identity.
func identityOnly(values []string) bool {
	for _, v := range values {
		for tok := range strings.SplitSeq(v, ",") {
			if t := strings.TrimSpace(tok); t != "" && !strings.EqualFold(t, "identity") {
				return false
			}
		}
	}
	return true
}

// startSSE engages the event-stream stage for resp when an sse_* action
// fired and the response is a 2xx, identity-encoded text/event-stream
// with a body. It returns the stage's reader over src, or nil when the
// stage does not apply. Engaging removes Content-Length (the body is sent
// chunked), sets up the body captures and arms the disconnect timer.
func (h *handler) startSSE(st *reqState, resp *http.Response, src io.Reader) io.Reader {
	if !st.hasSSE() || resp.StatusCode/100 != 2 {
		return nil
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != "text/event-stream" {
		return nil
	}
	if !identityOnly(resp.Header.Values("Content-Encoding")) {
		st.sse.info = &events.SSEInfo{Passthrough: ssePassEncoded}
		return nil
	}
	setLength(resp, -1, false)
	if st.capture > 0 {
		st.before = &capture{max: st.capture}
		st.after = &capture{max: st.capture}
		src = &beforeReader{r: src, c: st.before}
	}
	r := newSSEReader(st, src, h.env.RuleSet, sseBudget)
	st.sse.r = r
	if d := r.disc; d != nil {
		h.armDisconnect(st, d, h.env.RuleSet)
	}
	return r
}

// armDisconnect starts the sse_disconnect timer. When it fires while the
// step's rule is still active and panic mode is off, it marks the stream
// cut, wakes a sleeping reader and cancels the upstream request so that a
// blocked read returns; the handler goroutine ends the stream.
func (h *handler) armDisconnect(st *reqState, d *sseStep, current func() *rules.RuleSet) {
	s := st.sse
	rule, gen := d.s.rule, d.gen
	after := time.Duration(d.s.act.SSEDisconnect.AfterMS) * time.Millisecond
	s.timerMu.Lock()
	defer s.timerMu.Unlock()
	sseTimers.Add(1)
	s.timer = time.AfterFunc(after, func() {
		sseTimers.Add(-1)
		rs := current()
		if rs.Panic() || !rs.RuleActive(rule, gen) {
			return
		}
		st.sseCut.Store(true)
		s.wakeOnce.Do(func() { close(s.wake) })
		if st.upCancel != nil {
			st.upCancel()
		}
	})
}

// sseStep is the first fired step of one sse_* kind.
type sseStep struct {
	s   *step
	gen uint64
	off bool // its rule is no longer active: it stopped applying
}

func (ss *sseStep) on() bool { return ss != nil && !ss.off }

// sseReader applies the sse_* actions to an event stream, event by event.
// It runs on the request's handler goroutine.
type sseReader struct {
	st      *reqState
	current func() *rules.RuleSet
	sp      *sse.Splitter
	rng     *rand.Rand

	trunc, disc, delay, drop, dup, strip, errS *sseStep
	all                                        []*sseStep
	markDone, markStop, markCompleted          bool

	// queue holds the slices to write: blocks of the splitter's buffer
	// (a duplicate is the same slice twice) and at most one injected
	// error block. Next is never called while it is not empty. An entry
	// is counted (events_out, duplicated, error_injected) when its first
	// byte is handed out, so a byte action that ends the body first
	// leaves out what the client never got.
	queue []sseOut
	// wrote: a byte was queued, so the start of the body is taken.
	wrote bool
	// pending is a data event decided but held back by its delay.
	pending *ssePending

	delivered int64 // upstream data events delivered (a duplicate counts once)
	dropSeen  int64
	dupSeen   int64
	started   bool

	endPending bool
	endStep    *sseStep
	endMode    rules.SSEEnd
	endCut     string
	finished   bool
	injected   bool
	heldCut    bool   // the disconnect timer discarded an event held back by a delay
	errName    string // provider/type (or code) of the injected error

	pass   io.Reader // pass-through source, once the stage stopped
	lastRS *rules.RuleSet
	info   events.SSEInfo
	slept  time.Duration
	notes  []string // finalize ran
}

// sseOut is a queued slice and what it counts as.
type sseOut struct {
	b    []byte
	kind sseOutKind
}

type sseOutKind uint8

const (
	outBlock sseOutKind = iota // not an event, or already counted
	outEvent
	outDup
	outError
)

type ssePending struct {
	raw   []byte
	dup   bool
	delay time.Duration
}

// newSSEReader builds the stage over src from the request's sse_* steps.
// current returns the live rule set.
func newSSEReader(st *reqState, src io.Reader, current func() *rules.RuleSet, budget *sse.Budget) *sseReader {
	r := &sseReader{
		st:      st,
		current: current,
		sp:      sse.NewSplitter(src, sseReadSize, budget),
		rng:     sseRandom(st.rs.Seed(), st.reqID),
		lastRS:  st.rs,
	}
	for _, s := range st.sse.steps {
		slot := r.slot(s.kind)
		if slot == nil || *slot != nil {
			continue // a later action of a kind already set is not effective
		}
		ss := &sseStep{s: s, gen: st.rs.RuleGen(s.rule)}
		*slot = ss
		r.all = append(r.all, ss)
	}
	if r.strip != nil {
		for _, m := range r.strip.s.act.SSEStripDone.Markers {
			switch m {
			case rules.SSEMarkerDone:
				r.markDone = true
			case rules.SSEMarkerMessageStop:
				r.markStop = true
			case rules.SSEMarkerResponseCompleted:
				r.markCompleted = true
			}
		}
	}
	return r
}

func (r *sseReader) slot(k rules.ActionKind) **sseStep {
	switch k {
	case rules.KindSSETruncate:
		return &r.trunc
	case rules.KindSSEDisconnect:
		return &r.disc
	case rules.KindSSEDelay:
		return &r.delay
	case rules.KindSSEDrop:
		return &r.drop
	case rules.KindSSEDuplicate:
		return &r.dup
	case rules.KindSSEStripDone:
		return &r.strip
	case rules.KindSSEError:
		return &r.errS
	}
	return nil
}

// sseRandom returns the stream's generator, seeded from
// fnv64a(bigEndian(seed) || bigEndian(reqID) || "sse"): separate from
// the request's generator, so that byte-level actions, whose draws depend
// on how the body is chunked, never shift the event-level draws.
func sseRandom(seed, reqID uint64) *rand.Rand {
	f := fnv.New64a()
	var b [19]byte
	binary.BigEndian.PutUint64(b[:8], seed)
	binary.BigEndian.PutUint64(b[8:16], reqID)
	copy(b[16:], "sse")
	f.Write(b[:])
	s := f.Sum64()
	return rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))
}

// byteOrderMark is U+FEFF in UTF-8.
var byteOrderMark = []byte("\ufeff")

// push queues a non-empty slice.
func (r *sseReader) push(o sseOut) {
	if len(o.b) == 0 {
		return
	}
	r.queue = append(r.queue, o)
	r.wrote = true
}

// drain copies queued bytes into p, counting each entry when its first
// byte goes out.
func (r *sseReader) drain(p []byte) int {
	n := 0
	for len(r.queue) > 0 && n < len(p) {
		q := &r.queue[0]
		if len(q.b) > 0 {
			r.count(q.kind)
			q.kind = outBlock
		}
		k := copy(p[n:], q.b)
		n += k
		if k == len(q.b) {
			*q = sseOut{}
			r.queue = r.queue[1:]
		} else {
			q.b = q.b[k:]
		}
	}
	if len(r.queue) == 0 {
		r.queue = r.queue[:0:0]
	}
	return n
}

// count records a queued entry that starts going out.
func (r *sseReader) count(k sseOutKind) {
	switch k {
	case outEvent:
		r.info.EventsOut++
	case outDup:
		r.info.EventsOut++
		r.info.Duplicated++
		r.dup.s.effective = true
	case outError:
		r.info.EventsOut++
		r.info.ErrorInjected = r.errName
		r.errS.s.effective = true
	}
}

// more reports whether the stream goes on past the bytes read so far; a
// truncate that ends on an event boundary asks it. It never decides the
// next event: bytes queued, or held back by a delay before the
// disconnect timer cuts, count as more (the delay is not waited), and
// otherwise it waits only for the upstream's
// next bytes or its end. An end already due (sse_truncate, sse_error,
// the disconnect timer) takes effect as a read would have made it.
//
// The live check comes first, as in Read: a rule change or panic mode
// that came during the caller's write withdraws a queued copy or error
// event, or an end, before the answer. The rules are checked only there.
// When nothing is queued or held back, an end still due after it is
// taken here, not by a Read whose own check could withdraw it and read
// on into the next event. Read runs only when the stage passes through,
// where the probe reads one raw byte past the cut (that byte is not
// handed out later), or when nothing is queued or held back and the
// splitter has no byte left, so that Next ends without a block (the
// upstream's end or error, or a pass-through when no buffer could be
// reserved). A held event counts as more only while the disconnect timer
// has not cut: once it has, the cut is taken here as Read takes it, and
// the held event is discarded. A queued entry still counts, as Read
// hands out the queue before it takes the cut.
func (r *sseReader) more() (bool, error) {
	if r.pass == nil && !r.finished && !r.st.sseCut.Load() && r.liveCheck() && !r.started && !r.endPending {
		r.started = true
		r.cutAt(0)
	}
	if len(r.queue) > 0 || (r.pending != nil && !r.st.sseCut.Load()) {
		return true, nil
	}
	if r.pass == nil {
		if !r.endPending && !r.st.sseCut.Load() {
			if ok, _ := r.sp.More(); ok && !r.st.sseCut.Load() {
				return true, nil
			}
		}
		if r.endPending || r.st.sseCut.Load() {
			if !r.endPending {
				r.cutByTimer()
			}
			return false, r.finish()
		}
	}
	var one [1]byte
	k, err := r.Read(one[:])
	return k > 0, err
}

// Read implements io.Reader.
func (r *sseReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for {
		// The caller's write, the upstream or a delay may have blocked
		// since the last check: look for rule changes and panic mode
		// before the next effect (a queued copy or error event, an end).
		// A cut by the timer stands: its timer checked the rules itself
		// and canceled the upstream request.
		if r.pass == nil && !r.finished && !r.st.sseCut.Load() {
			r.liveCheck()
		}
		n += r.drain(p[n:])
		if n == len(p) {
			return n, nil
		}
		if r.endPending {
			if n > 0 {
				return n, nil
			}
			return 0, r.finish()
		}
		if r.pass != nil {
			return r.readPass(p, n)
		}
		if r.st.sseCut.Load() {
			r.cutByTimer()
			continue
		}
		if r.pending != nil {
			if r.pending.delay > 0 && n > 0 {
				return n, nil // flush what is queued before waiting
			}
			if err := r.wait(r.pending.delay); err != nil {
				return n, err
			}
			if r.st.sseCut.Load() {
				r.cutByTimer()
				continue
			}
			if r.pending != nil {
				r.deliver()
			}
			continue
		}
		if !r.started {
			r.started = true
			r.cutAt(0)
			continue
		}
		if n > 0 && !r.sp.Buffered() {
			return n, nil
		}
		b, err := r.sp.Next()
		if r.st.sseCut.Load() {
			// Cut by the timer: the block (if any) is discarded, so the
			// stream ends on an event boundary.
			r.cutByTimer()
			continue
		}
		if err != nil {
			switch {
			case errors.Is(err, sse.ErrOversize):
				r.toPass(ssePassOversize)
				continue
			case errors.Is(err, sse.ErrBudget):
				r.toPass(ssePassBudget)
				continue
			}
			if errors.Is(err, context.Canceled) && r.st.ctx.Err() != nil {
				r.st.clientGone = true
			}
			if n > 0 {
				return n, nil // the error comes again on the next call
			}
			return 0, err
		}
		if !r.liveCheck() {
			// The rules changed or panic mode came while Next waited for
			// the upstream: the block goes out as it came, uncounted,
			// and the rest of the stream after it.
			r.push(sseOut{b: b.Raw})
			continue
		}
		if !r.wrote && bytes.HasPrefix(b.Raw, byteOrderMark) {
			// The block starts the body, where a client skips a byte
			// order mark (and nowhere else): the mark goes out on its
			// own, once, and the block is read without it, as the
			// client reads it, so that a duplicate does not repeat it.
			// When the mark is alone on its line, the client reads it
			// with its line end as a block of its own and the rest
			// as the block was read in the middle of the stream.
			lead := len(byteOrderMark)
			if p := sse.Parse(b.Raw); len(p.Raw) == len(b.Raw) {
				b = p
			} else {
				lead = len(p.Raw)
			}
			r.push(sseOut{b: b.Raw[:lead]})
			b.Raw = b.Raw[lead:]
		}
		if !b.HasData {
			r.push(sseOut{b: b.Raw})
			continue
		}
		r.decide(b)
	}
}

// readPass reads the pass-through source after the stage stopped. Only
// the disconnect timer still applies.
func (r *sseReader) readPass(p []byte, n int) (int, error) {
	if n > 0 {
		return n, nil
	}
	if r.st.sseCut.Load() {
		r.cutByTimer()
		return 0, r.finish()
	}
	k, err := r.pass.Read(p)
	if err != nil && err != io.EOF && r.st.sseCut.Load() {
		r.cutByTimer()
		if k > 0 {
			return k, nil
		}
		return 0, r.finish()
	}
	if errors.Is(err, context.Canceled) && r.st.ctx.Err() != nil {
		r.st.clientGone = true
	}
	return k, err
}

// cutByTimer ends the stream for sse_disconnect.
func (r *sseReader) cutByTimer() {
	if r.endPending || r.disc == nil {
		r.endPending = true
		return
	}
	r.heldCut = r.pending != nil
	r.startEnd(r.disc, r.disc.s.act.SSEDisconnect.End, "time")
}

func (r *sseReader) startEnd(ss *sseStep, mode rules.SSEEnd, cut string) {
	r.endPending = true
	r.endStep = ss
	r.endMode = mode
	r.endCut = cut
	r.pending = nil
}

// cutAt ends the stream when sse_error or sse_truncate is due after the
// delivered events: the error is queued first and its end wins.
func (r *sseReader) cutAt(delivered int64) {
	if e := r.errS; e.on() && int64(e.s.act.SSEError.AfterEvents) == delivered {
		r.push(sseOut{b: r.errorBlock(), kind: outError})
		r.injected = true
		r.startEnd(e, e.s.act.SSEError.End, "error")
		return
	}
	if t := r.trunc; t.on() && t.s.act.SSETruncate.AfterEvents != nil && int64(*t.s.act.SSETruncate.AfterEvents) == delivered {
		r.startEnd(t, t.s.act.SSETruncate.End, "events")
	}
}

// finish ends the stream once the queue is drained: the upstream request
// is canceled and, for end abort, the connection is closed after the
// bytes already written. A cut that comes after the upstream already
// ended changes nothing and is not effective, unless an error event was
// injected or the timer discarded an event held back by a delay.
func (r *sseReader) finish() error {
	if r.finished {
		return io.EOF
	}
	r.finished = true
	r.st.sse.stopTimer()
	ss := r.endStep
	if ss == nil {
		return io.EOF
	}
	if !r.injected && !r.heldCut && r.sp.AtEOF() {
		return io.EOF
	}
	r.st.sseCut.Store(true)
	if r.st.upCancel != nil {
		r.st.upCancel()
	}
	ss.s.effective = true
	r.info.Cut = r.endCut
	r.info.End = string(r.endMode)
	if r.endMode == rules.SSEEndAbort {
		r.st.abortAfter = true
	}
	if b := r.st.before; b != nil && !r.sp.AtEOF() {
		b.truncated = true
	}
	return io.EOF
}

// liveCheck stops the steps whose rule is no longer active and passes the
// rest of the stream through when none is left or panic mode is on. It
// reports whether the stage still applies. Parameters are never re-read:
// they were decided when the request arrived.
func (r *sseReader) liveCheck() bool {
	rs := r.current()
	if rs == r.lastRS {
		return true
	}
	r.lastRS = rs
	if rs.Panic() {
		r.toPass(ssePassPanic)
		return false
	}
	active := false
	for _, ss := range r.all {
		if !ss.off && !rs.RuleActive(ss.s.rule, ss.gen) {
			ss.off = true
		}
		active = active || !ss.off
	}
	if !active {
		r.toPass(ssePassInactive)
		return false
	}
	if r.disc != nil && r.disc.off {
		r.st.sse.stopTimer()
	}
	r.takeBack(false)
	return true
}

// takeBack withdraws the effects not taken yet of the steps that stopped,
// or of every step when all is set (the stage stops): a queued copy or
// error event none of whose bytes went out, and an end that has not
// begun. An entry that started going out is finished, as it is not an
// event boundary. A cut by the timer has begun: it canceled the upstream
// request. While the stage goes on, an end still due at the same count
// (sse_truncate behind a withdrawn sse_error) takes the withdrawn one's
// place. heldCut needs no reset here: only a cut by the timer sets it,
// and that end is never withdrawn.
func (r *sseReader) takeBack(all bool) {
	off := func(ss *sseStep) bool { return all || !ss.on() }
	q := r.queue[:0]
	for _, o := range r.queue {
		if o.kind == outDup && off(r.dup) || o.kind == outError && off(r.errS) {
			continue
		}
		q = append(q, o)
	}
	clear(r.queue[len(q):])
	r.queue = q
	if r.endPending && !r.finished && !r.st.sseCut.Load() && r.endStep != nil && off(r.endStep) {
		r.endPending = false
		r.endStep = nil
		r.endMode = ""
		r.endCut = ""
		r.injected = false
		if !all && r.started {
			r.cutAt(r.delivered)
		}
	}
}

// toPass stops the stage: the rest of the stream passes through as it
// comes. A held-back event is sent as it is.
func (r *sseReader) toPass(reason string) {
	if r.info.Passthrough == "" {
		r.info.Passthrough = reason
	}
	if reason == ssePassPanic || reason == ssePassInactive {
		r.st.sse.stopTimer()
	}
	r.takeBack(true)
	if p := r.pending; p != nil {
		r.push(sseOut{b: p.raw, kind: outEvent})
		r.pending = nil
	}
	r.pass = r.sp.Rest()
}

// decide applies strip, drop, duplicate and delay to a data event. Draw
// order: drop, then (if kept) duplicate, then jitter.
func (r *sseReader) decide(b sse.Block) {
	r.info.EventsIn++
	if r.strip.on() && (b.Done && r.markDone || b.Event == "message_stop" && r.markStop ||
		b.Event == "response.completed" && r.markCompleted) {
		r.info.Stripped++
		r.strip.s.effective = true
		return
	}
	if d := r.drop; d.on() {
		r.dropSeen++
		if pick(r.rng, d.s.act.SSEDrop.Percent, d.s.act.SSEDrop.EveryNth, r.dropSeen) {
			r.info.Dropped++
			d.s.effective = true
			return
		}
	}
	p := &ssePending{raw: b.Raw}
	if d := r.dup; d.on() {
		r.dupSeen++
		p.dup = pick(r.rng, d.s.act.SSEDuplicate.Percent, d.s.act.SSEDuplicate.EveryNth, r.dupSeen)
	}
	if d := r.delay; d.on() {
		a := d.s.act.SSEDelay
		ms := float64(a.EachMS)
		if r.delivered == 0 {
			ms = float64(a.FirstMS)
		}
		if a.JitterMS > 0 {
			j := float64(a.JitterMS)
			if a.Dist == rules.DistNormal {
				ms += r.rng.NormFloat64() * j
			} else {
				ms += (r.rng.Float64()*2 - 1) * j
			}
		}
		p.delay = time.Duration(max(ms, 0) * float64(time.Millisecond))
	}
	r.pending = p
}

// pick draws a percent decision or counts an every_nth one.
func pick(rng *rand.Rand, pct *float64, nth *int64, seen int64) bool {
	if nth != nil {
		return *nth > 0 && seen%*nth == 0
	}
	if pct == nil {
		return false
	}
	return rng.Float64()*100 < *pct
}

// deliver queues the held event (twice for a duplicate) and ends the
// stream when sse_error or sse_truncate is due. The copies are counted as
// they go out.
func (r *sseReader) deliver() {
	p := r.pending
	r.pending = nil
	r.push(sseOut{b: p.raw, kind: outEvent})
	if p.dup && r.dup.on() {
		r.push(sseOut{b: p.raw, kind: outDup})
	}
	r.delivered++
	r.cutAt(r.delivered)
}

// wait sleeps d in slices, stopping early when the client goes away, the
// timer cuts the stream or a rule change stops the delay. Every slice,
// the last one included, ends with a live check, so the held event's
// fate is decided by the rules as they are when the delay ends. It
// returns the client's error when the client went away.
func (r *sseReader) wait(d time.Duration) error {
	if d <= 0 || !r.delay.on() {
		return nil // no delay, or its rule stopped since the event was held
	}
	start := time.Now()
	defer func() {
		slept := time.Since(start)
		r.slept += slept
		r.info.DelayedMS += float64(slept) / float64(time.Millisecond)
		if slept > 0 && r.delay != nil {
			r.delay.s.effective = true
		}
	}()
	t := time.NewTimer(min(d, sseSleepSlice))
	defer t.Stop()
	for {
		select {
		case <-r.st.ctx.Done():
			r.st.clientGone = true
			return r.st.ctx.Err()
		case <-r.st.sse.wake:
			return nil
		case <-t.C:
		}
		if !r.liveCheck() || !r.delay.on() {
			return nil
		}
		left := d - time.Since(start)
		if left <= 0 {
			return nil
		}
		t.Reset(min(left, sseSleepSlice))
	}
}

// errorBlock renders the sse_error event.
func (r *sseReader) errorBlock() []byte {
	a := r.errS.s.act.SSEError
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	switch a.Provider {
	case rules.SSEProviderAnthropic:
		buf.WriteString("event: error\ndata: ")
		type inner struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		}
		_ = enc.Encode(struct {
			Type  string `json:"type"`
			Error inner  `json:"error"`
		}{"error", inner{a.Type, a.Message}})
		r.errName = a.Provider + "/" + a.Type
	case rules.SSEProviderOpenAIResponses:
		buf.WriteString("event: error\ndata: ")
		_ = enc.Encode(struct {
			Type     string  `json:"type"`
			Code     string  `json:"code"`
			Message  string  `json:"message"`
			Param    *string `json:"param"`
			Sequence int64   `json:"sequence_number"`
		}{"error", a.Code, a.Message, nil, r.delivered})
		r.errName = a.Provider + "/" + a.Code
	default: // openai
		buf.WriteString("data: ")
		var code *string
		if a.Code != "" {
			code = &a.Code
		}
		type inner struct {
			Message string  `json:"message"`
			Type    string  `json:"type"`
			Param   *string `json:"param"`
			Code    *string `json:"code"`
		}
		_ = enc.Encode(struct {
			Error inner `json:"error"`
		}{inner{a.Message, a.Type, nil, code}})
		r.errName = a.Provider + "/" + a.Type
	}
	// Encode ends with "\n"; one more makes the blank line.
	buf.WriteByte('\n')
	return buf.Bytes()
}

// finalize records why the stream passed through when a rule change or
// panic mode happened while the reader was blocked, and writes the notes
// of the effective steps.
func (r *sseReader) finalize() {
	if r.notes != nil {
		return
	}
	r.notes = []string{}
	if r.pass == nil && !r.finished && r.info.Passthrough == "" {
		rs := r.current()
		if rs != r.lastRS {
			switch {
			case rs.Panic():
				r.info.Passthrough = ssePassPanic
			default:
				active := false
				for _, ss := range r.all {
					active = active || (!ss.off && rs.RuleActive(ss.s.rule, ss.gen))
				}
				if !active {
					r.info.Passthrough = ssePassInactive
				}
			}
		}
	}
	plural := func(n int64) string {
		if n == 1 {
			return "1 event"
		}
		return strconv.FormatInt(n, 10) + " events"
	}
	if t := r.trunc; t != nil && t.s.effective {
		t.s.note = "sse_truncate after " + plural(int64(*t.s.act.SSETruncate.AfterEvents)) + " (" + string(r.endMode) + ")"
	}
	if d := r.disc; d != nil && d.s.effective {
		d.s.note = "sse_disconnect after " + strconv.Itoa(d.s.act.SSEDisconnect.AfterMS) + "ms (" + string(r.endMode) + ")"
	}
	if d := r.delay; d != nil && d.s.effective {
		a := d.s.act.SSEDelay
		n := "sse_delay first " + strconv.Itoa(a.FirstMS) + "ms each " + strconv.Itoa(a.EachMS) + "ms"
		if a.JitterMS > 0 {
			n += " ±" + strconv.Itoa(a.JitterMS) + "ms"
		}
		d.s.note = n + ", " + fmtMS(r.slept) + " in all"
	}
	if d := r.drop; d != nil && d.s.effective {
		d.s.note = "sse_drop " + plural(r.info.Dropped)
	}
	if d := r.dup; d != nil && d.s.effective {
		d.s.note = "sse_duplicate " + plural(r.info.Duplicated)
	}
	if s := r.strip; s != nil && s.s.effective {
		s.s.note = "sse_strip_done " + plural(r.info.Stripped)
	}
	if e := r.errS; e != nil && e.s.effective {
		a := e.s.act.SSEError
		what := a.Type
		if a.Provider == rules.SSEProviderOpenAIResponses {
			what = a.Code
		}
		e.s.note = "sse_error " + a.Provider + " " + what + " after " + plural(int64(a.AfterEvents))
	}
	if r.info.Passthrough != "" {
		r.notes = append(r.notes, "sse pass-through ("+r.info.Passthrough+")")
	}
}

// changed reports whether an sse_* step took effect.
func (r *sseReader) changed() bool {
	for _, ss := range r.all {
		if ss.s.effective {
			return true
		}
	}
	return false
}
