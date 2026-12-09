package tui

import (
	"context"
	"errors"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

// Stream reconnection and batching parameters.
const (
	defaultBackoffMin = 250 * time.Millisecond
	defaultBackoffMax = 10 * time.Second
	// stableAfter is how long a stream must have lived for its end to
	// reset the backoff.
	stableAfter = 10 * time.Second
	// batchDelay coalesces frames into one message to the UI.
	batchDelay = 50 * time.Millisecond
	// filterTimeout bounds sending a filter change on the stream.
	filterTimeout = 5 * time.Second
	// maxRetryAfter caps how long a server's Retry-After can hold off
	// the next connection attempt.
	maxRetryAfter = time.Minute
)

// connPhase is the state of the event stream.
type connPhase int

const (
	connConnecting connPhase = iota
	connLive
	connDown
)

// connStatus is a change of the event stream's state.
type connStatus struct {
	phase connPhase
	// err is why the stream is down (connDown only).
	err string
	// retryAt is when the next attempt starts (connDown only).
	retryAt time.Time
}

// stateFrame is the version and panic mode of the latest state frame.
type stateFrame struct {
	version uint64
	panic   bool
	// panicUntil is when timed panic mode ends (server clock), or nil.
	panicUntil *time.Time
}

// batchMsg delivers everything the stream produced since the last batch.
// The UI receives at most one batch per batchDelay, however many frames
// the server sends.
type batchMsg struct {
	events  []client.Event
	dropped uint64
	stats   *client.Snapshot
	state   *stateFrame
	conn    *connStatus
}

// pump owns the event stream: it connects, reconnects with capped
// exponential backoff, and drains frames into a bounded inbox so that a
// busy or suspended UI (for example while $EDITOR runs) never stalls the
// WebSocket. A notifier goroutine hands the inbox to the UI in batches.
type pump struct {
	c    *client.Client
	send func(tea.Msg)

	backoffMin, backoffMax time.Duration
	inboxCap               int

	mu      sync.Mutex
	filter  client.Filter
	stream  *client.Stream
	events  []client.Event
	dropped uint64
	stats   *client.Snapshot
	state   *stateFrame
	conn    *connStatus

	wake chan struct{}
}

// newPump returns a pump that delivers batches with send.
func newPump(c *client.Client, send func(tea.Msg)) *pump {
	return &pump{
		c:          c,
		send:       send,
		backoffMin: defaultBackoffMin,
		backoffMax: defaultBackoffMax,
		inboxCap:   logCapacity,
		wake:       make(chan struct{}, 1),
	}
}

// run streams until ctx is done. It returns once every goroutine it
// started has exited.
func (p *pump) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { p.notify(ctx) })
	p.supervise(ctx)
	wg.Wait()
}

// setFilter changes the server-side event filter, now on the live stream
// (if any) and on every reconnect.
func (p *pump) setFilter(ctx context.Context, f client.Filter) error {
	p.mu.Lock()
	p.filter = f
	s := p.stream
	p.mu.Unlock()
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, filterTimeout)
	defer cancel()
	return s.SetFilter(ctx, f)
}

// supervise connects, reads and reconnects until ctx is done.
func (p *pump) supervise(ctx context.Context) {
	delay := p.backoffMin
	p.post(connStatus{phase: connConnecting})
	for ctx.Err() == nil {
		p.mu.Lock()
		f := p.filter
		p.mu.Unlock()
		s, err := p.c.Events(ctx, f)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !p.wait(ctx, p.retryDelay(delay, err), err) {
				return
			}
			delay = min(delay*2, p.backoffMax)
			continue
		}
		start := time.Now()
		p.attach(ctx, s, f)
		p.post(connStatus{phase: connLive})
		for fr := range s.Frames() {
			p.ingest(fr)
		}
		err = s.Err()
		_ = s.Close()
		p.mu.Lock()
		p.stream = nil
		p.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) >= stableAfter {
			delay = p.backoffMin
		}
		if err == nil {
			err = errors.New("event stream ended")
		}
		if !p.wait(ctx, delay, err) {
			return
		}
		delay = min(delay*2, p.backoffMax)
	}
}

// attach makes s the live stream, re-sending the filter if it changed
// while the stream was being opened.
func (p *pump) attach(ctx context.Context, s *client.Stream, opened client.Filter) {
	p.mu.Lock()
	p.stream = s
	f := p.filter
	p.mu.Unlock()
	if f != opened {
		fctx, cancel := context.WithTimeout(ctx, filterTimeout)
		_ = s.SetFilter(fctx, f)
		cancel()
	}
}

// retryDelay is how long to wait before the next attempt: the backoff
// delay, or the server's Retry-After (capped) when it asks for longer.
func (p *pump) retryDelay(delay time.Duration, err error) time.Duration {
	var ae *client.APIError
	if errors.As(err, &ae) && ae.RetryAfter > delay {
		return min(ae.RetryAfter, maxRetryAfter)
	}
	return delay
}

// wait reports the outage and sleeps for delay. It returns false when ctx
// ended first.
func (p *pump) wait(ctx context.Context, delay time.Duration, err error) bool {
	p.post(connStatus{phase: connDown, err: err.Error(), retryAt: time.Now().Add(delay)})
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		p.post(connStatus{phase: connConnecting})
		return true
	}
}

// post records a connection state change for the next batch.
func (p *pump) post(cs connStatus) {
	p.mu.Lock()
	p.conn = &cs
	p.mu.Unlock()
	p.signal()
}

// ingest stores one frame in the inbox.
func (p *pump) ingest(fr client.Frame) {
	p.mu.Lock()
	switch fr.Type {
	case client.FrameEvent:
		if fr.Event != nil {
			if len(p.events) >= p.inboxCap {
				// Keep the newest: drop the oldest queued event.
				copy(p.events, p.events[1:])
				p.events = p.events[:len(p.events)-1]
				p.dropped++
			}
			e := *fr.Event
			// Captured bodies (up to log.max_body_bytes each) are never
			// drawn: do not hold them.
			e.Body = nil
			p.events = append(p.events, e)
		}
	case client.FrameStats:
		if fr.Stats != nil {
			p.stats = fr.Stats
		}
	case client.FrameState:
		p.state = &stateFrame{version: fr.Version, panic: fr.Panic, panicUntil: fr.PanicExpiresAt}
	case client.FrameDropped:
		p.dropped += fr.N
	}
	p.mu.Unlock()
	p.signal()
}

// signal wakes the notifier without blocking.
func (p *pump) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// take empties the inbox into a batch. ok is false when it was empty.
func (p *pump) take() (batchMsg, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := batchMsg{events: p.events, dropped: p.dropped, stats: p.stats, state: p.state, conn: p.conn}
	p.events, p.dropped, p.stats, p.state, p.conn = nil, 0, nil, nil, nil
	ok := len(b.events) > 0 || b.dropped > 0 || b.stats != nil || b.state != nil || b.conn != nil
	return b, ok
}

// notify hands batches to the UI, at most one per batchDelay.
func (p *pump) notify(ctx context.Context) {
	t := time.NewTimer(0)
	if !t.Stop() {
		<-t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
		t.Reset(batchDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if b, ok := p.take(); ok {
			p.send(b)
		}
	}
}
