package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/events"
)

// Frame types of the event stream.
const (
	// FrameState is sent at connect and whenever the rule set version or
	// panic mode changes; Version and Panic are set.
	FrameState = "state"
	// FrameStats carries a statistics snapshot about once a second; Stats
	// is set.
	FrameStats = "stats"
	// FrameEvent carries one event matching the stream's filter; Event is
	// set.
	FrameEvent = "event"
	// FrameDropped reports that the server dropped N events because the
	// stream was too slow to read them.
	FrameDropped = "dropped"
)

// MaxFrameBytes bounds one frame received on an event stream.
const MaxFrameBytes = 32 << 20

// MaxFilterValueBytes is the longest Filter field the server accepts,
// except Scenario, which is at most 64 bytes (events.MaxScenarioBytes).
const MaxFilterValueBytes = 128

// streamBuffer is how many frames a Stream buffers for its consumer.
const streamBuffer = 256

// streamWriteTimeout bounds sending a filter message.
const streamWriteTimeout = 5 * time.Second

// ErrServerClosed is reported by Stream.Err when the server ended the
// stream because it is shutting down (WebSocket close 1001). Callers that
// want to keep following events reconnect with Client.Events.
var ErrServerClosed = errors.New("snag client: event stream closed by the server")

// Frame is one message of the event stream. Type says which other fields
// are set.
type Frame struct {
	// Type is FrameState, FrameStats, FrameEvent, FrameDropped or
	// FrameScenarios.
	Type string `json:"type"`
	// Event is set for FrameEvent.
	Event *Event `json:"event,omitempty"`
	// Stats is set for FrameStats.
	Stats *Snapshot `json:"stats,omitempty"`
	// Version is the rule set version (FrameState).
	Version uint64 `json:"version,omitempty"`
	// Panic is the panic mode (FrameState).
	Panic bool `json:"panic,omitempty"`
	// PanicExpiresAt is when timed panic mode turns itself off
	// (FrameState; nil while panic mode is off or has no deadline).
	PanicExpiresAt *time.Time `json:"panic_expires_at,omitempty"`
	// N is the number of dropped events (FrameDropped).
	N uint64 `json:"n,omitempty"`

	// Scenarios summarizes every defined scenario (FrameScenarios).
	Scenarios []ScenarioSummary `json:"scenarios,omitempty"`
}

// filterMessage is the client-to-server message of the event stream.
type filterMessage struct {
	Type  string `json:"type"`
	Proxy string `json:"proxy,omitempty"`
	Rule  string `json:"rule,omitempty"`
	Kind  string `json:"kind,omitempty"`

	Scenario string `json:"scenario,omitempty"`
	TraceID  string `json:"trace_id,omitempty"`
}

// Stream is a live connection to the server's event stream
// (WebSocket /v1/events). Read frames from Frames until it is closed, then
// check Err. A Stream does not reconnect; open a new one with
// Client.Events when Err reports ErrServerClosed or another failure.
//
// Consume frames promptly. While the Frames buffer is full the stream
// stops reading; the server then drops events for this stream (reported
// with a FrameDropped frame) and, if the stall lasts several seconds,
// closes the connection.
type Stream struct {
	conn    *websocket.Conn
	frames  chan Frame
	closing chan struct{} // closed when Close starts
	done    chan struct{} // closed when the reader goroutine has exited

	readCtx    context.Context
	readCancel context.CancelFunc

	closeOnce sync.Once

	// setMu serializes SetFilter calls, so the filter messages reach the
	// server in the order the local filter changes.
	setMu sync.Mutex

	mu        sync.Mutex
	filter    Filter
	err       error
	stopWatch func() bool // stops the context watcher; guarded by mu
}

// Events opens the event stream with the given filter (the zero Filter
// matches everything). It returns once the server has acknowledged the
// connection with its first state frame, which is the first frame
// delivered.
//
// The filter travels as query parameters of the upgrade request
// (/v1/events?proxy=&rule=&kind=&scenario=), so the server applies it from the
// start: every matching event published after Events returns is
// delivered (unless the stream falls behind, which a FrameDropped frame
// reports).
//
// The stream lives until Close is called or ctx is done; either way it
// sends a normal close frame and every goroutine it started exits.
// Event frames are filtered by the server and again locally as they are
// received, so an event that does not match the filter in effect when it
// arrives is never queued (see SetFilter for frames already queued).
func (c *Client) Events(ctx context.Context, filter Filter) (*Stream, error) {
	if ctx == nil {
		return nil, errors.New("snag client: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkFilter(filter); err != nil {
		return nil, err
	}
	u := *c.base
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = "/v1/events"
	u.RawQuery = filterQuery(filter)
	u.Fragment = ""

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, resp, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{
		HTTPClient:      c.wsc,
		Host:            c.host,
		HTTPHeader:      http.Header{"Authorization": {"Bearer " + c.token()}, "User-Agent": {"snag-client"}},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			if resp.Body != nil {
				defer resp.Body.Close()
			}
			return nil, scenarioSupport(newAPIError(resp))
		}
		return nil, fmt.Errorf("snag client: event stream: %w", redactURLError(err))
	}
	conn.SetReadLimit(MaxFrameBytes)

	s := &Stream{
		conn:    conn,
		frames:  make(chan Frame, streamBuffer),
		closing: make(chan struct{}),
		done:    make(chan struct{}),
		filter:  filter,
	}
	s.readCtx, s.readCancel = context.WithCancel(context.Background())

	// Wait for the first state frame. The server subscribed to the bus
	// with the filter before it completed the upgrade, so no matching
	// event published from here on is missed.
	first, err := s.readFrame(dialCtx)
	if err != nil {
		s.readCancel()
		_ = conn.CloseNow()
		return nil, fmt.Errorf("snag client: event stream: %w", err)
	}
	if first.Type != FrameState {
		s.readCancel()
		_ = conn.CloseNow()
		return nil, fmt.Errorf("snag client: event stream: unexpected first frame %q", first.Type)
	}
	s.frames <- first
	// Register the watcher before the reader starts, so the reader can
	// always release it when the stream ends without Close.
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	s.mu.Lock()
	s.stopWatch = stop
	s.mu.Unlock()
	go s.readLoop()
	return s, nil
}

// Frames returns the channel of received frames. It is closed when the
// stream ends; Err then says why.
func (s *Stream) Frames() <-chan Frame { return s.frames }

// Err returns why the stream ended: nil while it is running and after
// Close or the cancellation of its context, ErrServerClosed when the
// server shut down, or the connection error.
func (s *Stream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Filter returns the stream's current filter.
func (s *Stream) Filter() Filter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.filter
}

// SetFilter replaces the stream's filter. Event frames received from the
// moment SetFilter is called are filtered with f. Frames already queued in
// the Frames buffer (at most 256) were filtered with the old filter and
// are still delivered, so a consumer that needs a clean cut drops events
// that do not match f itself.
//
// The server switches filters without a gap: every event matching the old
// filter published before the switch and every event matching f published
// after it is sent exactly once, in order. The switch happens when the
// server reads the filter message, which it does not acknowledge, so
// events matching only f that are published while the message is in
// flight are not delivered. To follow a different filter from a known
// point, open a new stream with Events instead.
//
// SetFilter is safe for concurrent use: calls are serialized, so the
// filter of the call that completes last is in effect both locally and on
// the server.
func (s *Stream) SetFilter(ctx context.Context, f Filter) error {
	if ctx == nil {
		return errors.New("snag client: nil context")
	}
	if err := checkFilter(f); err != nil {
		return err
	}
	select {
	case <-s.done:
		return errors.New("snag client: event stream is closed")
	default:
	}
	s.setMu.Lock()
	defer s.setMu.Unlock()
	s.mu.Lock()
	s.filter = f
	s.mu.Unlock()
	return s.sendFilter(ctx, f)
}

// filterQuery encodes the non-empty fields of f as the query string of
// the event stream's upgrade request.
func filterQuery(f Filter) string {
	q := url.Values{}
	if f.Proxy != "" {
		q.Set("proxy", f.Proxy)
	}
	if f.Rule != "" {
		q.Set("rule", f.Rule)
	}
	if f.Kind != "" {
		q.Set("kind", f.Kind)
	}
	if f.Scenario != "" {
		q.Set("scenario", f.Scenario)
	}
	if f.TraceID != "" {
		q.Set("trace_id", f.TraceID)
	}
	return q.Encode()
}

// checkFilter refuses filter values the server would reject (it closes
// the stream with a policy violation).
func checkFilter(f Filter) error {
	if len(f.Proxy) > MaxFilterValueBytes || len(f.Rule) > MaxFilterValueBytes || len(f.Kind) > MaxFilterValueBytes {
		return fmt.Errorf("snag client: filter values must be at most %d bytes", MaxFilterValueBytes)
	}
	if len(f.Scenario) > events.MaxScenarioBytes {
		return fmt.Errorf("snag client: the scenario filter must be at most %d bytes", events.MaxScenarioBytes)
	}
	if f.TraceID != "" && !events.ValidTraceID(f.TraceID) {
		return errors.New("snag client: the trace ID filter must be 32 lowercase hex characters")
	}
	return nil
}

// sendFilter writes a filter message.
func (s *Stream) sendFilter(ctx context.Context, f Filter) error {
	data, err := json.Marshal(filterMessage{Type: "filter", Proxy: f.Proxy, Rule: f.Rule, Kind: f.Kind, Scenario: f.Scenario, TraceID: f.TraceID})
	if err != nil {
		return fmt.Errorf("snag client: encoding filter: %w", err)
	}
	wctx, cancel := context.WithTimeout(ctx, streamWriteTimeout)
	defer cancel()
	if err := s.conn.Write(wctx, websocket.MessageText, data); err != nil {
		return fmt.Errorf("snag client: sending filter: %w", err)
	}
	return nil
}

// Close ends the stream with a normal close frame and waits for its
// goroutine to exit. It is idempotent and safe to call concurrently;
// Frames is closed when it returns.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		stop := s.stopWatch
		s.mu.Unlock()
		if stop != nil {
			stop()
		}
		close(s.closing)
		_ = s.conn.Close(websocket.StatusNormalClosure, "")
		s.readCancel()
		_ = s.conn.CloseNow()
		<-s.done
	})
	return nil
}

// readFrame reads and decodes one text frame.
func (s *Stream) readFrame(ctx context.Context) (Frame, error) {
	for {
		typ, data, err := s.conn.Read(ctx)
		if err != nil {
			return Frame{}, err
		}
		if typ != websocket.MessageText {
			continue
		}
		var f Frame
		if err := json.Unmarshal(data, &f); err != nil {
			return Frame{}, fmt.Errorf("decoding frame: %w", err)
		}
		return f, nil
	}
}

// readLoop delivers frames until the connection ends or Close starts.
func (s *Stream) readLoop() {
	defer close(s.done)
	defer close(s.frames)
	// The stream is over: stop watching its context (with a non-standard
	// context, the watcher is a goroutine that would otherwise live until
	// the context ends). This does not wait for a running Close.
	defer func() {
		s.mu.Lock()
		stop := s.stopWatch
		s.mu.Unlock()
		if stop != nil {
			stop()
		}
	}()
	for {
		f, err := s.readFrame(s.readCtx)
		if err != nil {
			s.fail(err)
			return
		}
		switch f.Type {
		case FrameEvent:
			if f.Event == nil || !matchFilter(s.Filter(), f.Event) {
				continue
			}
		case FrameStats:
			if f.Stats == nil {
				continue
			}
		case FrameState, FrameDropped:
		case FrameScenarios:
		default:
			// Frame types added by newer servers are ignored.
			continue
		}
		select {
		case s.frames <- f:
		case <-s.closing:
			return
		}
	}
}

// fail records why the stream ended, unless it ended because of Close.
func (s *Stream) fail(err error) {
	select {
	case <-s.closing:
		return
	default:
	}
	switch websocket.CloseStatus(err) {
	case websocket.StatusGoingAway:
		err = ErrServerClosed
	default:
		err = fmt.Errorf("snag client: event stream: %w", err)
	}
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
	// The connection is dead; release it without waiting for Close.
	_ = s.conn.CloseNow()
}

// matchFilter reports whether e matches f, with the server's semantics:
// empty fields match anything and Rule matches Event.Rule or the rule of
// any Applied entry.
func matchFilter(f Filter, e *Event) bool {
	if f.Proxy != "" && f.Proxy != e.Proxy {
		return false
	}
	if f.Kind != "" && f.Kind != e.Kind {
		return false
	}
	if f.TraceID != "" && f.TraceID != e.TraceID {
		return false
	}
	if f.Scenario != "" && f.Scenario != e.Scenario && !slices.ContainsFunc(e.Applied, func(a events.Applied) bool { return a.Scenario == f.Scenario }) {
		return false
	}
	if f.Rule == "" || e.Rule == f.Rule {
		return true
	}
	for _, a := range e.Applied {
		if a.Rule == f.Rule {
			return true
		}
	}
	return false
}
