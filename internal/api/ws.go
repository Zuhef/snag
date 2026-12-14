package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// WebSocket limits.
const (
	// wsReadLimit bounds a client message (only filter messages are
	// expected).
	wsReadLimit = 4096
	// wsWriteTimeout bounds every frame write.
	wsWriteTimeout = 5 * time.Second
	// wsPingTimeout bounds the wait for a pong.
	wsPingTimeout = 5 * time.Second
	// wsMaxPending bounds the events a filter change holds for writing
	// (twice the default subscriber buffer). Beyond it the oldest are
	// dropped and reported in a DroppedFrame.
	wsMaxPending = 2 * events.DefaultSubscriberBuffer
	// wsMaxPendingBodyBytes bounds the captured bodies those events hold
	// (twice a subscriber's budget); older bodies are replaced by the
	// bus's placeholder (see events.LimitBodies).
	wsMaxPendingBodyBytes = 2 * events.MaxSubscriberBodyBytes
)

// Server-to-client frames of /v1/events.
type (
	// EventFrame carries one event: {"type":"event","event":{...}}.
	EventFrame struct {
		Type  string       `json:"type"`
		Event events.Event `json:"event"`
	}
	// StatsFrame carries a statistics snapshot, sent every second.
	StatsFrame struct {
		Type  string          `json:"type"`
		Stats events.Snapshot `json:"stats"`
	}
	// StateFrame is sent at connect and whenever the rule set version,
	// panic mode or the end of timed panic mode changes; clients refetch
	// /v1/state. Rule expiry bumps the version, so it sends one too.
	StateFrame struct {
		Type           string           `json:"type"`
		Version        uint64           `json:"version"`
		Panic          bool             `json:"panic"`
		PanicExpiresAt *rules.Timestamp `json:"panic_expires_at,omitempty"`
	}
	// DroppedFrame reports N events this connection lost because it was
	// too slow to read them (including events beyond what a filter change
	// holds for writing, see wsMaxPending).
	DroppedFrame struct {
		Type string `json:"type"`
		N    uint64 `json:"n"`
	}
)

// FilterMessage is the only client-to-server message of /v1/events:
// {"type":"filter","proxy":"","rule":"","kind":"","scenario":"","trace_id":""}. Empty
// fields match anything; the new filter replaces the previous one. The
// initial filter is better given as query parameters of the upgrade
// request (see ParseFilterQuery), so that it is in effect from the first
// event.
type FilterMessage struct {
	Type     string `json:"type"`
	Proxy    string `json:"proxy,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Scenario string `json:"scenario,omitempty"`
	TraceID  string `json:"trace_id,omitempty"`
}

// Query parameters of GET /v1/events that set the initial filter.
const (
	FilterParamProxy    = "proxy"
	FilterParamRule     = "rule"
	FilterParamKind     = "kind"
	FilterParamScenario = "scenario"
	FilterParamTraceID  = "trace_id"
)

// errTraceID is the error of a trace_id filter that is not a trace ID.
var errTraceID = errors.New("must be 32 lowercase hex characters")

// ParseFilterQuery parses the initial event filter from the raw query
// string of a /v1/events upgrade request: proxy, rule, kind, scenario and
// trace_id, each at most once and at most 128 bytes (scenario at most
// events.MaxScenarioBytes, trace_id exactly 32 lowercase hex characters);
// empty or absent values match anything. Any
// other parameter, a repeated one or a malformed query is an error. field
// names the offending parameter when there is one.
func ParseFilterQuery(rawQuery string) (f events.Filter, field string, err error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return events.Filter{}, "", errors.New("malformed query string")
	}
	for k, vs := range q {
		var dst *string
		switch k {
		case FilterParamProxy:
			dst = &f.Proxy
		case FilterParamRule:
			dst = &f.Rule
		case FilterParamKind:
			dst = &f.Kind
		case FilterParamScenario:
			dst = &f.Scenario
		case FilterParamTraceID:
			dst = &f.TraceID
		default:
			return events.Filter{}, "", errors.New("unknown query parameter (known: proxy, rule, kind, scenario, trace_id)")
		}
		if len(vs) != 1 {
			return events.Filter{}, k, errors.New("must be given at most once")
		}
		*dst = vs[0]
	}
	if field, err := checkFilter(f); err != nil {
		return events.Filter{}, field, err
	}
	return f, "", nil
}

// checkFilter enforces the length limits on filter values and the form
// of a trace ID.
func checkFilter(f events.Filter) (field string, err error) {
	if f.TraceID != "" && !events.ValidTraceID(f.TraceID) {
		return FilterParamTraceID, errTraceID
	}
	for _, v := range []struct {
		name, val string
		max       int
	}{
		{FilterParamProxy, f.Proxy, maxFilterLen}, {FilterParamRule, f.Rule, maxFilterLen}, {FilterParamKind, f.Kind, maxFilterLen},
		{FilterParamScenario, f.Scenario, events.MaxScenarioBytes},
	} {
		if len(v.val) > v.max {
			return v.name, errors.New("filter value too long")
		}
	}
	return "", nil
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !isUpgrade(r) {
		w.Header().Set("Upgrade", "websocket")
		writeError(w, http.StatusUpgradeRequired, "", "WebSocket upgrade required")
		return
	}
	filter, field, err := ParseFilterQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, field, err.Error())
		return
	}
	// The secure middleware already checked Origin exactly; the library's
	// own check (Origin host equals Host) agrees with it.
	select {
	case s.wsSlots <- struct{}{}:
	default:
		writeError(w, http.StatusServiceUnavailable, "", "too many event streams")
		return
	}
	defer func() { <-s.wsSlots }()
	s.mu.Lock()
	if s.shutdown {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "", "server is shutting down")
		return
	}
	s.wsWG.Add(1)
	s.mu.Unlock()
	defer s.wsWG.Done()

	// No server read/write timeouts on the WebSocket: clear the deadlines
	// the http.Server set for the request before the connection is
	// hijacked. Frames get their own write timeout below.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	// Subscribe before the 101 response goes out: the client may act as
	// soon as its handshake completes, and every event published from
	// then on must reach the stream.
	sub := s.eng.Bus().Subscribe(filter)
	hw := &hijackRecorder{ResponseWriter: w}
	c, err := websocket.Accept(hw, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		sub.Close()
		s.logger.Debug("api: websocket accept failed", "err", err)
		return
	}
	defer c.CloseNow()
	// When Shutdown runs out of time, close the raw connection: that
	// interrupts a pending close handshake, read or write at once (the
	// library's CloseNow would wait for an in-progress Close).
	stopKill := context.AfterFunc(s.killCtx, func() {
		if nc := hw.conn.Load(); nc != nil {
			_ = (*nc).Close()
		}
	})
	defer stopKill()
	c.SetReadLimit(wsReadLimit)
	s.streamEvents(r.Context(), c, sub, filter)
}

// hijackRecorder remembers the connection the WebSocket library hijacks
// so Shutdown can close it forcibly.
type hijackRecorder struct {
	http.ResponseWriter
	conn atomic.Pointer[net.Conn]
}

// Hijack hijacks the underlying connection and records it.
func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	nc, rw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err == nil {
		h.conn.Store(&nc)
	}
	return nc, rw, err
}

// Unwrap returns the wrapped ResponseWriter (for http.ResponseController).
func (h *hijackRecorder) Unwrap() http.ResponseWriter { return h.ResponseWriter }

// streamEvents runs one /v1/events session until the client goes away,
// the server shuts down (parent is canceled) or the bus closes. sub is the
// session's subscription, created with filter; streamEvents owns it.
func (s *Server) streamEvents(parent context.Context, c *websocket.Conn, sub *events.Subscription, filter events.Filter) {
	// The reader gets its own context: canceling a Read closes the
	// connection, which must not happen before the close frame is sent.
	sessCtx, sessCancel := context.WithCancel(context.Background())
	filters := make(chan events.Filter, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		// Once the client side is gone, abort pending writes and pings.
		defer sessCancel()
		s.readClient(sessCtx, c, filters)
	}()
	defer func() {
		sessCancel()
		_ = c.CloseNow()
		<-readerDone
	}()

	bus := s.eng.Bus()
	defer func() { sub.Close() }()
	// pending holds events taken out of the subscriptions by a filter
	// change and not written yet; they precede everything still in sub.
	var pending []events.Event

	write := func(v any) bool {
		data, err := json.Marshal(v)
		if err != nil {
			s.logger.Error("api: websocket frame encoding failed", "err", err)
			return false
		}
		wctx, wcancel := context.WithTimeout(sessCtx, wsWriteTimeout)
		defer wcancel()
		return c.Write(wctx, websocket.MessageText, data) == nil
	}
	reportDropped := func() bool {
		if n := sub.Dropped(); n > 0 {
			return write(DroppedFrame{Type: "dropped", N: n})
		}
		return true
	}

	cur := s.stateFrame()
	scenGen := s.eng.ScenarioGen()
	if !write(cur) || !write(s.scenariosFrame()) ||
		!write(StatsFrame{Type: "stats", Stats: s.stats()}) {
		return
	}
	statsT := time.NewTicker(s.statsEvery)
	defer statsT.Stop()
	stateT := time.NewTicker(s.stateEvery)
	defer stateT.Stop()
	pingT := time.NewTicker(s.pingEvery)
	defer pingT.Stop()

	// setFilter swaps the subscription for one with filter f; see
	// swapSubscription.
	setFilter := func(f events.Filter) bool {
		if f == filter {
			return true
		}
		var dropped uint64
		sub, pending, dropped = swapSubscription(bus, sub, pending, f)
		filter = f
		return dropped == 0 || write(DroppedFrame{Type: "dropped", N: dropped})
	}

	for {
		if len(pending) > 0 {
			// Write the events a filter change took out of the
			// subscriptions before anything newer, staying responsive
			// to shutdown, the client going away and further changes.
			select {
			case <-parent.Done():
				_ = c.Close(websocket.StatusGoingAway, "server shutting down")
				return
			case <-readerDone:
				return
			case f := <-filters:
				if !setFilter(f) {
					return
				}
				continue
			default:
			}
			ev := pending[0]
			pending = pending[1:]
			if len(pending) == 0 {
				pending = nil
			}
			if !write(EventFrame{Type: "event", Event: ev}) {
				return
			}
			continue
		}
		select {
		case <-parent.Done():
			_ = c.Close(websocket.StatusGoingAway, "server shutting down")
			return
		case <-readerDone:
			return
		case f := <-filters:
			if !setFilter(f) {
				return
			}
		case ev, ok := <-sub.C():
			if !ok {
				_ = c.Close(websocket.StatusGoingAway, "event bus closed")
				return
			}
			if !write(EventFrame{Type: "event", Event: ev}) {
				return
			}
		case <-statsT.C:
			if !reportDropped() || !write(StatsFrame{Type: "stats", Stats: s.stats()}) {
				return
			}
		case <-stateT.C:
			if next := s.stateFrame(); !next.same(cur) {
				cur = next
				if !write(next) {
					return
				}
			}
			if g := s.eng.ScenarioGen(); g != scenGen {
				scenGen = g
				if !write(s.scenariosFrame()) {
					return
				}
			}
		case <-pingT.C:
			pctx, pcancel := context.WithTimeout(sessCtx, wsPingTimeout)
			err := c.Ping(pctx)
			pcancel()
			if err != nil {
				return
			}
		}
	}
}

// readClient reads client messages until the connection fails or ctx is
// done. Filter messages are forwarded (latest wins); anything else closes
// the connection with a policy violation.
func (s *Server) readClient(ctx context.Context, c *websocket.Conn, filters chan events.Filter) {
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		f, err := parseFilterMessage(typ, data)
		if err != nil {
			_ = c.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		select {
		case <-filters:
		default:
		}
		filters <- f
	}
}

// parseFilterMessage decodes a client message strictly.
func parseFilterMessage(typ websocket.MessageType, data []byte) (events.Filter, error) {
	if typ != websocket.MessageText {
		return events.Filter{}, errors.New("text messages only")
	}
	var m FilterMessage
	if err := decodeStrict(data, &m); err != nil {
		return events.Filter{}, errors.New("invalid message")
	}
	if m.Type != "filter" {
		return events.Filter{}, errors.New("unknown message type")
	}
	f := events.Filter{Proxy: m.Proxy, Rule: m.Rule, Kind: m.Kind, Scenario: m.Scenario, TraceID: m.TraceID}
	if _, err := checkFilter(f); err != nil {
		return events.Filter{}, err
	}
	return f, nil
}

// swapSubscription replaces old by a subscription with filter f without
// losing or duplicating events. pending are events taken out of earlier
// subscriptions and not written yet; they precede everything in old.
//
//  1. Subscribe with f while old is still registered, so every event
//     published from here on reaches the new subscription.
//  2. Close old and take what it still buffers (its channel is closed, so
//     this ends), after pending.
//  3. Take what the new subscription already buffers. Publish and Close
//     share the bus lock, so everything the new subscription receives
//     later has a higher Seq than both batches.
//  4. Merge the batches by Seq and drop duplicates (events matching both
//     filters published between steps 1 and 2 are in both).
//
// So every event matching the old filter published before step 2 and
// every event matching f published after step 1 is delivered exactly
// once, in Seq order; around the switch, events matching either filter
// may appear. It returns the new subscription, the merged events to write
// before anything else from it (at most wsMaxPending: older ones are
// dropped; their bodies at most wsMaxPendingBodyBytes: older bodies are
// replaced by a placeholder), and the number of events lost: dropped by
// old, or over that bound.
func swapSubscription(bus *events.Bus, old *events.Subscription, pending []events.Event, f events.Filter) (*events.Subscription, []events.Event, uint64) {
	sub := bus.Subscribe(f)
	old.Close()
	dropped := old.Dropped()
	oldEvs := pending
	for ev := range old.C() {
		oldEvs = append(oldEvs, ev)
	}
	var newEvs []events.Event
drain:
	for {
		select {
		case ev, ok := <-sub.C():
			if !ok {
				// The bus closed; the caller sees the closed channel.
				break drain
			}
			newEvs = append(newEvs, ev)
		default:
			break drain
		}
	}
	merged := mergeSwap(oldEvs, newEvs)
	if over := len(merged) - wsMaxPending; over > 0 {
		merged = slices.Clone(merged[over:])
		dropped += uint64(over)
	}
	events.LimitBodies(merged, wsMaxPendingBodyBytes)
	return sub, merged, dropped
}

// mergeSwap merges two event slices sorted by Seq into one sorted slice
// without duplicate Seqs.
func mergeSwap(a, b []events.Event) []events.Event {
	out := make([]events.Event, 0, len(a)+len(b))
	for len(a) > 0 || len(b) > 0 {
		switch {
		case len(b) == 0 || (len(a) > 0 && a[0].Seq < b[0].Seq):
			out, a = append(out, a[0]), a[1:]
		case len(a) == 0 || b[0].Seq < a[0].Seq:
			out, b = append(out, b[0]), b[1:]
		default: // the same event in both
			out, a, b = append(out, a[0]), a[1:], b[1:]
		}
	}
	return out
}

// stateFrame returns the current state frame.
func (s *Server) stateFrame() StateFrame {
	return StateFrame{Type: "state", Version: s.eng.Version(), Panic: s.eng.Panic(), PanicExpiresAt: s.panicExpiresAt()}
}

// same reports whether two state frames carry the same state.
func (f StateFrame) same(g StateFrame) bool {
	if f.Version != g.Version || f.Panic != g.Panic || (f.PanicExpiresAt == nil) != (g.PanicExpiresAt == nil) {
		return false
	}
	return f.PanicExpiresAt == nil || f.PanicExpiresAt.Time().Equal(g.PanicExpiresAt.Time())
}
