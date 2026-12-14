package events

import (
	"maps"
	"sort"
	"time"
)

// latencyBoundsMS are the upper bounds (inclusive, "le") of the latency
// histogram buckets in milliseconds. A final +Inf bucket follows.
var latencyBoundsMS = [...]float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

const numBuckets = len(latencyBoundsMS) + 1 // + the +Inf bucket

// LatencyBoundsMS returns a copy of the latency histogram bucket upper
// bounds in milliseconds, excluding the implicit +Inf bucket.
func LatencyBoundsMS() []float64 {
	out := make([]float64, len(latencyBoundsMS))
	copy(out, latencyBoundsMS[:])
	return out
}

// RateWindowSeconds is the length of the sliding window over which
// Snapshot rates are averaged. The window has one-second resolution and
// includes the current, partial second.
const RateWindowSeconds = 60

// MaxStatsKeys bounds every statistics map (proxies, rules, actions per
// proxy, actions per rule). Keys seen after a map is full are aggregated
// under OtherKey.
const MaxStatsKeys = 4096

// OtherKey is the map key that aggregates statistics for keys seen after a
// map reached MaxStatsKeys.
const OtherKey = "_other"

// Snapshot is a JSON-ready copy of the bus statistics. Maps other than
// Captures are never nil.
type Snapshot struct {
	// Time is when the snapshot was taken (bus clock).
	Time time.Time `json:"time"`
	// Since is when statistics were created or last reset.
	Since time.Time `json:"since"`
	// Seq is the last assigned event sequence number.
	Seq uint64 `json:"seq"`
	// Resets is the number of times statistics were reset (ResetStats)
	// since the bus was created.
	Resets uint64 `json:"resets"`
	// SinkDropped counts events the JSONL file sink lost because its
	// queue was full. SinkErrors counts failed file writes.
	SinkDropped uint64 `json:"sink_dropped"`
	SinkErrors  uint64 `json:"sink_errors"`
	// Proxies holds per-proxy statistics, keyed by proxy name.
	Proxies map[string]ProxyStats `json:"proxies"`
	// Rules holds per-rule statistics, keyed by rule name.
	Rules map[string]RuleStats `json:"rules"`
	// Captures holds the counters of the config's captures, keyed by
	// name. The Bus never sets it: the control API fills it from the
	// captures themselves.
	Captures map[string]CaptureStats `json:"captures,omitempty"`
	// OTel describes the trace exporter; nil when no otel block is
	// configured. The Bus never sets it: the control API fills it from the
	// exporter.
	OTel *OTelStats `json:"otel,omitempty"`
}

// CaptureStats are the counters of one capture.
type CaptureStats struct {
	Entries int            `json:"entries"`
	Bytes   int64          `json:"bytes"`
	Evicted uint64         `json:"evicted"`
	Dropped CaptureDropped `json:"dropped"`
}

// CaptureDropped counts a capture's entries by why they were not stored
// whole.
type CaptureDropped struct {
	// TooLarge entries did not fit the store even without bodies.
	TooLarge uint64 `json:"too_large"`
	// BudgetBodies entries were kept without bodies because the in-flight
	// budget had no room.
	BudgetBodies uint64 `json:"budget_bodies"`
	// PolicyChanged entries were built under a policy that was tightened
	// before they finished.
	PolicyChanged uint64 `json:"policy_changed"`
}

// ProxyStats aggregates the events of one proxy.
//
// A request is a terminal event: Kind pass or fault with ReqID != 0, so
// Requests = Passes + (Faults - ConnFaults). Faults counts every fault
// event; ConnFaults is the subset with ReqID == 0 (connection-level L4
// faults). FaultsByAction counts every applied action of every fault
// event. Latency observes DurMS of requests. RequestsWithErrors counts the
// requests whose terminal event has UpstreamError set; Errors counts error
// events, of which one request can have several.
//
// A request a mock answered is a request like any other: it counts in
// Requests, Passes or Faults (by its event's kind), Latency and Rates
// with the status it was given. The mock itself (a match or a miss) never
// sets UpstreamError or emits an error event, so it never adds to
// RequestsWithErrors; error events from response actions on a mocked body
// count in Errors as they do for an upstream body. Mocked counts those a
// mock route answered, split by route in
// MockRoutes (so Mocked is the sum of MockRoutes); MockMisses counts
// those no route matched that the unmatched response answered.
type ProxyStats struct {
	Requests           uint64            `json:"requests"`
	Passes             uint64            `json:"passes"`
	Faults             uint64            `json:"faults"`
	ConnFaults         uint64            `json:"conn_faults"`
	Errors             uint64            `json:"errors"`
	RequestsWithErrors uint64            `json:"requests_with_errors"`
	ConnsOpened        uint64            `json:"conns_opened"`
	ConnsClosed        uint64            `json:"conns_closed"`
	ConnsActive        int64             `json:"conns_active"`
	Bytes              uint64            `json:"bytes"`
	FaultsByAction     map[string]uint64 `json:"faults_by_action"`
	Latency            Histogram         `json:"latency"`
	Rates              Rates             `json:"rates"`
	// RetryAfter counts what the Retry-After checker saw (HTTP proxies
	// covered by retry_after; omitted while all zero).
	RetryAfter RetryAfterStats `json:"retry_after,omitzero"`
	// Mocked, MockMisses and MockRoutes count the requests mocks answered
	// (HTTP proxies with a mock block; each omitted while zero).
	Mocked     uint64            `json:"mocked,omitempty"`
	MockMisses uint64            `json:"mock_misses,omitempty"`
	MockRoutes map[string]uint64 `json:"mock_routes,omitempty"`
}

// RetryAfterStats counts terminal events by their RetryAfter field:
// responses that armed a deadline, retries that honoured one, early
// retries (violations) and early retries answered again (refaulted, also
// counted as violations).
type RetryAfterStats struct {
	Armed      uint64 `json:"armed"`
	Honored    uint64 `json:"honored"`
	Violations uint64 `json:"violations"`
	Refaulted  uint64 `json:"refaulted"`
}

func (r *RetryAfterStats) observe(i *RetryAfterInfo) {
	if i == nil {
		return
	}
	if i.ArmedMS > 0 {
		r.Armed++
	}
	if i.Honored {
		r.Honored++
	}
	if i.Violation {
		r.Violations++
	}
	if i.Refaulted {
		r.Refaulted++
	}
}

func (r *RetryAfterStats) add(o RetryAfterStats) {
	r.Armed += o.Armed
	r.Honored += o.Honored
	r.Violations += o.Violations
	r.Refaulted += o.Refaulted
}

// Histogram is a cumulative latency histogram in milliseconds.
type Histogram struct {
	// BoundsMS are the bucket upper bounds, excluding +Inf.
	BoundsMS []float64 `json:"bounds_ms"`
	// Counts has len(BoundsMS)+1 entries: Counts[i] is the number of
	// observations <= BoundsMS[i]; the last entry is the +Inf bucket and
	// equals Count.
	Counts []uint64 `json:"counts"`
	// SumMS is the sum of all observations.
	SumMS float64 `json:"sum_ms"`
	// Count is the number of observations.
	Count uint64 `json:"count"`
}

// Rates are per-second averages over the last RateWindowSeconds.
type Rates struct {
	Requests float64 `json:"requests"`
	Faults   float64 `json:"faults"`
	Errors   float64 `json:"errors"`
}

// RuleStats aggregates the fault events a rule contributed to.
type RuleStats struct {
	// Fired is the total number of (event, action) applications.
	Fired uint64 `json:"fired"`
	// ByAction splits Fired by action name.
	ByAction map[string]uint64 `json:"by_action"`
	// LastFired is the Time of the latest fault event naming the rule.
	LastFired time.Time `json:"last_fired"`
}

type statsState struct {
	since   time.Time
	proxies map[string]*proxyAgg
	rules   map[string]*ruleAgg
}

type proxyAgg struct {
	requests, passes, faults, connFaults, errors uint64
	reqErrors                                    uint64 // requests with UpstreamError
	opened, closed, bytes                        uint64
	active                                       int64
	byAction                                     map[string]uint64
	hist                                         [numBuckets]uint64 // non-cumulative
	histSum                                      float64
	histCount                                    uint64
	win                                          rateWindow
	retry                                        RetryAfterStats
	mocked, mockMisses                           uint64
	mockRoutes                                   map[string]uint64
}

type ruleAgg struct {
	fired    uint64
	byAction map[string]uint64
	last     time.Time
}

type rateSlot struct {
	sec                int64
	req, fault, errors uint64
}

type rateWindow struct {
	slots [RateWindowSeconds]rateSlot
}

func (w *rateWindow) slot(sec int64) *rateSlot {
	i := sec % RateWindowSeconds
	if i < 0 {
		i += RateWindowSeconds
	}
	s := &w.slots[i]
	if s.sec != sec {
		*s = rateSlot{sec: sec}
	}
	return s
}

func (w *rateWindow) rates(nowSec int64) Rates {
	var req, fault, errs uint64
	for i := range w.slots {
		s := &w.slots[i]
		if s.sec > nowSec-RateWindowSeconds && s.sec <= nowSec {
			req += s.req
			fault += s.fault
			errs += s.errors
		}
	}
	return Rates{
		Requests: float64(req) / RateWindowSeconds,
		Faults:   float64(fault) / RateWindowSeconds,
		Errors:   float64(errs) / RateWindowSeconds,
	}
}

func newStatsState(now time.Time) *statsState {
	return &statsState{
		since:   now,
		proxies: make(map[string]*proxyAgg),
		rules:   make(map[string]*ruleAgg),
	}
}

// boundedKey returns k if it is already present or there is room for it,
// otherwise OtherKey.
func boundedKey[V any](m map[string]V, k string) string {
	if _, ok := m[k]; ok {
		return k
	}
	if len(m) >= MaxStatsKeys {
		return OtherKey
	}
	return k
}

func incr(m map[string]uint64, k string) {
	m[boundedKey(m, k)]++
}

// foldKey is boundedKey for merging two bounded maps: OtherKey always
// maps to itself and does not take the room of a named key, so the result
// has at most MaxStatsKeys named keys plus OtherKey whatever the order in
// which keys are merged.
func foldKey[V any](m map[string]V, k string) string {
	if k == OtherKey {
		return k
	}
	if _, ok := m[k]; ok {
		return k
	}
	n := len(m)
	if _, ok := m[OtherKey]; ok {
		n--
	}
	if n >= MaxStatsKeys {
		return OtherKey
	}
	return k
}

// addAll adds every count of src to dst, bounded like fold.
func addAll(dst, src map[string]uint64) {
	for k, v := range src {
		dst[foldKey(dst, k)] += v
	}
}

func (st *statsState) proxy(name string) *proxyAgg {
	k := boundedKey(st.proxies, name)
	p := st.proxies[k]
	if p == nil {
		p = &proxyAgg{byAction: make(map[string]uint64), mockRoutes: make(map[string]uint64)}
		st.proxies[k] = p
	}
	return p
}

func (st *statsState) rule(name string) *ruleAgg {
	k := boundedKey(st.rules, name)
	r := st.rules[k]
	if r == nil {
		r = &ruleAgg{byAction: make(map[string]uint64)}
		st.rules[k] = r
	}
	return r
}

// eachApplied calls fn for every (rule, action) of a fault event: the
// Applied list, or Rule/Action when Applied is empty.
func eachApplied(e *Event, fn func(rule, action string)) {
	if len(e.Applied) > 0 {
		for _, a := range e.Applied {
			fn(a.Rule, a.Action)
		}
		return
	}
	if e.Rule != "" || e.Action != "" {
		fn(e.Rule, e.Action)
	}
}

// observe updates statistics for one published event. now is the bus
// clock and drives the rate window; e.Time drives LastFired.
func (st *statsState) observe(e *Event, now time.Time) {
	switch e.Kind {
	case KindPass, KindFault, KindError, KindConnOpen, KindConnClose:
	default:
		return
	}
	if e.Kind == KindFault {
		eachApplied(e, func(rule, action string) {
			if rule == "" {
				return
			}
			r := st.rule(rule)
			r.fired++
			if action != "" {
				incr(r.byAction, action)
			}
			if e.Time.After(r.last) {
				r.last = e.Time
			}
		})
	}
	if e.Proxy == "" {
		return
	}
	p := st.proxy(e.Proxy)
	sec := now.Unix()
	switch e.Kind {
	case KindPass:
		if e.ReqID == 0 {
			return
		}
		p.passes++
		p.request(e.DurMS)
		if e.UpstreamError {
			p.reqErrors++
		}
		p.retry.observe(e.RetryAfter)
		p.mock(e)
		p.win.slot(sec).req++
	case KindFault:
		p.faults++
		eachApplied(e, func(_, action string) {
			if action != "" {
				incr(p.byAction, action)
			}
		})
		s := p.win.slot(sec)
		s.fault++
		if e.ReqID != 0 {
			p.request(e.DurMS)
			if e.UpstreamError {
				p.reqErrors++
			}
			p.retry.observe(e.RetryAfter)
			p.mock(e)
			s.req++
		} else {
			p.connFaults++
		}
	case KindError:
		p.errors++
		p.win.slot(sec).errors++
	case KindConnOpen:
		p.opened++
		p.active++
	case KindConnClose:
		p.closed++
		if p.active > 0 {
			p.active--
		}
		if e.Bytes > 0 {
			p.bytes += uint64(e.Bytes)
		}
	}
}

// request counts one terminal request and observes its latency. dur has
// already been sanitized to a finite, non-negative value.
func (p *proxyAgg) request(durMS float64) {
	p.requests++
	i := sort.SearchFloat64s(latencyBoundsMS[:], durMS) // first bound >= dur
	p.hist[i]++
	p.histSum += durMS
	p.histCount++
}

// mock counts a terminal request a mock answered.
func (p *proxyAgg) mock(e *Event) {
	switch {
	case e.Mock != "":
		p.mocked++
		incr(p.mockRoutes, e.Mock)
	case e.MockMiss:
		p.mockMisses++
	}
}

func (st *statsState) snapshot(now time.Time) Snapshot {
	s := Snapshot{
		Time:    now,
		Since:   st.since,
		Proxies: make(map[string]ProxyStats, len(st.proxies)),
		Rules:   make(map[string]RuleStats, len(st.rules)),
	}
	sec := now.Unix()
	for name, p := range st.proxies {
		ps := ProxyStats{
			Requests:           p.requests,
			Passes:             p.passes,
			Faults:             p.faults,
			ConnFaults:         p.connFaults,
			Errors:             p.errors,
			RequestsWithErrors: p.reqErrors,
			ConnsOpened:        p.opened,
			ConnsClosed:        p.closed,
			ConnsActive:        p.active,
			Bytes:              p.bytes,
			FaultsByAction:     make(map[string]uint64, len(p.byAction)),
			Latency: Histogram{
				BoundsMS: LatencyBoundsMS(),
				Counts:   make([]uint64, numBuckets),
				SumMS:    p.histSum,
				Count:    p.histCount,
			},
			Rates:      p.win.rates(sec),
			RetryAfter: p.retry,
			Mocked:     p.mocked,
			MockMisses: p.mockMisses,
			MockRoutes: maps.Clone(p.mockRoutes),
		}
		for k, v := range p.byAction {
			ps.FaultsByAction[k] = v
		}
		var cum uint64
		for i, c := range p.hist {
			cum += c
			ps.Latency.Counts[i] = cum
		}
		s.Proxies[name] = ps
	}
	for name, r := range st.rules {
		rs := RuleStats{
			Fired:     r.fired,
			ByAction:  make(map[string]uint64, len(r.byAction)),
			LastFired: r.last,
		}
		for k, v := range r.byAction {
			rs.ByAction[k] = v
		}
		s.Rules[name] = rs
	}
	return s
}

// reset clears all statistics except each proxy's active-connection gauge.
func (st *statsState) reset(now time.Time) {
	active := make(map[string]int64)
	for name, p := range st.proxies {
		if p.active > 0 {
			active[name] = p.active
		}
	}
	*st = *newStatsState(now)
	for name, n := range active {
		st.proxy(name).active = n
	}
}

// fold adds the statistics of src to st, keeping every map within
// MaxStatsKeys (keys that do not fit go to OtherKey). Rate windows are not
// carried over. The active-connection gauge is added only when withActive
// is set: reset keeps it in the live state, so the aggregate of earlier
// periods must not count it again.
func (st *statsState) fold(src *statsState, withActive bool) {
	for name, sp := range src.proxies {
		k := foldKey(st.proxies, name)
		p := st.proxies[k]
		if p == nil {
			p = &proxyAgg{byAction: make(map[string]uint64), mockRoutes: make(map[string]uint64)}
			st.proxies[k] = p
		}
		p.requests += sp.requests
		p.passes += sp.passes
		p.faults += sp.faults
		p.connFaults += sp.connFaults
		p.errors += sp.errors
		p.reqErrors += sp.reqErrors
		p.opened += sp.opened
		p.closed += sp.closed
		p.bytes += sp.bytes
		if withActive {
			p.active += sp.active
		}
		addAll(p.byAction, sp.byAction)
		for i, c := range sp.hist {
			p.hist[i] += c
		}
		p.histSum += sp.histSum
		p.histCount += sp.histCount
		p.retry.add(sp.retry)
		p.mocked += sp.mocked
		p.mockMisses += sp.mockMisses
		addAll(p.mockRoutes, sp.mockRoutes)
	}
	for name, sr := range src.rules {
		k := foldKey(st.rules, name)
		r := st.rules[k]
		if r == nil {
			r = &ruleAgg{byAction: make(map[string]uint64)}
			st.rules[k] = r
		}
		r.fired += sr.fired
		addAll(r.byAction, sr.byAction)
		if sr.last.After(r.last) {
			r.last = sr.last
		}
	}
}

// OTelTestResult is the outcome of one export test (POST /v1/otel/test).
// Error is the failure class only (as OTelStats.LastError), never text
// from the collector. OK means the collector answered 2xx and rejected
// nothing: a span it accepted the request for but rejected never shows up
// there.
type OTelTestResult struct {
	OK         bool    `json:"ok"`
	StatusCode int     `json:"status_code,omitempty"`
	Error      string  `json:"error,omitempty"`
	TraceID    string  `json:"trace_id"`
	DurationMS float64 `json:"duration_ms"`
	Rejected   int64   `json:"rejected,omitempty"`
}

// OTelStats describes the trace exporter: its state, queue and counters.
// The exporter reports through it, the metrics and the log only; it never
// publishes events.
type OTelStats struct {
	// State is off (no otel block), idle (nothing sent since the block
	// was set or its endpoint changed), ok (the last export succeeded),
	// failing or refused (the destination policy stopped the last export).
	State string `json:"state"`
	// Endpoint is the URL batches are posted to.
	Endpoint   string `json:"endpoint,omitempty"`
	QueueSpans int    `json:"queue_spans"`
	QueueCap   int    `json:"queue_capacity"`
	// Queued counts spans accepted into the queue, Exported spans the
	// collector took and Rejected spans it refused in a partial success.
	Queued   uint64 `json:"queued"`
	Exported uint64 `json:"exported"`
	Rejected uint64 `json:"rejected"`
	// Dropped counts spans lost, by reason; every OTelDrop key is present.
	Dropped map[string]uint64 `json:"dropped"`
	// Exports counts batches sent, ExportErrors batches that failed and
	// Retries the attempts repeated within a batch's budget.
	Exports      uint64    `json:"exports"`
	ExportErrors uint64    `json:"export_errors"`
	Retries      uint64    `json:"retries"`
	LastExport   time.Time `json:"last_export,omitzero"`
	// LastError is the class of the last failure, never the collector's
	// text: connection refused, connection failed, http <code>, timeout,
	// redirect, peer refused, own listener or address class.
	LastError string `json:"last_error,omitempty"`
}

// Reasons of OTelStats.Dropped.
const (
	OTelDropQueueFull    = "queue_full"
	OTelDropExportFailed = "export_failed"
	OTelDropTooLarge     = "too_large"
	OTelDropRefused      = "refused"
	OTelDropShutdown     = "shutdown"
)
