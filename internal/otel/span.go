package otel

import (
	"math"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Accept reports whether a published event becomes a span: the terminal
// pass or fault event of a sampled http request, grpc call, pg statement or
// mysql statement. The error event of a request carries its IDs too, so
// the log finds both, but never becomes a span.
func Accept(e *events.Event) bool {
	if e.TraceID == "" || e.ReqID == 0 || e.Kind != events.KindPass && e.Kind != events.KindFault {
		return false
	}
	switch rules.Protocol(e.Protocol) {
	case rules.ProtocolHTTP, rules.ProtocolGRPC, rules.ProtocolPG, rules.ProtocolMySQL:
		return true
	}
	return false
}

// Resource describes the exporting process in every request.
type Resource struct {
	ServiceName string
	Version     string // the build version
	InstanceID  string // 32 random hex digits chosen at process start
	Seed        uint64 // the seed the request's spans were recorded with
}

const (
	scopeName = "github.com/zuhef/snag"
	schemaURL = "https://opentelemetry.io/schemas/1.45.0"
)

// newRequest wraps spans in a request with the resource and scope. No
// host, process or environment detection: nothing else about the machine
// leaves it.
func newRequest(r *Resource, spans []Span) Request {
	return Request{
		Resource: []KeyValue{
			String("service.name", r.ServiceName),
			String("service.version", r.Version),
			String("service.instance.id", r.InstanceID),
			String("snag.seed", strconv.FormatUint(r.Seed, 10)),
		},
		ResourceSchemaURL: schemaURL,
		ScopeName:         scopeName,
		ScopeVersion:      r.Version,
		ScopeSchemaURL:    schemaURL,
		Spans:             spans,
	}
}

// toSpan maps an event Accept took to its span. Every string goes out as
// the event holds it; the encoder makes it valid UTF-8.
func toSpan(e *events.Event) Span {
	s := Span{Kind: KindServer, Flags: 0x01 | FlagHasIsRemote}
	decodeHex(s.TraceID[:], e.TraceID)
	decodeHex(s.SpanID[:], e.SpanID)
	if e.ParentSpanID != "" {
		decodeHex(s.ParentSpanID[:], e.ParentSpanID)
		s.Flags |= FlagIsRemote
	}
	proto := rules.Protocol(e.Protocol)
	// pg events fire when the statement is decided, the others when the
	// exchange ends; DurMS is the injected delay or the whole exchange.
	t, d := unixNano(e.Time), durNano(e.DurMS)
	if proto == rules.ProtocolPG {
		s.Start, s.End = t, t+d
	} else {
		s.End, s.Start = t, t-min(d, t)
	}

	fault := e.Kind == events.KindFault
	a := make([]KeyValue, 0, 24)
	a = append(a,
		String("snag.proxy", e.Proxy),
		String("snag.protocol", e.Protocol),
		Int("snag.conn_id", clampInt(e.ConnID)),
		Int("snag.req_id", clampInt(e.ReqID)),
		Int("snag.event_seq", clampInt(e.Seq)),
		Bool("snag.fault.injected", fault),
	)
	if fault && e.Rule != "" {
		a = append(a, String("snag.rule", e.Rule))
	}
	if fault && e.Action != "" {
		a = append(a, String("snag.action", e.Action))
	}
	ap := keptApplied(e)
	if len(ap) > 0 {
		rs, as := make([]string, len(ap)), make([]string, len(ap))
		for i := range ap {
			rs[i], as[i] = ap[i].Rule, ap[i].Action
		}
		a = append(a, Strings("snag.fault.rules", rs), Strings("snag.fault.actions", as))
	}
	if n := e.AppliedOmitted + len(e.Applied) - len(ap); n > 0 {
		a = append(a, Int("snag.fault.applied_omitted", int64(n)))
	}
	// Detail of http and grpc events is built from fixed text, numbers and
	// config names only; pg and mysql Detail is statement text and goes to
	// db.query.text below.
	// Known limit: db.query.text trusts that the engine fills a statement
	// event's Detail only with log.pg_statements or log.mysql_statements
	// (normalized, literals as ?); pass those settings to the mapper if
	// anything else ever goes there.
	if e.Detail != "" && (proto == rules.ProtocolHTTP || proto == rules.ProtocolGRPC) {
		a = append(a, String("snag.detail", e.Detail))
	}
	if e.Bytes > 0 {
		a = append(a, Int("snag.bytes", e.Bytes))
	}
	if e.UpstreamError {
		a = append(a, Bool("snag.upstream_error", true))
	}
	if e.Scenario != "" {
		a = append(a, String("snag.scenario", e.Scenario))
	}
	if e.ScenarioPhase != "" {
		a = append(a, String("snag.scenario_phase", e.ScenarioPhase))
	}
	if e.Mock != "" {
		a = append(a, String("snag.mock.route", e.Mock))
	}
	if e.MockMiss {
		a = append(a, Bool("snag.mock.miss", true))
	}
	if ra := e.RetryAfter; ra != nil {
		a = appendPositiveInt(a, "snag.retry_after.armed_ms", ra.ArmedMS)
		a = appendTrue(a, "snag.retry_after.violation", ra.Violation)
		a = appendTrue(a, "snag.retry_after.honored", ra.Honored)
		a = appendTrue(a, "snag.retry_after.refaulted", ra.Refaulted)
		a = appendPositiveDouble(a, "snag.retry_after.early_ms", ra.EarlyMS)
		a = appendPositiveDouble(a, "snag.retry_after.waited_ms", ra.WaitedMS)
		a = appendPositiveInt(a, "snag.retry_after.armed_req_id", clampInt(ra.ArmedReqID))
	}
	if sse := e.SSE; sse != nil {
		a = append(a, Int("snag.sse.events_in", sse.EventsIn), Int("snag.sse.events_out", sse.EventsOut))
		a = appendPositiveInt(a, "snag.sse.dropped", sse.Dropped)
		a = appendPositiveInt(a, "snag.sse.duplicated", sse.Duplicated)
		a = appendPositiveInt(a, "snag.sse.stripped", sse.Stripped)
		a = appendPositiveDouble(a, "snag.sse.delayed_ms", sse.DelayedMS)
		a = appendNonEmpty(a, "snag.sse.error_injected", sse.ErrorInjected)
		a = appendNonEmpty(a, "snag.sse.cut", sse.Cut)
		a = appendNonEmpty(a, "snag.sse.end", sse.End)
		a = appendNonEmpty(a, "snag.sse.passthrough", sse.Passthrough)
	}

	var errType string
	switch proto {
	case rules.ProtocolHTTP:
		s.Name = e.Method
		if !knownMethod(e.Method) {
			s.Name = "HTTP"
			a = append(a, String("http.request.method", "_OTHER"), String("http.request.method_original", e.Method))
		} else {
			a = append(a, String("http.request.method", e.Method))
		}
		scheme := "http"
		if e.TLS != nil {
			scheme = "https"
		}
		a = append(a, String("url.path", e.Path), String("url.scheme", scheme))
		if e.Status != 0 {
			a = append(a, Int("http.response.status_code", int64(e.Status)))
		}
		// 4xx stays unset on a server span; a drop answers nothing.
		switch {
		case e.Status >= 500:
			errType = strconv.Itoa(e.Status)
		case e.Status == 0 && dropped(e):
			errType = "_OTHER"
		}
	case rules.ProtocolGRPC:
		s.Name = "grpc"
		a = append(a, String("rpc.system.name", "grpc"))
		if m, ok := rpcMethod(e.Path); ok {
			s.Name = m
			a = append(a, String("rpc.method", m))
		}
		code := grpcCodeName(e.Status)
		a = append(a, String("rpc.status_code", code))
		if grpcServerError(e.Status) {
			errType = code
		}
	case rules.ProtocolPG:
		s.Name = "postgresql"
		a = append(a, String("db.system.name", "postgresql"))
		if e.SQLState != "" {
			a = append(a, String("db.response.status_code", e.SQLState))
			// Classes 00 (success) and 01 (warning) are not errors.
			if len(e.SQLState) >= 2 && e.SQLState[:2] >= "02" {
				errType = e.SQLState
			}
		}
		a = appendNonEmpty(a, "db.query.text", e.Detail)
	case rules.ProtocolMySQL:
		s.Name = "mysql"
		a = append(a, String("db.system.name", "mysql"))
		// MySQL error numbers are vendor codes, not SQLSTATE classes:
		// every one is an error.
		if e.MySQL != nil && e.MySQL.Errno != 0 {
			errType = strconv.Itoa(e.MySQL.Errno)
			a = append(a, String("db.response.status_code", errType))
		}
		a = appendNonEmpty(a, "db.query.text", e.Detail)
	}
	if errType != "" {
		a = append(a, String("error.type", errType))
		s.Status.Code = StatusError
	}
	s.Attributes = a

	// Actions are decided when the request starts, so their events carry
	// the span's start time even when they act later (bodies, streams).
	n := len(ap)
	violation := e.RetryAfter != nil && e.RetryAfter.Violation
	if violation {
		n++
	}
	if n > 0 {
		s.Events = make([]Event, 0, n)
	}
	for i := range ap {
		ev := Event{Time: s.Start, Name: "snag.fault", Attributes: []KeyValue{
			String("snag.rule", ap[i].Rule), String("snag.action", ap[i].Action)}}
		ev.Attributes = appendNonEmpty(ev.Attributes, "snag.scenario", ap[i].Scenario)
		ev.Attributes = appendNonEmpty(ev.Attributes, "snag.scenario_phase", ap[i].ScenarioPhase)
		s.Events = append(s.Events, ev)
	}
	if violation {
		s.Events = append(s.Events, Event{Time: s.Start, Name: "snag.retry_after.violation"})
	}
	return s
}

// keptApplied is Applied as Publish keeps it (at most events.MaxApplied).
func keptApplied(e *events.Event) []events.Applied {
	return e.Applied[:min(len(e.Applied), events.MaxApplied)]
}

func appendNonEmpty(a []KeyValue, k, v string) []KeyValue {
	if v == "" {
		return a
	}
	return append(a, String(k, v))
}

func appendTrue(a []KeyValue, k string, v bool) []KeyValue {
	if !v {
		return a
	}
	return append(a, Bool(k, true))
}

func appendPositiveInt(a []KeyValue, k string, v int64) []KeyValue {
	if v <= 0 {
		return a
	}
	return append(a, Int(k, v))
}

func appendPositiveDouble(a []KeyValue, k string, v float64) []KeyValue {
	if !(v > 0) || math.IsInf(v, 1) {
		return a
	}
	return append(a, Double(k, v))
}

func clampInt(v uint64) int64 { return int64(min(v, math.MaxInt64)) }

var maxTime = time.Unix(0, math.MaxInt64)

// unixNano is t in Unix nanoseconds, clamped to what a uint64 of
// nanoseconds since 1970 holds without overflow in time.Time.UnixNano.
func unixNano(t time.Time) uint64 {
	switch {
	case t.Before(time.Unix(0, 0)):
		return 0
	case t.After(maxTime):
		t = maxTime
	}
	return uint64(t.UnixNano())
}

// durNano is a DurMS in nanoseconds; NaN and negative values are 0 and
// the value is clamped to events.MaxDurMS, as Publish does.
func durNano(ms float64) uint64 {
	if !(ms > 0) {
		return 0
	}
	return uint64(min(ms, events.MaxDurMS) * 1e6)
}

// decodeHex fills dst from lowercase hex; Publish checked the format, so
// a bad digit just decodes as 0.
func decodeHex(dst []byte, s string) {
	if len(s) != 2*len(dst) {
		return
	}
	for i := range dst {
		dst[i], _ = hexByte(s[2*i], s[2*i+1])
	}
}

// knownMethod reports whether m is one of the HTTP methods the semantic
// conventions name; others are exported as _OTHER.
func knownMethod(m string) bool {
	switch m {
	case "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE":
		return true
	}
	return false
}

// dropped reports whether a drop action closed the connection without an
// answer.
func dropped(e *events.Event) bool {
	for i := range e.Applied {
		if e.Applied[i].Action == string(rules.KindDrop) {
			return true
		}
	}
	return false
}

// rpcMethod is "pkg.Service/Method" from a "/pkg.Service/Method" path with
// both parts non-empty, the rule the grpc adapter splits paths by.
func rpcMethod(path string) (string, bool) {
	if len(path) < 4 || path[0] != '/' {
		return "", false
	}
	rest := path[1:]
	i := strings.LastIndexByte(rest, '/')
	if i <= 0 || i == len(rest)-1 {
		return "", false
	}
	return rest, true
}

var grpcCodes = [...]string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
	"ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE",
	"UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// grpcCodeName is the canonical name of a grpc status code, or its
// decimal form when it has none.
func grpcCodeName(c int) string {
	if c >= 0 && c < len(grpcCodes) {
		return grpcCodes[c]
	}
	return strconv.Itoa(c)
}

// grpcServerError reports the codes the semantic conventions count as
// server errors: UNKNOWN, DEADLINE_EXCEEDED, UNIMPLEMENTED, INTERNAL,
// UNAVAILABLE and DATA_LOSS.
func grpcServerError(c int) bool {
	switch c {
	case 2, 4, 12, 13, 14, 15:
		return true
	}
	return false
}

// Encoded-size bound of one span (see encBound).
const (
	// spanFixed bounds a span's bytes other than string values and Applied
	// entries: the span's own framing, IDs, times, kind, flags, status,
	// every attribute key with its framing, numbers, the constant and
	// numeric string values (methods, codes, "_OTHER") and the
	// retry_after violation event.
	spanFixed = 2048
	// strSlack bounds the length varints around one string value (string,
	// AnyValue and KeyValue, or a span name), for values under 64 MiB.
	strSlack = 12
	// appliedFixed bounds one Applied entry's bytes besides its strings:
	// two array elements and a snag.fault event with its keys, time and
	// framing.
	appliedFixed = 192
)

// encBound bounds len(appendSpan(nil, &s)) for s = toSpan(e), at O(len(Applied))
// cost and without encoding. Each string counts three times its length,
// because the UTF-8 guard may turn every byte into the three-byte U+FFFD,
// once for every place the span writes it: a grpc path is the method
// attribute and the span name, a pg SQLSTATE the status code and the error
// type, and an Applied entry's names go into the arrays and its event.
func encBound(e *events.Event) int {
	n := spanFixed + strBound(e.Proxy) + strBound(e.Protocol) + strBound(e.Rule) + strBound(e.Action) +
		strBound(e.Detail) + strBound(e.Method) + 2*strBound(e.Path) + 2*strBound(e.SQLState) +
		strBound(e.Scenario) + strBound(e.ScenarioPhase) + strBound(e.Mock)
	if sse := e.SSE; sse != nil {
		n += strBound(sse.ErrorInjected) + strBound(sse.Cut) + strBound(sse.End) + strBound(sse.Passthrough)
	}
	for _, a := range keptApplied(e) {
		n += appliedFixed + 2*strBound(a.Rule) + 2*strBound(a.Action) + strBound(a.Scenario) + strBound(a.ScenarioPhase)
	}
	return n
}

func strBound(s string) int { return 3*len(s) + strSlack }

// What a queued span keeps alive besides its strings (see mem).
var (
	recOverhead     = int(unsafe.Sizeof(events.Event{})) + 64
	appliedOverhead = int(unsafe.Sizeof(events.Applied{}))
)

// mem bounds the bytes a queued shallow copy of e keeps alive, including
// the strings and pointed-to records it shares with the bus after the
// ring has dropped the event. The body is not kept.
func mem(e *events.Event) int {
	n := recOverhead + len(e.Proxy) + len(e.Protocol) + len(e.Rule) + len(e.Action) + len(e.Scenario) +
		len(e.ScenarioPhase) + len(e.Detail) + len(e.Method) + len(e.Path) + len(e.SQLState) + len(e.Mock) +
		len(e.TraceID) + len(e.SpanID) + len(e.ParentSpanID) + len(e.Transition)
	if e.RetryAfter != nil {
		n += int(unsafe.Sizeof(*e.RetryAfter))
	}
	if sse := e.SSE; sse != nil {
		n += int(unsafe.Sizeof(*sse)) + len(sse.ErrorInjected) + len(sse.Cut) + len(sse.End) + len(sse.Passthrough)
	}
	if m := e.MySQL; m != nil {
		n += int(unsafe.Sizeof(*m)) + len(m.Command) + len(m.Skipped)
	}
	if r := e.Redis; r != nil {
		n += int(unsafe.Sizeof(*r)) + len(r.Key) + len(r.Error) + len(r.Reply) + len(r.Passthrough)
	}
	if t := e.TLS; t != nil {
		n += int(unsafe.Sizeof(*t)) + len(t.Version) + len(t.ALPN) + len(t.SNI) + len(t.ClientCert)
	}
	for _, a := range keptApplied(e) {
		n += appliedOverhead + len(a.Rule) + len(a.Action) + len(a.Scenario) + len(a.ScenarioPhase)
	}
	return n
}
