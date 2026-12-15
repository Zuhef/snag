// Package events records what snag decided and did: one Event per fault,
// pass-through request, connection open/close, error and config change.
//
// Events flow through a Bus, which never blocks the data path: it keeps a
// bounded ring of recent events, fans out to bounded subscriber channels
// (slow subscribers lose events and are told how many), aggregates
// statistics and optionally appends JSON lines to a file. Captured bodies
// are also bounded in bytes per holder (see MaxRingBodyBytes), and each
// event keeps at most MaxApplied applied actions.
//
// Everything that reaches an Event must already be redacted; see the
// helpers in redact.go.
package events

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// Event kinds.
const (
	KindFault     = "fault"
	KindPass      = "pass"
	KindConnOpen  = "conn_open"
	KindConnClose = "conn_close"
	KindError     = "error"
	KindConfig    = "config"
)

// MaxDetailBytes bounds Event.Detail.
const MaxDetailBytes = 512

// Event is one decision or lifecycle record. The Bus always assigns Seq
// (strictly increasing) and assigns Time when it is zero. It bounds and
// cleans Detail (MaxDetailBytes), Path (MaxPathBytes), Method, SQLState and
// the MySQL and TLS strings (MaxFieldBytes, MaxSNIBytes) and the Redis
// fields (MaxRedisKeyBytes, MaxRedisFieldBytes, MaxRedisKeys), clamps DurMS
// to [0, MaxDurMS] and clears trace IDs that are not lowercase hex of the
// right length.
type Event struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Proxy    string    `json:"proxy"`
	Protocol string    `json:"protocol"`
	ConnID   uint64    `json:"conn_id"`
	ReqID    uint64    `json:"req_id,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	Action   string    `json:"action,omitempty"`
	// Scenario and ScenarioPhase name the running scenario phase of a
	// scenario's config event, or repeat those of the first Applied entry
	// of a decision (at most MaxScenarioBytes each).
	Scenario      string `json:"scenario,omitempty"`
	ScenarioPhase string `json:"scenario_phase,omitempty"`
	// Transition is what a scenario's config event records: start, phase
	// or end (at most 16 bytes).
	Transition string    `json:"transition,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Status     int       `json:"status,omitempty"`
	SQLState   string    `json:"sqlstate,omitempty"`
	DurMS      float64   `json:"dur_ms,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	Body       *BodyDiff `json:"body,omitempty"`
	// Applied lists the (rule, action) pairs that took effect for this
	// request/statement/connection, in order. Rule and Action above
	// repeat the first entry for convenience. Publish keeps at most
	// MaxApplied entries (the first ones) and counts the rest in
	// AppliedOmitted.
	Applied []Applied `json:"applied,omitempty"`
	// AppliedOmitted is the number of entries Publish removed from the
	// end of Applied (see MaxApplied). Statistics still count them.
	AppliedOmitted int `json:"applied_omitted,omitempty"`
	// UpstreamError is set on the terminal (pass or fault) event of an
	// HTTP request or gRPC call when snag could not complete the exchange
	// with the upstream: dial or TLS failure, connection reset or timeout,
	// a failed read of the upstream body or a malformed upstream response.
	// It is never set for snag's own decisions (faults and other notes).
	UpstreamError bool `json:"upstream_error,omitempty"`
	// Mock names the mock route that answered an HTTP request; MockMiss is
	// set when no route matched and the mock block's unmatched response
	// answered instead of the upstream.
	Mock     string `json:"mock,omitempty"`
	MockMiss bool   `json:"mock_miss,omitempty"`
	// RetryAfter is set on the terminal event of an HTTP request when the
	// Retry-After checker looked at it: the request was checked against
	// an earlier response that told the client to wait, or its own
	// response armed a deadline, or both. Publish treats it as immutable.
	RetryAfter *RetryAfterInfo `json:"retry_after,omitempty"`
	// Redis is set on the terminal event of a Redis command and on a
	// Redis startup fault. Publish copies it and caps its fields (see
	// MaxRedisKeyBytes).
	Redis *RedisInfo `json:"redis,omitempty"`
	// SSE is set on the terminal event of an HTTP request whose
	// event-stream response an sse_* action worked on, or declined to
	// (see SSEInfo.Passthrough). Publish treats it as immutable.
	SSE *SSEInfo `json:"sse,omitempty"`
	// MySQL is set on the terminal event of a MySQL statement and on a
	// MySQL startup fault. Publish copies it and caps its strings (see
	// MaxFieldBytes).
	MySQL *MySQLInfo `json:"mysql,omitempty"`
	// TLS is set on the terminal and error events of requests on a
	// connection whose client TLS snag terminated. Publish copies it and
	// caps its strings (see MaxFieldBytes and MaxSNIBytes).
	TLS *TLSInfo `json:"tls,omitempty"`
	// TraceID, SpanID and ParentSpanID identify the span snag recorded for
	// a sampled request: 32, 16 and 16 lowercase hex digits, never all
	// zero. ParentSpanID is set when the request carried a valid parent.
	TraceID      string `json:"trace_id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`
}

// ValidTraceID reports whether s is a trace ID as Event.TraceID holds it:
// exactly 32 lowercase hex digits, not all zero.
func ValidTraceID(s string) bool { return isLowerHex(s, 32) }

// isLowerHex reports whether s is n lowercase hex digits, not all zero:
// W3C and OTLP treat an all-zero ID as invalid.
func isLowerHex(s string, n int) bool {
	if len(s) != n || strings.Count(s, "0") == n {
		return false
	}
	for i := 0; i < n; i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SSEInfo is what the event-stream stage did to a response. Counts are of
// data events (blocks with at least one data field); comments and other
// blocks pass untouched and are not counted.
type SSEInfo struct {
	// EventsIn counts the upstream data events parsed.
	EventsIn int64 `json:"events_in"`
	// EventsOut counts the data events written to the client,
	// duplicates and an injected error included.
	EventsOut  int64 `json:"events_out"`
	Dropped    int64 `json:"dropped,omitempty"`
	Duplicated int64 `json:"duplicated,omitempty"`
	Stripped   int64 `json:"stripped,omitempty"`
	// DelayedMS is the total time events were held back.
	DelayedMS float64 `json:"delayed_ms,omitempty"`
	// ErrorInjected is "<provider>/<type or code>" of an injected error
	// event (at most 64 bytes).
	ErrorInjected string `json:"error_injected,omitempty"`
	// Cut is why snag ended the stream: events (sse_truncate), time
	// (sse_disconnect) or error (sse_error).
	Cut string `json:"cut,omitempty"`
	// End is how snag ended the stream: clean or abort.
	End string `json:"end,omitempty"`
	// Passthrough is why the rest of the stream (or all of it) was passed
	// on untouched: encoded (compressed body), oversize (an event over
	// the per-event limit), budget (the process-wide event buffer budget
	// was used up), panic (panic mode turned on) or rule_inactive (the
	// rules were disabled, changed, deleted or expired).
	Passthrough string `json:"passthrough,omitempty"`
}

// RetryAfterInfo is what the Retry-After checker recorded for a request.
// A violation alone does not make the event a fault; a refault does.
type RetryAfterInfo struct {
	// ArmedMS is the wait (at least 1) the request's own response asked
	// for, in milliseconds: it armed a deadline for the route.
	ArmedMS int64 `json:"armed_ms,omitempty"`
	// Violation: the request is a retry that came too early; EarlyMS is
	// the deadline minus the tolerance minus its arrival time.
	Violation bool    `json:"violation,omitempty"`
	EarlyMS   float64 `json:"early_ms,omitempty"`
	// Honored: the request is a retry that waited long enough; WaitedMS
	// is the time since the response that armed the deadline.
	Honored  bool    `json:"honored,omitempty"`
	WaitedMS float64 `json:"waited_ms,omitempty"`
	// ArmedReqID is the request whose response armed the deadline this
	// request was checked against.
	ArmedReqID uint64 `json:"armed_req_id,omitempty"`
	// Refaulted: the early retry was answered again with the status that
	// armed the deadline, without contacting the upstream.
	Refaulted bool `json:"refaulted,omitempty"`
}

// RedisInfo describes a Redis command's terminal event. It never holds an
// argument other than the first examined key, and that only with
// log.redis_keys.
type RedisInfo struct {
	// Keys is the number of keys examined, at most MaxRedisKeys.
	Keys int `json:"keys,omitempty"`
	// Key is the first examined key, escaped with EscapeKey; only with
	// log.redis_keys.
	Key string `json:"key,omitempty"`
	// Error is the code of the injected error, e.g. "READONLY".
	Error string `json:"error,omitempty"`
	// Reply says what became of the server's reply when the client did
	// not get it as sent: "miss", "watch_abort", "dropped" or "lost".
	Reply string `json:"reply,omitempty"`
	// Passthrough is why the connection is relayed uninspected from this
	// command on: "subscribe", "monitor", "client_reply", "replication",
	// "inline", "framing" or "unsolicited".
	Passthrough string `json:"passthrough,omitempty"`
}

// MySQLInfo describes a MySQL statement's terminal event or a MySQL
// startup fault. It never holds statement text, parameters or anything
// from the connection phase.
type MySQLInfo struct {
	// Command is "query", "execute" or "startup".
	Command string `json:"command"`
	// Errno is the error number sent to the client.
	Errno int `json:"errno,omitempty"`
	// Rollback is set when snag decided to roll the transaction back
	// before answering (rollback: true or a faulted COMMIT).
	Rollback bool `json:"rollback,omitempty"`
	// Skipped is why an error action was not applied: "long_data",
	// "bind_budget" or "unclassified". Only the first reason is kept.
	Skipped string `json:"skipped,omitempty"`
}

// TLSInfo describes the client TLS session of a connection whose TLS
// snag terminated. It never holds a certificate subject, which can name a
// person.
type TLSInfo struct {
	// Version is "1.2" or "1.3".
	Version string `json:"version"`
	// ALPN is the negotiated application protocol, if any.
	ALPN string `json:"alpn,omitempty"`
	// SNI is the server_name the client sent, with control and format
	// characters replaced by '?', at most MaxSNIBytes.
	SNI string `json:"sni,omitempty"`
	// ClientCert is the SHA-256 (lowercase hex) of the verified client
	// certificate.
	ClientCert string `json:"client_cert,omitempty"`
	// Resumed is set when the session was resumed.
	Resumed bool `json:"resumed,omitempty"`
}

// FormatEarlyMS formats how early a retry came (RetryAfterInfo.EarlyMS)
// for log lines and notes: seconds with one decimal from one second up,
// whole milliseconds from 10ms, and up to microseconds below that, so an
// early retry never reads as zero.
func FormatEarlyMS(ms float64) string {
	switch {
	case math.IsNaN(ms) || ms <= 0:
		return "0ms"
	case ms >= 999.5:
		return strconv.FormatFloat(ms/1000, 'f', 1, 64) + "s"
	case ms >= 10:
		return strconv.FormatFloat(ms, 'f', 0, 64) + "ms"
	}
	return strconv.FormatFloat(max(math.Round(ms*1000)/1000, 0.001), 'f', -1, 64) + "ms"
}

// MaxApplied bounds Event.Applied. A request can apply up to 1024 rules
// times 8 actions; keeping them all would let a hostile config fill the
// ring, subscriber buffers and sink queue with gigabytes.
const MaxApplied = 64

// Applied names one rule action that took effect.
type Applied struct {
	Rule   string `json:"rule"`
	Action string `json:"action"`

	// Scenario and ScenarioPhase name the running scenario phase that
	// set the rule in the rule set that decided ("" if none).
	Scenario      string `json:"scenario,omitempty"`
	ScenarioPhase string `json:"scenario_phase,omitempty"`
}

// BodyDiff is a captured, size-capped view of a body before and after a
// mutating action. It is only recorded when log.capture_bodies is on.
// Bodies are stored as UTF-8 text when valid, otherwise base64 with
// Encoding "base64". Truncated reports that a side is incomplete: the
// capture hit log.max_body_bytes, or (for a streamed truncate) the
// read-ahead past the cut timed out or the upstream ended early, so Before
// may not hold the whole original body. A BodyDiff with only Truncated set
// is the placeholder the Bus leaves when a body exceeded its byte budget
// (see MaxRingBodyBytes).
type BodyDiff struct {
	Encoding  string `json:"encoding,omitempty"`
	Before    string `json:"before,omitempty"`
	After     string `json:"after,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}
