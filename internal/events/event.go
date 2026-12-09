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

import "time"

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
// cleans Detail (MaxDetailBytes), Path (MaxPathBytes), Method and SQLState
// (MaxFieldBytes) and clamps DurMS to [0, MaxDurMS].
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
	Detail   string    `json:"detail,omitempty"`
	Method   string    `json:"method,omitempty"`
	Path     string    `json:"path,omitempty"`
	Status   int       `json:"status,omitempty"`
	SQLState string    `json:"sqlstate,omitempty"`
	DurMS    float64   `json:"dur_ms,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
	Body     *BodyDiff `json:"body,omitempty"`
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
}

// MaxApplied bounds Event.Applied. A request can apply up to 1024 rules
// times 8 actions; keeping them all would let a hostile config fill the
// ring, subscriber buffers and sink queue with gigabytes.
const MaxApplied = 64

// Applied names one rule action that took effect.
type Applied struct {
	Rule   string `json:"rule"`
	Action string `json:"action"`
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
