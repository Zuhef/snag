package client

import (
	"encoding/json"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/rules"
)

// MaxConfigBytes is the largest config document snag reads.
const MaxConfigBytes = rules.MaxConfigBytes

// LoadConfig parses a YAML config with snag's own decoder and limits,
// applies defaults and validates it, as snag up and snag validate do. Any
// error is a ValidationErrors.
func LoadConfig(doc []byte) (*Config, error) { return rules.Load(doc) }

// Configuration types, re-exported so code outside this module can build
// rules and proxies. They are the exact types the server decodes, so the
// JSON the client sends matches the wire format by construction.
type (
	// Config is a whole snag configuration (the root of snag.yaml).
	Config = rules.Config
	// APIConfig is the "api" section of a Config.
	APIConfig = rules.APIConfig
	// LogConfig is the "log" section of a Config.
	LogConfig = rules.LogConfig
	// ProxySpec declares one proxy listener and its upstream. Enabled must
	// be set explicitly in Go literals (the zero value means disabled).
	ProxySpec = rules.ProxySpec
	// TLSSpec configures TLS from snag to a proxy's upstream and, with
	// client: terminate, TLS from its clients.
	TLSSpec = rules.TLSSpec
	// PGOptions holds Postgres-specific proxy options.
	PGOptions = rules.PGOptions
	// MySQLOptions holds MySQL-specific proxy options.
	MySQLOptions = rules.MySQLOptions
	// Rule is one fault rule. Enabled must be set explicitly in Go
	// literals (the zero value means disabled).
	Rule = rules.Rule
	// Match restricts which traffic a rule sees.
	Match = rules.Match
	// Trigger decides whether a matching event fires a rule. At most one
	// field may be set; none means always.
	Trigger = rules.Trigger
	// Window is a time-based trigger duty cycle.
	Window = rules.Window
	// Duration is a time.Duration that encodes as a string such as "30s".
	Duration = rules.Duration
	// Expect is the config's expect block: what "snag run" checks when
	// its command exits (rule fire counts, proxy request, error and fault
	// rates, latency quantiles). The server stores and returns it without
	// evaluating it.
	Expect = rules.Expect
	// RuleExpect bounds how often a rule (or one of its actions) fired
	// during a snag run.
	RuleExpect = rules.RuleExpect
	// ProxyExpect bounds the traffic of a proxy during a snag run.
	ProxyExpect = rules.ProxyExpect
	// LatencyExpect bounds a latency quantile of a proxy (MaxMS is one of
	// the latency histogram bounds).
	LatencyExpect = rules.LatencyExpect
	// RetryAfterConfig is the config's retry_after block: the Retry-After
	// compliance checker of http proxies.
	RetryAfterConfig = rules.RetryAfterConfig
	// Timestamp is a point in time that encodes as an RFC 3339 UTC string
	// with millisecond precision, such as "2026-12-09T17:30:00.000Z". It
	// is the type of Rule.ExpiresAt; Time returns its time.Time.
	Timestamp = rules.Timestamp
	// Action is a single-key union: exactly one field is non-nil.
	Action = rules.Action
	// ActionKind names an action (the single key of an action object), as
	// returned by Action.Kind.
	ActionKind = rules.ActionKind
	// TriggerKind names the kind of a Trigger, as returned by
	// Trigger.Kind.
	TriggerKind = rules.TriggerKind
	// Empty is the parameter type of actions that take none (refuse,
	// drop, reset_stream, pg_terminate, redis_miss, redis_watch_abort,
	// redis_drop, redis_terminate, mysql_terminate).
	Empty = rules.Empty
	// Protocol is the protocol a proxy speaks.
	Protocol = rules.Protocol
	// Scope selects the counter a counting trigger uses.
	Scope = rules.Scope
	// Direction selects which half of a connection an L4 action affects.
	Direction = rules.Direction
	// Distribution selects how jitter is sampled.
	Distribution = rules.Distribution
	// Phase is the processing phase an action runs in (conn, request,
	// statement, startup or command).
	Phase = rules.Phase
	// FieldError is one validation problem: a field path and a message.
	// It encodes as {"field": ..., "error": ...}.
	FieldError = rules.FieldError
	// ValidationErrors lists every problem found in a config document.
	// LoadConfig returns it (as error) on failure; use errors.As to get
	// the list.
	ValidationErrors = rules.ValidationErrors
	// PresetCatalog lists every preset (GET /v1/presets).
	PresetCatalog = rules.PresetCatalog
	// HTTPPresetInfo is an HTTP preset with its trigger and actions.
	HTTPPresetInfo = rules.HTTPPresetInfo
	// NetworkProfile is a network preset (latency and bandwidth).
	NetworkProfile = presets.NetworkProfile
	// PGPreset is a Postgres error preset.
	PGPreset = presets.PGPreset
	// RedisPreset is a Redis error preset.
	RedisPreset = presets.RedisPreset
	// MySQLPreset is a MySQL error preset.
	MySQLPreset = presets.MySQLPreset
)

// Action parameter types.
type (
	// LatencyAction adds latency to a connection.
	LatencyAction = rules.LatencyAction
	// BandwidthAction limits a connection's throughput.
	BandwidthAction = rules.BandwidthAction
	// SlicerAction splits writes into small delayed chunks.
	SlicerAction = rules.SlicerAction
	// StallAction stops forwarding while keeping the connection open.
	StallAction = rules.StallAction
	// ResetPeerAction resets the connection with a TCP RST.
	ResetPeerAction = rules.ResetPeerAction
	// SlowCloseAction delays closing the connection.
	SlowCloseAction = rules.SlowCloseAction
	// LimitDataAction closes the connection after a number of bytes.
	LimitDataAction = rules.LimitDataAction
	// CorruptBytesAction flips bytes in forwarded chunks.
	CorruptBytesAction = rules.CorruptBytesAction
	// AcceptDelayAction delays handling an accepted connection.
	AcceptDelayAction = rules.AcceptDelayAction
	// ProfileAction applies a network preset.
	ProfileAction = rules.ProfileAction
	// DelayAction delays an HTTP or gRPC request.
	DelayAction = rules.DelayAction
	// AbortAction answers an HTTP or gRPC request with an error.
	AbortAction = rules.AbortAction
	// RateLimitAction rate-limits HTTP requests.
	RateLimitAction = rules.RateLimitAction
	// DelayBodyAction pauses an HTTP response body.
	DelayBodyAction = rules.DelayBodyAction
	// TruncateAction truncates an HTTP response body.
	TruncateAction = rules.TruncateAction
	// CorruptBodyAction corrupts bytes of an HTTP response body.
	CorruptBodyAction = rules.CorruptBodyAction
	// JSONMutateAction edits a JSON response body.
	JSONMutateAction = rules.JSONMutateAction
	// SetHeadersAction sets request or response headers.
	SetHeadersAction = rules.SetHeadersAction
	// RemoveHeadersAction removes request or response headers.
	RemoveHeadersAction = rules.RemoveHeadersAction
	// DeadlineAction makes a gRPC call hit its deadline.
	DeadlineAction = rules.DeadlineAction
	// PGErrorAction answers a Postgres statement or startup with an error.
	PGErrorAction = rules.PGErrorAction
	// PGDelayAction delays a Postgres statement.
	PGDelayAction = rules.PGDelayAction
	// SSETruncateAction ends an event stream after a number of events.
	SSETruncateAction = rules.SSETruncateAction
	// SSEDisconnectAction ends an event stream after a time.
	SSEDisconnectAction = rules.SSEDisconnectAction
	// SSEDelayAction holds back the events of an event stream.
	SSEDelayAction = rules.SSEDelayAction
	// SSEDropAction leaves out events of an event stream.
	SSEDropAction = rules.SSEDropAction
	// SSEDuplicateAction sends events of an event stream twice.
	SSEDuplicateAction = rules.SSEDuplicateAction
	// SSEStripDoneAction removes the end-of-stream markers of an event
	// stream.
	SSEStripDoneAction = rules.SSEStripDoneAction
	// SSEErrorAction injects a provider-shaped error event into an event
	// stream.
	SSEErrorAction = rules.SSEErrorAction
	// SSEEnd is how snag ends an event stream: clean or abort.
	SSEEnd = rules.SSEEnd
	// RedisErrorAction answers a Redis command, or a new connection, with
	// an error reply.
	RedisErrorAction = rules.RedisErrorAction
	// RedisDelayAction delays a Redis command.
	RedisDelayAction = rules.RedisDelayAction
	// MySQLErrorAction answers a MySQL statement, or a new connection,
	// with an error packet.
	MySQLErrorAction = rules.MySQLErrorAction
	// MySQLDelayAction delays a MySQL statement.
	MySQLDelayAction = rules.MySQLDelayAction
)

// Proxy protocols.
const (
	ProtocolTCP   = rules.ProtocolTCP
	ProtocolHTTP  = rules.ProtocolHTTP
	ProtocolGRPC  = rules.ProtocolGRPC
	ProtocolPG    = rules.ProtocolPG
	ProtocolRedis = rules.ProtocolRedis
	ProtocolMySQL = rules.ProtocolMySQL
)

// Client TLS of a proxy: the value of TLSSpec.Client (and of the pg and
// mysql client_tls) with which snag terminates the client's TLS, and the
// client certificate checks of TLSSpec.ClientAuth.
const (
	ClientTLSTerminate = rules.ClientTLSTerminate
	ClientAuthNone     = rules.ClientAuthNone
	ClientAuthOptional = rules.ClientAuthOptional
	ClientAuthRequire  = rules.ClientAuthRequire
)

// Trigger counter scopes.
const (
	ScopeRule       = rules.ScopeRule
	ScopeRoute      = rules.ScopeRoute
	ScopeConnection = rules.ScopeConnection
)

// Directions of L4 actions.
const (
	DirectionUp   = rules.DirectionUp
	DirectionDown = rules.DirectionDown
	DirectionBoth = rules.DirectionBoth
)

// Jitter distributions.
const (
	DistUniform = rules.DistUniform
	DistNormal  = rules.DistNormal
)

// How an event-stream fault ends the stream.
const (
	SSEEndClean = rules.SSEEndClean
	SSEEndAbort = rules.SSEEndAbort
)

// Event and statistics types, re-exported from the event bus.
type (
	// Event is one decision or lifecycle record.
	Event = events.Event
	// Applied names one rule action that took effect.
	Applied = events.Applied
	// BodyDiff is a captured view of a body before and after mutation.
	BodyDiff = events.BodyDiff
	// Filter selects events of a Stream. Empty fields match anything;
	// Rule matches Event.Rule or the rule of any Event.Applied entry (an
	// event keeps at most events.MaxApplied entries). TraceID, when set,
	// must be 32 lowercase hex characters.
	Filter = events.Filter
	// Snapshot is a statistics snapshot (GET /v1/stats).
	Snapshot = events.Snapshot
	// CaptureStats are the counters of one capture (Snapshot.Captures).
	CaptureStats = events.CaptureStats
	// CaptureDropped counts a capture's entries by why they were not
	// stored whole.
	CaptureDropped = events.CaptureDropped
	// ProxyStats aggregates the events of one proxy.
	ProxyStats = events.ProxyStats
	// RuleStats aggregates the fault events of one rule.
	RuleStats = events.RuleStats
	// Histogram is a cumulative latency histogram in milliseconds.
	Histogram = events.Histogram
	// Rates are per-second averages over the last minute.
	Rates = events.Rates
	// RetryAfterInfo is what the Retry-After checker recorded for a
	// request (Event.RetryAfter).
	RetryAfterInfo = events.RetryAfterInfo
	// RetryAfterStats counts the Retry-After checker's outcomes of a
	// proxy (ProxyStats.RetryAfter).
	RetryAfterStats = events.RetryAfterStats
	// SSEInfo is what the event-stream stage did to a response
	// (Event.SSE).
	SSEInfo = events.SSEInfo
	// RedisInfo describes a Redis command's terminal event (Event.Redis).
	RedisInfo = events.RedisInfo
	// MySQLInfo describes a MySQL statement's terminal event or a MySQL
	// startup fault (Event.MySQL).
	MySQLInfo = events.MySQLInfo
	// TLSInfo describes the client TLS session of a request or statement
	// on a proxy that terminates client TLS (Event.TLS).
	TLSInfo = events.TLSInfo
)

// Event kinds.
const (
	KindFault     = events.KindFault
	KindPass      = events.KindPass
	KindConnOpen  = events.KindConnOpen
	KindConnClose = events.KindConnClose
	KindError     = events.KindError
	KindConfig    = events.KindConfig
)

// ProxyStatus is the runtime status of a proxy.
type ProxyStatus struct {
	// Listening reports whether the proxy's listener is bound.
	Listening bool `json:"listening"`
	// Addr is the address actually bound ("" when not listening).
	Addr string `json:"addr"`
	// ActiveConns is the number of open client connections.
	ActiveConns int64 `json:"active_conns"`
	// Error is why the proxy is not listening, if it failed.
	Error string `json:"error"`
	// Mock summarizes the proxy's mock block; nil when it has none.
	Mock *MockStatusSummary `json:"mock,omitempty"`
	// TLS describes the client TLS termination of a running proxy; nil
	// when it does not terminate or is not running.
	TLS *TLSStatus `json:"tls,omitempty"`
}

// TLSStatus describes the client TLS termination of a running proxy
// (ProxyStatus.TLS).
type TLSStatus struct {
	// Mode is "terminate".
	Mode string `json:"mode"`
	// CertNames are the names of the certificate served to clients.
	CertNames []string `json:"cert_names"`
	// LeafNotAfter is when the current certificate expires.
	LeafNotAfter time.Time `json:"leaf_not_after,omitzero"`
	// LeafSHA256 is the current certificate's SHA-256 fingerprint.
	LeafSHA256 string `json:"leaf_sha256,omitempty"`
	// CASHA256 is the fingerprint of the root of the CA that issued it.
	CASHA256 string `json:"ca_sha256,omitempty"`
	// ClientAuth is the proxy's tls.client_auth.
	ClientAuth string `json:"client_auth,omitempty"`
	// Problem says why the certificate can no longer be renewed: the CA
	// changed and no longer permits the names, or it is unavailable.
	Problem string `json:"problem,omitempty"`
}

// MockStatusSummary summarizes a proxy's mock block (ProxyStatus.Mock).
// BlockUnmatched is the effective value: true also when the proxy has no
// upstream.
type MockStatusSummary struct {
	Routes         int  `json:"routes"`
	EnabledRoutes  int  `json:"enabled_routes"`
	BlockUnmatched bool `json:"block_unmatched"`
	UpstreamLess   bool `json:"upstream_less"`
}

// ProxyView is a proxy as the API returns it: its spec plus its runtime
// status. It encodes as the spec's JSON object with an extra "status"
// member. Views never carry the mock block, so Mock is always nil: read it
// with Mock, and Status.Mock for its summary.
type ProxyView struct {
	ProxySpec
	Status ProxyStatus `json:"status"`
}

// UnmarshalJSON decodes a ProxyView: "status" into Status and every other
// member into the ProxySpec (whose strict decoder would otherwise reject
// "status").
func (v *ProxyView) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	var st ProxyStatus
	if s, ok := raw["status"]; ok {
		if err := json.Unmarshal(s, &st); err != nil {
			return err
		}
		delete(raw, "status")
	}
	rest, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var spec ProxySpec
	if err := json.Unmarshal(rest, &spec); err != nil {
		return err
	}
	v.ProxySpec, v.Status = spec, st
	return nil
}

// State is the body of GET /v1/state.
type State struct {
	// Version is the current rule set version; it grows on every change.
	Version uint64 `json:"version"`
	// Seed is the global seed of fault decisions.
	Seed uint64 `json:"seed"`
	// Panic reports whether panic mode bypasses every rule.
	Panic bool `json:"panic"`
	// Now is the server's time when it answered. Compute countdowns to a
	// rule's ExpiresAt or to PanicExpiresAt from it (with the offset to
	// the local clock), never from the local clock alone.
	Now time.Time `json:"now"`
	// PanicExpiresAt is when timed panic mode ends; nil when panic mode is
	// off or indefinite.
	PanicExpiresAt *time.Time `json:"panic_expires_at,omitempty"`
	// Proxies lists every proxy with its status.
	Proxies []ProxyView `json:"proxies"`
	// Rules lists every rule in evaluation order.
	Rules []Rule `json:"rules"`

	// Scenarios summarizes every defined scenario; ScenarioRules says how
	// running scenarios hold their managed rules, by rule name.
	Scenarios     []ScenarioSummary            `json:"scenarios,omitempty"`
	ScenarioRules map[string]ScenarioRuleState `json:"scenario_rules,omitempty"`
	// FilesRoot is the directory body_file paths are read from, "" when
	// there is none.
	FilesRoot string `json:"files_root"`
	// Captures lists every capture of the config with its status.
	Captures []CaptureView `json:"captures"`
}

// PanicState is the result of SetPanic and SetPanicFor.
type PanicState struct {
	// Panic is the panic mode now in effect.
	Panic bool `json:"panic"`
	// Version is the rule set version after the change.
	Version uint64 `json:"version"`
	// ExpiresAt is when timed panic mode ends (SetPanicFor); nil when
	// panic mode is off or indefinite.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ConfigResult is the result of PutConfigResult, PutConfigYAMLResult and
// PutConfigJSONResult.
type ConfigResult struct {
	// Version is the rule set version after the change.
	Version uint64 `json:"version"`
	// Expired names the rules of the new configuration that were deleted
	// at once because their expires_at had already passed (a stale
	// export, for example).
	Expired []string `json:"expired,omitempty"`
}

// Validation kinds reported by Validate and taken by ValidateKind.
const (
	ValidateKindConfig = "config"
	ValidateKindRule   = "rule"
	ValidateKindProxy  = "proxy"
	// ValidateKindMock is a mock block, checked as the block of a new
	// upstream-less http proxy in the current config.
	ValidateKindMock = "mock"
	// ValidateKindMockRoute is one mock route, checked like a mock block
	// holding only it.
	ValidateKindMockRoute = "mock_route"
	// ValidateKindCapture is one capture, checked as it would replace the
	// capture of its name in the current config, or be added to it.
	ValidateKindCapture = "capture"
)

// ValidateResult is the result of Validate.
type ValidateResult struct {
	// OK reports whether the document is valid.
	OK bool `json:"ok"`
	// Kind is what the server took the document for: one of the
	// ValidateKind constants.
	Kind string `json:"kind"`
	// Errors lists every problem. For a config paths are absolute; for
	// any other kind they are relative to the document.
	Errors []FieldError `json:"errors"`
}

// LogQuery selects events for Log. Zero fields are not sent.
type LogQuery struct {
	// Limit is the maximum number of events (server default 200, maximum
	// 10000). Zero means the server default.
	Limit int
	// Proxy, Rule and Kind filter like Filter.
	Proxy string
	Rule  string
	Kind  string
	// SinceSeq, when non-zero, returns only events with a larger Seq.
	SinceSeq uint64

	// Scenario filters like Filter.Scenario.
	Scenario string
	// TraceID filters like Filter.TraceID.
	TraceID string
}

// versionView is the body of responses that report only a version.
type versionView struct {
	Version uint64 `json:"version"`
}

// logView is the body of GET /v1/log.
type logView struct {
	Events []Event `json:"events"`
}
