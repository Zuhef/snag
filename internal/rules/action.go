package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ActionKind names an action (the single key of an action object).
type ActionKind string

// Action kinds.
const (
	// Connection / L4 actions (phase conn, any protocol).
	KindLatency      ActionKind = "latency"
	KindBandwidth    ActionKind = "bandwidth"
	KindSlicer       ActionKind = "slicer"
	KindStall        ActionKind = "stall"
	KindResetPeer    ActionKind = "reset_peer"
	KindSlowClose    ActionKind = "slow_close"
	KindLimitData    ActionKind = "limit_data"
	KindCorruptBytes ActionKind = "corrupt_bytes"
	KindRefuse       ActionKind = "refuse"
	KindAcceptDelay  ActionKind = "accept_delay"
	KindProfile      ActionKind = "profile"

	// HTTP / gRPC actions (phase request).
	KindDelay         ActionKind = "delay"
	KindAbort         ActionKind = "abort"
	KindRateLimit     ActionKind = "rate_limit"
	KindDelayBody     ActionKind = "delay_body"
	KindTruncate      ActionKind = "truncate"
	KindCorruptBody   ActionKind = "corrupt_body"
	KindJSONMutate    ActionKind = "json_mutate"
	KindSetHeaders    ActionKind = "set_headers"
	KindRemoveHeaders ActionKind = "remove_headers"
	KindDrop          ActionKind = "drop"
	KindDeadline      ActionKind = "deadline"
	KindResetStream   ActionKind = "reset_stream"

	// Postgres actions (phase statement or startup).
	KindPGError     ActionKind = "pg_error"
	KindPGDelay     ActionKind = "pg_delay"
	KindPGTerminate ActionKind = "pg_terminate"

	// Redis actions (phase command; redis_error also startup).
	KindRedisError      ActionKind = "redis_error"
	KindRedisDelay      ActionKind = "redis_delay"
	KindRedisMiss       ActionKind = "redis_miss"
	KindRedisWatchAbort ActionKind = "redis_watch_abort"
	KindRedisDrop       ActionKind = "redis_drop"
	KindRedisTerminate  ActionKind = "redis_terminate"

	// MySQL actions (phase statement; mysql_error also startup).
	KindMySQLError     ActionKind = "mysql_error"
	KindMySQLDelay     ActionKind = "mysql_delay"
	KindMySQLTerminate ActionKind = "mysql_terminate"
)

// Empty is the parameter type of actions that take no parameters.
type Empty struct{}

// LatencyAction delays bytes on the stream. MS is per direction.
type LatencyAction struct {
	MS        float64      `yaml:"ms" json:"ms"`
	JitterMS  float64      `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
	Dist      Distribution `yaml:"dist,omitempty" json:"dist,omitempty"`
	Direction Direction    `yaml:"direction,omitempty" json:"direction,omitempty"`
}

// BandwidthAction caps throughput at Kbps (1000 bits/s) per direction.
type BandwidthAction struct {
	Kbps      float64   `yaml:"kbps" json:"kbps"`
	Direction Direction `yaml:"direction,omitempty" json:"direction,omitempty"`
}

// SlicerAction splits writes into chunks of AvgBytes +/- VarBytes with
// DelayUS microseconds between chunks.
type SlicerAction struct {
	AvgBytes int `yaml:"avg_bytes" json:"avg_bytes"`
	VarBytes int `yaml:"var_bytes,omitempty" json:"var_bytes,omitempty"`
	DelayUS  int `yaml:"delay_us,omitempty" json:"delay_us,omitempty"`
}

// StallAction stops forwarding after AfterMS while keeping the connection
// open, then closes it after CloseAfterMS (0 = never).
type StallAction struct {
	AfterMS      int `yaml:"after_ms,omitempty" json:"after_ms,omitempty"`
	CloseAfterMS int `yaml:"close_after_ms,omitempty" json:"close_after_ms,omitempty"`
}

// ResetPeerAction sends a TCP RST after AfterMS.
type ResetPeerAction struct {
	AfterMS int `yaml:"after_ms,omitempty" json:"after_ms,omitempty"`
}

// SlowCloseAction delays the close of the connection by MS.
type SlowCloseAction struct {
	MS int `yaml:"ms" json:"ms"`
}

// LimitDataAction closes the connection after Bytes in Direction.
type LimitDataAction struct {
	Bytes     int64     `yaml:"bytes" json:"bytes"`
	Direction Direction `yaml:"direction,omitempty" json:"direction,omitempty"`
}

// CorruptBytesAction flips one random byte in Percent of chunks.
type CorruptBytesAction struct {
	Percent   float64   `yaml:"percent" json:"percent"`
	Direction Direction `yaml:"direction,omitempty" json:"direction,omitempty"`
}

// AcceptDelayAction delays handling of an accepted connection by MS.
type AcceptDelayAction struct {
	MS int `yaml:"ms" json:"ms"`
}

// ProfileAction applies a network profile from internal/presets. Compile
// expands it into latency + bandwidth actions.
type ProfileAction struct {
	Name string `yaml:"name" json:"name"`
}

// DelayAction delays a request (HTTP/gRPC) before forwarding it.
type DelayAction struct {
	MS       int          `yaml:"ms" json:"ms"`
	JitterMS int          `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
	Dist     Distribution `yaml:"dist,omitempty" json:"dist,omitempty"`
}

// AbortAction answers a request without forwarding it. For HTTP set Status
// (plus optional Body, ContentType, Headers, RetryAfterS); for gRPC set Code
// (0..16) and Message. A rule on proxy "*" may set both.
type AbortAction struct {
	Status      int               `yaml:"status,omitempty" json:"status,omitempty"`
	Body        string            `yaml:"body,omitempty" json:"body,omitempty"`
	ContentType string            `yaml:"content_type,omitempty" json:"content_type,omitempty"`
	Headers     map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	RetryAfterS int               `yaml:"retry_after_s,omitempty" json:"retry_after_s,omitempty"`
	Code        *int              `yaml:"code,omitempty" json:"code,omitempty"`
	Message     string            `yaml:"message,omitempty" json:"message,omitempty"`
}

// RateLimitAction allows Requests per Per (token bucket, burst = Requests)
// and rejects the excess with Status (default 429) and Retry-After.
//
// The bucket lives in the RuleSet. Evaluate includes a rate_limit action in
// Fired.Actions only when the request is over the limit; in that case
// Status is set (default applied) and RetryAfterS is set to the configured
// value or, if 0, to the whole seconds until the next token.
type RateLimitAction struct {
	Requests    int      `yaml:"requests" json:"requests"`
	Per         Duration `yaml:"per" json:"per"`
	Status      int      `yaml:"status,omitempty" json:"status,omitempty"`
	RetryAfterS int      `yaml:"retry_after_s,omitempty" json:"retry_after_s,omitempty"`
}

// DelayBodyAction pauses the response body for MS after AfterBytes.
type DelayBodyAction struct {
	AfterBytes int64 `yaml:"after_bytes" json:"after_bytes"`
	MS         int   `yaml:"ms" json:"ms"`
}

// TruncateAction cuts the response body to Fraction (0..1) of its length or
// to Bytes. Exactly one of Fraction and Bytes is set. FixLength rewrites
// Content-Length to the truncated size.
type TruncateAction struct {
	Fraction  *float64 `yaml:"fraction,omitempty" json:"fraction,omitempty"`
	Bytes     *int64   `yaml:"bytes,omitempty" json:"bytes,omitempty"`
	FixLength bool     `yaml:"fix_length,omitempty" json:"fix_length,omitempty"`
}

// CorruptBodyAction flips PercentBytes percent of response body bytes.
type CorruptBodyAction struct {
	PercentBytes float64 `yaml:"percent_bytes" json:"percent_bytes"`
}

// JSONMutateAction edits a JSON response body. Keys of Set and entries of
// Delete are dot paths such as "a.b[0].c" (see ParseJSONPath).
type JSONMutateAction struct {
	Set    map[string]any `yaml:"set,omitempty" json:"set,omitempty"`
	Delete []string       `yaml:"delete,omitempty" json:"delete,omitempty"`
}

// SetHeadersAction sets request and/or response headers.
type SetHeadersAction struct {
	Request  map[string]string `yaml:"request,omitempty" json:"request,omitempty"`
	Response map[string]string `yaml:"response,omitempty" json:"response,omitempty"`
}

// RemoveHeadersAction removes request and/or response headers.
type RemoveHeadersAction struct {
	Request  []string `yaml:"request,omitempty" json:"request,omitempty"`
	Response []string `yaml:"response,omitempty" json:"response,omitempty"`
}

// DeadlineAction waits for the call's grpc-timeout (or MS when the call has
// none) and then answers DEADLINE_EXCEEDED.
type DeadlineAction struct {
	MS int `yaml:"ms,omitempty" json:"ms,omitempty"`
}

// PGErrorAction sends a Postgres ErrorResponse. Preset fills SQLState,
// Severity, Phase and Message from internal/presets; explicitly set fields
// win. Compile fills defaults, so fired actions always carry all four:
// phase statement, severity FATAL in the startup phase and ERROR otherwise,
// and a generic message.
type PGErrorAction struct {
	SQLState string `yaml:"sqlstate,omitempty" json:"sqlstate,omitempty"`
	Message  string `yaml:"message,omitempty" json:"message,omitempty"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty"`
	Phase    Phase  `yaml:"phase,omitempty" json:"phase,omitempty"`
	Preset   string `yaml:"preset,omitempty" json:"preset,omitempty"`
}

// PGDelayAction delays a statement before forwarding it.
type PGDelayAction struct {
	MS       int `yaml:"ms" json:"ms"`
	JitterMS int `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
}

// RedisErrorAction answers a Redis command (or, with phase startup, a new
// connection) with the error "-<Code> <Message>". Preset fills Code,
// Message and Phase from internal/presets; explicitly set fields win.
// Compile fills defaults, so fired actions always carry Code, Message and
// Phase: code ERR, phase command and a generic message.
type RedisErrorAction struct {
	Code    string `yaml:"code,omitempty" json:"code,omitempty"`
	Message string `yaml:"message,omitempty" json:"message,omitempty"`
	Phase   Phase  `yaml:"phase,omitempty" json:"phase,omitempty"`
	Preset  string `yaml:"preset,omitempty" json:"preset,omitempty"`
}

// RedisDelayAction holds a Redis command for MS (+/- JitterMS) before
// forwarding it.
type RedisDelayAction struct {
	MS       int `yaml:"ms" json:"ms"`
	JitterMS int `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
}

// MySQLErrorAction answers a MySQL statement (or, with phase startup, a
// new connection) with an ERR packet. Preset fills Errno, SQLState,
// Message, Phase, Rollback and Close from internal/presets; explicitly set
// fields win, so an explicit rollback: false overrides a preset's true.
// Compile fills defaults, so fired actions always carry Errno, Message and
// Phase, a SQLState in the statement phase, and non-nil Rollback and Close
// (false in the startup phase): SQLSTATE HY000, phase statement and a
// generic message.
type MySQLErrorAction struct {
	Errno    int    `yaml:"errno,omitempty" json:"errno,omitempty"`
	SQLState string `yaml:"sqlstate,omitempty" json:"sqlstate,omitempty"`
	Message  string `yaml:"message,omitempty" json:"message,omitempty"`
	Phase    Phase  `yaml:"phase,omitempty" json:"phase,omitempty"`
	// Rollback ends the open transaction before the error, as a deadlock
	// does. Statement phase only.
	Rollback *bool `yaml:"rollback,omitempty" json:"rollback,omitempty"`
	// Close closes the connection after the error. Statement phase only.
	Close  *bool  `yaml:"close,omitempty" json:"close,omitempty"`
	Preset string `yaml:"preset,omitempty" json:"preset,omitempty"`
}

// MySQLDelayAction holds a MySQL statement for MS (+/- JitterMS) before
// forwarding it.
type MySQLDelayAction struct {
	MS       int `yaml:"ms" json:"ms"`
	JitterMS int `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
}

// Action is a single-key union: exactly one field is non-nil. It encodes as
// {"<kind>": {params}}; a bare string "<kind>" decodes as that kind with
// zero parameters.
type Action struct {
	Latency      *LatencyAction      `yaml:"latency,omitempty" json:"latency,omitempty"`
	Bandwidth    *BandwidthAction    `yaml:"bandwidth,omitempty" json:"bandwidth,omitempty"`
	Slicer       *SlicerAction       `yaml:"slicer,omitempty" json:"slicer,omitempty"`
	Stall        *StallAction        `yaml:"stall,omitempty" json:"stall,omitempty"`
	ResetPeer    *ResetPeerAction    `yaml:"reset_peer,omitempty" json:"reset_peer,omitempty"`
	SlowClose    *SlowCloseAction    `yaml:"slow_close,omitempty" json:"slow_close,omitempty"`
	LimitData    *LimitDataAction    `yaml:"limit_data,omitempty" json:"limit_data,omitempty"`
	CorruptBytes *CorruptBytesAction `yaml:"corrupt_bytes,omitempty" json:"corrupt_bytes,omitempty"`
	Refuse       *Empty              `yaml:"refuse,omitempty" json:"refuse,omitempty"`
	AcceptDelay  *AcceptDelayAction  `yaml:"accept_delay,omitempty" json:"accept_delay,omitempty"`
	Profile      *ProfileAction      `yaml:"profile,omitempty" json:"profile,omitempty"`

	Delay         *DelayAction         `yaml:"delay,omitempty" json:"delay,omitempty"`
	Abort         *AbortAction         `yaml:"abort,omitempty" json:"abort,omitempty"`
	RateLimit     *RateLimitAction     `yaml:"rate_limit,omitempty" json:"rate_limit,omitempty"`
	DelayBody     *DelayBodyAction     `yaml:"delay_body,omitempty" json:"delay_body,omitempty"`
	Truncate      *TruncateAction      `yaml:"truncate,omitempty" json:"truncate,omitempty"`
	CorruptBody   *CorruptBodyAction   `yaml:"corrupt_body,omitempty" json:"corrupt_body,omitempty"`
	JSONMutate    *JSONMutateAction    `yaml:"json_mutate,omitempty" json:"json_mutate,omitempty"`
	SetHeaders    *SetHeadersAction    `yaml:"set_headers,omitempty" json:"set_headers,omitempty"`
	RemoveHeaders *RemoveHeadersAction `yaml:"remove_headers,omitempty" json:"remove_headers,omitempty"`
	Drop          *Empty               `yaml:"drop,omitempty" json:"drop,omitempty"`
	Deadline      *DeadlineAction      `yaml:"deadline,omitempty" json:"deadline,omitempty"`
	ResetStream   *Empty               `yaml:"reset_stream,omitempty" json:"reset_stream,omitempty"`

	PGError     *PGErrorAction `yaml:"pg_error,omitempty" json:"pg_error,omitempty"`
	PGDelay     *PGDelayAction `yaml:"pg_delay,omitempty" json:"pg_delay,omitempty"`
	PGTerminate *Empty         `yaml:"pg_terminate,omitempty" json:"pg_terminate,omitempty"`

	RedisError      *RedisErrorAction `yaml:"redis_error,omitempty" json:"redis_error,omitempty"`
	RedisDelay      *RedisDelayAction `yaml:"redis_delay,omitempty" json:"redis_delay,omitempty"`
	RedisMiss       *Empty            `yaml:"redis_miss,omitempty" json:"redis_miss,omitempty"`
	RedisWatchAbort *Empty            `yaml:"redis_watch_abort,omitempty" json:"redis_watch_abort,omitempty"`
	RedisDrop       *Empty            `yaml:"redis_drop,omitempty" json:"redis_drop,omitempty"`
	RedisTerminate  *Empty            `yaml:"redis_terminate,omitempty" json:"redis_terminate,omitempty"`

	MySQLError     *MySQLErrorAction `yaml:"mysql_error,omitempty" json:"mysql_error,omitempty"`
	MySQLDelay     *MySQLDelayAction `yaml:"mysql_delay,omitempty" json:"mysql_delay,omitempty"`
	MySQLTerminate *Empty            `yaml:"mysql_terminate,omitempty" json:"mysql_terminate,omitempty"`
	// Event-stream (SSE) actions, see sse.go.
	SSETruncate   *SSETruncateAction   `yaml:"sse_truncate,omitempty" json:"sse_truncate,omitempty"`
	SSEDisconnect *SSEDisconnectAction `yaml:"sse_disconnect,omitempty" json:"sse_disconnect,omitempty"`
	SSEDelay      *SSEDelayAction      `yaml:"sse_delay,omitempty" json:"sse_delay,omitempty"`
	SSEDrop       *SSEDropAction       `yaml:"sse_drop,omitempty" json:"sse_drop,omitempty"`
	SSEDuplicate  *SSEDuplicateAction  `yaml:"sse_duplicate,omitempty" json:"sse_duplicate,omitempty"`
	SSEStripDone  *SSEStripDoneAction  `yaml:"sse_strip_done,omitempty" json:"sse_strip_done,omitempty"`
	SSEError      *SSEErrorAction      `yaml:"sse_error,omitempty" json:"sse_error,omitempty"`
}

// actionField maps an action kind to its field index in Action.
type actionField struct {
	kind  ActionKind
	index int
	typ   reflect.Type // parameter struct type (not pointer)
}

var (
	actionFields  []actionField
	actionByKind  = map[ActionKind]actionField{}
	actionKindSet []string
)

func init() {
	t := reflect.TypeFor[Action]()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		af := actionField{kind: ActionKind(name), index: i, typ: f.Type.Elem()}
		actionFields = append(actionFields, af)
		actionByKind[af.kind] = af
		actionKindSet = append(actionKindSet, name)
	}
	sort.Strings(actionKindSet)
}

// ActionKinds returns every action kind, sorted.
func ActionKinds() []ActionKind {
	out := make([]ActionKind, len(actionKindSet))
	for i, k := range actionKindSet {
		out[i] = ActionKind(k)
	}
	return out
}

// Kind returns the kind of the action, or "" if no field is set. If more
// than one field is set (invalid), the first in declaration order wins.
func (a Action) Kind() ActionKind {
	v := reflect.ValueOf(a)
	for _, f := range actionFields {
		if !v.Field(f.index).IsNil() {
			return f.kind
		}
	}
	return ""
}

func (a Action) setCount() int {
	v := reflect.ValueOf(a)
	n := 0
	for _, f := range actionFields {
		if !v.Field(f.index).IsNil() {
			n++
		}
	}
	return n
}

// Params returns the parameter struct pointer of the action (for example
// *AbortAction), or nil.
func (a Action) Params() any {
	v := reflect.ValueOf(a)
	for _, f := range actionFields {
		if fv := v.Field(f.index); !fv.IsNil() {
			return fv.Interface()
		}
	}
	return nil
}

// Phase returns the phase the action runs in. pg_error, redis_error and
// mysql_error run in their Phase (startup, or statement and command;
// preset and default resolved), all others have a fixed phase. Unknown or
// empty actions and an invalid Phase return "".
func (a Action) Phase() Phase {
	if a.PGError != nil {
		return pgErrorPhase(a.PGError)
	}
	if a.RedisError != nil {
		return redisErrorPhase(a.RedisError)
	}
	if a.MySQLError != nil {
		return mysqlErrorPhase(a.MySQLError)
	}
	return a.Kind().Phase()
}

// Phase returns the fixed phase of an action kind. For pg_error,
// redis_error and mysql_error, which can also run in startup, it returns
// their default (PhaseStatement, PhaseCommand and PhaseStatement).
func (k ActionKind) Phase() Phase {
	switch k {
	case KindLatency, KindBandwidth, KindSlicer, KindStall, KindResetPeer, KindSlowClose,
		KindLimitData, KindCorruptBytes, KindRefuse, KindAcceptDelay, KindProfile:
		return PhaseConn
	case KindDelay, KindAbort, KindRateLimit, KindDelayBody, KindTruncate, KindCorruptBody,
		KindJSONMutate, KindSetHeaders, KindRemoveHeaders, KindDrop, KindDeadline, KindResetStream:
		return PhaseRequest
	case KindPGError, KindPGDelay, KindPGTerminate, KindMySQLError, KindMySQLDelay, KindMySQLTerminate:
		return PhaseStatement
	case KindRedisError, KindRedisDelay, KindRedisMiss, KindRedisWatchAbort, KindRedisDrop, KindRedisTerminate:
		return PhaseCommand
	}
	if k.IsSSE() {
		return PhaseRequest
	}
	return ""
}

// Protocols returns the protocols an action kind supports. For abort, the
// effective set depends on its params (Status: http, Code: grpc); this
// returns both.
func (k ActionKind) Protocols() []Protocol {
	return k.protoSet(nil).list()
}

// protoSet returns the protocols an action supports given its params.
func (k ActionKind) protoSet(a *Action) protoSet {
	switch k.Phase() {
	case PhaseConn:
		return allProtocols
	}
	switch k {
	case KindDelay, KindSetHeaders, KindRemoveHeaders:
		return setOf(ProtocolHTTP, ProtocolGRPC)
	case KindAbort:
		if a == nil || a.Abort == nil {
			return setOf(ProtocolHTTP, ProtocolGRPC)
		}
		var s protoSet
		if a.Abort.Status != 0 {
			s |= setOf(ProtocolHTTP)
		}
		if a.Abort.Code != nil {
			s |= setOf(ProtocolGRPC)
		}
		return s
	case KindRateLimit, KindDelayBody, KindTruncate, KindCorruptBody, KindJSONMutate, KindDrop:
		return setOf(ProtocolHTTP)
	case KindDeadline, KindResetStream:
		return setOf(ProtocolGRPC)
	case KindPGError, KindPGDelay, KindPGTerminate:
		return setOf(ProtocolPG)
	case KindRedisError, KindRedisDelay, KindRedisMiss, KindRedisWatchAbort, KindRedisDrop, KindRedisTerminate:
		return setOf(ProtocolRedis)
	case KindMySQLError, KindMySQLDelay, KindMySQLTerminate:
		return setOf(ProtocolMySQL)
	}
	if k.IsSSE() {
		return setOf(ProtocolHTTP)
	}
	return 0
}

// protoSet is a bit set of protocols: bit i is Protocols[i].
type protoSet uint8

var allProtocols = protoSet(1)<<len(Protocols) - 1

func protoBit(p Protocol) protoSet {
	for i, q := range Protocols {
		if q == p {
			return 1 << i
		}
	}
	return 0
}

func setOf(ps ...Protocol) protoSet {
	var s protoSet
	for _, p := range ps {
		s |= protoBit(p)
	}
	return s
}

func (s protoSet) has(p Protocol) bool { return s&protoBit(p) != 0 }

func (s protoSet) list() []Protocol {
	var out []Protocol
	for i, p := range Protocols {
		if s&(1<<i) != 0 {
			out = append(out, p)
		}
	}
	return out
}

// String formats the set as "tcp|http|...".
func (s protoSet) String() string {
	l := s.list()
	parts := make([]string, len(l))
	for i, p := range l {
		parts[i] = string(p)
	}
	return strings.Join(parts, "|")
}

// UnmarshalJSON decodes {"kind": {params}} or "kind". Unknown kinds,
// unknown parameter fields and objects with more than one key are errors.
func (a *Action) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	var out Action
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		f, ok := actionByKind[ActionKind(s)]
		if !ok {
			return fmt.Errorf("unknown action %q", s)
		}
		setActionParams(&out, f, reflect.New(f.typ))
		*a = out
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("action must be an object with exactly one key")
	}
	if len(m) != 1 {
		return fmt.Errorf("action must have exactly one key, got %d", len(m))
	}
	for k, raw := range m {
		f, ok := actionByKind[ActionKind(k)]
		if !ok {
			return fmt.Errorf("unknown action %q", k)
		}
		p := reflect.New(f.typ)
		if t := bytes.TrimSpace(raw); !bytes.Equal(t, []byte("null")) {
			dec := json.NewDecoder(bytes.NewReader(t))
			dec.DisallowUnknownFields()
			if err := dec.Decode(p.Interface()); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		setActionParams(&out, f, p)
	}
	out.canonicalize()
	*a = out
	return nil
}

// canonicalize turns empty typed maps and slices in the params into nil,
// matching what DecodeJSON/DecodeYAML produce, so that a decoded action
// re-encodes (empty collections are omitted) to an equal value.
func (a *Action) canonicalize() {
	if p := a.Abort; p != nil && len(p.Headers) == 0 {
		p.Headers = nil
	}
	if p := a.JSONMutate; p != nil {
		if len(p.Set) == 0 {
			p.Set = nil
		}
		if len(p.Delete) == 0 {
			p.Delete = nil
		}
	}
	if p := a.SetHeaders; p != nil {
		if len(p.Request) == 0 {
			p.Request = nil
		}
		if len(p.Response) == 0 {
			p.Response = nil
		}
	}
	if p := a.RemoveHeaders; p != nil {
		if len(p.Request) == 0 {
			p.Request = nil
		}
		if len(p.Response) == 0 {
			p.Response = nil
		}
	}
}

func setActionParams(a *Action, f actionField, p reflect.Value) {
	reflect.ValueOf(a).Elem().Field(f.index).Set(p)
}

// UnmarshalYAML decodes an action with the same strictness as UnmarshalJSON.
func (a *Action) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, a) }
