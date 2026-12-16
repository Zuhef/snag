package rules

import (
	"encoding/json"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// Protocol is the application protocol a proxy speaks.
type Protocol string

// Supported protocols.
const (
	ProtocolTCP   Protocol = "tcp"
	ProtocolHTTP  Protocol = "http"
	ProtocolGRPC  Protocol = "grpc"
	ProtocolPG    Protocol = "pg"
	ProtocolRedis Protocol = "redis"
	ProtocolMySQL Protocol = "mysql"
)

// Protocols lists every supported protocol. A protocol's index is its bit
// in protocol sets, so new protocols are appended (at most 8).
var Protocols = []Protocol{ProtocolTCP, ProtocolHTTP, ProtocolGRPC, ProtocolPG, ProtocolRedis, ProtocolMySQL}

// Phase is the point in a connection's life at which rules are evaluated.
type Phase string

// Evaluation phases.
const (
	// PhaseConn is evaluated once per accepted connection (L4 shaping).
	PhaseConn Phase = "conn"
	// PhaseRequest is evaluated once per HTTP request or gRPC call.
	PhaseRequest Phase = "request"
	// PhaseStatement is evaluated once per Postgres statement (simple
	// Query or Parse) or MySQL statement execution (COM_QUERY or
	// COM_STMT_EXECUTE).
	PhaseStatement Phase = "statement"
	// PhaseStartup is evaluated once per Postgres startup, before
	// AuthenticationOk, and once per accepted Redis or MySQL connection,
	// before anything is read or dialed (after the TLS handshake on a
	// redis proxy with tls.client: terminate).
	PhaseStartup Phase = "startup"
	// PhaseCommand is evaluated once per inspected Redis command.
	PhaseCommand Phase = "command"
)

// Scope selects which counter a counting trigger (every_nth, first_n,
// after_n) and a rate_limit bucket use.
type Scope string

// Counter scopes.
const (
	// ScopeRule shares one counter across all traffic the rule sees.
	ScopeRule Scope = "rule"
	// ScopeRoute keeps one counter per route: "METHOD /path" for HTTP, the
	// full method "/pkg.Service/Method" for gRPC, the statement
	// fingerprint for Postgres and MySQL and the command name for Redis.
	ScopeRoute Scope = "route"
	// ScopeConnection keeps one counter per client connection.
	ScopeConnection Scope = "connection"
)

// Direction selects which half of a connection an L4 action affects.
type Direction string

// Stream directions. Up is client->upstream, down is upstream->client.
const (
	DirectionUp   Direction = "up"
	DirectionDown Direction = "down"
	DirectionBoth Direction = "both"
)

// Distribution selects how jitter is sampled.
type Distribution string

// Jitter distributions.
const (
	DistUniform Distribution = "uniform"
	DistNormal  Distribution = "normal"
)

// Client TLS handling modes of pg and mysql proxies.
const (
	// ClientTLSDeny refuses client TLS: pg answers SSLRequest and
	// GSSENCRequest with 'N', mysql never offers TLS in its greeting.
	ClientTLSDeny = "deny"
	// ClientTLSPassthrough relays TLS untouched; only L4 actions apply.
	ClientTLSPassthrough = "passthrough"
	// ClientTLSTerminate is the value of tls.client (and of pg.client_tls
	// and mysql.client_tls) with which snag terminates the client's TLS.
	ClientTLSTerminate = "terminate"
)

// Client certificate checks of a proxy that terminates client TLS
// (tls.client_auth).
const (
	ClientAuthNone     = "none"
	ClientAuthOptional = "optional"
	ClientAuthRequire  = "require"
)

// MaxCertNames is the most tls.cert_names entries of one proxy.
const MaxCertNames = 16

// Postgres error severities accepted by pg_error.
const (
	SeverityError = "ERROR"
	SeverityFatal = "FATAL"
)

// DefaultAPIListen is the control API address used when api.listen is empty.
const DefaultAPIListen = "127.0.0.1:8475"

// DefaultMaxBodyBytes is log.max_body_bytes when unset.
const DefaultMaxBodyBytes = 4096

// Duration is a time.Duration that encodes as a Go duration string ("30s",
// "1m30s") in both YAML and JSON.
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// String formats the duration like time.Duration.String.
func (d Duration) String() string { return time.Duration(d).String() }

// MarshalJSON encodes the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON decodes a duration string such as "30s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\"")
	}
	v, err := parseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML encodes the duration as a string.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// UnmarshalYAML decodes a duration string such as "30s".
func (d *Duration) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, d) }

func parseDuration(s string) (time.Duration, error) {
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (use a Go duration like \"500ms\" or \"30s\")", s)
	}
	return v, nil
}

// TimestampLayout is the canonical encoding of a Timestamp: RFC 3339 in
// UTC with exactly three fractional digits.
const TimestampLayout = "2006-01-02T15:04:05.000Z07:00"

// Timestamp is a point in time that encodes as an RFC 3339 UTC string with
// millisecond precision, "2026-12-09T17:30:00.000Z", in YAML and JSON.
// Decoding accepts any RFC 3339 offset and fraction, converts to UTC and
// truncates to the millisecond.
type Timestamp time.Time

// NewTimestamp returns t in UTC, truncated to the millisecond.
func NewTimestamp(t time.Time) Timestamp {
	return Timestamp(t.UTC().Truncate(time.Millisecond))
}

// Time returns the value as a time.Time.
func (t Timestamp) Time() time.Time { return time.Time(t) }

// String formats the timestamp canonically.
func (t Timestamp) String() string {
	return time.Time(t).UTC().Truncate(time.Millisecond).Format(TimestampLayout)
}

// MarshalJSON encodes the timestamp as a string.
func (t Timestamp) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

// UnmarshalJSON decodes an RFC 3339 string.
func (t *Timestamp) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("timestamp must be an RFC 3339 string like \"2026-12-09T17:30:00Z\"")
	}
	v, err := ParseTimestamp(s)
	if err != nil {
		return err
	}
	*t = v
	return nil
}

// MarshalYAML encodes the timestamp as a double-quoted string, so YAML
// readers never take it for a !!timestamp.
func (t Timestamp) MarshalYAML() (any, error) {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t.String(), Style: yaml.DoubleQuotedStyle}, nil
}

// UnmarshalYAML decodes an RFC 3339 string (quoted or not).
func (t *Timestamp) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, t) }

// ParseTimestamp parses an RFC 3339 time with any offset and returns it in
// UTC, truncated to the millisecond.
func ParseTimestamp(s string) (Timestamp, error) {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return Timestamp{}, fmt.Errorf("invalid timestamp %q (use RFC 3339 like \"2026-12-09T17:30:00Z\")", truncateQuoted(s))
	}
	return NewTimestamp(v), nil
}

// truncateQuoted shortens s for an error message.
func truncateQuoted(s string) string {
	const max = 64
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// Config is the root of snag.yaml.
type Config struct {
	Version int         `yaml:"version" json:"version"`
	Seed    uint64      `yaml:"seed,omitempty" json:"seed,omitempty"`
	API     APIConfig   `yaml:"api,omitempty" json:"api,omitzero"`
	Log     LogConfig   `yaml:"log,omitempty" json:"log,omitzero"`
	Proxies []ProxySpec `yaml:"proxies,omitempty" json:"proxies"`
	Rules   []Rule      `yaml:"rules,omitempty" json:"rules"`
	// Expect is what "snag run" checks when the command exits. Everything
	// else keeps and returns it unchanged without evaluating it.
	Expect *Expect `yaml:"expect,omitempty" json:"expect,omitempty"`
	// RetryAfter turns the Retry-After compliance checker on for http
	// proxies when present (nil: off).
	RetryAfter *RetryAfterConfig `yaml:"retry_after,omitempty" json:"retry_after,omitempty"`

	// Scenarios are named timelines of phases that switch rules on and off.
	Scenarios []Scenario `yaml:"scenarios,omitempty" json:"scenarios,omitempty"`

	// Captures record the exchanges of http proxies as redacted HAR.
	Captures []CaptureSpec `yaml:"captures,omitempty" json:"captures,omitempty"`

	// OTel turns OpenTelemetry trace export on when present (nil: off).
	OTel *OTelConfig `yaml:"otel,omitempty" json:"otel,omitempty"`
}

// APIConfig configures the control API.
type APIConfig struct {
	Listen string `yaml:"listen,omitempty" json:"listen,omitempty"`
}

// LogConfig configures decision logging.
type LogConfig struct {
	CaptureBodies bool   `yaml:"capture_bodies,omitempty" json:"capture_bodies,omitempty"`
	MaxBodyBytes  int    `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	PGStatements  bool   `yaml:"pg_statements,omitempty" json:"pg_statements,omitempty"`
	File          string `yaml:"file,omitempty" json:"file,omitempty"`
	// RedisKeys records the first examined key of each Redis command in
	// events (escaped, at most 200 bytes). Off by default.
	RedisKeys bool `yaml:"redis_keys,omitempty" json:"redis_keys,omitempty"`
	// MySQLStatements records the normalized text of each MySQL statement
	// in events (literals replaced by ?). Off by default.
	MySQLStatements bool `yaml:"mysql_statements,omitempty" json:"mysql_statements,omitempty"`
}

// ProxySpec declares one listener and its upstream.
//
// Enabled defaults to true when decoded from YAML or JSON; a ProxySpec
// built as a Go literal must set it explicitly.
type ProxySpec struct {
	Name        string        `yaml:"name" json:"name"`
	Protocol    Protocol      `yaml:"protocol" json:"protocol"`
	Listen      string        `yaml:"listen" json:"listen"`
	Upstream    string        `yaml:"upstream" json:"upstream"`
	AllowRemote bool          `yaml:"allow_remote,omitempty" json:"allow_remote,omitempty"`
	MaxConns    int           `yaml:"max_conns,omitempty" json:"max_conns,omitempty"`
	Enabled     bool          `yaml:"enabled" json:"enabled"`
	TLS         *TLSSpec      `yaml:"tls,omitempty" json:"tls,omitempty"`
	PG          *PGOptions    `yaml:"pg,omitempty" json:"pg,omitempty"`
	MySQL       *MySQLOptions `yaml:"mysql,omitempty" json:"mysql,omitempty"`
	Mock        *MockSpec     `yaml:"mock,omitempty" json:"mock,omitempty"`
}

// TLSSpec configures TLS from snag to the upstream and, optionally, TLS
// from clients terminated by snag.
type TLSSpec struct {
	Upstream           bool   `yaml:"upstream,omitempty" json:"upstream,omitempty"`
	ServerName         string `yaml:"server_name,omitempty" json:"server_name,omitempty"`
	CAFile             string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty" json:"insecure_skip_verify,omitempty"`
	// Client is "" or ClientTLSTerminate (http, grpc and redis proxies).
	Client string `yaml:"client,omitempty" json:"client,omitempty"`
	// CertNames are the DNS names and IP addresses of the certificate snag
	// presents to clients when it terminates their TLS.
	CertNames []string `yaml:"cert_names,omitempty" json:"cert_names,omitempty"`
	// ClientAuth is ClientAuthNone (written back when terminating),
	// ClientAuthOptional or ClientAuthRequire.
	ClientAuth string `yaml:"client_auth,omitempty" json:"client_auth,omitempty"`
	// ClientCAFile is a PEM file of the CAs that sign client certificates.
	ClientCAFile string `yaml:"client_ca_file,omitempty" json:"client_ca_file,omitempty"`
}

// PGOptions holds Postgres-specific proxy options.
type PGOptions struct {
	// ClientTLS is ClientTLSDeny (default), ClientTLSPassthrough or
	// ClientTLSTerminate.
	ClientTLS string `yaml:"client_tls,omitempty" json:"client_tls,omitempty"`
}

// MySQLOptions holds MySQL-specific proxy options.
type MySQLOptions struct {
	// ClientTLS is ClientTLSDeny (default), ClientTLSPassthrough or
	// ClientTLSTerminate (which requires tls.upstream).
	ClientTLS string `yaml:"client_tls,omitempty" json:"client_tls,omitempty"`
}

// Rule is one fault rule.
//
// Enabled defaults to true when decoded from YAML or JSON; a Rule built as
// a Go literal must set it explicitly.
type Rule struct {
	Name    string   `yaml:"name" json:"name"`
	Proxy   string   `yaml:"proxy" json:"proxy"`
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Match   Match    `yaml:"match,omitempty" json:"match,omitzero"`
	Trigger Trigger  `yaml:"trigger,omitempty" json:"trigger,omitzero"`
	Scope   Scope    `yaml:"scope,omitempty" json:"scope,omitempty"`
	Actions []Action `yaml:"actions" json:"actions"`
	// TTL is input only: when the rule is written, the engine sets
	// ExpiresAt to now+TTL (rounded up to the millisecond) and drops TTL,
	// so it is never stored or returned. A non-null TTL always replaces
	// ExpiresAt. Range MinRuleTTL..MaxRuleTTL.
	TTL *Duration `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	// ExpiresAt is when the engine deletes the rule (enabled or not):
	// UTC, millisecond precision. Reads return it, so writing back a rule
	// that was read keeps its deadline. Nil means the rule never expires.
	ExpiresAt *Timestamp `yaml:"expires_at,omitempty" json:"expires_at,omitempty"`
}

// Match restricts which traffic a rule sees. All set fields must match.
type Match struct {
	// Method is an HTTP method, compared case-insensitively.
	Method string `yaml:"method,omitempty" json:"method,omitempty"`
	// Path is a glob on the HTTP URL path (no query string).
	Path string `yaml:"path,omitempty" json:"path,omitempty"`
	// Host is a case-insensitive glob on the HTTP Host header.
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
	// Headers maps header name to a glob on its value (HTTP and gRPC).
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	// GRPCService is a glob on "pkg.Service" from "/pkg.Service/Method".
	GRPCService string `yaml:"grpc_service,omitempty" json:"grpc_service,omitempty"`
	// GRPCMethod is a glob on "Method" from "/pkg.Service/Method".
	GRPCMethod string `yaml:"grpc_method,omitempty" json:"grpc_method,omitempty"`
	// Statement is a case-insensitive RE2 regexp on Postgres or MySQL
	// statement text.
	Statement string `yaml:"statement,omitempty" json:"statement,omitempty"`
	// Direction, for conn-phase rules, is the default direction of
	// directional actions (latency, bandwidth, limit_data, corrupt_bytes)
	// that do not set their own. Facts carry no direction, so it never
	// filters evaluation.
	Direction Direction `yaml:"direction,omitempty" json:"direction,omitempty"`
	// RedisCommand is a case-insensitive glob on the Redis command name:
	// lower-case, with "|" between a container and its subcommand ("get",
	// "config|set"), as Redis names commands. Commands snag's table does
	// not know are matched by their own lower-cased name.
	RedisCommand string `yaml:"redis_command,omitempty" json:"redis_command,omitempty"`
	// RedisKey is a case-sensitive glob; it matches if any examined key of
	// the command matches.
	RedisKey string `yaml:"redis_key,omitempty" json:"redis_key,omitempty"`
	// RedisCategory is one Redis ACL category without "@" ("write").
	RedisCategory string `yaml:"redis_category,omitempty" json:"redis_category,omitempty"`
}

// Window is a time-based duty cycle measured from rule creation.
type Window struct {
	On  Duration `yaml:"on" json:"on"`
	Off Duration `yaml:"off" json:"off"`
}

// Trigger decides whether a matching event fires the rule. At most one
// field may be set; none means always. Header names a custom request
// header; protocol headers (Host, Content-Length, Transfer-Encoding,
// Content-Type, hop-by-hop headers and grpc-*) are rejected because
// adapters strip trigger headers from every forwarded request.
type Trigger struct {
	Always   *bool    `yaml:"always,omitempty" json:"always,omitempty"`
	Percent  *float64 `yaml:"percent,omitempty" json:"percent,omitempty"`
	EveryNth *int64   `yaml:"every_nth,omitempty" json:"every_nth,omitempty"`
	FirstN   *int64   `yaml:"first_n,omitempty" json:"first_n,omitempty"`
	AfterN   *int64   `yaml:"after_n,omitempty" json:"after_n,omitempty"`
	Header   *string  `yaml:"header,omitempty" json:"header,omitempty"`
	Window   *Window  `yaml:"window,omitempty" json:"window,omitempty"`
}

// TriggerKind names the kind of a Trigger.
type TriggerKind string

// Trigger kinds.
const (
	TriggerAlways   TriggerKind = "always"
	TriggerPercent  TriggerKind = "percent"
	TriggerEveryNth TriggerKind = "every_nth"
	TriggerFirstN   TriggerKind = "first_n"
	TriggerAfterN   TriggerKind = "after_n"
	TriggerHeader   TriggerKind = "header"
	TriggerWindow   TriggerKind = "window"
)

// Kind returns the trigger kind. An empty trigger is TriggerAlways. If more
// than one field is set (an invalid trigger), the first in declaration
// order wins.
func (t Trigger) Kind() TriggerKind {
	switch {
	case t.Always != nil:
		return TriggerAlways
	case t.Percent != nil:
		return TriggerPercent
	case t.EveryNth != nil:
		return TriggerEveryNth
	case t.FirstN != nil:
		return TriggerFirstN
	case t.AfterN != nil:
		return TriggerAfterN
	case t.Header != nil:
		return TriggerHeader
	case t.Window != nil:
		return TriggerWindow
	}
	return TriggerAlways
}

func (t Trigger) setCount() int {
	n := 0
	for _, set := range []bool{t.Always != nil, t.Percent != nil, t.EveryNth != nil, t.FirstN != nil,
		t.AfterN != nil, t.Header != nil, t.Window != nil} {
		if set {
			n++
		}
	}
	return n
}
