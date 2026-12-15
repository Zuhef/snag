// Package presets holds the static preset data used by snag: network
// profiles, HTTP fault presets, Postgres SQLSTATE presets, Redis error
// presets and MySQL error presets.
//
// The package is data only. It does not import internal/rules (which
// imports this package); HTTP presets therefore carry their rule
// fragments as YAML text, and internal/rules turns them into typed
// actions and validates them.
//
// All returned values are copies; callers may modify them freely.
package presets

import "sort"

// Kind names a preset family.
type Kind string

// Preset families.
const (
	KindNetwork Kind = "network"
	KindHTTP    Kind = "http"
	KindPG      Kind = "pg"
	KindRedis   Kind = "redis"
	KindMySQL   Kind = "mysql"
)

// NetworkProfile is a named link profile. RTT is a full round-trip time;
// snag applies RTTMS/2 of latency in each direction and caps each direction
// with a token bucket at DownKbps (upstream->client) and UpKbps
// (client->upstream). Kbps means 1000 bits per second.
type NetworkProfile struct {
	Name     string  `json:"name"`
	RTTMS    float64 `json:"rtt_ms"`
	DownKbps float64 `json:"down_kbps"`
	UpKbps   float64 `json:"up_kbps"`
	Source   string  `json:"source"`
	Note     string  `json:"note,omitempty"`
}

const (
	srcSitespeed  = "@sitespeed.io/throttle"
	srcLighthouse = "Lighthouse mobile preset"
)

// networkProfiles is the network profile table (docs/CONFIG.md). Profiles without a
// citable source (satellite, flaky-wifi) are intentionally absent.
var networkProfiles = []NetworkProfile{
	{Name: "2g", RTTMS: 400, DownKbps: 280, UpKbps: 256, Source: srcSitespeed},
	{Name: "edge", RTTMS: 420, DownKbps: 240, UpKbps: 200, Source: srcSitespeed},
	{Name: "3gslow", RTTMS: 200, DownKbps: 400, UpKbps: 400, Source: srcSitespeed},
	{Name: "3g", RTTMS: 150, DownKbps: 1600, UpKbps: 768, Source: srcSitespeed},
	{Name: "3gfast", RTTMS: 75, DownKbps: 1600, UpKbps: 768, Source: srcSitespeed},
	{
		Name: "slow-4g", RTTMS: 150, DownKbps: 1638.4, UpKbps: 750, Source: srcLighthouse,
		Note: `formerly "Fast 3G"; Lighthouse docs list 675 Kbps up in one table and 750 in another`,
	},
	{Name: "4g", RTTMS: 85, DownKbps: 9000, UpKbps: 9000, Source: srcSitespeed},
	{Name: "lte", RTTMS: 35, DownKbps: 12000, UpKbps: 12000, Source: srcSitespeed},
	{Name: "dsl", RTTMS: 25, DownKbps: 1500, UpKbps: 384, Source: srcSitespeed},
	{Name: "cable", RTTMS: 14, DownKbps: 5000, UpKbps: 1000, Source: srcSitespeed},
}

// HTTPPreset is a named HTTP fault. Trigger and Actions are YAML fragments
// in the snag rule schema: Trigger is a trigger object ("" means always) and
// Actions is a list of actions. Response bodies are minimal and marked as
// simulated, except where the preset reproduces a documented body exactly.
// Every preset that answers for the upstream or changes the response body
// (an abort or an sse_* action) also sets an X-Snag-Simulated response
// header; a preset that only delays, such as http-slow-response, does not.
type HTTPPreset struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Trigger     string `json:"trigger,omitempty"`
	Actions     string `json:"actions"`
}

var httpPresets = []HTTPPreset{
	{
		Name:        "http-500",
		Description: "Respond 500 Internal Server Error without contacting the upstream.",
		Actions: `- abort:
    status: 500
    content_type: application/json
    body: '{"error":"internal server error (simulated by snag)"}'
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name:        "http-503-burst",
		Description: "Respond 503 Service Unavailable for 10s out of every 60s (10s on, 50s off).",
		Trigger:     `{window: {on: 10s, off: 50s}}`,
		Actions: `- abort:
    status: 503
    content_type: application/json
    body: '{"error":"service unavailable (simulated by snag)"}'
    retry_after_s: 5
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name:        "http-429-retry-after",
		Description: "Respond 429 Too Many Requests with Retry-After: 2.",
		Actions: `- abort:
    status: 429
    content_type: application/json
    body: '{"error":"too many requests (simulated by snag)"}'
    retry_after_s: 2
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name:        "http-slow-response",
		Description: "Delay every request by 3s (+/- 500ms) before forwarding it.",
		Actions:     `- delay: {ms: 3000, jitter_ms: 500}`,
	},
	{
		Name:        "openai-429",
		Description: "Simulated OpenAI-style 429 rate limit error (JSON error object, Retry-After: 1).",
		Actions: `- abort:
    status: 429
    content_type: application/json
    body: '{"error":{"message":"Rate limit reached (simulated by snag)","type":"requests","param":null,"code":"rate_limit_exceeded"}}'
    retry_after_s: 1
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name: "anthropic-529-overloaded",
		Description: "Simulated Anthropic 529 overloaded_error. The body matches the documented error " +
			"shape exactly; the X-Snag-Simulated header marks it as simulated.",
		Actions: `- abort:
    status: 529
    content_type: application/json
    body: '{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}'
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name:        "anthropic-429-rate-limit",
		Description: "Simulated Anthropic 429 rate_limit_error with Retry-After: 5.",
		Actions: `- abort:
    status: 429
    content_type: application/json
    body: '{"type":"error","error":{"type":"rate_limit_error","message":"Rate limited (simulated by snag)"}}'
    retry_after_s: 5
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name:        "github-403-secondary-rate-limit",
		Description: "Simulated GitHub REST secondary rate limit: 403 with Retry-After: 60.",
		Actions: `- abort:
    status: 403
    content_type: application/json
    body: '{"message":"You have exceeded a secondary rate limit (simulated by snag)."}'
    retry_after_s: 60
    headers: {X-Snag-Simulated: "true"}`,
	},
	{
		Name: "openai-stream-error",
		Description: "Simulated OpenAI Chat Completions stream that fails after 3 events with an " +
			"error event (server_error) and ends cleanly.",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_error: {provider: openai, after_events: 3}`,
	},
	{
		Name: "openai-stream-cut",
		Description: "OpenAI Chat Completions stream cut after 5 events: the data: [DONE] " +
			"marker is removed and the stream ends cleanly, so the client sees an unfinished answer.",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_strip_done: {markers: [done]}
- sse_truncate: {after_events: 5, end: clean}`,
	},
	{
		Name: "openai-responses-stream-error",
		Description: "Simulated OpenAI Responses API stream that fails after 3 events with an " +
			"error event (server_error) and ends cleanly.",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_error: {provider: openai-responses, after_events: 3}`,
	},
	{
		Name: "anthropic-stream-overloaded",
		Description: "Simulated Anthropic Messages stream that fails after 3 events with an " +
			"overloaded_error error event, as the API sends when overloaded mid-stream.",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_error: {provider: anthropic, type: overloaded_error, message: Overloaded, after_events: 3}`,
	},
	{
		Name: "anthropic-stream-cut",
		Description: "Anthropic Messages stream whose connection is closed abruptly after 5 " +
			"events, without the terminating chunk.",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_truncate: {after_events: 5, end: abort}`,
	},
	{
		Name: "llm-stream-slow",
		Description: "Slow LLM token stream: the first event is held back 5s, every later " +
			"one 250ms (+/- 100ms).",
		Actions: `- set_headers: {response: {X-Snag-Simulated: "true"}}
- sse_delay: {first_ms: 5000, each_ms: 250, jitter_ms: 100}`,
	},
}

// PG preset phases. "session" errors are sent mid-session (at a statement
// boundary) with FATAL severity and close the connection; snag runs them in
// the statement phase.
const (
	PGPhaseStartup   = "startup"
	PGPhaseStatement = "statement"
	PGPhaseSession   = "session"
)

// PGPreset is a named Postgres error preset (docs/CONFIG.md). SQLSTATE codes
// follow the PostgreSQL errcodes appendix; Phase and Severity are snag's
// design. Message is the default ErrorResponse message.
type PGPreset struct {
	Name        string `json:"name"`
	SQLState    string `json:"sqlstate"`
	Phase       string `json:"phase"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Description string `json:"description"`
}

var pgPresets = []PGPreset{
	{Name: "serialization_failure", SQLState: "40001", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "could not serialize access due to concurrent update", Description: "Tests retry logic"},
	{Name: "deadlock_detected", SQLState: "40P01", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "deadlock detected", Description: "Tests retry logic"},
	{Name: "query_canceled", SQLState: "57014", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "canceling statement due to statement timeout", Description: "Also what statement_timeout raises"},
	{Name: "lock_not_available", SQLState: "55P03", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "could not obtain lock on relation", Description: "NOWAIT / lock timeout"},
	{Name: "read_only_sql_transaction", SQLState: "25006", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "cannot execute statement in a read-only transaction", Description: "Writes hitting a replica after failover"},
	{Name: "unique_violation", SQLState: "23505", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "duplicate key value violates unique constraint", Description: "App-level conflict handling"},
	{Name: "disk_full", SQLState: "53100", Phase: PGPhaseStatement, Severity: "ERROR",
		Message: "could not extend file: No space left on device", Description: "Insufficient resources"},
	{Name: "too_many_connections", SQLState: "53300", Phase: PGPhaseStartup, Severity: "FATAL",
		Message: "sorry, too many clients already", Description: "Pool exhaustion"},
	{Name: "cannot_connect_now", SQLState: "57P03", Phase: PGPhaseStartup, Severity: "FATAL",
		Message: "the database system is starting up", Description: "DB starting up"},
	{Name: "admin_shutdown", SQLState: "57P01", Phase: PGPhaseSession, Severity: "FATAL",
		Message: "terminating connection due to administrator command", Description: "Failover / restart mid-session"},
	{Name: "idle_in_transaction_session_timeout", SQLState: "25P03", Phase: PGPhaseSession, Severity: "FATAL",
		Message: "terminating connection due to idle-in-transaction timeout", Description: "Long-held transactions"},
	{Name: "connection_failure", SQLState: "08006", Phase: PGPhaseSession, Severity: "FATAL",
		Message: "terminating connection due to connection failure", Description: "Generic connection loss"},
}

// Redis preset phases: command errors answer one command, startup errors
// are written when a connection is accepted (after the TLS handshake on a
// redis proxy with tls.client: terminate) and close it.
const (
	RedisPhaseCommand = "command"
	RedisPhaseStartup = "startup"
)

// RedisPreset is a named Redis error preset (docs/CONFIG.md). Code and
// Message are the error prefix and text a Redis 7.0 server sends. Category
// and Command are the suggested match.redis_category and
// match.redis_command ("" for none).
type RedisPreset struct {
	Name        string `json:"name"`
	Code        string `json:"code"`
	Message     string `json:"message"`
	Phase       string `json:"phase"`
	Category    string `json:"category,omitempty"`
	Command     string `json:"command,omitempty"`
	Description string `json:"description"`
}

var redisPresets = []RedisPreset{
	{Name: "redis_readonly", Code: "READONLY", Message: "You can't write against a read only replica.",
		Phase: RedisPhaseCommand, Category: "write", Description: "Writes hitting a replica after failover"},
	{Name: "redis_loading", Code: "LOADING", Message: "Redis is loading the dataset in memory",
		Phase: RedisPhaseCommand, Description: "Server restarting and loading its data"},
	{Name: "redis_busy", Code: "BUSY", Message: "Redis is busy running a script. You can only call SCRIPT KILL or SHUTDOWN NOSAVE.",
		Phase: RedisPhaseCommand, Description: "A long-running script blocks the server"},
	{Name: "redis_oom", Code: "OOM", Message: "command not allowed when used memory > 'maxmemory'.",
		Phase: RedisPhaseCommand, Category: "write", Description: "maxmemory reached without eviction"},
	{Name: "redis_misconf", Code: "MISCONF", Message: "Redis is configured to save RDB snapshots, but it's currently unable to persist to disk. " +
		"Commands that may modify the data set are disabled, because this instance is configured to report errors during writes if RDB snapshotting fails (stop-writes-on-bgsave-error option). " +
		"Please check the Redis logs for details about the RDB error.",
		Phase: RedisPhaseCommand, Category: "write", Description: "Snapshots failing, writes refused"},
	{Name: "redis_masterdown", Code: "MASTERDOWN", Message: "Link with MASTER is down and replica-serve-stale-data is set to 'no'.",
		Phase: RedisPhaseCommand, Description: "Replica lost its primary"},
	{Name: "redis_noreplicas", Code: "NOREPLICAS", Message: "Not enough good replicas to write.",
		Phase: RedisPhaseCommand, Category: "write", Description: "min-replicas-to-write not met"},
	{Name: "redis_noscript", Code: "NOSCRIPT", Message: "No matching script. Please use EVAL.",
		Phase: RedisPhaseCommand, Command: "evalsha*", Description: "Script cache flushed or server restarted"},
	{Name: "redis_noauth", Code: "NOAUTH", Message: "Authentication required.",
		Phase: RedisPhaseCommand, Description: "Password set or rotated on the server"},
	{Name: "redis_max_clients", Code: "ERR", Message: "max number of clients reached",
		Phase: RedisPhaseStartup, Description: "maxclients reached; connection refused"},
}

// MySQL preset phases: statement errors answer one statement, startup
// errors are written before the server greeting and close the connection.
const (
	MySQLPhaseStatement = "statement"
	MySQLPhaseStartup   = "startup"
)

// MySQLPreset is a named MySQL error preset. Errno and SQLState are the
// server's; Message follows the server's message format with "snag" filling
// its placeholders (mysql_duplicate_entry uses the MariaDB key wording
// 'PRIMARY'; mysqld 8.0 writes 'table.PRIMARY'). Startup errors precede
// the greeting and carry no SQLSTATE.
// Rollback means the error ends the transaction (snag sends a ROLLBACK
// first) and Close that the connection is closed after it.
type MySQLPreset struct {
	Name        string `json:"name"`
	Errno       int    `json:"errno"`
	SQLState    string `json:"sqlstate,omitempty"`
	Phase       string `json:"phase"`
	Rollback    bool   `json:"rollback,omitempty"`
	Close       bool   `json:"close,omitempty"`
	Message     string `json:"message"`
	Description string `json:"description"`
}

// The mysql_ prefix keeps these names apart from the Postgres presets,
// which took the plain names (deadlock_detected, too_many_connections).
var mysqlPresets = []MySQLPreset{
	{Name: "mysql_deadlock", Errno: 1213, SQLState: "40001", Phase: MySQLPhaseStatement, Rollback: true,
		Message:     "Deadlock found when trying to get lock; try restarting transaction",
		Description: "Tests retry logic; the transaction is rolled back"},
	{Name: "mysql_lock_wait_timeout", Errno: 1205, SQLState: "HY000", Phase: MySQLPhaseStatement,
		Message: "Lock wait timeout exceeded; try restarting transaction",
		Description: "Only the statement fails, as with the default innodb_rollback_on_timeout=OFF; " +
			"set rollback: true to model ON"},
	{Name: "mysql_duplicate_entry", Errno: 1062, SQLState: "23000", Phase: MySQLPhaseStatement,
		Message: "Duplicate entry 'snag' for key 'PRIMARY'", Description: "App-level conflict handling"},
	{Name: "mysql_table_full", Errno: 1114, SQLState: "HY000", Phase: MySQLPhaseStatement,
		Message: "The table 'snag' is full", Description: "Disk or table size limit reached"},
	{Name: "mysql_read_only", Errno: 1290, SQLState: "HY000", Phase: MySQLPhaseStatement,
		Message:     "The MySQL server is running with the --read-only option so it cannot execute this statement",
		Description: "Writes hitting a replica after failover"},
	{Name: "mysql_read_only_transaction", Errno: 1792, SQLState: "25006", Phase: MySQLPhaseStatement,
		Message:     "Cannot execute statement in a READ ONLY transaction.",
		Description: "Writes inside START TRANSACTION READ ONLY"},
	{Name: "mysql_query_interrupted", Errno: 1317, SQLState: "70100", Phase: MySQLPhaseStatement,
		Message: "Query execution was interrupted", Description: "KILL QUERY from an operator or tool"},
	{Name: "mysql_max_execution_time", Errno: 3024, SQLState: "HY000", Phase: MySQLPhaseStatement,
		Message:     "Query execution was interrupted, maximum statement execution time exceeded",
		Description: "max_execution_time reached by a SELECT"},
	{Name: "mysql_server_shutdown", Errno: 1053, SQLState: "08S01", Phase: MySQLPhaseStatement, Close: true,
		Message: "Server shutdown in progress", Description: "Failover / restart mid-session; the connection is closed"},
	{Name: "mysql_too_many_connections", Errno: 1040, Phase: MySQLPhaseStartup,
		Message: "Too many connections", Description: "max_connections reached; connection refused"},
	{Name: "mysql_host_not_allowed", Errno: 1130, Phase: MySQLPhaseStartup,
		Message:     "Host 'snag' is not allowed to connect to this MySQL server",
		Description: "Account host mismatch; connection refused"},
}

// Network returns the network profile with the given name.
func Network(name string) (NetworkProfile, bool) {
	for _, p := range networkProfiles {
		if p.Name == name {
			return p, true
		}
	}
	return NetworkProfile{}, false
}

// NetworkProfiles returns all network profiles in table order.
func NetworkProfiles() []NetworkProfile {
	return append([]NetworkProfile(nil), networkProfiles...)
}

// HTTP returns the HTTP preset with the given name.
func HTTP(name string) (HTTPPreset, bool) {
	for _, p := range httpPresets {
		if p.Name == name {
			return p, true
		}
	}
	return HTTPPreset{}, false
}

// HTTPPresets returns all HTTP presets in a stable order.
func HTTPPresets() []HTTPPreset {
	return append([]HTTPPreset(nil), httpPresets...)
}

// PG returns the Postgres preset with the given name.
func PG(name string) (PGPreset, bool) {
	for _, p := range pgPresets {
		if p.Name == name {
			return p, true
		}
	}
	return PGPreset{}, false
}

// PGPresets returns all Postgres presets in table order.
func PGPresets() []PGPreset {
	return append([]PGPreset(nil), pgPresets...)
}

// Redis returns the Redis preset with the given name.
func Redis(name string) (RedisPreset, bool) {
	for _, p := range redisPresets {
		if p.Name == name {
			return p, true
		}
	}
	return RedisPreset{}, false
}

// RedisPresets returns all Redis presets in table order.
func RedisPresets() []RedisPreset {
	return append([]RedisPreset(nil), redisPresets...)
}

// MySQL returns the MySQL preset with the given name.
func MySQL(name string) (MySQLPreset, bool) {
	for _, p := range mysqlPresets {
		if p.Name == name {
			return p, true
		}
	}
	return MySQLPreset{}, false
}

// MySQLPresets returns all MySQL presets in table order.
func MySQLPresets() []MySQLPreset {
	return append([]MySQLPreset(nil), mysqlPresets...)
}

// Catalog is the full preset listing served by the control API.
type Catalog struct {
	Network []NetworkProfile `json:"network"`
	HTTP    []HTTPPreset     `json:"http"`
	PG      []PGPreset       `json:"pg"`
	Redis   []RedisPreset    `json:"redis"`
	MySQL   []MySQLPreset    `json:"mysql"`
}

// List returns every preset, grouped by family.
func List() Catalog {
	return Catalog{Network: NetworkProfiles(), HTTP: HTTPPresets(), PG: PGPresets(), Redis: RedisPresets(), MySQL: MySQLPresets()}
}

// Lookup reports which family a preset name belongs to. Names are unique
// across families.
func Lookup(name string) (Kind, bool) {
	if _, ok := Network(name); ok {
		return KindNetwork, true
	}
	if _, ok := HTTP(name); ok {
		return KindHTTP, true
	}
	if _, ok := PG(name); ok {
		return KindPG, true
	}
	if _, ok := Redis(name); ok {
		return KindRedis, true
	}
	if _, ok := MySQL(name); ok {
		return KindMySQL, true
	}
	return "", false
}

// Names returns every preset name, sorted.
func Names() []string {
	out := make([]string, 0, len(networkProfiles)+len(httpPresets)+len(pgPresets)+len(redisPresets)+len(mysqlPresets))
	for _, p := range networkProfiles {
		out = append(out, p.Name)
	}
	for _, p := range httpPresets {
		out = append(out, p.Name)
	}
	for _, p := range pgPresets {
		out = append(out, p.Name)
	}
	for _, p := range redisPresets {
		out = append(out, p.Name)
	}
	for _, p := range mysqlPresets {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}
