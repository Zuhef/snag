# Features

**Protocols.** One proxy per upstream, each with its own listen address
(an `http` proxy can also answer from mock routes alone, without an
upstream):

| Protocol | Client side | Upstream side |
|---|---|---|
| `http` | HTTP/1.x, plaintext or HTTPS with the local CA (`tls.client: terminate`) | HTTP/1.1, plaintext or TLS |
| `grpc` | HTTP/2 cleartext (h2c, prior knowledge), or HTTP/2 over TLS with the local CA | h2c, or HTTP/2 over TLS |
| `pg` | Postgres wire protocol, plaintext (`client_tls: deny`), TLS terminated with the local CA after the client's SSL request or when the client starts with TLS (`client_tls: terminate`), or TLS relayed untouched (`client_tls: passthrough`) | plaintext or TLS |
| `redis` | RESP2 and RESP3, plaintext or TLS with the local CA (`tls.client: terminate`) | plaintext or TLS |
| `mysql` | MySQL and MariaDB client/server protocol, plaintext (`client_tls: deny`), TLS terminated with the local CA after the client's SSL request (`client_tls: terminate`, with TLS to the server), or TLS relayed untouched (`client_tls: passthrough`) | plaintext or TLS |
| `tcp` | any TCP stream | plaintext or TLS |

**Faults.** Every action is listed with all its parameters in
[docs/CONFIG.md](CONFIG.md#actions).

| Layer | Protocols | Actions |
|---|---|---|
| Connection (L4) | all | `latency` (with jitter, uniform or normal), `bandwidth`, `slicer`, `stall`, `reset_peer`, `slow_close`, `limit_data`, `corrupt_bytes`, `refuse`, `accept_delay`, `profile` (network preset); per proxy also `max_conns` and `enabled: false` (connections refused) |
| HTTP | `http` | `delay`, `abort` (status, body, headers, `Retry-After`), `rate_limit` (token bucket), `delay_body`, `truncate`, `corrupt_body`, `json_mutate`, `set_headers`, `remove_headers`, `drop` |
| gRPC | `grpc` | `delay`, `abort` (gRPC status code and message), `deadline` (`DEADLINE_EXCEEDED` after the call's own `grpc-timeout`), `reset_stream`, `set_headers`, `remove_headers` |
| Postgres | `pg` | `pg_error` (any SQLSTATE, at startup or per statement, ERROR or FATAL), `pg_delay`, `pg_terminate` |
| Redis | `redis` | `redis_error` (any error prefix and message, per command or when the connection is accepted, after the TLS handshake with `tls.client: terminate`), `redis_delay`, `redis_miss` (read commands see missing keys), `redis_watch_abort` (EXEC fails as after a WATCH conflict), `redis_drop` (the command runs, its reply is lost), `redis_terminate` |
| MySQL / MariaDB | `mysql` | `mysql_error` (a server errno, SQLSTATE and message, per statement with an optional transaction rollback or close, or when the connection is accepted), `mysql_delay`, `mysql_terminate` |
| Event streams (SSE) | `http` | `sse_truncate`, `sse_disconnect`, `sse_delay`, `sse_drop`, `sse_duplicate`, `sse_strip_done` (`data: [DONE]`, `message_stop`, `response.completed`), `sse_error` (OpenAI and Anthropic error events), applied event by event to `text/event-stream` responses such as LLM token streams |

**Matching.** HTTP method, path glob, host glob and header globs; gRPC
service and method globs and metadata globs; Postgres and MySQL
statement regexp (RE2, case-insensitive); Redis command glob, key glob (any key of the
command) and ACL category (`write`, `read`, ...). Commands that set up a
Redis connection or open a transaction (`auth`, `hello`, `select`,
`reset`, `quit`, `multi`, `client|setname`, `client|setinfo`) are matched
only by a rule that names them exactly. A rule targets one proxy or every
proxy (`"*"`).

**Triggers.** `always`, `percent`, `every_nth`, `first_n`, `after_n`,
`window` (on/off duty cycle) and `header` (opt-in per request; the header
value can override the status or delay, as in `x-snag-fault: abort=503`).

**Counter scopes.** `every_nth`, `first_n`, `after_n` and `rate_limit`
count per rule, per route (HTTP method and path, gRPC method, SQL
statement fingerprint, or Redis command) or per client connection.

**Presets.** Run `snag preset ls` for the full table.

- Network profiles (RTT, down/up Kbps): `2g`, `edge`, `3gslow`, `3g`,
  `3gfast`, `slow-4g`, `4g`, `lte`, `dsl`, `cable`. The figures come from
  `@sitespeed.io/throttle`, and `slow-4g` from Lighthouse's mobile preset.
- HTTP: `http-500`, `http-503-burst`, `http-429-retry-after`,
  `http-slow-response`, `openai-429`, `anthropic-529-overloaded`,
  `anthropic-429-rate-limit`, `github-403-secondary-rate-limit`. All but
  `http-slow-response` (a delay of 3 s +/- 500 ms) answer with a simulated
  response marked with an `X-Snag-Simulated: true` header.
- LLM event streams: `openai-stream-error`, `openai-stream-cut`,
  `openai-responses-stream-error`, `anthropic-stream-overloaded`,
  `anthropic-stream-cut`, `llm-stream-slow`. They change only
  `text/event-stream` responses and mark responses with
  `X-Snag-Simulated: true`.
- Postgres SQLSTATE: `serialization_failure` (40001), `deadlock_detected`
  (40P01), `query_canceled` (57014), `lock_not_available` (55P03),
  `read_only_sql_transaction` (25006), `unique_violation` (23505),
  `disk_full` (53100), `too_many_connections` (53300, startup),
  `cannot_connect_now` (57P03, startup), `admin_shutdown` (57P01),
  `idle_in_transaction_session_timeout` (25P03), `connection_failure`
  (08006).
- Redis errors, with the server's own messages: `redis_readonly`,
  `redis_loading`, `redis_busy`, `redis_oom`, `redis_misconf`,
  `redis_masterdown`, `redis_noreplicas`, `redis_noscript`,
  `redis_noauth` and `redis_max_clients` (refused at connect). Some suggest
  a match (`redis_readonly` only hits the `write` category), which is
  copied into the rule.
- MySQL errors, with the errno, SQLSTATE and message of mysqld 8.0
  (MariaDB uses 1969 for a statement timeout and words some messages
  differently):
  `mysql_deadlock` (1213, rolls the transaction back),
  `mysql_lock_wait_timeout` (1205), `mysql_duplicate_entry` (1062),
  `mysql_table_full` (1114), `mysql_read_only` (1290),
  `mysql_read_only_transaction` (1792), `mysql_query_interrupted` (1317),
  `mysql_max_execution_time` (3024), `mysql_server_shutdown` (1053,
  closes the connection), `mysql_too_many_connections` (1040, refused at
  connect) and `mysql_host_not_allowed` (1130, refused at connect).

**Live control.** Every change goes through one control API and is applied
atomically. A rule change never touches a listener or drops a connection.
A proxy change restarts only that proxy's listener, and its in-flight
connections get 2 seconds to finish; a change to its mock routes alone
never restarts it. The one exception: a config write also rebuilds a
proxy whose `tls.client_ca_file` changed on disk since it was built (see
[Client certificates](TLS.md#client-certificates-mtls)). Changing a connection-level rule
(`latency`, `profile`, ...) also reshapes connections that are already open,
so pooled connections see it too.

- CLI: `snag rule add|set|on|off|rm`, `snag preset apply`, `snag mock`,
  `snag capture`, `snag panic`, ...
- Terminal UI: `snag tui`
- Web dashboard, embedded in the binary and served by `snag up`
- REST API under `/v1` and a WebSocket event stream: [docs/API.md](API.md)
- Go client: `github.com/zuhef/snag/pkg/client`
- Rule expiry: a rule added with `--ttl 10m` (or `ttl:` / `expires_at:` in
  the config) is deleted by the server when its time is up, so a fault
  added for one test cannot outlive it. `snag panic on --ttl 30s` pauses
  every fault for a while and lets them return by themselves.
  See [docs/CONFIG.md](CONFIG.md#expiry).
- Panic switch: `snag panic on` bypasses every rule at once, including the
  shaping of open connections, and stops rewriting `traceparent`. Bytes that were already being delayed by
  `latency`, a `slicer` pause or `slow_close` are released too, within the
  poll interval (100 ms by default), so later bytes and a FIN do not wait for
  the old delay. Deleting or disabling a rule, or lowering its value, works
  the same way; raising a value only affects bytes read after the change.

**CI mode.** `snag run -c ci.yaml -- go test ./...` starts the proxies,
runs your command with `SNAG_API` and `SNAG_TOKEN` set, writes a JSON
and/or JUnit XML report of which rules fired, and exits with the
command's status. An `expect` block in the config (or `--fail-unfired`)
turns a green run that did not exercise the faults into a failure: rules
that must have fired, minimum request counts, error and fault rates and
latency bounds per proxy, checked over the whole run.

**Scenarios.** A named timeline of phases turns rules on and off and
changes their parameters while it runs, for example a database that
slows down, then deadlocks, then recovers. The server runs it and always
restores the rules at its end. See [Scenarios](GUIDE.md#scenarios).

**Retry-After checks.** With a `retry_after` block, snag notes every 429
or 503 (or other chosen status) whose `Retry-After` it sends or passes on,
and flags a client's next request on the same route when it comes before
the wait is over. Early retries show in the log (`retry_after=early:1.2s`),
the statistics and metrics, and `max_retry_after_violations` makes them
fail a `snag run`. With `refault: true`, an early retry to a 429 that snag
injected is answered with 429 again.

**Mock routes and upstream-less proxies.** An `http` proxy can answer matching requests itself
from mock routes: fixed or templated responses, sequences such as two
503s and then a 200, and bodies read from files under a
[files root](CONFIG.md#files-root). Unmatched requests go upstream,
or get a fixed answer when the proxy has no upstream, so a dependency
that does not exist yet can be stubbed. Rules apply to mocked responses
as to real ones, and `max_mock_misses` fails a `snag run` when requests
found no route. See [docs/CONFIG.md](CONFIG.md#mock) and
`snag mock`.

**Redacted HAR capture.** A capture records the requests and responses of
an `http` proxy, or of every `http` proxy, as HAR 1.2 entries in a bounded
in-memory store, with credentials always hidden (`Authorization`,
cookies, token-like headers and query parameters, plus names you add).
Bodies are recorded only when asked. `snag capture download NAME -o
app.har` writes the HAR file on your machine, and `snag run --har FILE`
records a whole CI run. See [docs/CONFIG.md](CONFIG.md#captures) and
[docs/CLI.md](CLI.md#snag-capture).

**OpenTelemetry trace export.** With an `otel` block (or `snag up
--otel`), snag exports one span per HTTP request, gRPC call, Postgres
statement and MySQL statement over OTLP/HTTP, naming the rule and action
that fired. It continues the caller's W3C `traceparent` and forwards one
that names its own span, so a fault shows up in the trace between the
caller and the upstream. Postgres and MySQL statements continue the trace
of a trailing sqlcommenter comment. Export goes to loopback unless the
operator names a destination with `--allow-remote-otel`. See
[Tracing with Jaeger](GUIDE.md#tracing-with-jaeger) and
[docs/CONFIG.md](CONFIG.md#otel).

**Deterministic decisions.** Each rule has its own random generator seeded
from the global `seed` and the rule name. Per-request jitter and corruption
and per-connection shaping are seeded from the seed and the request or
connection ID. With a fixed seed, the same traffic in the same order gets
the same faults. `snag up` prints the seed, and `snag run` records it in
its report.

**Observability.** Every HTTP request, gRPC call, inspected Postgres
statement, inspected Redis command and inspected MySQL statement
produces exactly one decision
event (`pass` or `fault`, naming the rules and actions that took effect). Connections produce
`conn_open`/`conn_close` events, proxy problems produce `error` events, and
configuration changes produce `config` events. Events are kept in a
10,000-entry ring buffer (`snag log`, `GET /v1/log`), streamed over
WebSocket and optionally appended to a JSONL file (`log.file`). Prometheus
metrics are served at `/metrics` (with the same token authentication as the
rest of the API).
