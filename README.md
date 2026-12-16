<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/snag-logo-dark.svg">
    <img alt="snag" src="docs/logo/snag-logo-light.svg" width="380">
  </picture>
</p>

# snag

snag is a reverse proxy that you put between a service and the things it
depends on (an HTTP API, a gRPC service, a Postgres database, a Redis
server, a MySQL or MariaDB database, any TCP server) on your own machine
or in CI. It forwards traffic
unchanged until a rule tells it to inject a fault: latency, a bandwidth
cap, a reset connection, an HTTP 503, a gRPC `UNAVAILABLE`, a corrupted
body, a Postgres `40001 serialization_failure`, a Redis `READONLY` error,
a lost Redis reply or a MySQL `1213` deadlock. Rules are matched per
protocol (HTTP method and path,
gRPC service and method, SQL statement text, Redis command, key and ACL
category) and can be changed
while traffic flows, from the CLI, a terminal UI, a web dashboard, a REST
API or a Go client. The point is to find out, before production does,
whether your retries, timeouts, pools and error handling behave the way you
think they do.

- [Features](#features)
- [Build from source](#build-from-source)
- [Quick start](#quick-start-5-minutes)
- [The three headline examples](#the-three-headline-examples)
- [Pointing an application at snag](#pointing-an-application-at-snag)
- [CI: snag run](#ci-snag-run)
- [Scenarios](#scenarios)
- [Go client in tests](#go-client-in-tests)
- [Container](#container)
- [Instruction file for automated clients](#instruction-file-for-automated-clients)
- [Local CA](#local-ca)
- [Trusting the local CA](#trusting-the-local-ca)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- Reference: [docs/CONFIG.md](docs/CONFIG.md), [docs/CLI.md](docs/CLI.md), [docs/API.md](docs/API.md)

## Features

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
[docs/CONFIG.md](docs/CONFIG.md#actions).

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
[Client certificates](#client-certificates-mtls)). Changing a connection-level rule
(`latency`, `profile`, ...) also reshapes connections that are already open,
so pooled connections see it too.

- CLI: `snag rule add|set|on|off|rm`, `snag preset apply`, `snag mock`,
  `snag capture`, `snag panic`, ...
- Terminal UI: `snag tui`
- Web dashboard, embedded in the binary and served by `snag up`
- REST API under `/v1` and a WebSocket event stream: [docs/API.md](docs/API.md)
- Go client: `github.com/zuhef/snag/pkg/client`
- Rule expiry: a rule added with `--ttl 10m` (or `ttl:` / `expires_at:` in
  the config) is deleted by the server when its time is up, so a fault
  added for one test cannot outlive it. `snag panic on --ttl 30s` pauses
  every fault for a while and lets them return by themselves.
  See [docs/CONFIG.md](docs/CONFIG.md#expiry).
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
restores the rules at its end. See [Scenarios](#scenarios).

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
[files root](docs/CONFIG.md#files-root). Unmatched requests go upstream,
or get a fixed answer when the proxy has no upstream, so a dependency
that does not exist yet can be stubbed. Rules apply to mocked responses
as to real ones, and `max_mock_misses` fails a `snag run` when requests
found no route. See [docs/CONFIG.md](docs/CONFIG.md#mock) and
`snag mock`.

**Redacted HAR capture.** A capture records the requests and responses of
an `http` proxy, or of every `http` proxy, as HAR 1.2 entries in a bounded
in-memory store, with credentials always hidden (`Authorization`,
cookies, token-like headers and query parameters, plus names you add).
Bodies are recorded only when asked. `snag capture download NAME -o
app.har` writes the HAR file on your machine, and `snag run --har FILE`
records a whole CI run. See [docs/CONFIG.md](docs/CONFIG.md#captures) and
[docs/CLI.md](docs/CLI.md#snag-capture).

**OpenTelemetry trace export.** With an `otel` block (or `snag up
--otel`), snag exports one span per HTTP request, gRPC call, Postgres
statement and MySQL statement over OTLP/HTTP, naming the rule and action
that fired. It continues the caller's W3C `traceparent` and forwards one
that names its own span, so a fault shows up in the trace between the
caller and the upstream. Postgres and MySQL statements continue the trace
of a trailing sqlcommenter comment. Export goes to loopback unless the
operator names a destination with `--allow-remote-otel`. See
[Tracing with Jaeger](#tracing-with-jaeger) and
[docs/CONFIG.md](docs/CONFIG.md#otel).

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

## Build from source

Requirements: the Go 1.27.5 toolchain. Node.js is only needed if you change
the dashboard.

```sh
export GOTOOLCHAIN=go1.27.5
go build -o snag ./cmd/snag
./snag version
```

The built dashboard lives in `internal/webui/dist` and is embedded with
`go:embed`, so a plain `go build` includes it. Rebuild it with
`bash scripts/build-web.sh` (runs `npm ci` and `npm run build` in `web/`)
only when you change the code under `web/`, then run `go build` again.

For dashboard work, `npm run dev` in `web/` starts the Vite dev server on
`http://127.0.0.1:5173` and proxies the API to `SNAG_DEV_API` (default
`http://127.0.0.1:8475`). Open `http://127.0.0.1:5173/auth?t=<token>` once
to log in. The dev proxy presents only requests from its own page as
same-origin to the API. Mutations and WebSocket upgrades from any other
origin, such as a page on another local port, keep their `Origin` and the
API refuses them with 403. The dev server only vouches for a loopback
`Host` (`127.0.0.1`, `localhost`, `[::1]`) on the port it listens on.

`SNAG_BIN=/path/to/snag npm run e2e` in `web/` drives every dashboard
screen in Chromium (Playwright) against a real snag. Its screenshots go
to `SNAG_E2E_SHOTS` if set, used as given; otherwise each run makes a new
private directory with mkdtemp (`$TMPDIR/snag-e2e-shots-XXXXXX`, mode
0700), never a fixed name in a shared `/tmp` that another local user
could create first. The run prints the directory and keeps it. It also
starts a private `redis-server` (7.0 or later) for its `redis` proxy,
from `PATH` or from `SNAG_REDIS_BIN`, and fails without one.
After the dashboard pass it runs `e2e/securecookie.cjs`, which runs
`snag cert init` in a private temporary state directory, starts two
HTTPS `http` proxies whose upstream sets a `Secure` cookie named
`snag_session` and a plaintext one whose upstream sets it without
`Secure`, and checks that the dashboard at `127.0.0.1` stays signed in
with the HTTPS proxy at `localhost`. It also asserts the current
behaviour with the dashboard on a proxy's host (signed out at the next
load after the upstream's cookie, signed in again by the `Dashboard:`
URL), so a browser change there fails the run. Chromium runs with
`--ignore-certificate-errors-spki-list` naming snag's issuing CA key
(no trust store is changed); Node first verifies each proxy's chain
against `root.pem`. It can run on its own:
`SNAG_BIN=/path/to/snag node e2e/securecookie.cjs`.

`bash scripts/integration.sh` runs the end-to-end tests in
`test/integration` and the tests of `internal/...` built with the
`integration` tag, whose live tests use the same servers. The Postgres tests use `SNAG_TEST_PG_DSN`; when it is
unset, the script starts the throwaway server of
`scripts/pg-test-server.sh` and stops it again when the tests end (a
server that was already running is left running). `pg-test-server.sh
start` prints the DSN of that server. The Redis tests use
`SNAG_TEST_REDIS_URL`; when it is unset, the script starts and stops the
server of `scripts/redis-test-server.sh` the same way, if `redis-server`
(or `SNAG_REDIS_BIN`) is installed, and the Redis tests skip without one.
The redis-py test runs the Python in `SNAG_PYTHON` (default below),
which needs redis-py; it fails when a set `SNAG_PYTHON` lacks it and
skips when the default Python is not usable. The Postgres driver tests
(`go test -tags drivers ./internal/adapters/pg/`) run the Python
interpreter (with psycopg 3) in `SNAG_PYTHON` and the pgJDBC jar in
`SNAG_JDBC_JAR`; by default `snag/venv/bin/python` and
`snag/jdbc/postgresql.jar` in your cache directory (`$XDG_CACHE_HOME` or
`~/.cache`), and node-postgres from `test/integration/drivers/node` (run
`npm ci` there first). Besides the plaintext checks they run every
driver through a relay that terminates client TLS with a certificate
from a local CA: `sslmode=require`, `verify-full` with the CA's root
(and a refused root of another CA), direct TLS where the installed
driver offers it, the channel binding settings, and client certificates
with `tls.client_auth: require` (a certificate from the client CA, none,
one from another CA, a plaintext login, direct TLS and a key file others
can read) and `optional` (none, a certificate from the client CA, one
from another CA and a plaintext login). The rows with TLS between snag
and the server (the full checks with channel binding off, and the
channel binding rows with TLS to the server) need a test server started
with `SNAG_PG_TLS=1 scripts/pg-test-server.sh start` and skip without
one; the channel binding rows with a plaintext server leg and the client
certificate rows run against either server. To install the tools:

```sh
python3 -m venv ~/.cache/snag/venv
~/.cache/snag/venv/bin/pip install 'psycopg[binary]' redis
mkdir -p ~/.cache/snag/jdbc
curl -fLo ~/.cache/snag/jdbc/postgresql.jar https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.15/postgresql-42.7.15.jar
(cd test/integration/drivers/node && npm ci)
```

The MySQL tests use `SNAG_TEST_MYSQL_DSN`; when it is unset,
`scripts/integration.sh` starts and stops the mysqld of
`scripts/mysql-test-server.sh` the same way (`mysqld` from `PATH`, else
`/usr/sbin/mysqld`, or `SNAG_MYSQLD_BIN`) and fails when it does not
start. The MySQL tests of `test/integration` never skip: they fail
without a server, without the `mysql` client and without PHP with mysqli
and pdo_mysql (the live tests under `internal/` skip without
`SNAG_TEST_MYSQL_DSN`, which the script always sets). The shared cases also run on MariaDB through
`SNAG_TEST_MARIADB_DSN`; when it is unset and a Docker daemon answers,
the script starts and stops the `mariadb:11.4` container of
`scripts/mariadb-test-server.sh` (the image must be present locally; it
is never pulled, and the script never starts a Docker daemon) and fails
when it does not start. Only without a Docker daemon do the MariaDB tests
skip, and the script then prints `integration.sh: MariaDB tests NOT RUN:
no Docker daemon`. After the tests of `test/integration` and
`internal/...`, the script runs the Go driver tests of the nested module
`modules/mysqldrivers` (go-sql-driver/mysql, MPL-2.0, used only by these
tests) against the same MySQL and MariaDB, then the Docker tests of
`modules/snagtc` (see [Testcontainers (Go)](#testcontainers-go)).

The MySQL driver tests (`go test -tags drivers
./internal/adapters/mysql/`) run MySQL Connector/J 26.10.0 (GPLv2 with
the Universal FOSS Exception) against mysqld and MariaDB, and MariaDB
Connector/J 4.0.0 (LGPL-2.1-or-later) against MariaDB, with `javac`,
`java` and `keytool` from `PATH` (tested with OpenJDK 21). They need
`SNAG_TEST_MYSQL_DSN` (and skip the MariaDB cases without
`SNAG_TEST_MARIADB_DSN`), and read the jars from `SNAG_MYSQL_JDBC_JAR`
and `SNAG_MARIADB_JDBC_JAR`, by default `snag/jdbc/mysql-connector-j.jar`
and `snag/jdbc/mariadb-java-client.jar` in your cache directory. The jars
are not in the repository; a missing jar or one whose SHA-256 is not the
pinned one fails the test, which names the URL to download it from:

```sh
mkdir -p ~/.cache/snag/jdbc
curl -fLo ~/.cache/snag/jdbc/mysql-connector-j.jar https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/26.10.0/mysql-connector-j-26.10.0.jar
curl -fLo ~/.cache/snag/jdbc/mariadb-java-client.jar https://repo1.maven.org/maven2/org/mariadb/jdbc/mariadb-java-client/4.0.0/mariadb-java-client-4.0.0.jar
```

`bash scripts/modules.sh` builds, vets and tests every nested Go module
(`modules/snagtc`, `modules/mysqldrivers` and `modules/otlpcheck`), which
`./...` in the repository root does not reach, and runs govulncheck on
each, including the test files built with the `integration` tag and the
test binaries built from them.

`snag version` reports `dev` unless the version is set at link time:

```sh
go build -ldflags "-X main.version=v0.1.0 -X main.commit=$(git rev-parse HEAD) -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" -o snag ./cmd/snag
```

Without `-X main.commit`, the commit comes from the VCS information Go
records in the binary, or `unknown`.

## Quick start (5 minutes)

This walk-through uses Python's built-in web server as the upstream and
`curl` as the client. The commands are for Linux (`sha256sum`, GNU
`base64`). Put the `snag` binary on your `PATH` first.

**1. Start an upstream** that serves a file of about 400 KB:

```sh
mkdir snag-demo && cd snag-demo
head -c 300000 /dev/urandom | base64 > payload.txt
python3 -m http.server 8000 --bind 127.0.0.1 &
```

**2. Write a config** with one HTTP proxy, listening on port 18000 and
forwarding to port 8000. The fixed seed makes the random decisions
repeatable.

```sh
cat > snag.yaml <<'EOF'
version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:18000
    upstream: 127.0.0.1:8000
EOF
snag validate -c snag.yaml
```

```
snag.yaml: ok (1 proxies, 0 rules)
```

**3. Start snag** in a second terminal (same directory):

```sh
snag up -c snag.yaml
```

```
Dashboard: http://127.0.0.1:8475/auth?t=<token>
PROXY  PROTOCOL  LISTEN           UPSTREAM        STATUS
web    http      127.0.0.1:18000  127.0.0.1:8000  listening
Seed: 7
```

The `Dashboard:` URL contains the API token, so do not paste it anywhere
public. snag's own log lines go to stderr, including the path of the token
file the client commands read. Keep this terminal open. The remaining
commands run in the first terminal.

**4. Send a request through the proxy:**

```sh
curl -s -o /dev/null -w '%{http_code} %{time_total}s\n' http://127.0.0.1:18000/payload.txt
```

```
200 0.010600s
```

**5. Delay every 4th request by 3 seconds:**

```sh
snag rule add --name slow-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
for i in 1 2 3 4 5 6 7 8; do
  curl -s -o /dev/null -w "request $i: %{http_code} %{time_total}s\n" http://127.0.0.1:18000/payload.txt
done
```

```
added rule slow-4th on web: on, trigger every_nth=4, actions delay
request 1: 200 0.002024s
request 2: 200 0.001900s
request 3: 200 0.001830s
request 4: 200 3.001861s
request 5: 200 0.001756s
request 6: 200 0.001339s
request 7: 200 0.001218s
request 8: 200 3.002174s
```

Change the delay while traffic flows with
`snag rule set slow-4th 'actions[0].delay.ms=1500'`. Then turn the rule off:

```sh
snag rule off slow-4th
```

**6. Corrupt 5% of payloads.** The rule fires on 5% of responses, and in a
response it fires on it flips each byte with a probability of 1%:

```sh
snag rule add --name corrupt-5pct --proxy web --trigger percent=5 --action corrupt_body.percent_bytes=1
GOOD=$(sha256sum < payload.txt)
bad=0
for i in $(seq 1 100); do
  [ "$(curl -s http://127.0.0.1:18000/payload.txt | sha256sum)" = "$GOOD" ] || bad=$((bad+1))
done
echo "corrupted responses: $bad of 100"
snag log --kind fault --limit 3
```

You will see a count close to 5. Each corrupted response is one `fault`
event naming the rule, the action and the number of bytes changed;
`--limit 3` prints at most three of them:

```
corrupted responses: 4 of 100
23:59:27.841 fault      web conn=37 req=37 [corrupt-5pct/corrupt_body] GET /payload.txt status=200 dur=2.7ms bytes=405264 corrupt_body 4067 bytes
...
```

```sh
snag rule off corrupt-5pct
```

**7. Simulate a 3G connection.** The `3g` profile adds 75 ms of latency in
each direction (150 ms RTT) and caps the bandwidth at 1600 Kbps down and
768 Kbps up:

```sh
snag preset apply 3g --proxy web
curl -s -o /dev/null -w '%{http_code} %{size_download} bytes %{time_total}s\n' http://127.0.0.1:18000/payload.txt
```

```
added rule 3g on web: on, trigger always, actions profile
200 405264 bytes 2.181462s
```

Faults added by hand are easy to forget. Give a rule a time to live and
the server deletes it when it is up:

```sh
snag rule off 3g
snag rule add --name brief-outage --proxy web --action abort.status=503 --ttl 30s
snag rule ls
```

```
rule 3g off
added rule brief-outage on web: on, trigger always, actions abort, expires 2026-12-09T17:30:30.000Z
NAME          PROXY  STATE  TRIGGER      ACTIONS       FIRED  EXPIRES
slow-4th      web    off    every_nth=4  delay         2      -
corrupt-5pct  web    off    percent=5    corrupt_body  4      -
3g            web    off    always       profile       1      -
brief-outage  web    on     always       abort         0      30s
```

Thirty seconds later `brief-outage` is gone from `snag rule ls`, and
`snag log --kind config` shows `expire vN: deleted brief-outage (ttl
reached)`.

**8. Open the dashboard.** Open the `Dashboard:` URL that `snag up`
printed in a browser. It exchanges the token for a session cookie and
redirects to `/`. The dashboard shows the proxies and their rules, lets you
toggle rules, adjust their values and add rules from presets, and shows
live statistics and the decision log. It uses the same API as the CLI, so
changes made in one appear in the other.

**9. Open the terminal UI** in another terminal:

```sh
snag tui
```

It shows the proxies, the rules of the selected proxy with a slider for the
selected rule's values, live statistics and the decision log. Press `?` for
the key list. The main keys are: `space` toggles a rule, `-` and `+` move
the slider (`_` and `>` move it ten steps), `tab` selects the next value,
`P` toggles panic mode (`T` turns it on for a while), `n` adds a rule
from a preset (with an optional TTL), `e` edits the rule
as YAML in `$VISUAL` or `$EDITOR`, `s` exports the config, `/` filters the
log and `q` quits.

**10. Panic.** Bypass every rule at once, then resume:

```sh
snag panic on
curl -s -o /dev/null -w '%{http_code} %{time_total}s\n' http://127.0.0.1:18000/payload.txt
snag panic off
```

```
panic: on
200 0.001611s
panic: off
```

**11. Mock** a route that the upstream does not have, and stub a
dependency that does not run at all:

```sh
snag proxy add --name stub --protocol http --listen :18001 --mock
snag mock add --proxy stub --name hello --method GET --path /hello --body 'hello from snag'
curl -s -w ' %{http_code}\n' http://127.0.0.1:18001/hello
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18001/other
snag mock add --proxy web --name flags --path /flags --body '{"beta":true}' --content-type application/json
curl -s -w ' %{http_code}\n' http://127.0.0.1:18000/flags
```

```
added proxy stub (http) 127.0.0.1:18001 -> mock [listening]
added mock route hello on stub: on, match GET /hello, 1 response
hello from snag 200
404
added mock route flags on web: on, match /flags, 1 response
{"beta":true} 200
```

`stub` has no upstream, so a request no route matches gets a 404; on
`web` it goes to the Python server as before. `snag mock ls --proxy web`
lists the routes with their hits.

**12. Export** the running configuration, including the rules added from
the CLI, as YAML that `snag up -c` or `snag import -f` accepts:

```sh
snag export -o snag-live.yaml
```

```
exported configuration to snag-live.yaml
```

**12. Fault a Redis cache.** With an empty Redis server on port 6379, add a
`redis` proxy and make every write fail as on a read-only replica (the
preset's suggested match, `redis_category: write`, is copied into the
rule):

```sh
snag proxy add --name cache --protocol redis --listen 127.0.0.1:16379 --upstream 127.0.0.1:6379
snag preset apply redis_readonly --proxy cache
redis-cli -p 16379 set greeting hello
redis-cli -p 16379 get greeting
```

```
added proxy cache (redis) 127.0.0.1:16379 -> 127.0.0.1:6379 [listening]
added rule redis-readonly on cache: on, trigger always, actions redis_error
(error) READONLY You can't write against a read only replica.
(nil)
```

Point an application at `redis://127.0.0.1:16379` the same way. As
config:

```yaml
proxies:
  - name: cache
    protocol: redis
    listen: 127.0.0.1:16379
    upstream: 127.0.0.1:6379
rules:
  - name: redis-readonly
    proxy: cache
    match: { redis_category: write }
    actions:
      - redis_error: { preset: redis_readonly }
```

**13. Fault a MySQL database.** With a MySQL or MariaDB server on port
3306, a database `shop` with a table `orders`, and an account `app` that
can use it, add a `mysql` proxy and answer every UPDATE with a deadlock
(snag rolls the transaction back first, as the server does). On MySQL
8.0 an account with `caching_sha2_password`, the default, logs in through
snag this way only after one direct login has put it in the server's
authentication cache; until then the mysql client reports `ERROR 2061`
(see [MySQL and TLS](#pointing-an-application-at-snag)):

```sh
snag proxy add --name db --protocol mysql --listen 127.0.0.1:13306 --upstream 127.0.0.1:3306
snag rule add --name deadlock --proxy db --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock
mysql -h 127.0.0.1 -P 13306 -u app -p shop -e "SELECT qty FROM orders WHERE id = 1"
mysql -h 127.0.0.1 -P 13306 -u app -p shop -e "UPDATE orders SET qty = 2 WHERE id = 1"
```

```
added proxy db (mysql) 127.0.0.1:13306 -> 127.0.0.1:3306 [listening]
added rule deadlock on db: on, trigger always, actions mysql_error
+------+
| qty  |
+------+
|    1 |
+------+
ERROR 1213 (40001) at line 1: Deadlock found when trying to get lock; try restarting transaction
```

(The password prompts are left out.) As config:

```yaml
proxies:
  - name: db
    protocol: mysql
    listen: 127.0.0.1:13306
    upstream: 127.0.0.1:3306
rules:
  - name: deadlock
    proxy: db
    match: { statement: '^\s*update' }
    actions:
      - mysql_error: { preset: mysql_deadlock }
```

Stop snag with Ctrl-C in its terminal, and stop the Python server with
`kill %1`.

## The three headline examples

The quick start built these from the CLI. As config, for an HTTP proxy named
`web`:

```yaml
rules:
  # Delay every 4th request by 3 seconds.
  - name: slow-every-4th
    proxy: web
    trigger: { every_nth: 4 }
    actions:
      - delay: { ms: 3000 }

  # Corrupt 5% of payloads: 5% of responses get 1% of their bytes flipped.
  - name: corrupt-5pct
    proxy: web
    trigger: { percent: 5 }
    actions:
      - corrupt_body: { percent_bytes: 1 }

  # Simulate a 3G connection.
  - name: mobile-3g
    proxy: web
    actions:
      - profile: { name: 3g }
```

The same rules from the CLI, against a running `snag up`. Rule names are
unique per configuration, so after the quick start run
`snag rule rm corrupt-5pct` first, or the second command fails with
`409 rule already exists`:

```sh
snag rule add --name slow-every-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
snag rule add --name corrupt-5pct --proxy web --trigger percent=5 --action corrupt_body.percent_bytes=1
snag preset apply 3g --proxy web --name mobile-3g
```

[examples/quickstart.yaml](examples/quickstart.yaml) holds the quick-start
proxy with these three rules (`mobile-3g` starts disabled there). Variations:

- "Every 4th" counts all requests the rule matches. Add `scope: route` to
  count each method and path separately, or `scope: connection` to count
  per client connection. Narrow the rule with `match`, for example
  `match: { method: POST, path: "/v1/orders*" }`.
- For gRPC use `delay` the same way. For Postgres use
  `pg_delay: { ms: 3000 }`, which delays every 4th statement, for
  Redis `redis_delay: { ms: 3000 }`, which delays every 4th command, and
  for MySQL `mysql_delay: { ms: 3000 }`, which delays every 4th
  statement.
- `corrupt_body` is HTTP only. On any protocol,
  `corrupt_bytes: { percent: 5 }` flips one byte in 5% of the chunks read
  from the connection. Against TLS streams that only produces handshake or
  record errors.
- `profile` works on every protocol and also slows down connections that
  are already open.

### LLM token streams

An LLM client must survive a stream that stops halfway, an error event in
the middle of an answer and a slow first token. For an HTTP proxy `llm` in
front of the provider's API (point the SDK's base URL at it):

```yaml
rules:
  # One stream in five ends after 5 events, without data: [DONE].
  - name: stream-cut
    proxy: llm
    trigger: { percent: 20 }
    actions:
      - sse_strip_done: {}
      - sse_truncate: { after_events: 5, end: clean }

  # Every 10th stream gets Anthropic's overloaded_error after 3 events.
  - name: stream-overloaded
    proxy: llm
    trigger: { every_nth: 10 }
    actions:
      - sse_error: { provider: anthropic, after_events: 3 }
```

Or apply a preset: `snag preset apply llm-stream-slow --proxy llm` holds
back the first event 5 s and every later one 250 ms. Only
`text/event-stream` responses are changed, and snag asks the upstream for
an uncompressed stream. In CI, `expect: {rules: [{name: stream-cut,
action: sse_truncate, min_fired: 1}]}` checks that streams were actually
cut. Every action is described in
[docs/CONFIG.md](docs/CONFIG.md#event-stream-sse-actions).

## Pointing an application at snag

snag is a reverse proxy: you change the address your application uses for a
dependency to snag's `listen` address. Use `127.0.0.1` or `localhost`.
An `http` proxy answers `421` to requests whose `Host` is another name,
except, over TLS, one of the proxy's DNS `tls.cert_names` (see
[Security model](#security-model)). To reach it by another name,
such as an `/etc/hosts` entry or `host.docker.internal`, set
`allow_remote: true` on that proxy. Clients that connect over a Unix socket
bypass snag.

| Protocol | What the application connects to |
|---|---|
| `http` | Base URL `http://127.0.0.1:18080`. If the real upstream is HTTPS, set `tls: { upstream: true }` and snag makes the TLS connection. The `Host` header sent upstream is the upstream address from the config. |
| `https` | Base URL `https://127.0.0.1:18443` (or `https://localhost:18443`) on an `http` proxy with `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`; the client trusts snag's root certificate (see [HTTPS and TLS from clients](#https-and-tls-from-clients)). |
| `grpc` | Target `127.0.0.1:19090` with plaintext (insecure) transport credentials. snag speaks h2c with prior knowledge to the client. Upstream TLS is set with `tls: { upstream: true }`. |
| `grpcs` | Target `127.0.0.1:19443` with TLS transport credentials that trust snag's root certificate, on a `grpc` proxy with `tls: { client: terminate, cert_names: [127.0.0.1] }`. |
| `pg` | DSN `postgres://user:password@127.0.0.1:15432/dbname?sslmode=disable`. See below for TLS. |
| `redis` | `redis://127.0.0.1:16379` (RESP2 or RESP3, plaintext from the client to snag), or `rediss://127.0.0.1:16379` on a proxy with `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`, see below. Upstream TLS is set with `tls: { upstream: true }`. |
| `mysql` | `mysql -h 127.0.0.1 -P 13306 -u app -p shop` (not `-h localhost`, which the mysql client takes as its Unix socket); Go (go-sql-driver/mysql) `app:password@tcp(127.0.0.1:13306)/shop`; JDBC `jdbc:mysql://127.0.0.1:13306/shop` or `jdbc:mariadb://127.0.0.1:13306/shop?sslMode=disable`; PHP `new mysqli('127.0.0.1', 'app', $password, 'shop', 13306)`. See below for TLS and authentication. |
| `tcp` | `127.0.0.1:21211` (or whatever `listen` says) wherever the client takes a host and port. |

A gRPC client in Go (grpc-go):

```go
conn, err := grpc.NewClient("127.0.0.1:19090",
	grpc.WithTransportCredentials(insecure.NewCredentials()))
```

**Postgres and TLS.** With the default `pg: { client_tls: deny }`, snag
answers the client's SSL request with "no", so the session continues in
plaintext between the client and snag and every statement can be
inspected. `sslmode=disable`, `allow` and `prefer` (libpq's default) work.
`sslmode=require` and `verify-*` fail:

```
psql: error: connection to server at "127.0.0.1", port 15432 failed: server does not support SSL, but SSL was required
```

Authentication (cleartext, MD5, SCRAM-SHA-256 without channel binding) is
relayed untouched. For TLS between snag and the database, set
`tls: { upstream: true }`. snag then requires the server to accept TLS and
verifies its certificate; against a server that uses SCRAM, a libpq client
(psql) must then reach snag over TLS too, which needs
`pg: { client_tls: terminate }` (below), with `channel_binding=disable`
(see Limitations). With `pg: { client_tls: passthrough }` the client's
TLS session is relayed byte for byte to the server. Only
connection-level actions can apply then, and rules with Postgres actions on
such a proxy are rejected. `passthrough` cannot be combined with
`tls.upstream`.

**TLS from Postgres clients.** With `pg: { client_tls: terminate }` and
`tls: { cert_names: [localhost, 127.0.0.1] }`, snag answers the client's
SSL request with "yes", terminates its TLS with a certificate from the
local CA (see [Local CA](#local-ca)) and still sees every statement, so
rules work as on a plaintext session. A client that starts with TLS
right away (direct TLS, PostgreSQL 17's `sslnegotiation=direct`) is
terminated the same way; it must offer ALPN `postgresql`, as with
PostgreSQL. Clients that do not ask for TLS
keep working in plaintext on the same proxy (but see the SCRAM note
below with `tls.upstream`), unless it checks client certificates (see
[Client certificates](#client-certificates-mtls)). With psql, after
`snag cert export -o snag-ca.pem`:

```
psql "host=localhost hostaddr=127.0.0.1 port=15432 user=app dbname=shop sslmode=verify-full sslrootcert=snag-ca.pem"
```

`verify-full` checks the name in `host` against `cert_names`;
`verify-ca` checks only the root, and `require` and `prefer` (libpq's
default) check nothing unless `~/.postgresql/root.crt` exists. Every
statement event (`pass` or `fault`), startup `fault` and `error` event
of a TLS session carries `tls`; `conn_open` and `conn_close` do not.
SCRAM-SHA-256 works with `channel_binding=disable` and with the default
`prefer` while snag reaches the server in plaintext; with
`tls: { upstream: true }` as well, channel binding fails
(`SCRAM channel binding check failed`), so set
`channel_binding=disable` on the client (pgJDBC: `channelBinding=disable`,
whose default fails the same way as `prefer`; node-postgres binds only
with `enableChannelBinding: true`, which then fails, and by default does
not bind and logs in). snag logs a warning at start and explains each
such failure in an `error` event, and a libpq client that reaches snag
in plaintext cannot log in at all.
Client TLS was tested with psql 16 (libpq), pgx, psycopg 3.3 (libpq
18), node-postgres 8.23 and pgJDBC 42.7.15; direct TLS with pgx,
psycopg 3.3 (`sslnegotiation=direct`), node-postgres 8.23
(`sslnegotiation=direct`), pgJDBC 42.7.15 (`sslNegotiation=direct`)
and Go's TLS client (psql 16 cannot ask for it). Each driver spells
verification its own way:

| Driver | `verify-full` with snag's root |
|---|---|
| psycopg 3, libpq | `host=localhost port=15432 ... sslmode=verify-full sslrootcert=snag-ca.pem` |
| node-postgres | `postgresql://app:PASSWORD@localhost:15432/shop?sslmode=verify-full&sslrootcert=snag-ca.pem` |
| pgJDBC | `jdbc:postgresql://localhost:15432/shop?ssl=true&sslmode=verify-full&sslrootcert=snag-ca.pem` |

In a node-postgres connection string, `sslmode=require` means
`verify-full` unless the string also has `uselibpqcompat=true`, so
without `sslrootcert` it fails against snag (`unable to get local
issuer certificate`); with `uselibpqcompat=true`, `require` encrypts
without checking the certificate, as in libpq. pgJDBC's
`ssl=true&sslmode=require` encrypts without checking the certificate;
use `verify-full` with `sslrootcert` to check it. See
[Postgres client TLS](docs/CONFIG.md#postgres-client-tls) for every
`sslmode` and the channel binding cases.

Drivers tested with the pg proxy: pgx (Go) against the snag binary, in
plaintext and with client TLS terminated; psycopg 3 (Python),
node-postgres and pgJDBC against snag's pg relay code, in plaintext and
with the client TLS config a `pg` proxy builds.
psycopg 3.3.10, node-postgres 8.23.1 and pgJDBC 42.7.15 were also tested
with client certificates, passed as `sslcert` and `sslkey`: a PKCS-8 PEM
key for psycopg and node-postgres, a PKCS-8 DER key (`.pk8`) for
pgJDBC, at mode 0600 (psycopg and pgJDBC refuse a key file at mode
0644); see
[Client certificates on Postgres](docs/CONFIG.md#client-certificates-on-postgres).
gRPC has been tested with grpc-go clients only.

**Redis and TLS.** By default clients speak plaintext RESP2 or RESP3 to
snag (`HELLO 3` works). A client that starts a TLS handshake
(`rediss://`, `redis-cli --tls`) is closed with an `error` event:
`client sent a TLS handshake; this redis proxy relays plaintext (set
tls.client: terminate, or use protocol tcp to relay TLS untouched)`.
With `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`
snag terminates the client's TLS instead, and every command is still
inspected: point `rediss://` clients or
`redis-cli --tls --cacert <root.pem>` at it, with a host name or address
listed in `cert_names` (go-redis and node-redis check the URL's host
against the certificate). Such a proxy is TLS only, like a Redis
`tls-port` (a plaintext client gets an `error` event and a close),
offers no ALPN, and sends a startup fault's error line inside TLS, after
the handshake. For a server that only
accepts TLS, set `tls: { upstream: true }`. `AUTH` and `HELLO ... AUTH`
are relayed untouched, so the server's own password or ACL applies. Only
standalone Redis is supported (no Cluster or Sentinel). Clients tested
against the redis proxy: redis-cli, redis-benchmark and redis-py (RESP2
and RESP3), with Redis 7.0; client TLS was tested with `redis-cli --tls`
and Go's crypto/tls, upstream TLS against a real TLS-only redis-server.
Valkey has not been tested.

**MySQL and TLS.** With the default `mysql: { client_tls: deny }`, snag
does not offer TLS in the server's greeting, so the session continues in
plaintext between the client and snag and every statement can be
inspected. Clients that prefer TLS (the mysql client's default
`--ssl-mode=PREFERRED`, Connector/J's default) continue in plaintext, and
clients that require it fail: the mysql client with
`--ssl-mode=REQUIRED` reports `ERROR 2026 (HY000): SSL connection error:
SSL is required but the server doesn't support it`, PHP's mysqlnd with
`MYSQLI_CLIENT_SSL` or a PDO SSL option (`PDO::MYSQL_ATTR_SSL_CA`)
reports `2006 MySQL server has
gone away` without an `error` event in snag, and MariaDB Connector/J asks for TLS
by default, so give it `sslMode=disable`. With
`mysql: { client_tls: passthrough }` the client's TLS session is relayed
byte for byte to the server. Only connection-level actions can apply
then, and rules with MySQL actions on such a proxy are rejected.
`passthrough` cannot be combined with `tls.upstream`.

**TLS from MySQL clients.** With `mysql: { client_tls: terminate }`,
`tls: { upstream: true, cert_names: [...] }` and a local CA (see [HTTPS
and TLS from clients](#https-and-tls-from-clients)), snag offers TLS in
the greeting, ends the client's TLS after its SSL request with a
certificate from the CA, and reads the statements decrypted, so every
rule applies; a client that does not ask for TLS continues in plaintext
on the same proxy. TLS to the server is required: a TLS client answers
`caching_sha2_password` full authentication with its password in
cleartext, which must not cross a plaintext leg, so `terminate` without
`tls.upstream: true` is refused (`tls.upstream: must be true with
mysql.client_tls: terminate; ...`). Statement events of a TLS session
carry `tls` (the version, and the SNI when the client sends one; the
mysql 8.0 client sends none). Point the client at the root (`snag cert
export -o snag-ca.pem`) and at a host in `cert_names`:

```sh
mysql --host=localhost --protocol=TCP --port=13306 --ssl-mode=VERIFY_IDENTITY --ssl-ca=snag-ca.pem
mariadb --host=localhost --protocol=TCP --port=13306 --ssl --ssl-ca=snag-ca.pem --ssl-verify-server-cert
```

The mysql client's default (`--ssl-mode=PREFERRED`) takes TLS without
checking the certificate. The MariaDB 11.4 client checks it by default,
except on a loopback address such as 127.0.0.1; without `--ssl-ca` it
refuses snag's certificate for a host name: at once in front of mysqld,
and after the login in front of MariaDB, whose fallback check of an
untrusted certificate (through the password exchange) proves the
server's own certificate, not snag's. MariaDB Connector/J with
`sslMode=verify-ca` and no root likewise completes the handshake and the
login and then refuses (`Self signed certificates. Either set
sslMode=trust, ...`), also on 127.0.0.1: give it
`sslMode=verify-full&serverSslCert=snag-ca.pem`. MySQL
Connector/J needs a trust store: `keytool -importcert -noprompt -alias
snag-ca -file snag-ca.pem -keystore snag-truststore.p12 -storetype PKCS12
-storepass changeit`, then `sslMode=VERIFY_IDENTITY`,
`trustCertificateKeyStoreUrl=file:/path/to/snag-truststore.p12`,
`trustCertificateKeyStoreType=PKCS12` and
`trustCertificateKeyStorePassword=changeit`. go-sql-driver/mysql takes a
`tls.Config` whose `RootCAs` hold the root (`mysql.RegisterTLSConfig`, or
`Config.TLS`). See [MySQL client
TLS](docs/CONFIG.md#mysql-client-tls) for refusals, events and limits.

Authentication is relayed untouched: the server's own accounts and
plugins apply, and a client that asks for the server's RSA key gets the
server's key, with the same trust as the leg between the client and snag:

| Client to snag | snag to server | Authentication | Result |
|---|---|---|---|
| plaintext | plaintext | `mysql_native_password`; MariaDB's `ed25519` | works |
| plaintext | plaintext | `caching_sha2_password`, account in the server's authentication cache (fast authentication) | works |
| plaintext | plaintext | `caching_sha2_password`, cache cold (full authentication) | works only when the client asks for the server's RSA key (mysql client `--get-server-public-key`, Connector/J `allowPublicKeyRetrieval=true`); otherwise it fails with `ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.` |
| plaintext | TLS (`tls: { upstream: true }`) | `mysql_native_password`, or `caching_sha2_password` with fast authentication | works |
| plaintext | TLS | `caching_sha2_password` with full authentication | fails: the server wants the password in clear over its TLS leg, which the plaintext client never sends. A client that does not ask for the server's RSA key (the mysql client's default) gets `ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.`, the mysql client with `--get-server-public-key` gets `ERROR 1045 (28000): Access denied`. snag logs a warning at start for every such proxy and an `error` event naming the cause. Log in once over TLS or a socket to fill the server's cache, or use `passthrough` |
| TLS | TLS, relayed untouched (`client_tls: passthrough`) | any | works end to end; connection-level actions only |
| TLS, terminated by snag (`client_tls: terminate`) | TLS (required) | any: `caching_sha2_password` full and fast authentication, `mysql_native_password`, MariaDB's `ed25519` | works; with full authentication the password crosses both legs in cleartext inside TLS |
| plaintext, on a `client_tls: terminate` proxy | TLS (required) | as the plaintext-to-TLS rows above | the same as those rows: `caching_sha2_password` full authentication fails |
| TLS, terminated by snag | plaintext | any | refused by validation: the password could cross the plaintext leg in clear |

With `tls.upstream`, snag requires the server to accept TLS and verifies
its certificate against a name in its Subject Alternative Names: the
certificates mysqld and MariaDB generate for themselves name no host, so
give the server a certificate with SANs (or set `insecure_skip_verify:
true` and accept an unauthenticated upstream leg). A failed check refuses
the client with `ERROR 1043` naming the reason.

Clients tested against the mysql proxy: the mysql 8.0 client, PHP's
mysqli and PDO (mysqlnd), go-sql-driver/mysql, MySQL Connector/J and
MariaDB Connector/J, with mysqld 8.0 and MariaDB 11.4. MariaDB's `ed25519`
was tested with go-sql-driver/mysql and, over terminated TLS, the
MariaDB 11.4 client, since the mysql client and mysqlnd lack it. Client
TLS termination was tested with the mysql 8.0 and MariaDB 11.4 clients,
go-sql-driver/mysql, MySQL Connector/J and MariaDB Connector/J; PHP was
not tested over it. PHP's compression options (`MYSQLI_CLIENT_COMPRESS`,
`PDO::MYSQL_ATTR_COMPRESS`) make mysqlnd compress although snag does not
offer compression, so snag refuses such a client with `ERROR 1043`.

## HTTPS and TLS from clients

By default clients speak plaintext to snag. An `http`, `grpc` or `redis`
proxy with `tls: { client: terminate }` accepts TLS instead (for Redis
see **Redis and TLS** under [Pointing an application at
snag](#pointing-an-application-at-snag)): snag ends the client's TLS
session, so rules see the decrypted requests, and presents a
certificate for the proxy's `cert_names` issued by a local certificate
authority. A `pg` proxy does the same with
`pg: { client_tls: terminate }` (and `tls: { cert_names: [...] }`) for
clients that send Postgres's SSL request or start with TLS right away
(PostgreSQL 17's `sslnegotiation=direct`); see [Pointing an application
at snag](#pointing-an-application-at-snag). A `mysql` proxy does it with
`mysql: { client_tls: terminate }` and `tls: { upstream: true,
cert_names: [...] }` for clients that send MySQL's SSL request (see
**TLS from MySQL clients** there). You create that CA once
(see [Local CA](#local-ca)), or start snag with `--ephemeral-ca` for one
that lives only in memory (see [Ephemeral CA](#ephemeral-ca)); snag
never creates a persistent CA by itself and never installs one
anywhere. Upstream TLS (`tls.upstream`) is independent: either leg,
both or neither can use TLS, except that a `mysql` proxy that
terminates client TLS requires TLS to the server. An `http`, `grpc` or `pg` proxy that
terminates TLS can also ask clients for certificates (mTLS); see [Client
certificates](#client-certificates-mtls) below.

Quick start:

```sh
snag cert init
```

```yaml
version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18443
    upstream: 127.0.0.1:8000
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
```

```sh
snag up -c snag.yaml
curl --cacert ~/.local/state/snag/ca/root.pem https://localhost:18443/
```

The root certificate is `$XDG_STATE_HOME/snag/ca/root.pem`
(`~/.local/state/snag/ca/root.pem` without `XDG_STATE_HOME`). Give it to
the client the way the client takes extra roots (`--cacert`,
`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `RootCAs` in Go), or see
[Trusting the local CA](#trusting-the-local-ca). Under `snag run` the
command gets its path in `SNAG_CA_CERT` when the config has a proxy that
terminates TLS; with `--ephemeral-ca` it always gets the path of a
temporary copy of the in-memory root, removed when `snag run` exits.

What snag does with the CA:

- It reads the CA when a proxy that terminates TLS is built: at start,
  when such a proxy is added or changed through the API or the CLI, or
  when it is rebuilt because its `tls.client_ca_file` changed.
  Proxies that do not terminate TLS, and disabled ones, never read it.
  Without a CA, `snag up` and `snag run` do not start when an enabled
  proxy terminates TLS, and an API change is refused with 409:

  ```
  snag: start proxies: proxy api: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca
  ```

- When an enabled proxy of the startup config terminates TLS, or when
  it runs with `--ephemeral-ca`, `snag up` prints
  `Local CA: sha256 <fingerprint of the root>` before the seed, and logs
  a warning when the CA expires in less than 30 days.
- Each terminating proxy gets its own certificate for exactly its
  `cert_names`, an ECDSA P-256 leaf valid for 7 days and renewed every 3
  days, kept in memory only. snag checks the CA files at most once a
  minute while handshakes arrive: a CA created anew with `snag cert init
  --force` is used from the next check on, and a removed CA stops
  renewals while the current certificate serves until it expires.
- `snag proxy ls` shows `client` (or `client+upstream`) in its TLS
  column, and the proxy's `status.tls` in the API holds the names, the
  certificate's expiry and fingerprint, the root's fingerprint and any
  problem renewing it.

**Names.** `cert_names` lists DNS names and IP addresses, at most 16, no
wildcards. Each must lie inside the names the CA permits: by default
`localhost` and names under it, `127.0.0.0/8` and `::1`. A name outside
them stops the proxy from starting:

```
snag: start proxies: proxy api: tls.cert_names[1]: "api.example.com" is not permitted by the local CA (permitted: localhost, 127.0.0.0/8, ::1/128); re-create the CA with snag cert init --force --permit ... (names outside localhost, test, example and invalid also need --allow-real-names)
```

The `Host` check of `http` proxies (see [Security model](#security-model))
also accepts, over TLS only, a `Host` that equals one of the proxy's DNS
names. Name proxies under `localhost` (`api.localhost`) or under a
domain you map to 127.0.0.1 yourself (`api.snag.test`, with `--permit
test` at `snag cert init`), not with real host names.

**Protocols.** TLS 1.2 and 1.3; for TLS 1.2 only the ECDHE-ECDSA suites
with AES-GCM or ChaCha20-Poly1305. snag offers at most one application
protocol (ALPN) per proxy:

| Proxy | ALPN | Clients |
|---|---|---|
| `http` | `http/1.1` | A client that offers `h2` and `http/1.1` (browsers, curl, Go) gets HTTP/1.1, and so does one that offers no ALPN. One that offers only `h2` fails the handshake. |
| `grpc` | `h2` | gRPC clients with TLS credentials (grpc-go `credentials.NewClientTLSFromCert`). A client that does not speak HTTP/2 is refused. |
| `pg` | `postgresql` | After the SSL request, psql 16 sends no ALPN and is accepted, and a client that offers ALPN must offer `postgresql`. A client that starts with TLS right away (PostgreSQL 17 `sslnegotiation=direct`) must offer `postgresql`; one that offers no ALPN is closed after the handshake with one `error` event. |
| `redis` | none | `rediss://` URLs and `redis-cli --tls --cacert <root.pem>`, connecting with a name listed in `cert_names`. The ALPN a client offers is ignored. |
| `mysql` | none | MySQL negotiates no ALPN; the ALPN a client offers is ignored. TLS starts after the client's SSL request. |

WebSockets (`wss://`) and event streams work over HTTPS as over plaintext.
On `http` proxies, `Strict-Transport-Security` and `Alt-Svc` are removed
from upstream responses, so a browser does not pin the name to HTTPS or
move to another protocol; a `set_headers` rule can still add them. snag
adds no `X-Forwarded-Proto`: an upstream that needs to know the client
used HTTPS gets it from a rule:

```yaml
rules:
  - name: forwarded-proto
    proxy: api
    actions:
      - set_headers: { request: { X-Forwarded-Proto: https } }
```

**Events.** Every `pass` and `fault` event of a request, Redis command,
Postgres statement or MySQL statement over TLS carries `tls` (`version`,
`alpn`, `sni`, and `client_cert` for a verified client certificate on
`http`, `grpc` and `pg` proxies). A failed handshake is one `error` event with a fixed class
instead of the TLS library's text, for example `client TLS handshake
failed: client rejected the certificate (does it trust the snag CA?)
(sni=localhost)` for a client that does not trust the root; a connection
that sends nothing and closes (a port probe, a health check) produces
none. A client that rejects the certificate and closes at once can show
up as `connection closed` instead, when its connection is gone before
snag reads why. Handshake failures count in the proxy's `errors`, never
as requests. A plain `http://` request to the TLS port gets `400 Bad
Request` (see [CONFIG.md](docs/CONFIG.md#proxies) for the exact rule).

**Connection actions see ciphertext.** `latency`, `bandwidth`, `stall`
and the other connection actions act below TLS, and the handshake runs
through them within its 30 s limit: `latency: {ms: 6000}` still lets
requests through (about 24 s for the first one; on a `mysql` proxy the
server's `connect_timeout`, 10 s by default, ends the login first unless
it is raised), a `stall` fails the
handshake after 30 s (on a `redis` proxy only once the client's first
byte got through: a stall that holds it keeps the connection open with
no `timeout` event), and `corrupt_bytes` breaks the TLS session instead
of corrupting the payload. [CONFIG.md](docs/CONFIG.md#l4-actions-on-tls-proxies)
has the timings, including those of `bandwidth`.

### Client certificates (mTLS)

A terminating `http`, `grpc` or `pg` proxy can also check client
certificates. Give it the CAs that sign them in `client_ca_file`, a PEM
file, and choose `client_auth`:

- `none` (the default): no client certificate is asked for.
- `optional`: a client that sends no certificate is served; one that
  sends a certificate is served only if it is valid.
- `require`: every client must send a valid certificate.

```yaml
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18443
    upstream: 127.0.0.1:8000
    tls:
      client: terminate
      cert_names: [localhost]
      client_auth: require
      client_ca_file: /path/to/client-ca.pem
```

```sh
curl --cacert ~/.local/state/snag/ca/root.pem \
  --cert client.crt --key client.key https://localhost:18443/
```

A valid certificate is signed by a CA in `client_ca_file`, is not
expired, and allows the `clientAuth` usage; Go's TLS library checks it,
and snag adds no checks of its own. A client with no certificate (under
`require`) or with one snag does not accept gets a TLS alert and no
response. Over TLS 1.3, curl without `--cert` reports:

```
curl: (56) OpenSSL SSL_read: OpenSSL/3.0.13: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0
```

snag logs one `error` event per refused handshake, `client TLS handshake
failed: client certificate required (sni=localhost)` or `... client
certificate not trusted (sni=localhost)` for a certificate that does not
verify; a certificate sent without its private key, or one that cannot
be parsed, is `... other`. The `pass` and `fault` events
of a connection with a verified certificate carry `tls.client_cert`, the
SHA-256 of the client's certificate, and the proxy's `status.tls` shows
`client_auth`. On the command line, `snag proxy add` takes
`--tls-client-auth` and `--tls-client-ca-file`.

On a `pg` proxy the same fields go next to `pg: { client_tls: terminate }`,
and psql sends its certificate with `sslcert` and `sslkey` (keep the
key file at mode 0600):

```yaml
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:15432
    upstream: 127.0.0.1:5432
    pg: { client_tls: terminate }
    tls:
      cert_names: [localhost]
      client_auth: require
      client_ca_file: /path/to/client-ca.pem
```

```sh
psql "host=localhost port=15432 sslmode=verify-full sslrootcert=$HOME/.local/state/snag/ca/root.pem sslcert=client.crt sslkey=client.key"
```

Such a proxy, under `optional` too, refuses a client that starts
without TLS, so the check cannot be skipped by not asking for TLS:
`sslmode=disable` gets `FATAL:  snag: this proxy requires TLS (it
checks client certificates)`, and snag logs one `error` event,
`client TLS required: plaintext startup refused`. A plaintext
CancelRequest is still forwarded. See
[CONFIG.md](docs/CONFIG.md#client-certificates-on-postgres).

snag reads `client_ca_file` when the proxy is built; the snag server
opens the path, so give an absolute one. After editing it, re-apply the
config (`snag import`, `PUT /v1/config`) or restart. Every config write
through the API or CLI (an import, or adding, changing or removing a
proxy, rule, mock route, capture or scenario, or the `retry_after`
block) checks the file: when it changed, snag rebuilds that proxy (its
connections get 2 seconds to finish), which no longer accepts TLS
sessions from before. `snag reset`, panic on or off (also when its time
runs out), starting or stopping a scenario or moving it to its next
step, `snag mock reset`, `snag mock reload`, `snag capture clear` and a
rule expiring do not look at the file. The file must be a regular file
of at most 4 MiB with at least one certificate, and the names of its CAs
must fit in a TLS certificate request (63 KiB; see
[CONFIG.md](docs/CONFIG.md#proxies)).

## CI: snag run

`snag run` starts the proxies of a config and a private control API
(127.0.0.1, random port, token never written to disk, no dashboard). It runs
your command with `SNAG_API` and `SNAG_TOKEN` set and forwards SIGINT and
SIGTERM to it. When the command exits, snag writes the reports and exits
with the command's status. A signal that arrives after that and is not
followed by snag's exit within 2 seconds (a report path that is a FIFO
nobody reads, say) ends snag with 128+N.

```sh
snag run -c ci.yaml --report snag-report.json --junit snag-junit.xml -- go test ./...
```

Exit status of `snag run`:

| Status | Meaning |
|---|---|
| the command's status | the command ran; snag passes its exit code through |
| 128+N | the command was killed by signal N (for example 143 for SIGTERM), or snag got signal N after the command exited and had not finished writing the reports 2 seconds later |
| 125 | snag itself failed: an invalid `snag run` command line (unknown flag, no command to run, `--no-expect` with `--fail-unfired` or `--inconclusive`, `--ca-permit`/`--ca-allow-real-names` without `--ephemeral-ca` or with a refused name), invalid config, an invalid `expect` block, an `expect` check that a proxy of the config cannot measure, a listen port in use, an enabled proxy that terminates client TLS without a usable local CA, a `tls.client_ca_file` that cannot be loaded, command not found, the temporary root file of `--ephemeral-ca` or a report or `--har` file that could not be written |
| 122 | the command exited 0, but at least one expectation FAILED |
| 121 | the command exited 0, but the expectations were INCONCLUSIVE (too little traffic to decide) and the inconclusive policy (`expect.inconclusive` or `--inconclusive`) is `fail` (the default) |

The rows are checked in the order 125, the command's status, 122, 121, so
a failing command is never hidden by the expectations. A command that
itself exits with 121, 122 or 125 cannot be told apart from snag by the
status alone; the report's `command_exit_code` and `expectations` fields
say which it was.

A config can say what the run must have exercised:

```yaml
expect:
  rules:
    - {name: api-errors, min_fired: 1}              # at least one injected fault
    - {name: db-deadlock, action: pg_error, min_fired: 1}
  proxies:
    - name: api
      min_requests: 50
      max_error_rate: 0.01                          # upstream failures, not injected faults
      max_latency: [{quantile: 0.99, max_ms: 1000}]
```

The checks read statistics of the whole run (a `snag reset` by the command
does not clear them) and are evaluated after the command exits. A failure
prints one line per check on stderr:

```
snag: expectations FAILED (1 of 5 checks)
  FAIL rule:api-errors:fired: fired >= 1, observed 0; rule never fired
```

To check that the code under test honours `Retry-After`, add a
`retry_after` block and a rule that sends one, and allow no early retry:

```yaml
retry_after:
  proxies: [api]
  statuses: [429]
  source: injected        # only snag's own 429s arm a deadline
  refault: true           # an early retry gets 429 again
rules:
  - name: api-rate-limit
    proxy: api
    trigger: { every_nth: 10 }
    actions:
      - abort: { status: 429, retry_after_s: 2 }
expect:
  proxies:
    - {name: api, max_retry_after_violations: 0}
```

Routes are told apart by method and path. When several clients of the
test share a route, add a header that tells them apart to `key_headers`
(see [CONFIG.md](docs/CONFIG.md#retry_after)).

If every TLS handshake fails (for example the client does not trust
snag's CA), no requests are recorded: a `min_requests` check fails (122)
and rate checks are inconclusive (121 unless the inconclusive policy is
`pass`). Handshake failures appear only in the proxy's `errors` and the
event log.

`--fail-unfired` adds a check for every rule that was enabled at some time
during the run, `--no-expect` skips the block. See
[CONFIG.md](docs/CONFIG.md#expect) for every check and
[CLI.md](docs/CLI.md#expectations) for the rules of evaluation.

The JSON report has the snag version, seed, start and finish times, the
command, `snag run`'s own exit status (`exit_code`) and the command's
(`command_exit_code`), per-proxy statistics (requests, passes, faults,
errors, connections, latency histogram, faults by action, mocked
responses and mock misses) and, for every
rule, how often it fired by action. Its `lifetime` field counts rule fires
over the whole run, also across resets, `expectations` holds the
verdict and every check, and `scenarios` the last run of every scenario
that ran (result, timing and per-phase statistics, no header values). The
JUnit report is one `testsuite` named `snag`
with a `command` test case (failed when the command exited non-zero), one
test case per rule (skipped when the rule never fired, failed when an
expectation required it to fire), one test case per scenario that ran
(never failed or skipped) and one test case per other expectation.
To replay a failing run, pass the reported seed with `--seed`.

`--har FILE` records the HTTP traffic of every `http` proxy for the whole
run as a redacted HAR file, written when the command has exited (also
when it failed), with mode 0600 for a new file; the report then has a
`har` field with its entry counts. See [CLI.md](docs/CLI.md#snag-run).

Proxies that terminate TLS need a CA, and a CI machine has none.
`snag run --ephemeral-ca` needs no setup: it makes a CA in memory for the
run (its key is never written), writes its root certificate to a fresh
temporary file and gives the command its path in `SNAG_CA_CERT`, whatever
the config. The file is removed when the run ends, also after SIGINT or
SIGTERM:

```sh
snag run --ephemeral-ca -c ci.yaml -- go test ./...
snag run --ephemeral-ca -c ci.yaml -- sh -c 'curl --cacert "$SNAG_CA_CERT" https://127.0.0.1:18443/health'
```

Go tests can also fetch the root through the client (`CA(ctx)`, then
`CertPool()`). Without `--ephemeral-ca`, `SNAG_CA_CERT` names the
persistent `root.pem` when the config has a terminating proxy.

[examples/ci.yaml](examples/ci.yaml) is a starting point. A GitHub Actions
job that builds snag from source and runs the tests through it:

```yaml
jobs:
  chaos:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env: { POSTGRES_PASSWORD: postgres }
        ports: ["5432:5432"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: zuhef/snag   # where your copy of snag lives
          path: snag-src
      - uses: actions/setup-go@v5
        with:
          go-version: "1.27.5"
      - name: Build snag
        run: cd snag-src && go build -o "$RUNNER_TEMP/snag" ./cmd/snag
      - name: Tests under chaos
        run: |
          "$RUNNER_TEMP/snag" run -c ci.yaml \
            --report snag-report.json --junit snag-junit.xml \
            -- go test ./...
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: snag-reports
          path: |
            snag-report.json
            snag-junit.xml
```

## Scenarios

A scenario chains rules over time: a named list of phases, each turning
some rules on (the other rules the scenario uses are off) and optionally
replacing fields of rules for that phase. The run executes in the
server, so a client that goes away cannot leave a phase half applied,
and every run ends by restoring the rules exactly as the config defines
them. `examples/scenario.yaml` holds this one:

```yaml
rules:
  - { name: pg-slow,     proxy: pg-main, enabled: false, actions: [ { pg_delay: { ms: 50 } } ] }
  - { name: pg-deadlock, proxy: pg-main, enabled: false, trigger: { percent: 10 }, actions: [ { pg_error: { preset: deadlock_detected } } ] }
  - { name: web-503,     proxy: web,     enabled: false, actions: [ { abort: { status: 503, retry_after_s: 2 } } ] }
scenarios:
  - name: db-brownout
    max_duration: 30m
    phases:
      - { name: baseline, duration: 30s }
      - { name: slow, duration: 2m, enable: [pg-slow], set: { pg-slow: { actions: [ { pg_delay: { ms: 2000 } } ] } } }
      - { name: storm, duration: 1m, enable: [pg-deadlock, web-503], set: { web-503: { trigger: { percent: 20 } } } }
      - { name: recovery }   # last phase without a duration: until stopped or max_duration
```

```
$ snag scenario start db-brownout --ttl 15m
scenario db-brownout started (run 3; 4 phases: 3m30s, then until stopped; expires in 15m)
+00:00  baseline (1/4)  30s
+00:30  slow (2/4)  2m  enable pg-slow
+02:30  storm (3/4)  1m  enable pg-deadlock, web-503
+03:30  recovery (4/4)  until stopped
^C
scenario db-brownout stopped after 3m41s; 3 rules restored
```

- CLI: `snag scenario ls|get|add|replace|rm|start|stop|status`; Ctrl-C of
  a foreground `start` stops the run, `--detach` returns at once (give it
  a `--ttl`). See [docs/CLI.md](docs/CLI.md#snag-scenario).
- CI: `snag run -c ci.yaml --scenario db-brownout -- go test ./...` starts
  the scenario before the command; a run still active when the command
  exits ends there and its rules are restored. `--report` and `--junit`
  list how each scenario run ended, phase by phase; that never changes
  the exit status.
- Go tests: `client.MustScenario(t, c, "db-brownout")` starts a run and
  stops it in `t.Cleanup`; without a `TTL` it gets 10 minutes, or the
  time left to the test's deadline.
- API: `/v1/scenarios`, `GET /v1/state` (`scenarios`, `scenario_rules`),
  a `scenarios` frame on the event stream, `snag log --scenario NAME`
  and the `snag_scenario_running` metric. See
  [docs/API.md](docs/API.md#scenarios).

Safety: a run is bounded by the scenario's `max_duration` and the start
`ttl`; `snag panic on` ends every run and restores its rules; `rules:` is
never written by a run, so `GET /v1/config` and `snag export` never show
a phase's values in place of the rules as written (the `scenarios:`
section, with any header values in `set`, is exported like rule actions);
a rule a scenario uses cannot have a `ttl` or
`expires_at`. Phase changes of all runs together are committed at most
four times a second, each with one rule compile (as for any rule change),
and every one bumps the version, so open connections pick up the new
parameters. Phase boundaries are wall-clock times from the start of the
run, so which request lands in which phase depends on timing: decisions
are deterministic for a given seed within a phase only.

Limits: up to 16 runs at once, and two running scenarios cannot use the
same rule; a definition cannot change while it runs; phases change rules
only, never proxies; runs are kept in memory and not resumed after a
restart; there are no parallel branches inside a scenario (run several
scenarios instead). The fields, checks and the rest of the semantics are
in [docs/CONFIG.md](docs/CONFIG.md#scenarios).

## Tracing with Jaeger

Jaeger receives OTLP/HTTP on port 4318. Start it with that port and its UI
published on loopback only, then start snag with `--otel` (export to
`http://127.0.0.1:4318`):

```sh
docker run --rm -d --name jaeger -p 127.0.0.1:4318:4318 -p 127.0.0.1:16686:16686 jaegertracing/jaeger
snag up -c snag.yaml --otel
```

`snag up` prints `Tracing: OTLP -> 127.0.0.1:4318/v1/traces`. Send
traffic through a proxy, then open `http://127.0.0.1:16686` and pick the
service `snag`. Each request is a span named after its method (gRPC: the
method, Postgres: `postgresql`, MySQL: `mysql`); a faulted one has
`snag.fault.injected=true`, `snag.rule` and `snag.action`, and one
`snag.fault` span event per action. A request that carried a
`traceparent` appears inside the caller's trace, and the upstream's spans
appear under snag's. `snag otel` shows what was sent, and `snag otel test`
sends one test span, and `snag log --trace TRACE_ID` lists the events of
one trace:

```
$ snag otel test
ok trace=1f0e6a8c62d4f0b9a3c5e7d9b1a2c3d4 status=200 dur=1.3ms
```

Only loopback endpoints are accepted unless each destination is named
with `--allow-remote-otel=HOST[:PORT]`. In a container, `127.0.0.1` is
the container's own loopback: export to a collector container by name,
as the commented `otel-collector` service in
[examples/docker/compose.yaml](examples/docker/compose.yaml) does. The
fields, sampling, propagation and the span attributes are in
[docs/CONFIG.md](docs/CONFIG.md#otel).

## Go client in tests

`pkg/client` talks to the control API. `client.FromEnv` reads `SNAG_API`
(default `http://127.0.0.1:8475`) and `SNAG_TOKEN`, falling back to the
token file of `snag up`. It also reads `SNAG_API_HOST`, an optional `Host`
header override (see
[Reaching the API through a port mapping](docs/API.md#reaching-the-api-through-a-port-mapping)). `client.WithFault` adds a rule (always enabled)
and returns a function that removes it again. `client.MustFault(t, c, rule)`
does the same and registers the removal with `t.Cleanup`.

```go
package checkout_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

func TestClientTimesOutOnSlowUpstream(t *testing.T) {
	c, err := client.FromEnv() // SNAG_API and SNAG_TOKEN, set by snag run
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	remove, err := client.WithFault(context.Background(), c, client.Rule{
		Name:    "slow-web",
		Proxy:   "web",
		Actions: []client.Action{{Delay: &client.DelayAction{MS: 2000}}},
		TTL:     client.TTL(time.Minute), // removed by the server even if the test dies
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	hc := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := hc.Get("http://127.0.0.1:18000/")
	if err == nil {
		resp.Body.Close()
		t.Fatal("request succeeded; want a client timeout")
	}
}
```

The `TTL` is a safety net: if the test binary is killed before `remove`
runs, the server still deletes the fault a minute later.

`client.Rule` and the other config types are aliases of the server's own
types, so every field in [docs/CONFIG.md](docs/CONFIG.md) is available.
Set `Enabled: true` on `Rule` literals you pass to `AddRule` (the zero
value means disabled). `WithFault` and `MustFault` enable the rule
themselves. Run `go doc github.com/zuhef/snag/pkg/client` for the full API,
including `PatchRule`, `SetRuleTTL`, `SetPanic`, `SetPanicFor`, `Stats`,
`Log` and the `Events` stream.

## Testcontainers (Go)

`modules/snagtc` starts snag in a Docker container from a Go test, with
[testcontainers-go](https://golang.testcontainers.org/), and hands back a
ready `pkg/client` client and the host addresses of the container's
proxies. It is a separate Go module,
`github.com/zuhef/snag/modules/snagtc`, and imports only `pkg/client`.

**Use it from a checkout.** There are no tagged releases yet, so the
module cannot be fetched by version. Point your `go.mod` at a checkout of
this repository (`../snag` below is an example path) and run
`go mod tidy`. Both `replace` lines are needed:
Go ignores the module's own `replace` of the repository root when the
module is a dependency.

```
require github.com/zuhef/snag/modules/snagtc v0.0.0 // placeholder; the replace lines decide

replace (
	github.com/zuhef/snag => ../snag
	github.com/zuhef/snag/modules/snagtc => ../snag/modules/snagtc
)
```

**Build the image.** The module has no default image. Build one in the
checkout and pass its tag to `Run`:

```sh
docker build -t snag:test .
```

The build arguments of [Container](#container) apply (`GO_IMAGE` and
`BASE_IMAGE`, for example for a mirror). Build the image from the same
checkout as the module: the module validates configs with its own copy of
snag's loader, and an image of another version can accept or refuse fields
differently. testcontainers' `WithDockerfile` does not build snag's
`Dockerfile`: testcontainers uses Docker's classic builder, and the
Dockerfile needs BuildKit.

```go
package snagtc_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/modules/snagtc"
	"github.com/zuhef/snag/pkg/client"
)

// Put snag between the code under test and Postgres, both on one Docker
// network, and make every statement fail with deadlock_detected for a
// minute. In a test, register testcontainers.CleanupContainer instead of
// the deferred calls and use client.MustFault.
func ExampleRun() {
	ctx := context.Background()
	nw, err := network.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer nw.Remove(ctx)

	pg, err := testcontainers.Run(ctx, "postgres:17-alpine",
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "example"}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)))
	defer testcontainers.TerminateContainer(pg)
	if err != nil {
		log.Fatal(err)
	}

	sn, err := snagtc.Run(ctx, "snag:test", // built with "docker build -t snag:test ."
		snagtc.WithConfigYAML([]byte(`
version: 1
seed: 7
proxies:
  - name: pg
    protocol: pg
    listen: 0.0.0.0:15432
    upstream: db:5432
    allow_remote: true
`)),
		network.WithNetwork([]string{"snag"}, nw),
	)
	defer testcontainers.TerminateContainer(sn)
	if err != nil {
		log.Fatal(err)
	}

	remove, err := client.WithFault(ctx, sn.Client(), client.Rule{
		Name: "deadlock", Proxy: "pg",
		TTL:     client.TTL(time.Minute),
		Actions: []client.Action{{PGError: &client.PGErrorAction{Preset: "deadlock_detected"}}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer remove()

	ep, err := sn.ProxyEndpoint("pg") // e.g. 127.0.0.1:32771
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("connect the code under test to", ep)
}
```

If a container was created but a later step failed, `Run` returns the
container with the error and does not remove it, so in a test register
`testcontainers.CleanupContainer(t, sn)` before checking the error.

**What runs.** `Run` copies the config to `/etc/snag/snag.yaml` and runs
`snag up -c /etc/snag/snag.yaml --no-ui --api 0.0.0.0:8475
--allow-remote-api` (with `--seed N` from `WithSeed`, then
`--ephemeral-ca` and one `--ca-permit NAME` per permit from
`WithClientTLS`). It publishes the API port and every proxy port on one
host address, copies the token that snag generates out of the container
through the Docker API, and waits (60 seconds by default,
`WithStartupTimeout`) until the API answers and every enabled proxy
listens. A container that exits, a proxy that fails to listen, a
rejected token (401), a refused `Host` header (421) and a lockout (429)
end the wait at once; most errors carry the end of the container's log.

**Config rules.** `WithConfigYAML`, `WithConfigFile` or `WithConfig` sets
the config, which is checked on the host with snag's own loader before
Docker is contacted. Without one, snag runs with no proxies.

- Every proxy listens on `0.0.0.0:PORT` with `allow_remote: true`. The
  module refuses a loopback `listen` (the container's own loopback cannot
  be reached through a published port) and any other address that is not
  a wildcard, and snag refuses a non-loopback `listen` without
  `allow_remote: true`. Prefer `0.0.0.0` to `[::]`, which fails to listen
  when the container has IPv6 disabled.
- The published ports come from the config: every proxy's listen port,
  disabled proxies included, plus the ports of `WithProxyPorts`. Port 0
  and the API port 8475 cannot be published, and at most 64 ports are
  (`MaxPublishedPorts`).
- Paths in the config are read inside the container. `tls.ca_file` must
  be an absolute path there: `WithAsset(hostPath, "ca.pem")` copies a file
  to `/etc/snag/snag-files/ca.pem`, and the config names that path. That
  directory is also the container's
  [files root](docs/CONFIG.md#files-root), so a mock route's `body_file`
  names an asset by its relative path (`ca.pem`). An asset is read once, when the option is applied, and is at most 8 MiB;
  at most 256 assets and 64 MiB in total. `Run` holds the config and the
  assets in memory until they are copied, which peaks near 80 MiB with the
  largest inputs. `log.file` must be writable by the image's user, for
  example under `/var/lib/snag`.

**Accessors** of the returned `*snagtc.Container`:

- `Client()`: the ready client, which sends the token and the `Host`
  header the API expects; nil when `Run` failed before snag was ready.
  Close event streams from `Client().Events` yourself.
- `APIURL()`: the URL the client dials, for example
  `http://127.0.0.1:32770`.
- `HostMode()`: `HostLoopback`, `HostGateway` or `HostRemote` (below).
- `Seed()`: the seed snag reported when it became ready. `WithSeed`
  overrides the config's `seed`; with 0 or no seed, snag picks a random
  one, and `Seed()` returns it.
- `ProxyEndpoint(name)`: the host address of a config proxy
  (`ErrUnknownProxy` for another name). `MappedEndpoint(port)`: the host
  address of a config proxy's port or of a port given to
  `WithProxyPorts` (`APIURL()` gives the API's). (`PortEndpoint` is testcontainers' own method.)
- `TokenEnv(dir)`: writes the token to `dir/snag/token` (mode 0600, in a
  0700 directory) and returns `SNAG_API=<APIURL>`,
  `SNAG_API_HOST=127.0.0.1:8475` and `XDG_STATE_HOME=<dir>` for the snag
  CLI or TUI. The lines hold no token, so they can be logged. `dir` must
  be an absolute path to an existing directory, such as one from
  `t.TempDir()`, and an existing `dir/snag` must be a real directory owned
  by the current user, without group or other permissions. It works only
  in loopback mode (`ErrNotLoopback`) and not after `Terminate`
  (`ErrTerminated`).
- `CACertPool(ctx)`: the root of the container's local CA as an
  `*x509.CertPool`, for `tls.Config.RootCAs` (needs `WithClientTLS`;
  see Proxies that terminate client TLS below; `ErrTerminated` after
  `Terminate`). It fails when the `local CA loaded` record is not in the
  first 64 KiB of the log the Docker daemon still holds, and on a
  container created with a TTY, whose log is not framed.
- `Terminate(ctx)` removes the container and releases the client's idle
  connections; it is safe on a nil `*Container`. `*Container` is a
  `testcontainers.Container`, so `testcontainers.CleanupContainer` works.

**Host modes.** Every port is published on one address, chosen from how
testcontainers reaches the Docker daemon:

- Loopback: a loopback published host, with either a local daemon and
  the test not itself in a container, or a `DOCKER_HOST` on loopback.
  Ports are bound to `127.0.0.1`.
- Gateway: the test itself runs in a container on a local daemon. Ports
  are bound to the Docker bridge gateway address, where every container on
  that Docker host and every local user of it can reach the API and the
  proxies, and the token crosses the bridge in clear text. It needs
  `WithAllowGatewayHost()`; without it `Run` fails before any container
  is created.
- Remote: any other Docker host. Ports are bound to its address when that
  is an IP literal, otherwise to all its interfaces; they are reachable
  from the network and the token crosses it in clear text. It needs
  `WithAllowRemoteHost()`. An unspecified Docker host address (`0.0.0.0`,
  `::`) is refused: set `TESTCONTAINERS_HOST_OVERRIDE` to a concrete
  address.

The host mode is settled after the module's options and the config are
checked but before any other customizer runs and before the image is
checked, so on a gateway or remote host a missing opt-in is reported
before a missing image. A loopback
published host with a daemon that is not local (for example
`TESTCONTAINERS_HOST_OVERRIDE=localhost` with a remote daemon) is refused
too. A `DOCKER_HOST` on `127.0.0.1` or `localhost` that tunnels to
another machine looks local and cannot be detected: set
`TESTCONTAINERS_HOST_OVERRIDE` to that machine's address.

**Refused setups.** Other testcontainers customizers passed to `Run` are
applied after the module's options. The module refuses:

- `testcontainers.WithReuseByName` (a reused container would start
  without the module's checks) and `testcontainers.WithNoStart` (`Run`
  waits for snag);
- files from `testcontainers.WithFiles` that land on a path the module
  manages (`/etc/snag/snag.yaml`, `/etc/snag/snag-files`,
  `/var/lib/snag`), anything under one or one of their parents (a host
  directory lands under its own name in the parent of its target): use
  `WithConfig*` and `WithAsset`;
- mounts, tmpfs included, on `/etc/snag`, anything under it or one of its
  parents;
- a changed command or entrypoint, `SNAG_*` variables other than
  `SNAG_PRINT_TOKEN` (and the `SNAG_TOKEN` of `WithToken`), a changed or
  missing `XDG_STATE_HOME`, host or container networking,
  `PublishAllPorts` and port bindings on another address;
- with `WithToken`, an environment that lost `SNAG_TOKEN` or holds a
  different one.

These checks catch mistakes; they are not a sandbox. A volume on the
state directory `/var/lib/snag` is allowed. A token file left on it by an
earlier run is handled: snag listens before it writes its new token, so
`Run` may read the old file first, and after a 401 it reads the file once
more (not with `WithToken`).

**Runtime proxies.** Published ports are fixed when the container is
created. A proxy added at run time with `Client().AddProxy` is reachable
from the host only on a port of the config or of `WithProxyPorts`, and it
must listen on `0.0.0.0` with `allow_remote: true`; `MappedEndpoint(port)`
gives its host address.

**Proxies that terminate client TLS.** `WithClientTLS(permit ...string)`
runs snag with `--ephemeral-ca` (see [Ephemeral CA](#ephemeral-ca)), so
proxies with `tls.client: terminate` (`pg.client_tls` or
`mysql.client_tls: terminate` on `pg` and `mysql` proxies) present
certificates signed by a CA that lives in the container's memory. Give
them `cert_names: [localhost, 127.0.0.1]`: the test dials the mapped
port on `127.0.0.1`. A config with such a proxy needs `WithClientTLS`,
unless a volume at `/var/lib/snag` holds a local CA created by the
image's own user, for example with
`docker run --rm -v VOL:/var/lib/snag <image> cert init`; `CACertPool`
does not apply then: read the root with `Client().CA(ctx)` and
`CertPoolExpect` with the fingerprint `cert init` printed. The option
does not change the returned client: the control API stays plain HTTP.
Each permit adds a `--ca-permit`; the module never passes
`--ca-allow-real-names`, so snag accepts only names under `localhost`,
`test`, `example` and `invalid` and loopback ranges, and refuses the
rest at start (`Run` fails with the container's log). A client in the
Docker network verifies snag by a network alias such as `snag.test`,
given to `network.WithNetwork`, to `WithClientTLS` and to `cert_names`
(a single label such as `snag` cannot be permitted). `CACertPool(ctx)`
fetches the root from `GET /v1/ca` and checks its fingerprint against
the `local CA loaded` record in the container's log: that catches a
client talking to the wrong snag, and is not a security boundary. In
gateway mode, and in remote mode unless the Docker host is a name under
`localhost`, `test`, `example` or `invalid` that is permitted and
listed, the address the test dials is not a certificate name, so set
`tls.Config.ServerName` to `localhost`. In gateway and remote mode the
token and the root always cross the bridge or network in clear text, so
anyone on that path can already reconfigure snag: treat the whole setup
as untrusted, whatever the certificates verify.

**Restarts.** Stopping and starting the container is not supported: snag
starts with a new token and maybe new ports. To make snag unavailable for
a while, disable a proxy or use panic mode.

**Security.**

- The token is generated by snag in each container and copied out through
  the Docker API. It is never put in the environment, the command, labels
  or logs, and it is scrubbed from errors and from the log tails they
  carry; printing a `Container` does not show it. `WithToken` puts a token
  of your choosing in the container's environment, where `docker inspect`
  shows it; prefer the generated one.
- Ports are bound only to the address of the host mode (`127.0.0.1` in
  loopback mode; all interfaces in remote mode when the Docker host is a
  name, not an IP).
- From the host, the API is reached through its mapped port, with the
  `Host: 127.0.0.1:8475` header the module's client sends (see
  [Reaching the API through a port mapping](docs/API.md#reaching-the-api-through-a-port-mapping));
  the dashboard is off. Inside Docker, snag listens on `0.0.0.0:8475` with
  `--allow-remote-api`, so every container on its networks can connect;
  the token is still required, and the `SECURITY WARNING` snag logs at
  start is expected.
- Failed token attempts from addresses other than the container's own
  loopback share one failed-attempt bucket. The test's client reaches snag
  through Docker's port forwarding, so any sibling container or local user
  of the Docker host, and in remote mode anyone who can reach the
  published API port, can lock the test client out with wrong tokens;
  `Run` then reports HTTP 429.
- `allow_remote: true` also turns off the DNS-rebinding `Host` guard of
  `http` proxies: while the test runs, a web page in a browser on the same
  machine could reach upstream responses through a published proxy port.
  Keep upstreams in tests to test data.
- testcontainers' own helper containers are outside the module's control.
  Ryuk, its cleanup container, mounts the Docker socket and publishes its
  port on all interfaces; `testcontainers.WithHostPortAccess` starts an SSH
  sidecar, also on all interfaces. On hosts attached to untrusted networks
  set `TESTCONTAINERS_RYUK_DISABLED=true` (remove leftover containers with
  `docker rm`) and run upstreams as containers on a shared network.

**Portability.** The module is tested only on Linux with Docker Engine.
Docker Desktop on macOS and Windows, Podman and rootless Docker are
untested.

**The module's own tests:**

```sh
bash scripts/modules.sh
SNAG_TEST_IMAGE=snag:test bash scripts/integration.sh
```

`scripts/modules.sh` builds the module (like every module under
`modules/`), vets it with and without the
`integration` build tag, runs its unit tests with `-race` and runs
govulncheck at a pinned version. `scripts/integration.sh` runs the
end-to-end tests of `test/integration` first (they need Postgres and
MySQL, see [Build from source](#build-from-source)), then the tests of
`modules/mysqldrivers`, then the module's Docker tests
when `docker info` answers; otherwise it prints `integration.sh: skipping
modules/snagtc (no Docker daemon)`. Without `SNAG_TEST_IMAGE` the Docker
tests skip and the script prints a line starting `integration.sh: Docker
tests SKIPPED` on stderr. The tests use these images:

- the snag image named by `SNAG_TEST_IMAGE`;
- `postgres:17-alpine` for the Postgres test, which skips when the image
  is not present locally (it is never pulled);
- testcontainers' Ryuk image, which testcontainers starts (and pulls when
  it is missing) unless `TESTCONTAINERS_RYUK_DISABLED=true`.

Its helper images (a test upstream and a fake snag) are built `FROM
scratch` from Go programs in `modules/snagtc/testdata`, compiled by the
test, and removed when the tests end.

## Container

The repository has a `Dockerfile` and a Compose example in
[examples/docker/](examples/docker/). No image is published: build it
yourself.

```sh
docker build -t snag .
# or from exactly what is committed, without local changes:
git archive HEAD | docker build -t snag -
```

The build stage and the final image (`gcr.io/distroless/static-debian12`,
`nonroot`) are pinned by digest. The image holds one static binary, has no
shell, runs as user and group 65532, exposes no ports and declares no
volumes. Build arguments: `VERSION` (what `snag version` reports),
`GO_IMAGE` and `BASE_IMAGE` (to swap the pinned images, for example for a
mirror).

The default command is `snag up -c /etc/snag/snag.yaml --no-ui`, and the
built-in `/etc/snag/snag.yaml` has no proxies: mount your own config over
it. The state directory is `/var/lib/snag` (`XDG_STATE_HOME`, mode 0700),
so the token file is `/var/lib/snag/snag/token`. A new token is generated
each time the container starts, unless `SNAG_TOKEN` is set.

The image's `HEALTHCHECK` runs `snag health` every 10 seconds: healthy
when the control API answers and every enabled proxy is listening. If you
move the API off port 8475, set `SNAG_API` (for example
`http://127.0.0.1:9000`) in the container's environment so that the health
check and `docker exec` commands find it. The image also sets
`SNAG_PRINT_TOKEN=0`, so the `Dashboard:` line in `docker logs` shows
`<token>` instead of the token.

### Compose example

```sh
cd examples/docker
docker compose up -d
docker compose exec snag snag preset apply deadlock_detected --proxy pg --ttl 5m
docker compose exec snag snag log --follow
```

The app container reaches Postgres through snag (`snag:15432`). The proxy
listens on `0.0.0.0` inside the container with `allow_remote: true`, so
other containers on the same network can connect to it. The one published
port is bound to `127.0.0.1`.

- **Publish ports as `127.0.0.1:PORT:PORT` only.** Docker writes its own
  firewall rules for published ports, so a bare `PORT:PORT` is reachable
  from other machines even when the host firewall blocks that port.
- **Bridge networks only.** Never `network_mode: host`: it puts every
  proxy listening on `0.0.0.0` on the host's interfaces.
- **Drive snag with `docker compose exec`.** The control API stays on the
  container's own loopback interface, and the CLI inside the container
  finds the token file itself. Anything that shares the container's network
  namespace (a `docker exec`, a container with `network_mode: service:snag`,
  another container in the same Kubernetes pod) counts as loopback and can
  reach the API.
- **`init: true`** gives the container an init process that reaps child
  processes, which matters for `snag run` (it starts a command).
- **Read-only root filesystem.** Add `read_only: true` and keep the state
  directory in memory with a `tmpfs` entry
  `/var/lib/snag:uid=65532,gid=65532,mode=0700`. Both are in the example,
  commented out.
- **HAR downloads.** Download a capture to the host with
  `docker compose exec -T snag snag capture download NAME -o - > app.har`
  (`-T`: no terminal, so the bytes are not changed). snag writes no HAR
  file in the container, which suits a read-only root filesystem. The
  shell's redirect creates `app.har` with your umask, not 0600: create it
  private first (`umask 077`) when it may hold bodies.
- **Upstreams.** snag in a container reaches other containers by service
  name. A service on the host's own loopback interface is not reachable as
  `127.0.0.1` from inside the container; use `host.docker.internal`
  (Docker Desktop, or `extra_hosts: ["host.docker.internal:host-gateway"]`
  on Linux) and make that service listen on an address the container can
  reach.

### Control API from the host

The Compose example has a commented block that serves the API on
`0.0.0.0:8475` with `--allow-remote-api` and publishes it on
`127.0.0.1:8475`. Read this before you turn it on:

- The API becomes reachable from every container on the same network,
  including the application under test, not only from the host. Prefer
  `docker compose exec`, or put snag's API on a network of its own.
- The example block requires `SNAG_TOKEN`, at least 32 characters, for
  example from `openssl rand -hex 24`. Anyone who can run `docker inspect` or
  `docker compose config`, or read `/proc/1/environ` in the container, can
  read it, and every process started with `docker exec` inherits it.
- Publish the same port on both sides (`127.0.0.1:8475:8475`). The API
  checks the port in the `Host` header, so a remapping such as
  `18475:8475` is refused, unless the client sends the API's own port
  with `--api-host 127.0.0.1:8475` (`SNAG_API_HOST`, or
  `client.WithHostHeader` in Go). The dashboard needs the same port.
- Instead of `SNAG_TOKEN` (leave the `environment:` lines commented),
  you can use the generated token: create a
  private directory (`mkdir -m 700 snag-state`), mount it as
  `./snag-state:/var/lib/snag`, and run the container as your own user
  with `user: "${SNAG_UID:?}:${SNAG_GID:?}"`, started as
  `SNAG_UID=$(id -u) SNAG_GID=$(id -g) docker compose up -d`. The token is
  then in `snag-state/snag/token` on the host, and
  `XDG_STATE_HOME=$PWD/snag-state` points the host CLI at it.
- From the host: `SNAG_API=http://127.0.0.1:8475 snag rule ls` with the
  same `SNAG_TOKEN`. For the dashboard, also drop `--no-ui` from the command
  and open `http://127.0.0.1:8475/auth?t=<token>`.
- Other containers cannot use the snag CLI against `http://snag:8475`:
  the CLI only talks to loopback addresses, and the API refuses host names
  in `Host`. Drive faults from the host, with `docker compose exec`, or
  from Go with `client.WithAllowRemote()` and an IP-literal URL on the same
  port.
- Wrong tokens sent from other containers or the host cannot lock out
  clients inside the container (`docker exec`, the health check): those
  have a failed-attempt bucket of their own (see
  [Limitations](#limitations)). This does not hold for anything that
  forwards to snag over the container's loopback interface, such as a
  service-mesh sidecar, `kubectl port-forward` or a relay in the same
  network namespace: that traffic counts as local.

`bash scripts/docker-smoke.sh` builds the image and checks it against a
running Docker daemon (user, ports, volumes, health check, the state
directory's mode, that the token stays out of `docker logs`, and the remote
API checks). It is manual: no CI job runs it. When the default build image
cannot reach the Go module proxy, pass extra `docker build` arguments in
`SNAG_SMOKE_BUILD_ARGS`.

## Instruction file for automated clients

[internal/skill/SKILL.md](internal/skill/SKILL.md) is a short instruction
file for tools that drive snag on a user's behalf: how to add faults that
remove themselves (`--ttl`), how to clean up, and what never to do with
the token, a shared instance or the local CA. It is built into the
binary:

```sh
snag skill print                      # print it
snag skill install --dir DIR          # write DIR/snag/SKILL.md
```

`install` refuses to replace a different existing file unless `--force`
is given. A symbolic link at `DIR/snag` or `DIR/snag/SKILL.md`, or
anything there that is not a directory or regular file, is refused even
with `--force`.

## Local CA

A proxy that serves TLS to its clients needs a certificate those clients
trust. snag makes those certificates with a certificate authority (CA)
that lives on your machine and that you create yourself:

```sh
snag cert init                        # create it; prints how to trust it
snag cert export -o snag-ca.pem       # a copy of the root certificate to trust
snag cert status                      # path, fingerprint, expiry, permitted names
snag cert rm                          # delete it; prints how to untrust it
```

The CA is a root certificate, which is what programs trust, and an
issuing intermediate whose key signs a certificate for each proxy. Both
are ECDSA P-256. The root's key signs the intermediate once and is then
thrown away, so it never reaches the disk. The intermediate cannot sign
another CA. Proxy certificates are valid for 7 days, renewed after 3,
and kept in memory only. Only `snag cert init` and `snag cert ensure`
create a persistent CA; `snag up` and `snag run` never do. They can
instead use a CA that lives only in memory, see [Ephemeral CA](#ephemeral-ca) below.

**Files.** The CA lives in `$XDG_STATE_HOME/snag/ca`, or
`~/.local/state/snag/ca` when `XDG_STATE_HOME` is unset or not an
absolute path:

| File | Content |
|---|---|
| `root.pem` | the root certificate: the file you trust (`snag cert export` prints it) |
| `ca.pem` | the intermediate certificate |
| `ca-key.pem` | the intermediate's private key (PKCS#8, unencrypted) |

The directory has mode 0700 and the files 0600, created exclusively. snag
refuses a state directory that is a symlink, belongs to another user or is
writable by group or others. When it loads the CA it refuses a symlink, a
file of another user, a file with more than one hard link, a file over
64 KiB, a `ca-key.pem` readable by group or others (with a `chmod 600`
hint), a chain whose parts do not belong together and a CA outside its
validity. The key never leaves snag: it is not in any API response,
event, log line, export or error.

**Permitted names.** The root and the intermediate carry critical name
constraints, so the CA can sign only certificates for:

- `localhost` and every name under it, `127.0.0.0/8` and `::1/128`,
  always;
- the names given with `--permit` when the CA is created (at most 32):
  a DNS domain, which covers its subdomains, or an IP range (an IPv4
  prefix of at least /8, an IPv6 prefix of at least /64; a bare address
  is one host). Names are compared without regard to case.

URI and email names are limited to the reserved domain `invalid`, so the
key cannot sign those either. snag also refuses to issue a proxy a
certificate for a name outside this set itself, so the limit holds even
for clients that ignore name constraints.

`test`, `example` and `invalid` (with their subdomains) and loopback
ranges are reserved names that no real host uses, and are accepted as
they are. Every other name, such as `local`, `home.arpa`, `corp.internal`,
`example.com`, `10.0.0.0/8` or `192.168.1.0/24`, is a name real hosts
use: if `ca-key.pem` leaked, it could impersonate them. It is refused
unless you pass `--allow-real-names`, and with the flag snag prints a
warning for each such name:

```
$ snag cert init --permit local
snag: --permit "local": refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root. Pass --allow-real-names to accept the risk.
$ snag cert init --permit local --allow-real-names
warning: this CA can sign certificates for local and its subdomains
...
```

A single label other than the reserved ones (and `local` or `alt`, which
need the flag) is refused even with `--allow-real-names`, because it
would cover a whole top-level domain. snag has no public-suffix list:
`--permit co.uk --allow-real-names` is accepted, with its warning.

**Lifetime.** `--valid-for` sets the CA's lifetime: 8760h (one year) by
default, 24h to 43800h. `snag cert status` shows the expiry. When the CA
expires, proxies cannot get new certificates; create a new one with
`snag cert init --force`.

**Scripts.** `snag cert ensure` creates the CA when there is none and
otherwise exits 0 only when the existing one loads, has at least
`--min-remaining` (default 720h) left and permits every `--permit`. It
never replaces a CA.

**Rotation.** `snag cert init --force` makes a new CA and replaces the old
one with two renames. It prints the old root's fingerprint, because the
old root stays trusted wherever you added it until you remove it there,
and the commands to remove it. Running snag instances switch to the new
CA at each proxy's next handshake (checked at most once a minute).
Proxies whose names the new CA does not permit keep their current
certificate (at most 7 days) and report the problem in their status.
Between the two renames there is a short moment with no CA; an instance
that checks then logs a warning, keeps its current certificates and
picks up the new CA at its next check.

**Removal.** `snag cert rm` asks for confirmation (or takes `--yes`),
deletes the three files and the directory, and prints the root's
fingerprint and the commands to untrust it. It deletes a key with loose
permissions or a broken file too, and refuses only symlinks and entries
of another user. Running snag instances stop issuing certificates at each
proxy's next handshake (checked at most once a minute); certificates
already issued stay valid for at most 7 days; restart snag to stop
serving them at once.

**Leftovers.** A crash during `snag cert init` can leave a copy of the CA,
key included, in a `ca.tmp-*` or `ca.prev-*` directory next to `ca`.
`snag cert init`, `ensure` and `rm` remove such directories of yours and
say so; `snag cert status` lists them and exits 1:

```
warning: leftover CA copy at /home/me/.local/state/snag/ca.prev-1a2b3c (contains a private key); run snag cert rm or snag cert init to remove it
```

<a id="ephemeral-ca"></a>
**Ephemeral CA.** `snag up --ephemeral-ca` and `snag run --ephemeral-ca`
make a new CA in memory for that process instead, with the same chain,
constraints and one-year lifetime. Its key is never written anywhere, the
persistent CA is neither read nor created, and every start makes a
different CA. `--ca-permit NAME` (repeatable) and `--ca-allow-real-names`
widen it with the rules of `--permit` and `--allow-real-names` above;
they need `--ephemeral-ca`. `snag up` prints its fingerprint
(`Local CA: sha256 ...`) and logs it once as `local CA loaded`. Clients
of a running instance get its root, and can pin that fingerprint, from
the control API:

```sh
snag up -c snag.yaml --ephemeral-ca
snag cert export --from-api --expect-sha256 <fingerprint> -o snag-ca.pem
snag cert status --from-api
```

`snag cert export --from-api` reads `GET /v1/ca`, which returns the root
certificate, its fingerprint, validity and permitted names, never a key,
for an ephemeral CA and for the persistent one alike; see
[docs/API.md](docs/API.md#local-ca). In Go, the client's `CA(ctx)` and
`CertPool()` or `CertPoolExpect(fingerprint)` give the pool to trust.
`snag run --ephemeral-ca` also writes the root to a temporary file for
its command, see [CI: snag run](#ci-snag-run).

See [docs/CLI.md](docs/CLI.md#snag-cert) for every flag and exit code.

## Trusting the local CA

snag never installs or removes certificates in trust stores. Trust the
root per application where you can: it then reaches only the programs you
start that way. Every command below starts from a copy of the root:

```sh
snag cert export -o snag-ca.pem
```

For a `--ephemeral-ca` instance there are no files: use
`snag cert export --from-api -o snag-ca.pem` instead, or `$SNAG_CA_CERT`
in a command `snag run` starts.

Anyone who obtains `ca-key.pem` can impersonate the permitted names to
programs that trust this root. Do not sync or back up
`~/.local/state/snag/ca`. Untrust the root (below) when you stop using
it, and after `snag cert rm` or `snag cert init --force`.

**Per application.** Each of these was checked on Linux against a TLS
server with a certificate from a snag CA: the client accepted the server
with this setting and refused it with the root of another CA.

| Client | Trust the root | Checked with |
|---|---|---|
| curl | `curl --cacert snag-ca.pem https://localhost:8443/` | curl 8.5 (OpenSSL 3.0) |
| Node.js | `NODE_EXTRA_CA_CERTS=snag-ca.pem node app.js` (adds to Node's roots) | Node 22 |
| Python requests | `REQUESTS_CA_BUNDLE=snag-ca.pem python app.py` (replaces requests' bundle) | requests 2.34, Python 3.13 |
| OpenSSL-based tools | `SSL_CERT_FILE=snag-ca.pem ...` | `openssl s_client`, OpenSSL 3.0 |
| Go programs on Linux | `SSL_CERT_FILE=snag-ca.pem ./app` | Go 1.27 `net/http` |
| libpq (psql and drivers built on it) | `psql "host=localhost port=5433 sslmode=verify-full sslrootcert=snag-ca.pem"` | psql 16 (verify-ca and verify-full) against snag's `pg` proxy with `client_tls: terminate`; psycopg 3.3 with libpq 18 (verify-full) against snag's pg relay code with the proxy's client TLS config |
| node-postgres | `postgresql://...@localhost:5433/db?sslmode=verify-full&sslrootcert=snag-ca.pem` | node-postgres 8.23, Node 22, verify-full, against snag's pg relay code with the proxy's client TLS config |
| pgJDBC | `jdbc:postgresql://localhost:5433/db?ssl=true&sslmode=verify-full&sslrootcert=snag-ca.pem` | pgJDBC 42.7.15, OpenJDK 21, verify-full, against snag's pg relay code with the proxy's client TLS config |
| mysql and MariaDB clients | `mysql --host=localhost --protocol=TCP --port=13306 --ssl-mode=VERIFY_IDENTITY --ssl-ca=snag-ca.pem`; `mariadb --host=localhost --protocol=TCP --port=13306 --ssl --ssl-ca=snag-ca.pem --ssl-verify-server-cert` | mysql 8.0 and MariaDB 11.4 clients against snag's `mysql` proxy with `client_tls: terminate` |
| Java | `keytool -importcert -noprompt -alias snag-ca -file snag-ca.pem -keystore snag-truststore.p12 -storepass changeit`, then `java -Djavax.net.ssl.trustStore=snag-truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit ...` | OpenJDK 21 |
| grpc-go | `credentials.NewClientTLSFromFile("snag-ca.pem", "")` | grpc-go 1.85 |

`SSL_CERT_FILE` replaces the default CA bundle file of OpenSSL and Go
rather than adding to it, so roots that live only in that file are no
longer trusted; both still read the system certificate directory (Go:
`/etc/ssl/certs` and `/etc/pki/tls/certs`) unless `SSL_CERT_DIR` is set.
Java's `-Djavax.net.ssl.trustStore` likewise replaces the JDK's default
trust store for that run. On macOS and Windows, Go 1.27 also reads
`SSL_CERT_FILE` for programs whose `go.mod` says `go 1.27` or later, but
there it replaces the system trust store entirely: the program trusts
only the roots in that file, so every public HTTPS host fails.
`GODEBUG=x509sslcertoverrideplatform=0` keeps the system trust store and
ignores the variable (not checked). To untrust, delete your copies
(`snag-ca.pem`, `snag-truststore.p12`) and unset the variables that
point at them, after the system-wide removals below: the Fedora/RHEL one
reads `snag-ca.pem`.

**System-wide.** The Debian/Ubuntu and Fedora/RHEL commands make the
programs that use the system bundle (OpenSSL's default paths, curl, Go)
trust the root for every user on the machine; the macOS and Windows ones
the programs of your user that use the login keychain or your Root
store; Firefox only that Firefox profile. Programs with a store of their
own (Node by default, Python requests through certifi) still need the
per-application setting above; Firefox needs its own import (last row
below).
snag only prints them; run them yourself. Only the
Debian/Ubuntu commands were checked, as root in an Ubuntu 24.04
container: before them a certificate from the CA did not verify against
the system bundle (`/etc/ssl/certs/ca-certificates.crt`) or OpenSSL's
default paths, after adding it did, and after removing it did not again.

| System | Trust | Untrust | Checked |
|---|---|---|---|
| Debian, Ubuntu | `sudo cp snag-ca.pem /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates` (the name must end in `.crt`) | `sudo rm /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates --fresh` | yes |
| Fedora, RHEL | `sudo trust anchor snag-ca.pem` | `sudo trust anchor --remove snag-ca.pem` (needs your copy of the root) | no |
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db snag-ca.pem` | `security delete-certificate -t -c "CN" ~/Library/Keychains/login.keychain-db` | no |
| Windows | `certutil -user -addstore Root snag-ca.pem` | `certutil -user -delstore Root "CN"` | no |
| Firefox (its own store) | Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import | delete the root named CN there | no |

`CN` is the root's common name, `snag local CA` followed by 8 hex digits,
as `snag cert status` shows it under `subject`; `snag cert rm` and
`snag cert init --force` print these commands with the name filled in,
and when the name can no longer be read they say so instead.

## Security model

snag can reconfigure itself to open listeners and forward to arbitrary
hosts, so its control API is locked to the local user by default.

- **Loopback only.** The control API listens on `127.0.0.1:8475` unless
  `api.listen` or `--api` says otherwise. A non-loopback address is refused
  unless `snag up --allow-remote-api` is given, in which case a warning is
  logged. Proxy listeners must also be loopback addresses unless the proxy
  sets `allow_remote: true`; a proxy listener that still ends up on a
  non-loopback address is refused. A bare `:port` always means
  `127.0.0.1:port`. `localhost` binds `127.0.0.1` only (proxy listeners
  bind it without resolving the name, so a hosts file or DNS answer
  cannot move them to another address), and the CLI, TUI
  and Go client connect to `127.0.0.1` when the API host is `localhost`
  instead of resolving it. On dual-stack hosts `localhost` resolves to
  `::1` first, where another local user could listen on snag's port and
  collect the token.
- **Token.** `snag up` uses `SNAG_TOKEN` if it is set (that token is not
  written anywhere). Otherwise it generates 32 random bytes (43 base64url
  characters) and writes them to `$XDG_STATE_HOME/snag/token`, or
  `~/.local/state/snag/token` when `XDG_STATE_HOME` is unset. The directory
  is created with mode 0700 and the file is written atomically with mode
  0600. snag refuses a token directory that is a symlink, owned by another
  user or writable by group or others. The file is written only after the
  API port is bound. A `snag up` that fails to start (for example because
  snag already runs on that port) leaves the running instance's token file
  alone. The last instance to start owns the file. Client commands refuse a token file
  whose permissions are looser than 0600. Tokens are compared in constant time and
  never logged. The only place the token is printed is the `Dashboard:`
  line of `snag up` on stdout, and with `SNAG_PRINT_TOKEN=0` (set in the
  container image) not even there. With `--allow-remote-api`, a token from
  `SNAG_TOKEN` must be at least 32 characters.
- **Requests.** Every endpoint except `GET /auth` needs
  `Authorization: Bearer <token>` or a dashboard session cookie. The `Host`
  header must be `127.0.0.1`, `localhost` or `[::1]` with the API port,
  otherwise the response is 421. This blocks DNS rebinding. State-changing
  requests and WebSocket upgrades with an `Origin` header other than
  `http://<that host>` get 403. Request bodies are limited to 1 MiB,
  headers to 64 KiB, and every response carries a strict
  Content-Security-Policy and `X-Frame-Options: DENY`. Wrong tokens are
  rate limited (429).
- **Dashboard login.** `GET /auth?t=<token>` checks the token, sets the
  cookie `snag_session` (random 256-bit session ID; `HttpOnly`,
  `SameSite=Strict`, `Path=/`, no expiry, so it ends with the browser
  session) and answers `303` to `/`, so the token leaves the address bar.
  Browsers send cookies to every port of a host, so any other service on
  `127.0.0.1` that the browser visits receives `snag_session`. The cookie
  alone therefore only loads the dashboard page. The API (`/v1`,
  `/metrics` and the event stream) also needs a second random value, the
  session key, which `/auth` puts only in the redirect's fragment
  (`/#session_key=...`, never sent to any server). The dashboard keeps it
  in `localStorage`, which browsers scope by port, removes it from the
  address bar and sends it with every request (`X-Snag-Session-Key`, or
  the `session_key` query parameter of the WebSocket upgrade). Requests
  authenticated by cookie must also send `X-Snag-CSRF: 1` to change
  anything. The dashboard does both. `/auth` refuses requests that
  a browser marks as subresource loads (images, scripts, fetches), so other
  pages cannot use it to guess tokens or to exhaust the login rate limit.
- **Dashboard origin.** The dashboard's origin, `http://127.0.0.1:<port>`,
  also belongs to whatever listened on that port before snag, for example
  another local user's server while snag was down. Such a page could leave
  long-lived cache entries (asset names are predictable) or a service
  worker that would run inside the real dashboard. Three measures handle
  this:
  - A successful login (`/auth`) and dashboard 401s send
    `Clear-Site-Data: "cache", "storage"`, which drops the origin's cached
    responses and service workers. It does not clear cookies. 401s for
    requests the browser marks as coming from another site or another
    local port (`Sec-Fetch-Site: cross-site` or `same-site`) do not send
    it: the session cookie is never sent on those, so any web page could
    otherwise wipe the dashboard's session key and sign it out.
  - Service worker script fetches get a 404 with the same header. That
    removes a worker at its next update check, which browsers run when
    the worker handles a page load.
  - `index.html` loads its scripts and stylesheets with Subresource
    Integrity.
- **Logging and redaction.** Events never record `Authorization`,
  `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` or any header
  whose name contains `token`, `secret`, `key`, `auth` or `password`. Paths
  are logged without their query string. For Postgres, only the `user` and
  `database` startup parameters are recorded, passwords and SASL data are
  never inspected (on a session whose client TLS snag terminated, it
  reads the code of each authentication message from the server, the
  mechanism names it offers in AuthenticationSASL and the SQLSTATE of an
  error before login, to explain a channel binding failure), and
  statement text is recorded only with
  `log.pg_statements: true` (normalized: literals replaced by `?`, at most
  200 characters). For Redis, events record the command name of a command
  snag's table knows and `unknown` for anything else, so a secret sent as
  the first word never reaches the log. With `log.redis_keys: true` they
  also record the first key of each command (escaped, at most 200 bytes);
  keys are your application's data. No other argument (values, `AUTH` and
  `HELLO` passwords, `CONFIG SET` values, script bodies) and no reply is
  ever recorded. For MySQL, events record nothing from the login (no
  user, database, connection attributes, authentication data or keys),
  no LOCAL INFILE file contents and no statement parameter values, and
  statement text only with `log.mysql_statements: true` (normalized:
  literals, LOCAL INFILE file names included, replaced by `?`, at most
  200 characters).
- **Body capture is off by default.** With `log.capture_bodies: true`, HTTP
  responses changed by a body action record the body before and after the
  change, each capped at `log.max_body_bytes` (default 4096). Bodies are not
  redacted. They can contain credentials or personal data, and they go to
  the event log, the WebSocket stream and `log.file`. The JSONL file is
  created with mode 0600.
- **HAR capture.** Captures keep redacted HAR entries in memory only and
  are off until you add one. Redaction cannot be turned off:
  `Authorization`, cookies, token-like headers and query and form
  parameters, client-address headers and URL user info are always hidden,
  and a capture can only add names. It works by name: secrets in URL
  paths, in bodies, or under other names are kept, and bodies (off by
  default) are not redacted, except the parameters of an uncompressed form
  body. A change that hides more clears the capture's entries and cuts
  off a download in progress at the next entry: the entry being sent
  when the change lands still goes out, and the client gets an
  incomplete document it must discard. Downloads need the token (a
  browser also needs the session key header, not just the cookie) and
  are sent with `Cache-Control: no-store`. snag writes no HAR
  file on the server; `snag capture download -o` and `snag run --har`
  create a new file with mode 0600.
- **Event log file.** `log.file` is created with mode 0600 and an existing
  file is narrowed to 0600. On Unix snag opens it without following a
  symbolic link and without waiting on a FIFO, and refuses to start when
  the path is a symlink, a FIFO, socket or device (other than
  `/dev/null`), a file owned by another user, or a file with more than one
  hard link. This stops another local user who can write to the
  directory from redirecting, reading or blocking the event log. Symlinks
  such as `/dev/stdout` are refused too; use `snag log --follow --json` to stream
  events instead.
- **Leftover faults.** A TTL bounds how long a leftover fault lives: give
  rules added by scripts and tests a `ttl` (`--ttl`, `client.TTL`), and a
  crashed script cannot leave its fault active for more than that. A rule
  can be given a deadline at most 168h ahead. Expiry only ever deletes
  rules, which anyone holding the token can do anyway.
- **Exported configuration.** `snag export -o FILE` and the TUI's `s`
  export write the running configuration unredacted, including
  `set_headers` values such as an injected `Authorization` header. A new
  file is created with mode 0600. Replacing an existing file of yours keeps
  that file's permissions, so a file you restricted is never loosened (and
  one that was already world-readable stays so); a file another user owns
  is replaced as if it were new, so that user cannot choose the mode of
  what you export. The `snag run` reports (`--report`, `--junit`) are
  created with mode 0644 minus your umask, and also keep the permissions
  of a file of yours they replace. When the path is not a regular file
  (`/dev/stdout`, a FIFO, a symlink), `export -o`, `--report` and
  `--junit` write to it in place, but on Unix only to a device, snag's
  own stdout or stderr, or a FIFO or file you own: a FIFO or file of
  another user, for example one planted in `/tmp` to read the secrets, is
  refused. They never wait for a FIFO reader: a FIFO nobody has opened
  for reading yet is an error, so start the reader first. The TUI export
  refuses anything but a regular file. HAR files (`snag capture download
  -o`, `snag run --har`) follow the `export -o` rules, but a file behind a
  symbolic link is written only once the whole document is staged in the
  system temporary directory.
- **Mock files.** A mock response's `body_file` is read only under the
  files root: `--files-root DIR`, or else a `snag-files` directory next
  to the `-c` config. snag refuses a root that is a symbolic link, not a
  directory, writable by everyone, `/`, your home directory or a
  directory that contains it. Paths must be relative and stay inside the
  root; a path component starting with a dot (`.env`, `.git`) and `.har`
  files are refused, and only regular files are read, without waiting on
  a FIFO, at most 8 MiB each. Anyone holding the token can serve any
  other file under the root to whoever can reach the proxy, so keep only
  fixtures there. See [docs/CONFIG.md](docs/CONFIG.md#files-root).
- **Mock templates.** Templated bodies and `X-*` headers can echo the
  request's method, path, host, query parameters and headers. When a
  route is added, a placeholder is refused for every header and
  parameter whose name a HAR capture hides by default, and for the
  headers whose URLs it redacts: the redaction list above, also
  `Cookie2`, `Set-Cookie2`, `Sec-WebSocket-Protocol`, `From`,
  `Forwarded`, the client-address headers (`X-Forwarded-For`,
  `X-Real-Ip`, `X-Client-Ip`, `True-Client-Ip`, `CF-Connecting-IP`),
  names containing `session`, `credential` or `signature`, the URL
  headers (`Location`, `Content-Location`, `Referer`, `X-Original-Url`,
  `X-Original-Uri`, `X-Rewrite-Url`, `X-Forwarded-Uri`,
  `X-Envoy-Original-Path`, `X-Request-Uri`, `Destination`, `Link`,
  `Refresh`), and parameters named `code` or `sig` or containing
  `token`, `secret`, `key`, `auth`, `password`, `session`, `credential`
  or `signature`. The check is by name, so it does not cover a credential
  sent under another name, a capture's own `redact` names, values the
  upstream echoes, or values hidden only because the whole URL is hidden
  (see [captures](docs/CONFIG.md#captures)). Values are escaped for
  JSON; in plain text, event streams and headers, `<`, `>`, `&` and
  quotes become U+FFFD and control characters are removed, and templates
  are refused for HTML and other content types, so a templated mock does
  not inject markup.
- **Signals.** Client commands such as `snag export` cancel their request
  on SIGINT or SIGTERM, and `snag run` forwards them to its command. When
  a client command, or `snag run` after its command has exited, is still
  blocked 2 seconds after the signal (writing to a pipe or FIFO nobody
  reads, for example), snag exits with status 128+N instead of ignoring
  the signal; reports not yet written are then lost.
- **Terminal output.** Rule and proxy fields, preset text and captured
  traffic can contain terminal control characters. The CLI replaces
  control and format characters with `?` in tables and text lines, the
  TUI strips them, YAML output (`rule get`, `mock get`, `capture get`,
  `export`, `mock export`) escapes control characters, and `--json` output
  (`rule ls`, `rule get`, `mock ls`, `mock get`, `capture ls`,
  `capture get`, `proxy ls`, `preset ls`, `log`) writes DEL, the C1 controls U+0080-U+009F (8-bit CSI
  and OSC) and format characters such as bidi overrides as `\uXXXX`
  escapes, so printing it cannot send escape sequences to the terminal.
  Tools that decode the JSON, such as `jq -r`, print the decoded
  characters again, and the `snag run --report` file, which is written
  for other programs, keeps them as they are.
- **HTTP proxy Host check.** An `http` proxy answers `421 Misdirected
  Request`, and neither contacts the upstream nor answers from a mock
  route, when the request's `Host` is
  not an IP address, `localhost` or a name under `.localhost` (with any
  port). Without this check, a web page that rebinds its own DNS name to
  `127.0.0.1` could read upstream responses through the proxy: snag sends
  the upstream its own address as `Host`, which defeats Host allowlists
  such as Vite's or webpack-dev-server's, and would expose upstreams that
  only your machine can reach (VPN, TLS-only), and mock fixture files. `allow_remote: true` on a
  proxy turns the check off for that proxy. Refused requests produce an
  `error` event. On a proxy that terminates client TLS, a `Host` equal to
  one of its `tls.cert_names` is also accepted, over TLS only: the
  browser has then checked the certificate for that name, and a
  rebinding page under another name gets a certificate that does not
  match it.
- **Client TLS on http, grpc, pg, redis and mysql proxies.** Terminating TLS adds
  a few points to the ones above:
  - A proxy that terminates TLS applies the same redaction, body capture
    default (off) and `log.file` rules as a plaintext proxy, and records
    nothing more of the decrypted traffic.
  - A rebinding page that reaches an HTTPS proxy fails the handshake in
    the browser, because the proxy's certificate has no name of the
    page's; the Host check above still applies.
  - An upstream behind an HTTPS (`http`) proxy on `localhost` or `127.0.0.1`
    could set browser state for the whole host, because browsers apply
    `Strict-Transport-Security` and cookies per host, not per port. snag
    removes `Strict-Transport-Security` and `Alt-Svc` from upstream
    responses (a `set_headers` rule can still add them), so the
    dashboard, which is plain HTTP, is not forced to HTTPS. Cookies are
    not removed: an upstream behind any proxy on the dashboard's host,
    plaintext or HTTPS, can set or clear a cookie named `snag_session`
    (with HTTPS also a `Secure` one), which replaces or removes the
    dashboard's session cookie, and the dashboard is then signed out at
    its next page load. In Chromium, opening the `Dashboard:` URL again
    signs it back in, until that upstream sets the cookie again; other
    browsers were not checked. Cookies follow the host name in the
    browser's address bar, so open the dashboard under a host name the
    browser uses for no proxy, plaintext or HTTPS: for example the
    dashboard at `127.0.0.1` and every proxy the browser visits at
    `localhost` or `*.localhost` names (do not open an HTTPS proxy at
    `127.0.0.1`). Tested in Chromium 158: with the dashboard at
    `127.0.0.1` and an HTTPS proxy at `localhost` whose upstream sets a
    `Secure` `snag_session`, the dashboard stays signed in across
    reloads; with the dashboard under the same host name as the proxy
    (both `localhost`; both `127.0.0.1` with an HTTPS proxy; or both
    `127.0.0.1` with a plaintext proxy), a page load of the signed-in
    dashboard after such an upstream response is signed out (HTTP 401).
  - The handshake runs on the connection's own goroutine and must finish
    within 30 s (on `redis` proxies, counted from the client's first
    byte; on `mysql` proxies, from the SSL request, and the server's own
    login timeout can end it first), connection actions included; a pending handshake holds
    at most about 64 KiB. Nothing limits the number of pending
    handshakes except `max_conns`, when it is set.
  - Only TLS 1.2 and 1.3 are accepted, TLS 1.2 only with ECDHE-ECDSA
    suites with AES-GCM or ChaCha20-Poly1305. Each protocol offers only
    its own application protocol (ALPN), and a client that offers only
    other ones fails the handshake; `redis` and `mysql` proxies offer none
    (the ALPN a client offers is ignored). A `pg`
    client that offers no ALPN is accepted after the SSL request; with
    direct TLS it is closed after the handshake, as PostgreSQL does.
  - A `pg` proxy that terminates TLS refuses bytes that arrive together
    with a client's SSL request (`FATAL 08P01 received unencrypted data
    after encryption request`, no handshake); bytes that arrive after it
    are taken as the start of the TLS handshake, which then fails. The
    session after the handshake is read only through TLS, so plaintext
    injected ahead of the handshake is never taken as encrypted data.
    With direct TLS the bytes snag holds before the handshake are the
    client's own ClientHello, which goes to the handshake; anything that
    follows it is read only as TLS.
  - On `http`, `grpc` and `pg` proxies, client certificates
    (`tls.client_auth: optional` or `require`) are checked by Go's TLS
    library alone: `require` uses `RequireAndVerifyClientCert` and
    `optional` uses `VerifyClientCertIfGiven`, against the CAs in
    `tls.client_ca_file` only (never the system roots). Go also checks
    the `clientAuth` extended key usage and the validity period. snag
    adds no verification code of its own: no custom
    `VerifyPeerCertificate` or `VerifyConnection`. On `http` and `grpc`
    proxies every connection goes through the handshake, so no request
    reaches the rules or the upstream without the check. A `pg` proxy
    also accepts clients that never ask for TLS, so with `client_auth`
    `optional` or `require` it refuses a StartupMessage sent without TLS
    (`FATAL 28000`, before the server is dialed): skipping the SSL
    request cannot skip the check. A plaintext CancelRequest is still
    forwarded, as PostgreSQL does; it carries only the backend key the
    client learned inside its TLS session. Edits to `client_ca_file`
    take effect at the next config write through the API or CLI
    (re-importing the same config is enough) or at restart: snag compares
    the file's identity and rebuilds the proxy when it changed.
    `snag reset`, panic on or off (also when its time runs out), starting
    or stopping a scenario or moving it to its next step,
    `snag mock reset`, `snag mock reload`, `snag capture clear` and a
    rule expiring do not look at the file, so they neither pick up an
    edit nor fail while the file is missing. The rebuilt proxy has new
    session-ticket keys, so a client cannot resume a TLS session from
    before the rebuild to skip the new check. `redis`, `mysql` and `tcp`
    proxies refuse client certificates.
  - `tls.client_ca_file` is read without blocking (a FIFO is refused
    rather than waited on), must be a regular file of at most 4 MiB, and
    the names of its CAs must fit in one TLS certificate request
    (63 KiB), so a path to a pipe or a huge file cannot stall or exhaust
    a config change, and a file the proxy could not use is refused when
    the proxy is built.
  - Proxy certificates and their keys live in memory only and are valid
    for 7 days.
  - A `mysql` proxy that terminates TLS refuses bytes that arrive
    together with a client's SSL request unless their first byte is that
    of a TLS handshake record (`ERROR 1043`, no handshake); bytes that do
    start that way are read only by the TLS handshake, which fails unless
    they are a ClientHello. It reads the session
    after the handshake only through TLS, so plaintext injected ahead of
    the handshake is never taken as encrypted data. It requires TLS to the
    server (`tls.upstream: true`), so a password a TLS client sends in
    cleartext (`caching_sha2_password` full authentication) never
    crosses a plaintext leg; a relay without TLS to the server refuses
    every client before connecting to it.
- **Upstream TLS** verifies certificates by default (system roots, or
  `ca_file`). `insecure_skip_verify: true` must be set explicitly and logs a
  warning. `ca_file` must be a regular file (a symbolic link to one is
  fine); it is opened without waiting on a FIFO, so a FIFO there is
  refused instead of hanging config changes, panic mode and shutdown.
- **YAML decoding cost.** A config, rule or proxy document may hold at
  most 200,000 values. YAML is parsed with yaml.v3, which builds a node
  tree (a few hundred bytes per node) before the document can be checked,
  so snag first counts the values with a scan that builds nothing and
  refuses a larger document (`document too large`) before parsing it.
  Config files (`snag up -c`, `run`, `validate`), rule files
  (`snag rule add`) and control API bodies (so also `snag import`) are all
  checked this way. A document at the limit still costs up to about
  80 MB while it is decoded (measured), whatever its size in bytes; the
  API decodes one body at a time per request but has no limit on
  concurrent requests from token holders.
- **Statement regexp cost.** Postgres and MySQL `statement` patterns are RE2, so they
  never backtrack, but their cost is the statement length times the size
  of the compiled program, and counted repetitions such as `[^z]{1000}`
  expand into that many instructions. snag bounds both: the distinct
  statement patterns of a config may compile to at most 8192 instructions
  together (sized before anything is compiled, so a small hostile config
  cannot exhaust memory; identical patterns, such as a YAML alias reused by
  many rules, are parsed, compiled and matched once), and only the first
  16 KiB of a statement are matched. Case-insensitive parsing walks every
  code point of a character-class range, so the distinct patterns are also
  limited to 32 KiB and 64 ranges with an escaped or non-ASCII upper end,
  checked on the text before parsing. In the worst case, a config at those
  limits costs one to two seconds of CPU per statement and about a second
  to validate and compile (`POST /v1/panic` waits for an apply in progress
  to finish); ordinary patterns cost microseconds.
- **Glob cost.** Literal, prefix (`/v1/*`), suffix (`*.json`) and `*`
  globs are plain string comparisons. Other globs, and every `host` and
  `redis_command` glob, run an automaton whose cost is the value length times one word per 64
  pattern characters, and paths and header values can be up to 1 MiB. So
  that a small hostile config cannot pin a core per request, the distinct
  automaton globs of a config may use at most 4096 words together
  (counted once per field; identical globs on the same field, such as a
  YAML alias or header names that differ only in case, are matched once
  per request, and each header is looked up once), they are matched only
  against values of at most 64 KiB, and a rule or mock route may list
  at most 64 `match.headers`. Mock route globs count towards the same
  budget; a glob that a rule and a mock route share is counted once but
  matched by both, so the worst case per request can be up to twice
  that. A config at those limits costs up to about one to
  two seconds of CPU per request (measured: 0.25 to 1 s); ordinary globs
  cost microseconds. The
  `scope: route` key, which for Postgres and MySQL fingerprints the whole
  statement, is computed once per request or statement, not once per rule. The
  counters and rate-limit buckets of `scope: route` and `scope:
  connection` are bounded per config, not only per rule: a rule keeps at
  most 4096 routes and 16384 connections, and all rules of a config
  together at most 16384 routes and 65536 connections (measured: about
  4 MiB and 14 MiB), so a config with many keyed rules cannot multiply
  the per-rule limits.
- **Redis relay.** A Redis command's arguments are never held in memory
  whole: snag reads at most the first 64 KiB of a command to find its name
  and keys and streams the rest, and replies are streamed without being
  parsed into values. Per connection it keeps at most 1024 commands
  awaiting a reply. An HTTP request sent to a `redis` proxy (for example
  by a web page) ends the connection before any of its lines runs as a
  command, also when a rule would fault every command: request lines sent
  as inline requests reach the server untouched, and Redis closes the
  connection, and `POST` or `Host:` sent as a command makes snag close it
  itself, with an `error` event. Injected errors and misses are
  carried out by the real server (see [Limitations](#limitations)), so
  they show in its statistics. A loopback `redis` proxy gives other local
  users no access the server does not already give them, but each
  connection costs memory (measured with a test client, about 90 KiB
  per idle connection and about 520 KiB with 1024 commands awaiting
  replies), so set `max_conns` on proxies that untrusted local users can reach.
- **MySQL relay.** snag frames MySQL packets without decoding them whole:
  it looks at most at the first 64 bytes of a server packet and streams
  the rest, rows included, and its memory grows with the bytes that
  arrive, never with a length a peer claims. Per connection it reads one
  statement of up to 16 MiB at a time to inspect it, and keeps at most
  8 MiB of prepared-statement text (4096 statements), 1 MiB of saved
  parameter types and 1024 commands awaiting a response; an idle
  connection costs about 180 KiB of heap once logged in (measured). A loopback `mysql`
  proxy gives other local users no access the server does not already
  give them, but memory grows with every connection, so set `max_conns`
  on proxies that untrusted local users can reach. A server's LOCAL
  INFILE request is passed to the client unchanged, so the client's own
  `local_infile` setting decides whether a file is sent, as without snag;
  snag never opens a file, and it closes the connection when a server
  asks for one from a client that did not allow it. With `client_tls:
  deny` (the default) a client that prefers TLS continues in plaintext
  between it and snag without being told (snag logs this at start for
  each such proxy). A client that fetches the server's RSA key for
  `caching_sha2_password` gets it over that plaintext leg, so it can
  trust the key only as far as it trusts the leg to snag: fine on
  loopback; for a proxy reached from other hosts (`allow_remote: true`)
  use `client_tls: passthrough`, or `terminate` with a client that checks
  snag's certificate.
- **Event-stream cost.** The upstream decides what an event stream
  holds, so the `sse_*` actions parse it incrementally, inspecting each
  byte once however the stream is split into reads, and buffer at most
  one event of 1 MiB (plus a 32 KiB read) per stream and 64 MiB for all
  streams of the process together; a stream over either limit passes the
  rest of its bytes through untouched. Upstream JSON is never decoded:
  injected error events are encoded from validated configuration values.
  The buffer and the `sse_disconnect` timer are released when the request
  ends, however it ends.
- **Local CA.** The CA key (`ca-key.pem`) is the most valuable thing
  snag keeps: anyone who holds it can make certificates that every
  program trusting the root accepts. snag limits what such a key can do
  and who can reach it:
  - The root and the intermediate carry critical name constraints, so
    clients that enforce them accept only certificates for `localhost`,
    the loopback addresses and the names given with `--permit`
    (`--ca-permit` for an `--ephemeral-ca` CA). URI and email names are
    limited to the reserved domain `invalid`. The
    intermediate cannot sign another CA, and the root's key is thrown
    away after it signs the intermediate, so a stolen key cannot make an
    unconstrained CA.
  - By default the CA covers loopback names only; any name that real
    hosts use needs `--allow-real-names` (`--ca-allow-real-names` for an
    `--ephemeral-ca` CA) and is printed as a warning.
  - The directory is 0700 and the key 0600, created exclusively; loading
    refuses symlinks, files of another user, extra hard links, a key
    readable by others and a chain whose parts do not match, so another
    local user cannot read the key or plant a CA of their own.
    `snag cert init` refuses to replace an existing CA without `--force`.
  - The key never leaves snag: no API route creates a CA or returns key
    material, and the key is not printed, logged or exported. The key of
    an `--ephemeral-ca` CA lives only in the memory of that process and
    is never written; `snag run` writes only its root certificate to a
    temporary file, which it removes when the run ends.
  - The root certificate itself reaches clients over the plain-HTTP
    control API (`GET /v1/ca`, `snag cert export --from-api`,
    `snag cert status --from-api`). By default that API listens on
    loopback only. With `--allow-remote-api` the token itself crosses
    plain HTTP, so treat remote-API mode as untrusted as a whole: someone
    on the path can replace the root as easily as read the token, and
    pinning a fingerprint does not restore integrity there.
    `--expect-sha256` and `CertPoolExpect` guard against talking to the
    wrong instance (another `snag up` on the port), not against such an
    attacker.
  - snag never adds the root to a trust store. The CA expires after a year
    by default, `snag cert status` shows its expiry, and `snag cert rm`
    prints how to untrust it. Running instances notice a rotated or
    removed CA at each proxy's next handshake (checked at most once a
    minute).
  - Copies left in `ca.tmp-*` or `ca.prev-*` by a crash during
    `snag cert init --force` are removed by the next `init`, `ensure` or
    `rm` and reported by `status`, so `rm` does not leave a key behind.

  What stays:
  - Constraint enforcement depends on the client. Go enforces the root's
    and the intermediate's constraints when it verifies the chain itself
    (on Linux, or with an explicit root pool); on macOS and Windows a Go
    program using the system trust store hands verification to the
    system, which was not tested. The OpenSSL 3.0.13 command line
    tools, Node 22 and Python 3.13 (both on OpenSSL 3.5) and OpenJDK 21
    were checked: each accepts the CA's chain and rejects a certificate
    for `example.com` or `10.0.0.1` signed with its key. Browsers, NSS,
    Schannel, Secure Transport and rustls were not tested. A client that
    ignores name constraints is protected only by the key staying private,
    and snag cannot detect such a client.
  - A certificate without subject alternative names whose common name is
    a host name was not tested: a client that still matches host names
    against the common name might accept one for any name made with a
    stolen key. Go does not fall back to the common name.
  - The name constraints are critical and include URI and email
    constraints. A client that does not support those might reject the
    whole chain. OpenSSL, Node, Python, Java and Go accept it; untested
    clients may not.
  - Malware running as you, or root, can read the key file or snag's
    memory, as with any CA tool. snag does not disable core dumps.
  - `--allow-real-names --permit api.example.com` makes a CA that can sign
    `api.example.com` and its subdomains for you, by design.
  - `snag cert init --force` swaps the directory with two renames; between
    them there is no CA, and a running snag that checks then logs one
    warning and keeps its current certificates.
  - There is no revocation: snag publishes no CRL or OCSP. If
    `ca-key.pem` leaks, remove the root from every trust store you added
    it to (`snag cert rm` prints how) and create a new CA with
    `snag cert init --force`. A leaked proxy certificate key expires
    within 7 days.

**Trace export (outbound).** With an `otel` block, span data leaves the
process, over plain HTTP:

- Only `localhost` and loopback endpoints are accepted. Any other
  destination needs a process flag naming it, `--allow-remote-otel=HOST[:PORT]`
  on `snag up` or `snag run` (at most 8); a config, `PUT /v1/config` and
  `POST /v1/otel/test` cannot widen that list, so a hostile config can
  only choose among the destinations the operator named. Unspecified,
  link-local (cloud metadata addresses included), multicast and broadcast
  addresses are always refused: as literals, and as the resolved and
  connected addresses of an allowed name. snag never connects to one of
  its own proxy listeners, follows no redirect and uses no proxy from the
  environment.
- Exported: method, path (without the query), status, rule and action
  names, the decisions snag took, IDs, and with `log.pg_statements` or
  `log.mysql_statements` the normalized statement text (literals replaced
  by `?`). Never exported: queries, headers, bodies, cookies, client
  addresses, user agents, host names or anything about the machine. Paths
  are exported: do not put secrets in paths, or leave the block out.
- There are no credential, header or environment-sourced fields, and
  `OTEL_*` variables are not read, so there is nothing secret to send.
  Userinfo in the endpoint is refused.
- Spans travel unencrypted. Export to a remote collector only on a
  trusted bridge or container network, or to a local collector that
  forwards over TLS. A receiver on `127.0.0.1:4318` may belong to another
  local user, who then receives the span data; on a shared host, export
  to a collector port of your own.
- The collector's answer is read up to 64 KiB, each batch has 10 seconds
  for all its attempts, queued spans are bounded (16 MiB, `max_queue_spans`),
  and a collector's `Retry-After` delays export by at most 60 seconds.
  Status, metrics and logs report a failure by class only, never by the
  collector's text. Export never produces events.

**Testcontainers module.** `modules/snagtc` runs snag with
`--api 0.0.0.0:8475 --allow-remote-api` inside its container and
publishes the API and proxy ports only on the address of its host mode
(`127.0.0.1` unless gateway or remote mode is accepted with an option;
all interfaces in remote mode when the Docker host is a name, not an IP).
The token is generated per container (unless `WithToken` sets one),
never printed and scrubbed from errors. All clients that do not connect over the container's own
loopback share one failed-attempt bucket, the test's client included, so
any sibling container or local user of the Docker host, and in remote
mode anyone who can reach the published API port, can lock it out
(429). See
[Testcontainers (Go)](#testcontainers-go).

**Test tooling.** `scripts/pg-test-server.sh` runs a Postgres superuser
on `127.0.0.1`, which every local user can connect to, and a superuser can
run shell commands as the server's account (`COPY ... FROM PROGRAM`). So
the script gives each data directory its own random password (32 random
bytes, hex), kept in `password` inside the data directory with mode 0600
and never passed on a command line, and prints it only in the DSN. The data
directory defaults to `$XDG_STATE_HOME/snag/pg-test`
(`~/.local/state/snag/pg-test`), or `~postgres/snag-test-pg` when run as
root, since the server then runs as `postgres`; `SNAG_PG_DIR` overrides
it. The script creates the directory with mode 0700 and refuses one that
is a symbolic link, belongs to another user or gives group or others any
access, so a directory another local user planted is never used, chowned
or chmodded. A data directory made by older versions of the script, which
used the published password `snagtest` and `/var/tmp/snag-pg`, is refused:
stop that server (`SNAG_PG_DIR=/var/tmp/snag-pg scripts/pg-test-server.sh
stop`) and delete the directory. `scripts/integration.sh` takes the DSN
from the script, not from whatever listens on the port, and stops a server
it started when the tests end. With `SNAG_PG_TLS=1` the script starts the
server with TLS, for tests of TLS between snag and the server, using a
throwaway self-signed certificate it makes with openssl in the data
directory (key mode 0600) and removes on `stop`. `scripts/integration.sh`
starts its server that way when openssl is installed; those tests skip
against a server without TLS (one already running without it is kept,
and the script prints a line saying they are `SKIPPED`).

`scripts/redis-test-server.sh` does the same for Redis: a random password
per data directory (kept in owner-only files, passed to `redis-cli` in
`REDISCLI_AUTH`, never on a command line), a directory under
`$XDG_STATE_HOME/snag/redis-test` (`SNAG_REDIS_DIR` overrides it) that
must be a real directory of yours with mode 0700, and a random port kept
in that directory. Before it prints the URL with the password, it checks
that the listener on the port is the server it started, so a port another
local user bound first never receives the password. It stops only the
server it started.

`scripts/mysql-test-server.sh` runs mysqld on `127.0.0.1` with a root
account that can do anything on the server, so it does the same: a random
root password generated with the data directory and set by an init file
before the server first listens (root never has an empty password), kept
in owner-only files and given to the mysql client in an owner-only option
file, never on a command line or in `MYSQL_PWD`; a directory under
`$XDG_STATE_HOME/snag/mysql-test` (`SNAG_MYSQL_DIR` overrides it) that
must be a real directory of yours with mode 0700; and, before it prints
the DSN, a check that the server's only TCP listener is `127.0.0.1` at
its port. `scripts/mariadb-test-server.sh` runs the `mariadb:11.4` image
pinned by digest with `--pull=never` (it never starts a Docker daemon),
publishes its port on `127.0.0.1` only, hands Docker only the hash of
its random root password (through an owner-only env file), keeps its
files under `$XDG_STATE_HOME/snag/mariadb-test` (`SNAG_MARIADB_DIR`) and
checks that the server answering on the port is its container before it
prints the DSN. Both stop only the server they started.

**`--allow-remote-api`.** This flag exposes the control API on a
non-loopback address over plain HTTP. Anyone who can reach the port and
read the token, which travels unencrypted, can add proxies that listen on
your machine and forward to any host it can reach, and can read the
decision log. The Host check still refuses DNS names, but accepts any IP
literal on the API port. Do not use the flag on networks you do not
control. To reach snag on another machine, use an SSH tunnel to its
loopback API instead.

## Limitations

**General**

- snag proxies at the application level and terminates TCP. There is no
  packet loss: dropping bytes in a userspace proxy would corrupt the stream.
  Use `stall`, `latency`, `limit_data` or `reset_peer` to approximate a bad
  link, or kernel tools (tc netem) for real loss.
- `tcp` proxies forward an abort as an abort. When the client or the
  upstream connection fails (for example with a TCP reset), snag first
  delivers the bytes it already read from that side, with the same
  shaping as before an end of stream, and then resets both connections
  (a TLS upstream gets no `close_notify` first), so the other peer sees
  `ECONNRESET` and never a clean end of a truncated stream. Bytes still in snag's own socket send buffer when it
  sends the reset can be lost, as with any reset. If a write to the other
  peer fails, or a fault such as `limit_data` fires, while those bytes are
  delivered, the connection ends at once, still with a reset; so does a
  failed write to the aborting side that snag sees before the failed read.
  The http, grpc, pg, redis and mysql proxies handle a client abort at
  their protocol level instead; a pg, redis or mysql proxy that holds a
  delayed statement or command notices it only when the delay ends (next
  item).
- A client that hangs up (with a FIN or a reset) while a `pg_delay`,
  `redis_delay` or `mysql_delay` holds its statement or command is not
  noticed until the delay is over: snag keeps the upstream connection
  open until then, and the held statement or command still reaches the
  server.
- `scope: route` and `scope: connection` counters and rate-limit buckets
  are kept for at most 4096 routes and 16384 connections per rule, and
  16384 routes and 65536 connections across all rules of a config. Past
  that, the least recently used route or connection is forgotten and its
  count (or bucket) starts over the next time it is seen.
- `corrupt_bytes` on a TLS stream only causes handshake or record errors.
  Corrupt at the HTTP level (`corrupt_body`) instead.
- Decisions are deterministic for a given seed and *arrival order*.
  Concurrent clients change the order, so `percent` decisions can land on
  different requests between runs. Wall-clock features are outside this
  promise, like the `window` trigger: rule `ttl`/`expires_at` and panic
  `ttl` (which requests see a rule before it expires, or before timed
  panic mode ends); the Retry-After checker (whether a retry is early
  depends on timing, and with `refault` an early retry skips rule
  evaluation, so later counters and random draws shift);
  `sse_disconnect` (where the time-based cut lands); and SSE pass-through
  for lack of buffer budget (it depends on other concurrent streams). SSE
  drop, duplicate, jitter, truncate and error placement are
  deterministic. On Redis connections, three things depend on timing:
  which commands are inspected once more than 1024 await their replies on
  one connection (it depends on how fast replies arrive), when a
  `redis_delay` ends early because panic mode turned on or its rule went
  away, and decisions abandoned when the server sends a reply snag did not
  expect. On MySQL connections, startup-phase rules are decided when a
  connection is accepted, so port probes and pool warm-up connections
  consume their counts; whether an execute of a prepared statement is
  inspected at all depends on the connection's history (statements
  forgotten when its table is full, saved parameter types, long data), and
  a command that switches the connection to a plain relay stops its
  events, so later counters shift; whether the client sees the injected
  error or an error of the server's own depends on the server; and a
  `mysql_delay` ends early when panic mode turns on or its rule changes
  or goes away (a scenario phase change included), at a moment that
  depends on timing.
- Event-stream actions need an uncompressed `text/event-stream` response:
  a stream the upstream compresses anyway passes through untouched. An
  event over 1 MiB, or more than 64 MiB of buffered events across all
  streams, passes the rest of that stream through untouched.
- The Retry-After checker keys deadlines by route (method and path, plus
  the `key_headers` and, with `key_client`, the client IP). Concurrent
  clients that share a key share a deadline, so one client's first
  request can count as another's early retry. It tracks at most
  `max_keys` routes (default 4096, at most 16384) and arms only on a
  single `Retry-After` value; waits longer than a day count as one day.
- Rule deadlines are wall-clock times, so setting the system clock forward
  can end a rule early, and setting it back delays rules whose deadline
  was written as `expires_at`. A rule given its deadline by a `ttl` also
  counts down on the server's monotonic clock until a restart, so setting
  the clock back does not keep it alive longer.
- Only run configs you trust. `log.file` is an output path chosen by the
  config: a config that names one of your own files, such as
  `~/.bashrc`, makes snag append JSON event lines to it (and narrow it to
  mode 0600). Event text includes values that clients and upstreams
  control (paths, upstream host names in error details), so appending to
  a shell startup file can run commands. snag cannot tell such a path
  from a log file you meant to use.
- Captured bodies are bounded in total, not only per event. The ring
  buffer keeps at most 128 MiB of captured bodies, each WebSocket
  subscriber 16 MiB (32 MiB more while a filter change is pending) and
  the `log.file` queue 64 MiB; each of these may hold one body larger than
  its budget when it holds no other. Over budget, older events keep
  `body: {"truncated": true}` without `before` and `after`. These budgets
  are never reached at the default `log.max_body_bytes` (4096). With the
  maximum cap (64 MiB per side) and 64 WebSocket clients, snag can still
  hold a few GiB of bodies, so raise the cap only as far as you need.
- An event lists at most 64 applied `{rule, action}` entries. A request
  that matches more (up to 1024 rules of 8 actions each) keeps the first
  64 in `applied` and counts the rest in `applied_omitted`; this keeps a
  config with many matching rules from filling memory with event data.
  Rule statistics and `/metrics` still count every action, but a log or
  stream filter on a rule only matches it among the kept entries (or
  `rule`, the first one). `snag log` and the TUI show the omitted count as
  `+N more`; the dashboard lists only the kept entries.
- `GET /v1/log` (the dashboard and TUI backlog, `snag log`) answers at
  most 32 MiB of JSON. JSON escaping makes some bodies up to six times
  longer (each `<`, `>`, `&` or control character becomes `\u003c` and
  the like), so a log with large captured bodies can exceed that. The
  oldest events of such an answer then show `body: {"truncated": true}`
  although the ring still holds their bodies (`snag log --follow` and
  the dashboard's live stream show each body as it arrives), and if the
  events do not fit even without bodies, the oldest ones are left out
  (with `since_seq`, the newest ones, which the next page returns).
- `log.file` and `api.listen` are read once at start. `snag import` and
  `PUT /v1/config` accept new values and store them in the running config,
  but they take effect only when snag is started again with a config that
  contains them (snag does not write its config to disk; use
  `snag export -o FILE` first).
- On every protocol, edits to the upstream `tls.ca_file` take effect only
  when the proxy's spec changes, when the proxy is rebuilt because its
  `tls.client_ca_file` changed, or at restart.
- A proxy that is not running although its spec did not change (for
  example one that could not be restarted after a failed apply) is not
  retried by later applies. Disable and enable it
  (`snag proxy disable NAME && snag proxy enable NAME`).
- The rates in `/v1/stats` (and the TUI and dashboard) are counts over the
  last 60 seconds divided by 60, also during the first minute after start
  or reset.
- A glob that needs the automaton (one with `?`, a `*` inside the
  pattern or at both ends, or any `host` or `redis_command` glob) does
  not match a path, host or header value longer than 64 KiB, even one it
  would otherwise match. Literal, prefix, suffix and `*` globs match
  values of any length.
- Seeds are unsigned 64-bit integers. Generated seeds are usually above
  2^53, which JavaScript's `JSON.parse` cannot represent exactly. The
  dashboard reads the exact value from the raw response (and marks the
  value with `≈` where it cannot); other JavaScript consumers of the API
  may see a rounded seed. Set a smaller seed if that matters.
- `snag run --ephemeral-ca` removes its temporary copy of the root when
  it exits, also on SIGINT and SIGTERM. Ended by a signal it does not
  catch (SIGKILL, SIGHUP, SIGQUIT), it leaves its `snag-run-*` directory
  in the temporary directory; the directory holds only the public root
  certificate.

**HTTP**

- Clients speak HTTP/1.x to snag, in plaintext or over TLS that snag
  terminates (`tls.client: terminate`), never HTTP/2: a client that offers
  only `h2` fails the TLS handshake. snag makes the TLS connection to the
  upstream, which it speaks HTTP/1.1 to.
- `json_mutate` re-encodes the document: object keys come out sorted and
  whitespace is lost. Bodies with a `Content-Encoding` other than identity,
  and bodies that are not valid JSON, are passed through unmodified with an
  `error` event.
- `corrupt_body` flips each byte independently with probability
  `percent_bytes/100`, so the number of changed bytes varies.
- Actions that buffer the body (`json_mutate`, and `truncate` by
  `fraction` when the length is unknown) are limited to 8 MiB. Larger
  bodies pass through unmodified with an `error` event. `json_mutate`
  also passes through, with an `error` event, documents with more than
  262,144 values (counted as opening brackets, commas and colons, so a
  key and its value count twice): decoding JSON costs far more memory than
  its size. Mutating one document can still take about 65 MiB of memory
  (its buffer, the decoded tree and the re-encoded copy). At most 4
  documents with 16,384 or more values, or of 1 MiB or more, are decoded
  at once across all proxies; others wait, and the wait counts towards the response time.
  The CPU cost of one `json_mutate` is about linear in the document and
  its number of paths (many deletes from one array do not copy the array
  each time), and a long list of paths is abandoned when the client goes
  away.
  Every buffered response holds a buffer of up to 8 MiB until its client
  has read the response (there is no write timeout, so a stalled client
  keeps it), and there is no global limit on that apart from `max_conns`. Streaming actions
  (`truncate` by `bytes` or on a known length, `corrupt_body`,
  `delay_body`) have no limit.
- Body changes keep validators such as `ETag` unchanged.
- The `Host` check of `http` proxies only stops pages that use DNS
  rebinding from reading responses. A web page can still send blind
  cross-origin requests to `http://127.0.0.1:<port>` (like any local
  service), and `grpc`, `pg`, `redis`, `mysql` and `tcp` proxies check
  nothing (a `redis` proxy closes a connection that sends an HTTP request,
  as Redis does, and a `mysql` proxy closes it before anything reaches
  the server). Proxies with
  `allow_remote: true` accept any `Host`.
- Mock routes exist for `http` proxies only (not `grpc`, `pg`, `redis`,
  `mysql` or `tcp`). They match on method, path, host and headers, never on the
  request body or query string; a mock never reads the request body.
  A fixture file is read again only when its route is added or its
  responses change, or on `snag mock reload`.
- HAR capture records `http` proxies only. A mocked request's body is
  never read, so its entry has none. Bodies are not decompressed:
  compressed ones are written as base64 of the compressed bytes. Timings
  are coarse (`send` is always 0) and a WebSocket is one entry, written
  when it closes. Dropped connections are entries with status 0, which
  replay tools may serve as an empty 200. See the limits in
  [docs/CONFIG.md](docs/CONFIG.md#captures).
- Requests that Go's HTTP server rejects before snag's handler runs
  (malformed requests, request headers over 1 MiB) get a 400 or 431 from
  the server and produce no event.

**HTTPS and TLS from clients** (`http`, `grpc` and `redis` proxies with
`tls.client: terminate`, `pg` proxies with `pg.client_tls: terminate` and
`mysql` proxies with `mysql.client_tls: terminate`)

- Certificates cover exactly the names listed in `cert_names`, and only
  names the local CA permits: no wildcard certificates, and no
  certificate made up for whatever host a client asks for (snag is a
  reverse proxy, not an intercepting forward proxy).
- There are no TLS faults: no injected alerts, handshake failures or
  certificate problems. Connection actions act on the encrypted bytes
  only (see [CONFIG.md](docs/CONFIG.md#l4-actions-on-tls-proxies)).
- On `http` proxies, `drop` ends a TLS connection with a TCP reset, and
  `truncate` without `fix_length` and an SSE `end: abort` close it after
  the cut, all without a TLS `close_notify`. Clients that require one (the `openssl
  s_client` tool, for example) report a truncation.
- The certificates are ECDSA only. A client that supports only RSA
  certificates fails the handshake, and so does an HTTP/2 client limited
  to TLS 1.2 that offers only `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  the suite HTTP/2 makes mandatory for TLS 1.2.
- On `http` and `grpc` proxies, snag adds no `X-Forwarded-Proto` or
  other `X-Forwarded-*` header, so the upstream does not know the client
  used HTTPS. An upstream that builds absolute URLs or redirects emits
  `http://host:PORT/...`, which then reaches the TLS port in plaintext
  and gets `400`. Add the header
  with a `set_headers.request` rule (see
  [HTTPS and TLS from clients](#https-and-tls-from-clients)).
- The handshake must finish within 30 s, and injected connection delays
  (`latency`, `bandwidth`, `stall`) count towards that limit. A client
  stalled in its handshake holds a `max_conns` slot for up to 30 s. On
  `redis` proxies the 30 s count from the client's first byte (see
  **Redis** below); on `mysql` proxies the server's own login timeout
  can end the handshake first (see **MySQL** below).
- Which names a CA permits beyond the defaults is checked only by the
  `--allow-real-names` gate of `snag cert init` and `snag cert ensure`
  and the `--ca-allow-real-names` gate of `snag up` and `snag run` with
  `--ephemeral-ca`; there is no public suffix check.
- A running proxy looks at the local CA directory again only when a
  handshake arrives, at most once a minute, so a proxy that gets no
  handshakes notices no change; building or rebuilding a proxy looks
  too. Each look compares every file's device, inode, size and
  modification time with those of the files snag loaded: a `chmod` that
  loosens `ca-key.pem` or the directory is not noticed, and the CA
  already loaded stays in use, also by proxies built afterwards, until
  one of the files is written, replaced or removed. `snag cert status`
  and `GET /v1/ca` check the permissions each time: they report a key
  file group or others can read and a directory they can write, and
  quietly set a directory they can only read or search back to 0700, as
  loading the CA does.
- Handshake bytes, ciphertext and certificate serials are random, so a
  fixed `seed` reproduces which bytes a connection action hits but not
  which TLS record they belong to.
- Client certificates (`tls.client_auth: optional` or `require`) are
  checked on `http`, `grpc` and `pg` proxies only; `redis`, `mysql` and
  `tcp` proxies refuse them.
- Edits to `tls.client_ca_file` take effect at the next config write
  through the API or CLI (re-importing the same config with `snag
  import` or `PUT /v1/config` is enough) or at restart, never by
  themselves. `snag reset`, panic on or off (also when its time runs
  out), starting or stopping a scenario or moving it to its next step,
  `snag mock reset`, `snag mock reload`, `snag capture clear` and a rule
  expiring do not look at the file: they neither pick up an edit nor
  fail while it is missing. snag compares the file's device and inode
  (on Unix), size and modification time, so a rewrite that keeps the
  inode and the size and lands within the file system's timestamp
  granularity of the previous write, or keeps the old modification time
  (a copy that preserves the source file's time, a tool that sets fixed
  times), is not noticed, and neither is a change of permissions alone.
  Writing a new file and renaming it over the old one is noticed unless
  the file system gives the new file the old one's inode number, size
  and modification time, which can happen after two replacements between
  re-applies with a tool that sets fixed times. The rebuild that picks
  up an edit closes the proxy's open connections after 2 seconds. While
  the file is missing, or replaced by one snag cannot load, every config
  write that keeps a proxy naming it enabled fails (the API answers
  409), a rule write included; restore the file, or disable or remove
  every proxy that names it in one change (`snag import` or `PUT
  /v1/config` of a config where they are all disabled or removed): `snag
  proxy disable` changes one proxy at a time, and each change fails
  while another enabled proxy still names the file.
- The dashboard cannot set up a proxy that terminates client TLS or
  change how it does: do that in YAML (`snag import`), with `snag proxy
  add` (remove the proxy and add it again to change it) or through the
  API. Saving such a proxy from the dashboard's proxy dialog keeps
  `tls.client`, `pg.client_tls` or `mysql.client_tls`, `cert_names`,
  `client_auth` and `client_ca_file` as they were.

**gRPC**

- Clients connect with h2c or, with `tls.client: terminate`, HTTP/2 over
  TLS that snag terminates; there is no HTTP/1.1 upgrade.
- Faults apply when a call starts, before anything is forwarded. There are
  no faults between messages of a streaming call. Connection-level actions
  still shape the stream throughout.
- `reset_stream` sends RST_STREAM with INTERNAL_ERROR. grpc-go reports
  `codes.Internal`.
- `set_headers` and `remove_headers` do not edit response trailers.
- Request metadata is limited to 64 KiB and 100 fields per call
  (HTTP/2 counts name, value and 32 bytes per field, and the
  pseudo-headers such as `:path` count as fields). snag advertises the
  byte limit in its HTTP/2 settings, so most gRPC clients fail a call
  over it themselves (grpc-go reports `codes.Internal`). Otherwise, and
  for a call over the field limit, Go's HTTP/2 server answers with HTTP
  431 (grpc-go reports `codes.Unknown`), or closes the connection with
  PROTOCOL_ERROR when the block is far over the limit. Such calls never
  reach rules or the upstream and produce no event. The names declared in
  a `trailer` field and the request trailers are limited the same way,
  each on its own (oversized trailers reset the stream).
- Memory per call is bounded by HTTP/2 flow control and the metadata
  limits, not by a global limit. When a client reads slowly or not at
  all, the upstream can send at most 64 KiB ahead per call, which snag
  holds along with a 32 KiB copy buffer. Each call also holds its request
  metadata for its whole life: measured about 100 KiB per call at the
  limit, and about 300 KiB when the client also declares and sends
  request trailers at the limit. While a call's request stream is open
  (client or bidirectional streaming), Go's HTTP/2 client also holds a
  buffer of up to 512 KiB per call, sized by the upstream's advertised
  frame size; a Go net/http upstream advertises 1 MiB frames, so measured
  about 500 KiB per call. A client connection may have 1000 calls open,
  so one connection can make snag hold about 400 MiB, or about 900 MiB
  with open request streams to such an upstream. Response headers and
  trailers from the upstream may each be up to 1 MiB per call.
  `max_conns` is the only limit on the total.
- The 64 KiB per-call window also limits each call's download rate to
  about 64 KiB per round trip to the upstream (no limit worth noting on
  loopback; about 1.3 MB/s at 50 ms).

**Postgres**

- snag never fakes transaction state. To inject an error, it replaces the
  statement with a substitute that makes the real server fail at the same
  point (a Simple Query becomes a syntax error on a nonce identifier, an
  extended-protocol Execute targets a nonexistent portal, a simple COMMIT
  becomes `ROLLBACK` followed by a failing cast), then swaps that error for
  the injected one. As a result, the server log shows one error naming a
  `snag_...` nonce for each injected error.
- A COMMIT sent with the extended protocol (pgJDBC does this) is faulted
  like any statement: the client sees the error and the transaction stays
  failed (`E`) on both sides instead of ending. The client's next ROLLBACK
  ends it.
- With SQL-level `PREPARE` and `EXECUTE`, rules see the text of those
  statements (`EXECUTE p`), not the text of the prepared statement, so a
  `statement` match on the prepared SQL does not match its executions.
- `statement` patterns see only the first 16 KiB of a statement. Text after
  that never matches, and on longer statements `$`, `\z` and `\b` treat the
  cut as the end of the text. The distinct `statement` patterns of a config
  may total at most 32 KiB, contain at most 64 `-` characters followed by
  `\` or a non-ASCII character, and compile to at most 8192 RE2
  instructions together (`.{0,200}` is about 400, `[^z]{1000}` about 1000);
  write bounded repetitions sparingly. Once one limit is exceeded, later
  distinct patterns are not checked, so fix that error and validate again.
  A statement already being matched finishes matching even if panic mode
  is turned on or the rule is deleted meanwhile (bounded by these limits to
  one to two seconds of CPU in the worst case).
- Query or Parse messages over 16 MiB, statements evicted from the relay's
  bounded tracking maps, and statements sent while 1024 substitutions are
  already waiting for the server are executed without consulting the rules
  and produce no event.
- Nothing is injected in the middle of a COPY or between row-limited
  fetches of one portal.
- Statement-phase FATAL errors and `pg_terminate` are written to the
  client immediately, ahead of responses still in flight.
- `dur_ms` of a statement event is only the delay snag injected. snag does
  not time the server's answer.
- Startup faults produce one `fault` event without a request ID. Startups
  that pass produce no event.
- With `client_tls: passthrough`, only connection-level actions apply.
- With `client_tls: terminate` and `tls.upstream: true`, SCRAM channel
  binding cannot work: the client binds to snag's certificate and the
  server checks its own, so `channel_binding=prefer` (the default) and
  `require` fail with `SCRAM channel binding check failed`. Set
  `channel_binding=disable` on the client, or let snag reach the server
  without TLS. snag explains each such failure in one `error` event.
- With `tls.upstream: true` and a server that uses SCRAM, a libpq client
  that reaches snag in plaintext fails whatever its `channel_binding`
  (`server offered SCRAM-SHA-256-PLUS authentication over a non-SSL
  connection`; with `channel_binding=require`: `channel binding
  required, but SSL not in use`), with `client_tls: deny` as with `terminate`; pgx logs
  in with `channel_binding=disable` or `prefer` (with `require` it
  fails: `channel binding required but channel binding data is not
  available`). Switch the proxy to `client_tls: terminate` and connect
  with TLS and `channel_binding=disable`, or let snag reach the server
  without TLS.
- Direct TLS (PostgreSQL 17 clients with `sslnegotiation=direct`) needs
  `client_tls: terminate` (or `passthrough`, which relays it to the
  server). On a `deny` proxy snag answers the ClientHello with
  `FATAL 08P01 invalid startup packet length` and closes, so the client
  reports a failed TLS handshake. On a `terminate` proxy, a client that
  asks for direct TLS must offer ALPN `postgresql`, as PostgreSQL
  requires: one that offers none completes the handshake and is then
  closed, and one that offers only other protocols fails the handshake;
  each gets one `error` event and no Postgres error. Direct TLS was
  tested with pgx, psycopg 3.3 with libpq 18 (`sslnegotiation=direct`),
  node-postgres 8.23 (`sslnegotiation=direct`), pgJDBC 42.7.15
  (`sslNegotiation=direct`) and Go's TLS client; psql 16 cannot ask for
  it.

**Redis**

- Standalone Redis only: no Cluster or Sentinel, and `MOVED` and `ASK`
  cannot be injected. Tested with Redis 7.0; Valkey has not been tested.
- Clients speak plaintext to snag unless the proxy terminates their TLS
  (`tls.client: terminate`); without it, a client that starts a TLS
  handshake (`rediss://`) is refused with an `error` event. Either way
  snag can speak TLS to the server (`tls.upstream`).
- Throughput: a `redis` proxy inspects every command and publishes an
  event for each, and costs far more than a `tcp` proxy. Measured with
  `redis-benchmark -c 50 -t get,set,lpush,lpop,mset` on 4 cores, its
  throughput was 51-57% below the `tcp` proxy's for the single-key
  commands and 33% below for MSET with 16 commands pipelined (56-60% and
  37% with 10 rules that do not match), and 26-30% below without
  pipelining. That misses the target of at most 15% below a `tcp` proxy.
  See
  [docs/PERFORMANCE.md](docs/PERFORMANCE.md#redis).
- snag never fakes transaction state. To inject an error it sends the
  server, in the command's place, a command the server answers at exactly
  the same position: the unknown command `snag.<nonce>` (or `DISCARD`
  for EXEC and DISCARD), and swaps only that reply. `redis_miss` sends the
  command with every key renamed to one that cannot exist (the original
  key followed by a suffix). So the server sees the substitutes:
  `snag.<nonce>` does not show in MONITOR or the command statistics, but
  counts in `errorstat_ERR` and the error totals of `INFO stats`, and
  `DISCARD` substitutes show in MONITOR and `cmdstat_discard`. Renamed
  keys start with the original key, so ACL key patterns usually still
  match; when one does not, the client gets the server's real `-NOPERM`.
- `redis_error` needs a server whose unknown-command error repeats the
  command name, as Redis does. snag checks every swapped reply, and when
  the server's answers do not line up with the commands (any other
  answer, or one that names the nonce where it should not), it closes the
  connection with an `error` event rather than let the client see a reply
  out of place.
- SUBSCRIBE and its relatives, MONITOR, CLIENT REPLY OFF or SKIP,
  REPLCONF, SYNC, PSYNC and inline requests (plain text lines) switch the
  connection to a byte-for-byte relay once forwarded, and so does a reply
  snag cannot attribute to a command: later commands on that connection
  get no rules and no events, and RESET does not switch it back.
- Module commands that send no reply or more than one are not supported:
  the client still receives the server's bytes unchanged, but replies are
  attributed to the wrong commands, and once an injected fault is
  involved the connection is closed. `SCRIPT DEBUG YES` or
  `SCRIPT DEBUG SYNC` sessions break the matching the same way.
- Commands that scripts and functions run (EVAL, FCALL) are not seen:
  rules see the EVAL or FCALL command itself.
- Commands snag's table (Redis 7.0's) does not know, such as newer or
  module commands, are logged as `unknown`, have no ACL category, share
  the route `unknown`, and are assumed to get exactly one reply.
- At most 1024 inspected commands await their reply per connection.
  Commands sent past that are forwarded without rules and get no event.
- Keys beyond the first 64 of a command, or beyond its first 64 KiB, are
  not examined: `redis_key` does not see them, and `redis_miss` does not
  apply to such a command.
- `redis_miss` applies only to read-only commands. Simulating an empty
  queue with LPOP, BLPOP or XREADGROUP is not supported (they are write
  commands), and XREAD only without `BLOCK` or with a timeout of at least 1 ms.
- With client-side caching (`CLIENT TRACKING`, outside `BCAST` mode), the
  server tracks the renamed key of a `redis_miss`, not the real one, so a client can keep
  the cached miss for the real key until something else invalidates it.
- `redis_delay` also holds every command pipelined after the delayed one.
- `redis_drop` waits at most 30 seconds for the reply it drops (not
  configurable); a drop on a blocking command can wait that long.
  Commands the client sends after the dropped one are not forwarded and
  get no event; only commands forwarded before it run.
- `redis_watch_abort` closes the connection when HELLO was sent inside
  MULTI earlier on it (the protocol version, and so the null to answer,
  is then unknown). On an EXEC whose transaction the server already
  refuses (a queued command was rejected, an injected error included),
  it returns the null of a WATCH conflict where the server would answer
  `-EXECABORT`; the transaction runs in neither case.
- When the client stops sending, snag passes the half-close on and still
  delivers the replies due (for at most 30 seconds after a `redis_drop`,
  a protocol error or the end of the client's stream). A client that
  resets the connection ends it at once, and replies still due are lost.
  When the server closes without reading the rest of the client's
  stream, the replies it sent before still reach the client for up to
  half a second.
- snag frames requests more strictly than Redis: a CR not followed by LF,
  or a payload not followed by CRLF, gets Redis's `-ERR Protocol error`
  and closes the connection. Its `expected '$'` error does not quote the
  client's byte, and a NUL inside a count or length line is refused at
  once where Redis waits for more bytes. A command answered with an
  injected error is not checked against Redis's limits for clients that
  have not authenticated: a long request before AUTH does not close the
  connection.
- Startup-phase rules (`redis_error` with phase `startup`) are evaluated
  when a connection is accepted, so they also see and count port probes
  that never send anything. With `tls.client: terminate` they are
  evaluated after the TLS handshake instead, so a probe that never
  finishes one is not counted.
- With `tls.client: terminate` the limits under **HTTPS and TLS from
  clients** above apply too, except the HTTP-only ones (`X-Forwarded-*`,
  HTTP/2 suites) and two differences: `redis_drop` and `redis_terminate`
  close the TLS session with a `close_notify` (a `redis_terminate` that
  cuts a reply still being written closes without one, as a plaintext
  terminate cuts the reply), and the 30 s handshake limit starts at the
  client's first byte, so a client that sends nothing, or whose first
  byte a `stall` holds, keeps its connection and its `max_conns` slot
  with no `timeout` event, as on a plaintext proxy.
- The event of a blocking command (BLPOP, XREAD BLOCK, WAIT) appears when
  it returns, and its `dur_ms` includes the time it was blocked.

**MySQL**

- Tested with mysqld 8.0 and MariaDB 11.4 only. Clients speak plaintext
  to snag, TLS that snag terminates (`client_tls: terminate`, which needs
  TLS to the server), or TLS that snag relays untouched
  (`client_tls: passthrough`, connection-level actions only); see
  [Pointing an application at snag](#pointing-an-application-at-snag)
  for TLS and authentication.
- With `client_tls: terminate`: a startup fault replaces the server's
  greeting, before any TLS, so the client gets it in plaintext and its
  event has no `tls`; snag opens the server connection at accept, so a
  client stalled in its TLS handshake holds one until the server's
  `connect_timeout` (10 s by default) or 30 s end it, whichever comes
  first, and that server timeout also bounds the handshake, so L4
  `latency` or `bandwidth` of a few seconds can make the server end the
  login (with no `error` event when it ends before the SSL request
  reaches snag); a
  plaintext client on the same proxy cannot complete
  `caching_sha2_password` full authentication (TLS to the server is
  required); without snag's root, the MariaDB client refuses its
  certificate for a host name and MariaDB Connector/J with
  `sslMode=verify-ca` refuses it on any address, 127.0.0.1 included, as
  no fallback check of an untrusted certificate applies (mysqld) or it
  cannot match (MariaDB); PHP's mysqlnd was not
  tested over it.
- snag never fakes transaction state. To inject an error it sends the
  server, in the statement's place, `SIGNAL SQLSTATE '...' SET
  MYSQL_ERRNO = ..., MESSAGE_TEXT = ... /* snag <n> */`, so the server
  itself fails at that point; a multi-statement query is replaced whole.
  Before the SIGNAL it sends `ROLLBACK AND NO CHAIN NO RELEASE` for a
  COMMIT or when `rollback: true` is set, and `COMMIT AND NO CHAIN NO
  RELEASE` for a statement that commits implicitly (DDL, `LOCK TABLES`,
  `BEGIN` and the like), so the transaction ends as it would have. The
  server's log and statement history show these substitutes, and its
  diagnostics area (`SHOW WARNINGS`, `GET DIAGNOSTICS`) holds the injected
  error. `close: true` answers the statement itself, without sending it,
  and then closes the connection.
- Statements whose effect on the transaction snag cannot tell from their
  text get no error unless `rollback: true` is set (their event says
  `skipped: unclassified`), because snag could not end the transaction as
  the server would: a COMMIT or DDL followed by more statements in the
  same query or holding a routine body (`CREATE PROCEDURE ... BEGIN ...;
  END`), anything starting with an executable comment (`/*!...*/`), DDL
  with a backslash-escaped or non-ASCII literal, `EXECUTE` of an SQL-level
  prepared statement, and statements that commit on mysqld but not on
  MariaDB (`CACHE INDEX`, `LOAD INDEX`, `CHANGE MASTER`, `START REPLICA`,
  `STOP REPLICA` and their `SLAVE` forms). `SET autocommit = 1`, `CALL`,
  `UNLOCK TABLES` and other statements whose commit depends on the
  session's state are faulted without a ROLLBACK or COMMIT first.
- The server keeps at most 128 characters of an injected message in its
  diagnostics area, with characters outside the Basic Multilingual Plane
  shown as `?`. The client gets the whole message, always in UTF-8, so a
  client whose `character_set_results` is another (latin1, say) shows
  non-ASCII text garbled; `SHOW WARNINGS` shows it converted.
- When the server answers the SIGNAL, or a ROLLBACK or COMMIT snag sent
  before it without `rollback: true`, with an error of its own (that of an
  expired password, for example), the client gets that error and the
  event lists no `mysql_error`. When it refuses a ROLLBACK that
  `rollback: true` asked for, the client gets the injected error and the
  connection is closed, so a rollback that did not happen is never
  reported. `mysql.rollback` in an event can still be false although
  snag's ROLLBACK ran: when the connection ends after it, or when the
  server fails the SIGNAL that follows the ROLLBACK of a faulted COMMIT.
- With `session_track_transaction_info` or other session tracking on, the
  state changes reported in the OK of snag's ROLLBACK or COMMIT do not
  reach the client.
- Faults apply when a statement runs: to each COM_QUERY and to each
  execute of a prepared statement (with the prepared text; the event's
  `mysql.command` says `query` or `execute`), never to the PREPARE itself.
  An execute that sends long data (`COM_STMT_SEND_LONG_DATA`) gets no
  error (`skipped: long_data`), and neither does one whose parameter types
  snag would have to keep beyond 1 MiB per connection (`skipped:
  bind_budget`).
- Queries of 16 MiB or more (sent in several packets), executes of
  statements snag no longer tracks (more than 4096 prepared statements or
  8 MiB of their text on one connection), and executes of statement id
  -1 on MariaDB after a `COM_STMT_CLOSE` of id -1 or a failed PREPARE run
  without consulting the rules and produce no event.
- snag's own refusals reach the client as `ERROR 1043` with the text
  `snag: <reason>`: an upstream that cannot be reached or sends no
  greeting in time, a client that asks for TLS or asserts a capability
  snag did not offer and cannot clear (compression, or one that changes
  the layout of its login), a failed upstream TLS handshake.
- `mysql_terminate` closes both connections without sending the
  statement; the mysql client reports `ERROR 2013` (lost connection) and
  mysqlnd `2006` (server has gone away), and the server rolls back an
  open transaction.
- A `COM_STMT_EXECUTE` that announces a parameter count (it needs query
  attributes, which snag never offers) closes the connection with an
  `error` event; the clients tested do not send one.
- Replication and clone commands and command bytes snag does not know
  switch the connection to a plain byte relay: later statements on it get
  no rules and no events.
- snag withdraws capabilities it cannot follow from the server's greeting:
  TLS (with `client_tls: deny`), compression, optional result-set
  metadata, query attributes and MariaDB's bulk, progress and metadata
  cache extensions. Query attributes the mysql client sends (its
  `query_attributes` command) are dropped without an error, and a
  `CLIENT_MULTI_FACTOR_AUTHENTICATION` flag a client asserts without the
  server's offer (the mysql 8.0 client does so to MariaDB) is cleared, not
  refused. A client
  that insists on compression is refused (PHP's mysqlnd with its compression
  option). MariaDB Connector/J batches without its bulk protocol, so
  through snag a batch is not all-or-nothing: rows that were not faulted
  are written, where a direct bulk batch writes none.
- mysqld 8.0 answers an execute without a cursor, of a statement that
  earlier opened one, with an OK in place of its rows. When the client
  negotiated `CLIENT_DEPRECATE_EOF`, snag cannot tell that OK from a row
  and closes the connection at the next response.
- Logged statement text (`log.mysql_statements`) and `scope: route`
  fingerprints are cut where a plain scan could misread the text: from a
  quoted literal holding a backslash, or from any token holding a
  non-ASCII byte, the rest of the statement is one `?`, and executable
  comments such as `/*!40101 SET NAMES utf8 */` are left out like other
  comments. `statement` patterns see the statement as
  sent, up to its first 16 KiB, with the same limits as on Postgres.
- `corrupt_bytes` on a `mysql` proxy can end a connection with an `error`
  event when the damage breaks the protocol, but it does not have to:
  other damage shows only in what the client and server make of it.
- `mysql_delay` also holds every statement pipelined after the delayed one.
- Statements pipelined behind one that gets a ROLLBACK or COMMIT before
  its injected error run after it, outside the transaction it ended.
- A command pipelined behind a `COM_CHANGE_USER` waits for the end of its
  authentication exchange. When the server answers with an authentication
  switch, the client's answer is queued behind that command, so the
  exchange hangs until the server gives up. A client that gives up first
  ends only its own side: snag keeps the server connection open until the
  server times out.
- When the client stops sending, snag passes the half-close on and still
  delivers the responses due, for at most 30 seconds. When a session's
  `wait_timeout` runs out, mysqld sends an error before it closes the
  connection and MariaDB just closes it; either ends the connection
  normally, without an `error` event.
- Startup-phase rules (`mysql_error` with phase `startup`, or a startup
  preset) are evaluated when a connection is accepted, before the server
  is dialed, so they also see and count port probes. A startup fault
  produces one `fault` event without a request ID; startups that pass
  produce none. A startup error carries no SQLSTATE.
- `dur_ms` of a statement event runs from the statement's first byte to
  the end of its response, so `max_latency` checks of `snag run` work on
  `mysql` proxies. Errors from the server are ordinary results, not
  upstream failures, so `max_error_rate` does not apply.

**Trace export**

- Traces only, over OTLP/HTTP with binary protobuf to a plain `http://`
  endpoint. No TLS, gRPC transport, compression or authentication
  headers: run a local OpenTelemetry Collector for those.
- `OTEL_*` environment variables are not read.
- Postgres spans cover snag's decision and the injected delay only, not
  the statement. MySQL spans cover the whole statement. Neither forwards
  trace context to the database.
- Redis commands, `tcp` proxies, pg `client_tls: passthrough` and
  connection-level faults have no span. RESP has no place for trace
  context, so every Redis command would be a separate trace.
- Every export attempt opens a new connection and sends
  `Connection: close`. Under sustained load each batch leaves one local
  port in `TIME_WAIT` for about a minute.
- snag's span IDs, and the trace IDs of the traces it starts, are
  random, not drawn from the seed, so they differ between runs with the
  same seed; a continued trace keeps the caller's trace and parent IDs.
  They never change a decision.
- A sqlcommenter comment on a cached prepared statement names the parent
  of its first preparation.
- No trace views in the terminal UI or the dashboard: use `snag otel` and
  `snag log --trace`.

**Control API and dashboard**

- A service worker that another server registered on the API port before
  snag started (see *Dashboard origin* under
  [Security model](#security-model)) still sees the first dashboard login
  after snag starts, including the `/auth?t=<token>` URL. That login's
  `Clear-Site-Data` (or snag's answer to the worker's update check) then
  removes the worker. That page may stay blank or show the other server's
  content; open the `Dashboard:` URL again. The token of that run must be
  considered leaked: restart snag to get a new one. Browsers without
  `Clear-Site-Data` support keep such workers and cache entries.
  Subresource Integrity still blocks poisoned assets, but not a cached
  `/` page. If you suspect this, clear the site data of
  `127.0.0.1:<port>` in the browser.
- Each successful `snag up` with a generated token replaces the token file.
  When two instances run, clients that read the file reach only the last
  one started. Use `SNAG_TOKEN`, or the token in the other instance's
  `Dashboard:` URL, for the other one.
- Browsers do not scope cookies by port. Every other service on
  `127.0.0.1` that the browser visits receives the `snag_session` cookie.
  On its own it only loads the (public) dashboard page; the API also
  needs the session key, which stays in the dashboard origin's
  `localStorage` (see *Dashboard login*). A page served from another
  local port can still overwrite the cookie, which logs the dashboard out
  (open the `Dashboard:` URL again). An upstream behind a snag proxy on
  the dashboard's host can do the same with a `Set-Cookie` for
  `snag_session`, `Secure` ones from HTTPS proxies included (see
  *Security model*). This was checked in Chromium only; Firefox and
  WebKit were not run. Two snag instances on one host share the cookie
  name, so logging in to one logs out the other.
- The session key stays in the browser's `localStorage` for
  `http://127.0.0.1:<port>` after the session ends. It is worthless then
  (sessions end when snag stops), and a later login replaces it. Another
  local user who serves that port while snag is down can read it, but
  not use it.
- Wrong Bearer tokens drain one process-wide bucket (30 attempts, refilled
  at 10 per second). A local process that sends wrong tokens can make CLI
  calls get 429 for a short time. When the API is bound to a non-loopback
  address, wrong tokens from loopback connections drain a separate bucket,
  so guessing from other machines and containers cannot lock out local
  clients, unless it reaches snag through something that forwards over
  loopback in the same network namespace (a service-mesh sidecar,
  `kubectl port-forward`, a tunnel or relay). Local processes, and such
  forwarders, can still lock out each other. Web pages cannot, because browsers do not
  send an `Authorization` header cross-origin without a CORS preflight,
  which the API never grants. The client of `modules/snagtc` reaches snag
  through Docker's port forwarding, not over loopback, so any sibling
  container or local user of the Docker host, and in remote mode anyone
  who can reach the published API port, can lock it out.
- Requests that Go's HTTP server rejects before snag's handler runs
  (malformed requests, headers over 64 KiB) get a plain 400 or 431 without
  snag's security headers.
- `PUT /v1/config` and `snag import` cannot change `api.listen` or
  `log.file` of a running snag.
- Clients do not authenticate the API server; they send the token to
  whatever listens on the API address. Another local user who holds that
  port while snag is down (the TUI keeps reconnecting, or `SNAG_API`
  points at a stopped instance) receives the token and can answer with
  anything, for example the YAML that `snag export -o` writes. A token
  generated by `snag up` is useless once that instance has exited, but a
  fixed `SNAG_TOKEN` stays valid across restarts: on shared machines,
  prefer generated tokens, or rotate `SNAG_TOKEN` if snag was down while
  clients were still using it. The token file is not removed at shutdown.
- snag's own clients connect to `127.0.0.1` for `localhost`, but other
  HTTP clients (curl, browsers, client libraries in other languages) may
  try `::1` first, where another local user can listen on the same port.
  Use `http://127.0.0.1:<port>` (as printed in the `Dashboard:` line)
  with such clients, and `[::1]` only for an API bound to `::1`. Go
  clients built with `client.WithHTTPClient` use their own dialer and do
  not get this mapping.

**Testcontainers module.** `modules/snagtc` has no tagged release and is
used from a checkout. It is tested only on Linux with Docker Engine;
Docker Desktop, Podman and rootless Docker are untested. testcontainers'
`WithDockerfile` cannot build snag's `Dockerfile` (it needs BuildKit), so
build the image with `docker build`. Stopping and starting its container
is not supported.

**Terminal UI.** Tested in tmux and in a pseudo-terminal with
`TERM=xterm-256color` only.

**Not implemented.** snag terminates client TLS only on `http`, `grpc`,
`pg`, `redis` and `mysql` proxies (no HTTPS interception of arbitrary
hosts), has no ramps that move a fault parameter step by step
within a scenario phase, no scenario views in the terminal UI or the
dashboard (use `snag scenario`), HAR capture but no HAR replay, spy or
diff modes, no capture views in the terminal UI or the dashboard (use
`snag capture`), no frame-level WebSocket faults, no per-message faults
inside gRPC streams, no Redis Cluster or Sentinel support, no
OpenTelemetry metrics or logs (traces only) and no kernel-level packet
loss.

## Project layout

```
cmd/snag/                 CLI (cobra); wires the packages together
internal/rules/           config schema, strict decoding, validation, compiled RuleSet, triggers, seeded RNG
internal/presets/         network profiles, HTTP presets, Postgres SQLSTATE, Redis and MySQL error presets (data only)
internal/events/          events, ring buffer, pub/sub, JSONL sink, statistics, Prometheus output, redaction
internal/l4/              connection shaping: latency, bandwidth, slicer, stall, reset, limit, corrupt
internal/proxy/           listeners, connection accounting, connection-phase rules, upstream dial and TLS, client TLS config
internal/adapter/         interface between the proxy manager and the protocol adapters, client TLS handshake and its error classes
internal/adapters/httpx/  HTTP/1.1 reverse proxy (plaintext or HTTPS in) and HTTP faults, including event-stream (SSE) faults
internal/sse/             server-sent event splitter (incremental, bounded buffer, process-wide budget)
internal/adapters/grpcx/  gRPC proxy (h2c or TLS in; h2c or TLS out) and gRPC faults
internal/adapters/pg/     Postgres wire-protocol relay and error injection
internal/adapters/redis/  Redis (RESP2/RESP3) relay and fault injection
internal/resp/            RESP request and reply framing (bounded, streaming), Redis command table, key extraction
internal/adapters/mysql/  MySQL and MariaDB wire-protocol relay and fault injection (mysqltest/: test client and server)
internal/sqllex/mysql/    MySQL statement lexer: normalized text, fingerprints, transaction class
internal/engine/          runtime: config, rule set swaps, proxies, events, Postgres, Redis and MySQL fault bridges
internal/safefile/        reads mock fixture files confined to the files root (no symlinks out, no FIFOs, size cap)
internal/redact/          names of headers and query parameters that carry credentials
internal/har/             HAR capture: bounded entry stores, redaction policies, streaming HAR 1.2 encoder (harcheck/: strict checker for tests)
internal/localca/         local CA: creation, loading and removal under the state dir, name constraints, per-proxy leaf certificates
internal/fsutil/          private-file and state-dir checks shared by the token and the CA
internal/clock/           wall clock and timers, with a fake clock for tests of time-driven behaviour
internal/otel/            trace export: traceparent and sqlcommenter parsing, span mapping, OTLP protobuf encoder, exporter, destination policy
internal/api/             control API: REST /v1, WebSocket /v1/events, /metrics, auth, dashboard serving
internal/webui/           embedded dashboard build (dist/)
internal/tui/             terminal UI; talks only to pkg/client
pkg/client/               public Go client for the control API
web/                      dashboard source (Svelte, TypeScript, Vite)
scripts/                  build-web.sh, pg-test-server.sh, redis-test-server.sh, mysql-test-server.sh,
                          mariadb-test-server.sh, integration.sh, bench.sh,
                          modules.sh (build, vet, test and scan every module under modules/)
modules/snagtc/           Testcontainers module (separate Go module): snag in a container from Go tests
modules/mysqldrivers/     tests of the mysql proxy with go-sql-driver/mysql (separate Go module, tests only)
modules/otlpcheck/        checks snag's OTLP output against the official protobuf types (separate Go module, tests only)
test/integration/         end-to-end tests against the built binary (HTTP, gRPC, Postgres, Redis,
                          MySQL and MariaDB, TCP, snag run, trace export, security, determinism, soak, benchmark),
                          Postgres driver checks (psycopg, node-postgres, pgJDBC), Redis client checks
                          (redis-cli, redis-benchmark, redis-py), MySQL client checks (mysql client,
                          PHP mysqli and PDO) and the Connector/J programs (drivers/mysql-java)
examples/                 example configs
docs/                     reference documentation
docs/logo/                logo files (SVG): light and dark lockups, icon, small icon, one colour
Dockerfile                container image: static binary on distroless, non-root, with a health check
scripts/docker-smoke.sh   manual smoke test of the container image (needs Docker)
docker/                   default config built into the image
examples/docker/          Compose example: snag between an application and Postgres
internal/skill/           SKILL.md, the instruction file printed and installed by snag skill
```

## License

MIT. See [LICENSE](LICENSE).
