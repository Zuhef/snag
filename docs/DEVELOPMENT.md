# Development

- [Build from source](#build-from-source)
- [Project layout](#project-layout)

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
`modules/snagtc` (see [Testcontainers (Go)](GUIDE.md#testcontainers-go)).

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
