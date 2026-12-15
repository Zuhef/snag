#!/usr/bin/env bash
# Run the end-to-end tests in test/integration against the real snag binary,
# and the tests of internal/..., whose live tests use the same servers, then
# the Go driver tests of modules/mysqldrivers against the same MySQL and
# MariaDB, then the modules/snagtc container tests when a Docker daemon
# answers.
#
# Usage: scripts/integration.sh [extra go test flags...]
#   The flags go to the go test of test/integration and internal/ only, not
#   to the modules/mysqldrivers and modules/snagtc tests.
#   SNAG_TEST_PG_DSN  Postgres for the pg tests (default: the server of
#                     scripts/pg-test-server.sh, with its random password;
#                     started if it is not running, with TLS (SNAG_PG_TLS=1)
#                     when openssl is installed, and then stopped again
#                     when the tests end). The tests of TLS between snag and
#                     the server need that TLS; against a server without it
#                     they skip, and when this script starts or reuses the
#                     server of scripts/pg-test-server.sh it says so
#   SNAG_TEST_REDIS_URL  Redis for the redis tests (default: the server of
#                     scripts/redis-test-server.sh, started and stopped the
#                     same way when redis-server, or SNAG_REDIS_BIN, is
#                     installed; without one the redis tests skip)
#   SNAG_TEST_REDIS_TLS_URL, SNAG_TEST_REDIS_TLS_CA  a TLS-only Redis
#                     (rediss://...) and its CA file for the upstream TLS
#                     test (the CA file is required with the URL); without
#                     the URL the test starts a TLS redis-server of its own
#                     and skips only when there is none built with TLS
#   SNAG_TEST_MYSQL_DSN  MySQL for the mysql tests (default: the server of
#                     scripts/mysql-test-server.sh, started and stopped the
#                     same way; when mysqld is missing or does not start,
#                     this script fails, because the mysql tests never skip)
#   SNAG_TEST_MARIADB_DSN  MariaDB for the MariaDB tests (default: the
#                     container of scripts/mariadb-test-server.sh, started
#                     and stopped the same way when docker info works, and
#                     this script fails when it does not start; it never
#                     starts the Docker daemon, and only without one do the
#                     MariaDB tests skip)
#   SNAG_PYTHON       a Python with redis-py for the redis-py driver test,
#                     which fails when it is missing or cannot import redis
#                     (default: snag/venv/bin/python in the user's cache
#                     directory, and the test skips when that one is not
#                     usable)
#   SNAG_SOAK         e.g. 2m to include the soak test
#   SNAG_TEST_OTELCOL an OpenTelemetry Collector binary (otelcol) for the
#                     trace export test through a real collector; without
#                     it that test skips
#   SNAG_TEST_IMAGE   snag image for the modules/snagtc tests, built with
#                     "docker build -t snag:test ."; without it those tests
#                     skip
# Examples:
#   scripts/integration.sh
#   SNAG_SOAK=2m scripts/integration.sh -run TestSoak
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
started=
redis_started=
mysql_started=
mariadb_started=
stop_servers() {
  if [ -n "$mariadb_started" ]; then bash scripts/mariadb-test-server.sh stop || true; fi
  if [ -n "$mysql_started" ]; then bash scripts/mysql-test-server.sh stop || true; fi
  if [ -n "$redis_started" ]; then bash scripts/redis-test-server.sh stop || true; fi
  if [ -n "$started" ]; then bash scripts/pg-test-server.sh stop || true; fi
}
trap stop_servers EXIT
if [ -z "${SNAG_TEST_PG_DSN:-}" ]; then
  # Ask the script whether its own data directory has a running server;
  # whatever else answers on the port is never trusted with the password.
  if ! bash scripts/pg-test-server.sh status >/dev/null 2>&1; then
    started=1
  fi
  tls_err="$(mktemp)"
  # With TLS (SNAG_PG_TLS=1) when it can, so the tests of TLS between snag
  # and the server run too; a server already running without TLS is kept.
  if ! SNAG_TEST_PG_DSN="$(SNAG_PG_TLS=1 bash scripts/pg-test-server.sh start 2>"$tls_err")"; then
    echo "integration.sh: Postgres tests of TLS between snag and the server SKIPPED: $(cat "$tls_err")" >&2
    rm -f "$tls_err"
    SNAG_TEST_PG_DSN="$(bash scripts/pg-test-server.sh start)" ||
      { echo "integration.sh: no test Postgres; set SNAG_TEST_PG_DSN (or SNAG_PG_PORT)" >&2; exit 1; }
  fi
  rm -f "$tls_err"
  export SNAG_TEST_PG_DSN
fi
# Redis is optional: without a server binary, or when it does not start, the
# redis tests skip and the run goes on.
if [ -z "${SNAG_TEST_REDIS_URL:-}" ] && command -v "${SNAG_REDIS_BIN:-redis-server}" >/dev/null 2>&1; then
  if ! bash scripts/redis-test-server.sh status >/dev/null 2>&1; then
    redis_started=1
  fi
  if SNAG_TEST_REDIS_URL="$(bash scripts/redis-test-server.sh start)"; then
    export SNAG_TEST_REDIS_URL
  else
    unset SNAG_TEST_REDIS_URL
    echo "integration.sh: the test Redis did not start; the redis tests skip" >&2
  fi
fi
# MySQL must run. MariaDB must run too whenever a Docker daemon answers.
if [ -z "${SNAG_TEST_MYSQL_DSN:-}" ]; then
  if ! bash scripts/mysql-test-server.sh status >/dev/null 2>&1; then
    mysql_started=1
  fi
  SNAG_TEST_MYSQL_DSN="$(bash scripts/mysql-test-server.sh start)" ||
    { echo "integration.sh: the test MySQL did not start (is mysqld installed?); set SNAG_TEST_MYSQL_DSN or SNAG_MYSQLD_BIN" >&2; exit 1; }
  export SNAG_TEST_MYSQL_DSN
fi
if [ -z "${SNAG_TEST_MARIADB_DSN:-}" ]; then
  if ! docker info >/dev/null 2>&1; then
    echo "integration.sh: MariaDB tests NOT RUN: no Docker daemon" >&2
  else
    if ! bash scripts/mariadb-test-server.sh status >/dev/null 2>&1; then
      mariadb_started=1
    fi
    SNAG_TEST_MARIADB_DSN="$(bash scripts/mariadb-test-server.sh start)" ||
      { echo "integration.sh: Docker answers but the test MariaDB did not start; set SNAG_TEST_MARIADB_DSN or fix the container" >&2; exit 1; }
    export SNAG_TEST_MARIADB_DSN
  fi
fi
go test -tags integration -race -count=1 -timeout 30m "$@" ./test/integration/... ./internal/...
go -C modules/mysqldrivers test -tags integration -race -count=1 -timeout 20m ./...
if docker info >/dev/null 2>&1; then
  if [ -z "${SNAG_TEST_IMAGE:-}" ]; then
    echo 'integration.sh: Docker tests SKIPPED: SNAG_TEST_IMAGE is not set; build the image with "docker build -t snag:test ." and set SNAG_TEST_IMAGE=snag:test' >&2
  fi
  (cd modules/snagtc && go test -tags integration -race -count=1 -timeout 20m ./...)
else
  echo "integration.sh: skipping modules/snagtc (no Docker daemon)"
fi
