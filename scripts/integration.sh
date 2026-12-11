#!/usr/bin/env bash
# Run the end-to-end tests in test/integration against the real snag binary,
# and the tests of internal/..., whose live tests use the same servers, then
# the modules/snagtc container tests when a Docker daemon answers.
#
# Usage: scripts/integration.sh [extra go test flags...]
#   SNAG_TEST_PG_DSN  Postgres for the pg tests (default: the server of
#                     scripts/pg-test-server.sh, with its random password;
#                     started if it is not running, and then stopped again
#                     when the tests end)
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
#                     same way; when it does not start, the mysql tests
#                     skip)
#   SNAG_TEST_MARIADB_DSN  MariaDB for the MariaDB tests (default: the
#                     container of scripts/mariadb-test-server.sh, started
#                     and stopped the same way when docker info works; this
#                     script never starts the Docker daemon, and without it
#                     or the image the MariaDB tests skip)
#   SNAG_PYTHON       a Python with redis-py for the redis-py driver test,
#                     which fails when it is missing or cannot import redis
#                     (default: snag/venv/bin/python in the user's cache
#                     directory, and the test skips when that one is not
#                     usable)
#   SNAG_SOAK         e.g. 2m to include the soak test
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
  SNAG_TEST_PG_DSN="$(bash scripts/pg-test-server.sh start)" ||
    { echo "integration.sh: no test Postgres; set SNAG_TEST_PG_DSN (or SNAG_PG_PORT)" >&2; exit 1; }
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
# MySQL and MariaDB are optional the same way.
if [ -z "${SNAG_TEST_MYSQL_DSN:-}" ]; then
  if ! bash scripts/mysql-test-server.sh status >/dev/null 2>&1; then
    mysql_started=1
  fi
  if SNAG_TEST_MYSQL_DSN="$(bash scripts/mysql-test-server.sh start)"; then
    export SNAG_TEST_MYSQL_DSN
  else
    unset SNAG_TEST_MYSQL_DSN
    echo "integration.sh: the test MySQL did not start; the mysql tests skip" >&2
  fi
fi
if [ -z "${SNAG_TEST_MARIADB_DSN:-}" ]; then
  if ! docker info >/dev/null 2>&1; then
    echo "integration.sh: docker info failed (no Docker daemon); the MariaDB tests skip" >&2
  else
    if ! bash scripts/mariadb-test-server.sh status >/dev/null 2>&1; then
      mariadb_started=1
    fi
    if SNAG_TEST_MARIADB_DSN="$(bash scripts/mariadb-test-server.sh start)"; then
      export SNAG_TEST_MARIADB_DSN
    else
      unset SNAG_TEST_MARIADB_DSN
      echo "integration.sh: the test MariaDB did not start; the MariaDB tests skip" >&2
    fi
  fi
fi
go test -tags integration -race -count=1 -timeout 30m "$@" ./test/integration/... ./internal/...
if docker info >/dev/null 2>&1; then
  if [ -z "${SNAG_TEST_IMAGE:-}" ]; then
    echo 'integration.sh: Docker tests SKIPPED: SNAG_TEST_IMAGE is not set; build the image with "docker build -t snag:test ." and set SNAG_TEST_IMAGE=snag:test' >&2
  fi
  (cd modules/snagtc && go test -tags integration -race -count=1 -timeout 20m ./...)
else
  echo "integration.sh: skipping modules/snagtc (no Docker daemon)"
fi
