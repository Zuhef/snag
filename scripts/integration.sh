#!/usr/bin/env bash
# Run the end-to-end tests in test/integration against the real snag binary.
#
# Usage: scripts/integration.sh [extra go test flags...]
#   SNAG_TEST_PG_DSN  Postgres for the pg tests (default: the server of
#                     scripts/pg-test-server.sh; started if it is not running)
#   SNAG_SOAK         e.g. 2m to include the soak test
# Examples:
#   scripts/integration.sh
#   SNAG_SOAK=2m scripts/integration.sh -run TestSoak
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
if [ -z "${SNAG_TEST_PG_DSN:-}" ]; then
  port="${SNAG_PG_PORT:-55432}"
  if command -v pg_isready >/dev/null 2>&1 && ! pg_isready -q -h 127.0.0.1 -p "$port"; then
    bash scripts/pg-test-server.sh start >/dev/null
  fi
  export SNAG_TEST_PG_DSN="postgres://postgres:snagtest@127.0.0.1:$port/postgres?sslmode=disable"
fi
exec go test -tags integration -race -count=1 -timeout 30m "$@" ./test/integration/...
