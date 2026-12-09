#!/usr/bin/env bash
# Run the end-to-end tests in test/integration against the real snag binary.
#
# Usage: scripts/integration.sh [extra go test flags...]
#   SNAG_TEST_PG_DSN  Postgres for the pg tests (default: the server of
#                     scripts/pg-test-server.sh, with its random password;
#                     started if it is not running, and then stopped again
#                     when the tests end)
#   SNAG_SOAK         e.g. 2m to include the soak test
# Examples:
#   scripts/integration.sh
#   SNAG_SOAK=2m scripts/integration.sh -run TestSoak
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
started=
stop_pg() { if [ -n "$started" ]; then bash scripts/pg-test-server.sh stop || true; fi; }
if [ -z "${SNAG_TEST_PG_DSN:-}" ]; then
  # Ask the script whether its own data directory has a running server;
  # whatever else answers on the port is never trusted with the password.
  if ! bash scripts/pg-test-server.sh status >/dev/null 2>&1; then
    started=1
    trap stop_pg EXIT
  fi
  SNAG_TEST_PG_DSN="$(bash scripts/pg-test-server.sh start)" ||
    { echo "integration.sh: no test Postgres; set SNAG_TEST_PG_DSN (or SNAG_PG_PORT)" >&2; exit 1; }
  export SNAG_TEST_PG_DSN
fi
go test -tags integration -race -count=1 -timeout 30m "$@" ./test/integration/...
