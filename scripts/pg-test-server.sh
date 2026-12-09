#!/usr/bin/env bash
# Start/stop a throwaway local PostgreSQL for integration tests.
# Usage: scripts/pg-test-server.sh start|stop|status
# Prints the DSN on start. Uses SNAG_PG_PORT (default 55432) and SNAG_PG_DIR (default /var/tmp/snag-pg).
set -euo pipefail
PORT="${SNAG_PG_PORT:-55432}"
DIR="${SNAG_PG_DIR:-/var/tmp/snag-pg}"
BIN="${SNAG_PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}"
[ -x "$BIN/pg_ctl" ] || { echo "pg_ctl not found; set SNAG_PG_BIN" >&2; exit 1; }

as_pg() {
  if [ "$(id -u)" = "0" ]; then su postgres -s /bin/bash -c "$*"; else bash -c "$*"; fi
}

case "${1:-}" in
  start)
    if [ ! -d "$DIR/data" ]; then
      mkdir -p "$DIR"; [ "$(id -u)" = "0" ] && chown postgres "$DIR"; chmod 700 "$DIR"
      as_pg "'$BIN/initdb' -D '$DIR/data' -A scram-sha-256 -U postgres --pwfile=<(echo snagtest) >/dev/null"
      # Allow SCRAM over loopback TCP only.
      as_pg "printf 'host all all 127.0.0.1/32 scram-sha-256\n' > '$DIR/data/pg_hba.conf'"
    fi
    as_pg "'$BIN/pg_ctl' -D '$DIR/data' -o \"-p $PORT -k '$DIR' -c listen_addresses=127.0.0.1\" -l '$DIR/log' -w start >/dev/null"
    echo "postgres://postgres:snagtest@127.0.0.1:$PORT/postgres?sslmode=disable"
    ;;
  stop)
    as_pg "'$BIN/pg_ctl' -D '$DIR/data' -m fast -w stop >/dev/null" || true
    ;;
  status)
    as_pg "'$BIN/pg_ctl' -D '$DIR/data' status"
    ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
