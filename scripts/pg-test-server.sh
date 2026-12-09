#!/usr/bin/env bash
# Start/stop a throwaway local PostgreSQL for integration tests.
# Usage: scripts/pg-test-server.sh start|stop|status
# Prints the DSN on start (also when the server already runs).
#
#   SNAG_PG_PORT  loopback TCP port (default 55432)
#   SNAG_PG_DIR   data directory, private to its owner (default
#                 ${XDG_STATE_HOME:-~/.local/state}/snag/pg-test; as root,
#                 ~postgres/snag-test-pg, since the server runs as postgres)
#   SNAG_PG_BIN   directory holding initdb and pg_ctl
#
# The server listens on 127.0.0.1, so every local user can connect to it.
# The superuser password is therefore random, generated per data directory
# and kept in $SNAG_PG_DIR/password (mode 0600), never on a command line.
# The script refuses a data directory that is a symlink, belongs to another
# user or is accessible to group or others.
set -euo pipefail
PORT="${SNAG_PG_PORT:-55432}"
BIN="${SNAG_PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}"
[ -x "$BIN/pg_ctl" ] || { echo "pg_ctl not found; set SNAG_PG_BIN" >&2; exit 1; }

die() { echo "pg-test-server: $*" >&2; exit 1; }

if [ "$(id -u)" = "0" ]; then
  as_pg() { su postgres -s /bin/bash -c "$*"; }
  pghome="$(getent passwd postgres | cut -d: -f6)"
  DIR="${SNAG_PG_DIR:-${pghome:+$pghome/snag-test-pg}}"
else
  as_pg() { bash -c "$*"; }
  DIR="${SNAG_PG_DIR:-${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/snag/pg-test}"
fi
[ -n "$DIR" ] || die "no postgres account home; set SNAG_PG_DIR"
case "$DIR" in /*) ;; *) die "SNAG_PG_DIR must be an absolute path" ;; esac
case "$DIR" in *"'"*) die "SNAG_PG_DIR must not contain a single quote" ;; esac

# check_dir refuses a data directory another local user could have planted
# or can change: it must be a real directory (not a symlink) owned by the
# account the server runs as, with no group or other permissions.
check_dir() {
  [ ! -L "$DIR" ] || die "refusing $DIR: it is a symbolic link"
  [ -d "$DIR" ] || die "refusing $DIR: not a directory"
  as_pg "test -O '$DIR'" || die "refusing $DIR: owned by another user than $(as_pg 'id -un')"
  local mode
  mode="$(ls -ld -- "$DIR")"
  case "$mode" in
    d???------*) ;;
    *) die "refusing $DIR: mode ${mode%% *} gives group or other access" ;;
  esac
}

dsn() {
  local pw
  pw="$(as_pg "cat -- '$DIR/password'")"
  [ -n "$pw" ] || die "empty password file $DIR/password"
  echo "postgres://postgres:$pw@127.0.0.1:$PORT/postgres?sslmode=disable"
}

running() { as_pg "'$BIN/pg_ctl' -D '$DIR/data' status" >/dev/null 2>&1; }

case "${1:-}" in
  start)
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      # mkdir without -p on the last component fails if anything appeared
      # there in the meantime; check_dir then judges what it was.
      as_pg "umask 077; mkdir -p -- \"\$(dirname -- '$DIR')\"; mkdir -m 700 -- '$DIR'" ||
        die "cannot create $DIR"
    fi
    check_dir
    if [ ! -d "$DIR/data" ]; then
      # Kept from an earlier start whose initdb failed, so a retry works.
      as_pg "umask 077; [ -s '$DIR/password' ] || { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; echo; } > '$DIR/password'"
      as_pg "'$BIN/initdb' -D '$DIR/data' -A scram-sha-256 -U postgres --pwfile='$DIR/password' >/dev/null"
      # Allow SCRAM over loopback TCP only.
      as_pg "printf 'host all all 127.0.0.1/32 scram-sha-256\n' > '$DIR/data/pg_hba.conf'"
    elif [ ! -s "$DIR/password" ]; then
      die "$DIR/data has no password file (made by an older version of this script with a published password); stop it and delete $DIR"
    fi
    if ! running; then
      as_pg "'$BIN/pg_ctl' -D '$DIR/data' -o \"-p $PORT -k '$DIR' -c listen_addresses=127.0.0.1\" -l '$DIR/log' -w start >/dev/null" ||
        die "server did not start (is port $PORT in use? set SNAG_PG_PORT); see $DIR/log"
    fi
    dsn
    ;;
  stop)
    if [ -e "$DIR" ] || [ -L "$DIR" ]; then
      check_dir
      as_pg "'$BIN/pg_ctl' -D '$DIR/data' -m fast -w stop >/dev/null" || true
    fi
    ;;
  status)
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      echo "pg-test-server: no server: $DIR does not exist"
      exit 3
    fi
    check_dir
    as_pg "'$BIN/pg_ctl' -D '$DIR/data' status"
    ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
