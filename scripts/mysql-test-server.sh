#!/usr/bin/env bash
# Start/stop a throwaway local MySQL for integration tests.
# Usage: scripts/mysql-test-server.sh start|stop|status
# Prints the DSN mysql://root:<password>@127.0.0.1:<port>/ on start (also
# when the server already runs). The account snag_native@localhost
# (mysql_native_password) has the same password; root uses
# caching_sha2_password. local_infile is on, so tests can run LOAD DATA LOCAL
# without changing server-wide settings.
#
#   SNAG_MYSQL_PORT  loopback TCP port (default: chosen at random in
#                    20000-32767 at the first start, kept in $SNAG_MYSQL_DIR
#                    and replaced by another one when it is taken)
#   SNAG_MYSQL_DIR   private directory (default
#                    ${XDG_STATE_HOME:-~/.local/state}/snag/mysql-test)
#   SNAG_MYSQLD_BIN  server binary (default mysqld on PATH, else
#                    /usr/sbin/mysqld). The mysql client on PATH runs the
#                    health checks.
#
# The server listens on 127.0.0.1, so every local user can connect to it.
# Root's password is therefore random, generated with the data directory and
# kept in owner-only files there, and set by an init file during initialize,
# before the server ever listens: root with an empty password is never
# reachable. The mysql client reads it from an owner-only option file, never
# from a command line or MYSQL_PWD. Before printing the DSN, start checks that
# the server's only TCP listener is 127.0.0.1 at the port, so a port another
# local user bound first never receives the password. The script refuses a
# directory that is a symlink, belongs to another user or is accessible to
# group or others, and stops only the server it started.
set -euo pipefail
umask 077

die() { echo "mysql-test-server: $*" >&2; exit 1; }

BIN="${SNAG_MYSQLD_BIN:-$(command -v mysqld 2>/dev/null || echo /usr/sbin/mysqld)}"
CLI=mysql
DIR="${SNAG_MYSQL_DIR:-${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/snag/mysql-test}"
case "$DIR" in /*) ;; *) die "SNAG_MYSQL_DIR must be an absolute path" ;; esac
# The directory is written into the option file unquoted.
case "$DIR" in *[[:space:]\"\'\\#]*) die "SNAG_MYSQL_DIR must not contain spaces, quotes, backslashes or #" ;; esac
SOCK="$DIR/mysql.sock"
# mysqld refuses to run as root unless told to.
ROOT_OPT=
[ "$(id -u)" != 0 ] || ROOT_OPT=--user=root

# check_dir refuses a directory another local user could have planted or
# can change: it must be a real directory (not a symlink) owned by the
# current user, with no group or other permissions.
check_dir() {
  [ ! -L "$DIR" ] || die "refusing $DIR: it is a symbolic link"
  [ -d "$DIR" ] || die "refusing $DIR: not a directory"
  [ -O "$DIR" ] || die "refusing $DIR: owned by another user than $(id -un)"
  local mode
  mode="$(ls -ld -- "$DIR")"
  case "$mode" in
    d???------*) ;;
    *) die "refusing $DIR: mode ${mode%% *} gives group or other access" ;;
  esac
}

valid_port() {
  case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}

# Below the ephemeral ranges (Linux 32768-60999, IANA 49152-65535), so an
# outgoing connection's local port cannot make the pick busy.
random_port() { echo $((20000 + $(od -An -tu4 -N4 /dev/urandom | tr -d ' ') % 12768)); }

# alive reports whether pid runs; a zombie has already exited.
alive() {
  kill -0 "$1" 2>/dev/null || return 1
  case "$(ps -o stat= -p "$1" 2>/dev/null)" in Z*) return 1 ;; esac
}

# sql runs a query as root on the unix socket in $DIR; a server that does
# not answer within 2 s fails it.
sql() { "$CLI" --defaults-file="$DIR/client.cnf" -N -B --connect-timeout=2 -e "$1" 2>/dev/null; }

# server_pid prints the PID in $DIR/pid when that process runs and the
# server answering on the socket in $DIR serves $DIR/data, so a stale file
# never names another process.
server_pid() {
  local pid dd
  [ -s "$DIR/pid" ] || return 1
  pid="$(cat -- "$DIR/pid")"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  alive "$pid" || return 1
  dd="$(sql 'SELECT @@datadir')" || return 1
  [ "${dd%/}" = "$DIR/data" ] || return 1
  echo "$pid"
}

# wedged fails the script when $DIR/pid names a running mysqld on $DIR/data
# that server_pid could not reach, so no command loses track of it.
wedged() {
  local pid
  pid="$(cat -- "$DIR/pid" 2>/dev/null)" || return 0
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  alive "$pid" || return 0
  case " $(ps -ww -o args= -p "$pid" 2>/dev/null) " in
    *" --datadir=$DIR/data "*) die "server pid $pid does not answer on $SOCK; kill it or retry" ;;
  esac
}

# fd_has reports whether process $1 holds the socket with inode $2.
fd_has() {
  local f
  for f in /proc/"$1"/fd/*; do
    [ "$(readlink -- "$f" 2>/dev/null)" = "socket:[$2]" ] && return 0
  done
  return 1
}

# listeners prints the local address of every TCP listener process $1 holds.
listeners() {
  local inodes
  inodes="$(for f in /proc/"$1"/fd/*; do readlink -- "$f" 2>/dev/null; done | sed -n 's/^socket:\[\([0-9]*\)\]$/\1/p' | tr '\n' ' ')"
  awk -v s=" $inodes" '$4 == "0A" && index(s, " " $10 " ") { print $2 }' /proc/net/tcp /proc/net/tcp6 2>/dev/null || true
}

# owns_port reports whether every listener on 127.0.0.1:$2 (or on the IPv4
# wildcard address at that port) belongs to process $1, and that one is the
# only TCP listener the process has (no X Protocol or wildcard port).
owns_port() {
  local pid=$1 port=$2
  if [ -r /proc/net/tcp ]; then
    local hex inodes ino
    hex="$(printf '%04X' "$port")"
    inodes="$(awk -v a="0100007F:$hex" -v w="00000000:$hex" '($2 == a || $2 == w) && $4 == "0A" { print $10 }' /proc/net/tcp)"
    [ -n "$inodes" ] || return 1
    for ino in $inodes; do
      fd_has "$pid" "$ino" || return 1
    done
    [ "$(listeners "$pid")" = "0100007F:$hex" ]
    return
  fi
  [ "$(lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN -Fn 2>/dev/null | grep '^n')" = "n127.0.0.1:$port" ]
}

# kill_wait stops pid and waits up to 30 s for it to exit.
kill_wait() {
  local i
  kill "$1" 2>/dev/null || return 0
  for i in $(seq 300); do
    alive "$1" || return 0
    sleep 0.1
  done
  return 1
}

# wait_ready waits up to 30 s for pid to write its pid file and answer on
# the socket.
wait_ready() {
  local deadline=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$deadline" ]; do
    alive "$1" || return 1
    [ "$(cat -- "$DIR/pid" 2>/dev/null)" = "$1" ] && server_pid >/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# host=localhost keeps the client on the socket whatever MYSQL_HOST and
# MYSQL_TCP_PORT say: option file values beat the environment.
write_client_cnf() {
  cat > "$DIR/client.cnf" <<EOF
[client]
user=root
password=$(cat -- "$DIR/password")
host=localhost
socket=$SOCK
EOF
}

# initialize creates $DIR/data with a new random password for root and
# snag_native; a failed run leaves no data directory behind.
initialize() {
  { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; echo; } > "$DIR/password"
  local pw
  pw="$(cat -- "$DIR/password")"
  cat > "$DIR/init.sql" <<EOF
ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '$pw';
CREATE USER 'snag_native'@'localhost' IDENTIFIED WITH mysql_native_password BY '$pw';
GRANT ALL PRIVILEGES ON *.* TO 'snag_native'@'localhost' WITH GRANT OPTION;
EOF
  : > "$DIR/mysqld.log"
  if ! UMASK=0600 UMASK_DIR=0700 "$BIN" --no-defaults ${ROOT_OPT:+"$ROOT_OPT"} --initialize-insecure --datadir="$DIR/data" \
      --init-file="$DIR/init.sql" --log-error="$DIR/mysqld.log" </dev/null >>"$DIR/mysqld.log" 2>&1 ||
    grep -q '\[ERROR\]' "$DIR/mysqld.log"; then
    rm -f -- "$DIR/init.sql"
    rm -rf -- "$DIR/data"
    die "initialize failed; see $DIR/mysqld.log"
  fi
  rm -f -- "$DIR/init.sql"
}

dsn() { echo "mysql://root:$(cat -- "$DIR/password")@127.0.0.1:$1/"; }

case "${1:-}" in
  start)
    command -v "$BIN" >/dev/null 2>&1 || die "$BIN not found; set SNAG_MYSQLD_BIN"
    command -v "$CLI" >/dev/null 2>&1 || die "the $CLI client is not on PATH"
    # A unix socket path has at most 103 bytes on every supported system.
    [ "${#SOCK}" -le 103 ] || die "SNAG_MYSQL_DIR is too long for a unix socket path ($SOCK)"
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      # mkdir without -p on the last component fails if anything appeared
      # there in the meantime; check_dir then judges what it was.
      mkdir -p -- "$(dirname -- "$DIR")" && mkdir -m 700 -- "$DIR" || die "cannot create $DIR"
    fi
    check_dir
    if [ -s "$DIR/password" ]; then write_client_cnf; fi
    if pid="$(server_pid)"; then
      port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
      valid_port "$port" || die "$DIR/port is missing or invalid while pid $pid runs; run stop first"
      owns_port "$pid" "$port" || die "the listener on 127.0.0.1:$port does not belong to the server (pid $pid) alone; run stop first"
      dsn "$port"
      exit 0
    fi
    wedged
    # A left init file means an initialize that did not finish.
    if [ ! -e "$DIR/data" ] || [ -e "$DIR/init.sql" ]; then
      rm -rf -- "$DIR/data"
      initialize
      write_client_cnf
    fi
    [ -s "$DIR/password" ] || die "$DIR/data has no password file next to it; remove $DIR/data"
    [ -d "$DIR/files" ] || mkdir -m 700 -- "$DIR/files"
    retry=
    if [ -n "${SNAG_MYSQL_PORT:-}" ]; then
      port="$SNAG_MYSQL_PORT"
      valid_port "$port" || die "SNAG_MYSQL_PORT must be a port number (got $port)"
    else
      retry=1
      port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
      valid_port "$port" || port="$(random_port)"
    fi
    for attempt in 1 2 3 4 5; do
      : > "$DIR/mysqld.log"
      rm -f -- "$DIR/pid"
      UMASK=0600 UMASK_DIR=0700 "$BIN" --no-defaults ${ROOT_OPT:+"$ROOT_OPT"} --datadir="$DIR/data" \
        --bind-address=127.0.0.1 --port="$port" --mysqlx=OFF --local-infile=1 --secure-file-priv="$DIR/files" \
        --socket="$SOCK" --log-error="$DIR/mysqld.log" --pid-file="$DIR/pid" </dev/null >>"$DIR/mysqld.log" 2>&1 &
      pid=$!
      if wait_ready "$pid"; then
        break
      fi
      kill_wait "$pid" || kill -9 "$pid" 2>/dev/null || true
      rm -f -- "$DIR/pid"
      if [ -n "$retry" ] && [ "$attempt" -lt 5 ] && grep -q 'Address already in use' "$DIR/mysqld.log"; then
        port="$(random_port)"
        continue
      fi
      die "server did not start on port $port (set SNAG_MYSQL_PORT to choose another); see $DIR/mysqld.log"
    done
    if ! owns_port "$pid" "$port"; then
      kill_wait "$pid" || kill -9 "$pid" 2>/dev/null || true
      rm -f -- "$DIR/pid"
      die "the listener on 127.0.0.1:$port does not belong to the server just started (pid $pid) alone; stopped it"
    fi
    echo "$port" > "$DIR/port"
    dsn "$port"
    ;;
  stop)
    if [ -e "$DIR" ] || [ -L "$DIR" ]; then
      check_dir
      if pid="$(server_pid)"; then
        kill_wait "$pid" || die "server pid $pid did not stop"
      elif wedged && [ -s "$DIR/pid" ]; then
        echo "mysql-test-server: $DIR/pid does not name the server answering in $DIR; left it alone" >&2
      fi
      rm -f -- "$DIR/pid"
    fi
    ;;
  status)
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      echo "mysql-test-server: no server: $DIR does not exist"
      exit 3
    fi
    check_dir
    port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
    if pid="$(server_pid)"; then
      if valid_port "$port" && owns_port "$pid" "$port"; then
        echo "mysql-test-server: running, pid $pid, port $port"
        exit 0
      fi
    else
      wedged
    fi
    echo "mysql-test-server: no server running in $DIR"
    exit 3
    ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
