#!/usr/bin/env bash
# Start/stop a throwaway local Redis for integration tests.
# Usage: scripts/redis-test-server.sh start|stop|status
# Prints the URL on start (also when the server already runs).
#
#   SNAG_REDIS_PORT  loopback TCP port (default: chosen at random in
#                    20000-32767 at the first start, kept in $SNAG_REDIS_DIR
#                    and replaced by another one when it is taken)
#   SNAG_REDIS_DIR   private directory (default
#                    ${XDG_STATE_HOME:-~/.local/state}/snag/redis-test)
#   SNAG_REDIS_BIN   server binary (default redis-server; for example
#                    valkey-server). Its -cli sibling runs the health checks.
#
# The server listens on 127.0.0.1, so every local user can connect to it.
# Its password is therefore random, generated per directory and kept in
# owner-only files there; redis-cli gets it in REDISCLI_AUTH, never on a
# command line. Before printing the URL, start checks that the listener on
# the port belongs to the server it started, so a port another local user
# bound first never receives the password. The script refuses a directory
# that is a symlink, belongs to another user or is accessible to group or
# others, and stops only the server it started.
set -euo pipefail
umask 077

die() { echo "redis-test-server: $*" >&2; exit 1; }

BIN="${SNAG_REDIS_BIN:-redis-server}"
CLI="${BIN%-server}-cli"
DIR="${SNAG_REDIS_DIR:-${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/snag/redis-test}"
case "$DIR" in /*) ;; *) die "SNAG_REDIS_DIR must be an absolute path" ;; esac
# The directory is written into the config file unquoted.
case "$DIR" in *[[:space:]\"\'\\]*) die "SNAG_REDIS_DIR must not contain spaces, quotes or backslashes" ;; esac
SOCK="$DIR/redis.sock"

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

# rcli runs a command on the unix socket in $DIR, authenticated through the
# environment.
rcli() {
  local pw
  pw="$(cat -- "$DIR/password" 2>/dev/null)" || return 1
  REDISCLI_AUTH="$pw" "$CLI" -s "$SOCK" "$@" 2>/dev/null
}

# server_pid prints the PID in $DIR/pid when that process is the server
# answering on the socket in $DIR, so a stale file never names another
# process.
server_pid() {
  local pid info
  [ -s "$DIR/pid" ] || return 1
  pid="$(cat -- "$DIR/pid")"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  alive "$pid" || return 1
  info="$(rcli INFO server | tr -d '\r')" || return 1
  [ "$(sed -n 's/^process_id://p' <<<"$info")" = "$pid" ] || return 1
  echo "$pid"
}

# fd_has reports whether process $1 holds the socket with inode $2.
fd_has() {
  local f
  for f in /proc/"$1"/fd/*; do
    [ "$(readlink -- "$f" 2>/dev/null)" = "socket:[$2]" ] && return 0
  done
  return 1
}

# owns_port reports whether every listener on 127.0.0.1:$2 (or on the IPv4
# wildcard address at that port) belongs to process $1.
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
    return 0
  fi
  lsof -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
}

# kill_wait stops pid and waits up to 10 s for it to exit.
kill_wait() {
  local i
  kill "$1" 2>/dev/null || return 0
  for i in $(seq 100); do
    alive "$1" || return 0
    sleep 0.1
  done
  return 1
}

# wait_ready waits up to 10 s for pid to answer PING on the socket.
wait_ready() {
  local i
  for i in $(seq 100); do
    alive "$1" || return 1
    [ "$(rcli PING)" = PONG ] && return 0
    sleep 0.1
  done
  return 1
}

write_config() {
  cat > "$DIR/redis.conf" <<EOF
bind 127.0.0.1
port $1
protected-mode yes
requirepass $(cat -- "$DIR/password")
save ""
appendonly no
enable-debug-command local
unixsocket $SOCK
unixsocketperm 700
dir $DIR
logfile $DIR/log
daemonize no
EOF
}

url() { echo "redis://:$(cat -- "$DIR/password")@127.0.0.1:$1/0"; }

case "${1:-}" in
  start)
    command -v "$BIN" >/dev/null 2>&1 || die "$BIN not found; set SNAG_REDIS_BIN"
    command -v "$CLI" >/dev/null 2>&1 || die "$CLI not found next to $BIN"
    # A unix socket path has at most 103 bytes on every supported system.
    [ "${#SOCK}" -le 103 ] || die "SNAG_REDIS_DIR is too long for a unix socket path ($SOCK)"
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      # mkdir without -p on the last component fails if anything appeared
      # there in the meantime; check_dir then judges what it was.
      mkdir -p -- "$(dirname -- "$DIR")" && mkdir -m 700 -- "$DIR" || die "cannot create $DIR"
    fi
    check_dir
    if pid="$(server_pid)"; then
      port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
      valid_port "$port" || die "$DIR/port is missing or invalid while pid $pid runs; run stop first"
      owns_port "$pid" "$port" || die "the listener on 127.0.0.1:$port does not belong to the server (pid $pid); run stop first"
      url "$port"
      exit 0
    fi
    [ -s "$DIR/password" ] || { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; echo; } > "$DIR/password"
    retry=
    if [ -n "${SNAG_REDIS_PORT:-}" ]; then
      port="$SNAG_REDIS_PORT"
      valid_port "$port" || die "SNAG_REDIS_PORT must be a port number (got $port)"
    else
      retry=1
      port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
      valid_port "$port" || port="$(random_port)"
    fi
    for attempt in 1 2 3 4 5; do
      write_config "$port"
      : > "$DIR/log"
      "$BIN" "$DIR/redis.conf" </dev/null >>"$DIR/log" 2>&1 &
      pid=$!
      echo "$pid" > "$DIR/pid"
      if wait_ready "$pid"; then
        break
      fi
      kill_wait "$pid" || kill -9 "$pid" 2>/dev/null || true
      rm -f -- "$DIR/pid"
      if [ -n "$retry" ] && [ "$attempt" -lt 5 ] && grep -q 'Address already in use' "$DIR/log"; then
        port="$(random_port)"
        continue
      fi
      die "server did not start on port $port (set SNAG_REDIS_PORT to choose another); see $DIR/log"
    done
    if ! owns_port "$pid" "$port"; then
      kill_wait "$pid" || kill -9 "$pid" 2>/dev/null || true
      rm -f -- "$DIR/pid"
      die "the listener on 127.0.0.1:$port does not belong to the server just started (pid $pid); stopped it"
    fi
    echo "$port" > "$DIR/port"
    url "$port"
    ;;
  stop)
    if [ -e "$DIR" ] || [ -L "$DIR" ]; then
      check_dir
      if pid="$(server_pid)"; then
        kill_wait "$pid" || die "server pid $pid did not stop"
      elif [ -s "$DIR/pid" ]; then
        echo "redis-test-server: $DIR/pid does not name the server answering in $DIR; left it alone" >&2
      fi
      rm -f -- "$DIR/pid"
    fi
    ;;
  status)
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      echo "redis-test-server: no server: $DIR does not exist"
      exit 3
    fi
    check_dir
    if pid="$(server_pid)"; then
      echo "redis-test-server: running, pid $pid, port $(cat -- "$DIR/port" 2>/dev/null)"
      exit 0
    fi
    echo "redis-test-server: no server running in $DIR"
    exit 3
    ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
