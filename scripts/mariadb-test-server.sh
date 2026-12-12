#!/usr/bin/env bash
# Start/stop a throwaway MariaDB container for integration tests.
# Usage: scripts/mariadb-test-server.sh start|stop|status
# Prints the DSN mysql://root:<password>@127.0.0.1:<port>/ on start (also
# when the container already runs).
#
#   SNAG_MARIADB_PORT  loopback TCP port (default: chosen at random in
#                      20000-32767 at the first start, kept in
#                      $SNAG_MARIADB_DIR and replaced by another one when
#                      docker reports it taken)
#   SNAG_MARIADB_DIR   private directory (default
#                      ${XDG_STATE_HOME:-~/.local/state}/snag/mariadb-test)
#
# It runs the pinned image below with --pull=never: start fails with the
# reason when the Docker daemon is not reachable (it never starts one) or the
# image is not present. The port is published on 127.0.0.1 only, so every
# local user can connect to it. Root's password is therefore random, kept in
# owner-only files here, and only its hash reaches docker, through an
# owner-only env file; the mysql client on PATH reads the password from an
# owner-only option file, never from a command line or MYSQL_PWD. Before
# printing the DSN, start checks that docker publishes the container on
# 127.0.0.1 at the port and that the server answering there is that
# container. The script refuses a directory that is a symlink, belongs to
# another user or is accessible to group or others, and stops only the
# container it started. max_allowed_packet is 64 MiB, so a row of 16 MiB
# fits, as on mysqld, and the ed25519 authentication plugin is loaded.
set -euo pipefail
umask 077

die() { echo "mariadb-test-server: $*" >&2; exit 1; }

IMAGE=mariadb:11.4@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476
CLI=mysql
DIR="${SNAG_MARIADB_DIR:-${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/snag/mariadb-test}"
case "$DIR" in /*) ;; *) die "SNAG_MARIADB_DIR must be an absolute path" ;; esac
case "$DIR" in *[[:space:]\"\'\\#]*) die "SNAG_MARIADB_DIR must not contain spaces, quotes, backslashes or #" ;; esac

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

sha1hex() { if command -v sha1sum >/dev/null 2>&1; then sha1sum; else shasum -a 1; fi | cut -c1-40; }

# native_hash prints the mysql_native_password hash of $1:
# "*" and the upper-case hex of SHA1(SHA1(password)).
native_hash() {
  local h
  h="$(printf %s "$1" | sha1hex)"
  printf '*%s\n' "$(printf "$(printf %s "$h" | sed 's/../\\x&/g')" | sha1hex | tr a-f A-F)"
}

write_client_cnf() {
  cat > "$DIR/client.cnf" <<EOF
[client]
user=root
password=$(cat -- "$DIR/password")
host=127.0.0.1
port=$1
protocol=TCP
EOF
}

# sql runs a query as root over TCP at the port in the option file.
sql() { "$CLI" --defaults-file="$DIR/client.cnf" -N -B --connect-timeout=2 -e "$1" 2>/dev/null; }

running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

# published reports whether container $1 runs and docker publishes its 3306
# on 127.0.0.1:$2 and nowhere else.
published() { running "$1" && [ "$(docker port "$1" 3306/tcp 2>/dev/null)" = "127.0.0.1:$2" ]; }

# owns_port adds that the server answering there with the password is that
# container (its host name is the short container id).
owns_port() { published "$1" "$2" && [ "$(sql 'SELECT @@hostname')" = "${1:0:12}" ]; }

# kept_cid prints the container id in $DIR/cid when that container runs
# published on the kept port. Container ids are never reused, so it is the
# one this script started, even when it does not answer (yet).
kept_cid() {
  local cid port
  [ -s "$DIR/cid" ] || return 1
  cid="$(cat -- "$DIR/cid")"
  case "$cid" in ''|*[!0-9a-f]*) return 1 ;; esac
  [ "${#cid}" -eq 64 ] || return 1
  port="$(cat -- "$DIR/port" 2>/dev/null)" || return 1
  valid_port "$port" && published "$cid" "$port" || return 1
  echo "$cid"
}

# server_cid prints the kept container's id when it serves this directory's
# password.
server_cid() {
  local cid port
  cid="$(kept_cid)" && [ -s "$DIR/password" ] || return 1
  port="$(cat -- "$DIR/port")"
  write_client_cnf "$port"
  owns_port "$cid" "$port" || return 1
  echo "$cid"
}

dsn() { echo "mysql://root:$(cat -- "$DIR/password")@127.0.0.1:$(cat -- "$DIR/port")/"; }

case "${1:-}" in
  start)
    command -v docker >/dev/null 2>&1 || die "docker is not installed"
    docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable (docker info failed); this script never starts it"
    command -v "$CLI" >/dev/null 2>&1 || die "the $CLI client is not on PATH"
    docker image inspect "$IMAGE" >/dev/null 2>&1 ||
      die "image $IMAGE is not present; this script never pulls it (docker pull $IMAGE)"
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      # mkdir without -p on the last component fails if anything appeared
      # there in the meantime; check_dir then judges what it was.
      mkdir -p -- "$(dirname -- "$DIR")" && mkdir -m 700 -- "$DIR" || die "cannot create $DIR"
    fi
    check_dir
    if server_cid >/dev/null; then
      dsn
      exit 0
    fi
    [ -s "$DIR/password" ] || { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; echo; } > "$DIR/password"
    printf 'MARIADB_ROOT_PASSWORD_HASH=%s\n' "$(native_hash "$(cat -- "$DIR/password")")" > "$DIR/env"
    retry=
    if [ -n "${SNAG_MARIADB_PORT:-}" ]; then
      port="$SNAG_MARIADB_PORT"
      valid_port "$port" || die "SNAG_MARIADB_PORT must be a port number (got $port)"
    else
      retry=1
      port="$(cat -- "$DIR/port" 2>/dev/null)" || port=
      valid_port "$port" || port="$(random_port)"
    fi
    # A container of an interrupted start, or one serving an old password.
    if cid="$(kept_cid)"; then docker stop "$cid" >/dev/null 2>&1 || true; fi
    rm -f -- "$DIR/cid"
    for attempt in 1 2 3 4 5; do
      if cid="$(docker run --rm -d --pull=never --env-file "$DIR/env" -p "127.0.0.1:$port:3306" "$IMAGE" --max-allowed-packet=64M --plugin-load-add=auth_ed25519 2>"$DIR/run.log")"; then
        break
      fi
      if [ -n "$retry" ] && [ "$attempt" -lt 5 ] && grep -qE 'port is already allocated|address already in use' "$DIR/run.log"; then
        port="$(random_port)"
        continue
      fi
      die "container did not start on port $port (set SNAG_MARIADB_PORT to choose another): $(cat -- "$DIR/run.log")"
    done
    echo "$cid" > "$DIR/cid"
    echo "$port" > "$DIR/port"
    write_client_cnf "$port"
    # The image initializes the data directory first (about 10 s here).
    deadline=$((SECONDS + 60))
    until owns_port "$cid" "$port"; do
      if ! running "$cid"; then
        rm -f -- "$DIR/cid"
        die "container ${cid:0:12} exited during startup"
      fi
      if [ "$SECONDS" -ge "$deadline" ]; then
        docker stop "$cid" >/dev/null 2>&1 || true
        rm -f -- "$DIR/cid"
        die "container ${cid:0:12} on 127.0.0.1:$port was not ready within 60 s, or the server there is not that container; stopped it"
      fi
      sleep 0.5
    done
    dsn
    ;;
  stop)
    if [ -e "$DIR" ] || [ -L "$DIR" ]; then
      check_dir
      if cid="$(kept_cid)"; then
        docker stop "$cid" >/dev/null || die "container ${cid:0:12} did not stop"
      elif [ -s "$DIR/cid" ]; then
        echo "mariadb-test-server: $DIR/cid does not name the container serving $DIR; left it alone" >&2
      fi
      rm -f -- "$DIR/cid"
    fi
    ;;
  status)
    if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
      echo "mariadb-test-server: no container: $DIR does not exist"
      exit 3
    fi
    check_dir
    if cid="$(server_cid)"; then
      echo "mariadb-test-server: running, container ${cid:0:12}, port $(cat -- "$DIR/port")"
      exit 0
    fi
    echo "mariadb-test-server: no container running for $DIR"
    exit 3
    ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
