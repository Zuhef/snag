#!/usr/bin/env bash
# Smoke test of the snag container image. Manual: it needs a running Docker
# daemon, builds the image from this checkout and removes everything it
# started when it ends.
#
#   scripts/docker-smoke.sh
#
#   SNAG_SMOKE_IMAGE       image tag to build (default snag:smoke)
#   SNAG_SMOKE_BUILD_ARGS  extra "docker build" arguments, split on spaces
#                          (for example --build-arg GO_IMAGE=... when the
#                          default build image cannot reach the module proxy)
#   SNAG_SMOKE_PG_PORT     host port for the example's pg proxy (default 15432)
#   SNAG_SMOKE_API_PORT    host port for the remote API check (default 8475)
#
# Checks: the image builds; a container with the Compose example's config
# becomes healthy; "snag proxy ls" works through docker exec; the image runs
# as 65532:65532 with no exposed ports, no volumes and a HEALTHCHECK; the
# state directory is 0700 and owned by 65532; with the dashboard enabled the
# token is not in "docker logs"; in remote mode "snag health" from the host
# succeeds, a foreign Host header gets 421, the dashboard login answers 303,
# wrong tokens sent from the host do not lock out "snag health" in the
# container, and a short SNAG_TOKEN is refused.
set -euo pipefail
umask 077

die() { echo "docker-smoke: FAIL: $*" >&2; exit 1; }
say() { echo "docker-smoke: $*"; }

cd "$(dirname "$0")/.."
IMAGE="${SNAG_SMOKE_IMAGE:-snag:smoke}"
PG_PORT="${SNAG_SMOKE_PG_PORT:-15432}"
API_PORT="${SNAG_SMOKE_API_PORT:-8475}"
NAME="snag-smoke-$$"

docker info >/dev/null 2>&1 || die "no Docker daemon (docker info failed): not run"

TMP="$(mktemp -d)"
DRAINERS=()
cleanup() {
  if [ "${#DRAINERS[@]}" -gt 0 ]; then kill "${DRAINERS[@]}" 2>/dev/null || true; fi
  docker rm -f "$NAME" "$NAME-ui" "$NAME-remote" "$NAME-short" "$NAME-fs" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# wait_healthy NAME: waits up to 60s for the container's HEALTHCHECK to pass.
wait_healthy() {
  local s
  for _ in $(seq 1 60); do
    s="$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null || true)"
    [ "$s" = healthy ] && return 0
    [ "$s" = unhealthy ] && break
    sleep 1
  done
  docker logs "$1" >&2 || true
  die "container $1 is not healthy (last status: ${s:-none})"
}

say "building $IMAGE"
# shellcheck disable=SC2086 # extra build arguments are split on purpose
docker build -q ${SNAG_SMOKE_BUILD_ARGS:-} --build-arg VERSION=smoke -t "$IMAGE" . >/dev/null

say "checking the image configuration"
[ "$(docker image inspect -f '{{.Config.User}}' "$IMAGE")" = "65532:65532" ] || die "image user is not 65532:65532"
[ "$(docker image inspect -f '{{len .Config.ExposedPorts}}' "$IMAGE")" = 0 ] || die "image exposes ports"
[ "$(docker image inspect -f '{{len .Config.Volumes}}' "$IMAGE")" = 0 ] || die "image declares volumes"
docker image inspect -f '{{json .Config.Healthcheck.Test}}' "$IMAGE" | grep -q '"health"' || die "no snag health HEALTHCHECK"

say "checking the state directory"
docker create --name "$NAME-fs" "$IMAGE" >/dev/null
docker export "$NAME-fs" | tar -tvf - var/lib/snag 2>/dev/null | head -1 > "$TMP/state.ls"
grep -Eq '^drwx------ +65532/65532 ' "$TMP/state.ls" || die "/var/lib/snag is not drwx------ 65532/65532: $(cat "$TMP/state.ls")"

say "running with the Compose example's config"
docker run -d --name "$NAME" -p "127.0.0.1:$PG_PORT:15432" \
  -v "$PWD/examples/docker/snag.yaml:/etc/snag/snag.yaml:ro" "$IMAGE" >/dev/null
wait_healthy "$NAME"
docker exec "$NAME" snag proxy ls | grep -q '^pg ' || die "snag proxy ls through docker exec does not list pg"
docker exec "$NAME" snag health | grep -q '^ok: 1 proxies listening' || die "snag health in the container"
ports="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$NAME")"
[ "$ports" = "{\"15432/tcp\":[{\"HostIp\":\"127.0.0.1\",\"HostPort\":\"$PG_PORT\"}]}" ] || die "unexpected published ports: $ports"
docker rm -f "$NAME" >/dev/null

say "dashboard enabled: the token must not reach docker logs"
docker run -d --name "$NAME-ui" "$IMAGE" up -c /etc/snag/snag.yaml >/dev/null
wait_healthy "$NAME-ui"
docker cp "$NAME-ui:/var/lib/snag/snag/token" "$TMP/token" >/dev/null
token="$(tr -d '\n' < "$TMP/token")"
[ "${#token}" -ge 32 ] || die "token file is missing or short"
docker logs "$NAME-ui" > "$TMP/ui.log" 2>&1
grep -qF -- "$token" "$TMP/ui.log" && die "the token appears in docker logs"
grep -qF 'auth?t=<token>' "$TMP/ui.log" || die "no placeholder dashboard line in docker logs"
docker rm -f "$NAME-ui" >/dev/null

say "remote API mode"
remote_token="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
# Dashboard on, so /auth is served. SNAG_API points the HEALTHCHECK and
# docker exec at the moved API port.
docker run -d --name "$NAME-remote" -p "127.0.0.1:$API_PORT:$API_PORT" -e SNAG_TOKEN="$remote_token" \
  -e SNAG_API="http://127.0.0.1:$API_PORT" \
  "$IMAGE" up -c /etc/snag/snag.yaml --api "0.0.0.0:$API_PORT" --allow-remote-api >/dev/null
wait_healthy "$NAME-remote"
docker exec "$NAME-remote" snag health >/dev/null || die "snag health inside the container in remote mode"
go build -o "$TMP/snag" ./cmd/snag
SNAG_TOKEN="$remote_token" "$TMP/snag" health --api "http://127.0.0.1:$API_PORT" >/dev/null || die "snag health from the host in remote mode"
code="$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: localhost.example' \
  -H "Authorization: Bearer $remote_token" "http://127.0.0.1:$API_PORT/v1/state")"
[ "$code" = 421 ] || die "foreign Host header: got HTTP $code, want 421"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$API_PORT/auth?t=$remote_token")"
[ "$code" = 303 ] || die "dashboard login from the host: got HTTP $code, want 303"

say "remote API mode: wrong tokens from the network do not lock out the container's own clients"
# The bucket refills at 10 per second, so keep it empty while checking.
for _ in 1 2 3 4; do
  ( while :; do curl -s -o /dev/null -H "Authorization: Bearer wrong-$remote_token" \
      "http://127.0.0.1:$API_PORT/v1/state"; done ) &
  DRAINERS+=("$!")
done
# Wait (up to 20s) until the network bucket is empty: the right token from
# the host is refused too.
code=""
for _ in $(seq 100); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $remote_token" "http://127.0.0.1:$API_PORT/v1/state")"
  [ "$code" = 429 ] && break
  sleep 0.2
done
[ "$code" = 429 ] || die "while wrong tokens are sent, the right token from the host got HTTP $code, want 429"
docker exec "$NAME-remote" snag health >/dev/null || die "snag health in the container was locked out by wrong tokens from the network"
kill "${DRAINERS[@]}" 2>/dev/null || true
wait "${DRAINERS[@]}" 2>/dev/null || true
DRAINERS=()
docker rm -f "$NAME-remote" >/dev/null

say "remote API mode refuses a short token"
if docker run --name "$NAME-short" -e SNAG_TOKEN=short-token-20-chars \
  "$IMAGE" up -c /etc/snag/snag.yaml --no-ui --api "0.0.0.0:$API_PORT" --allow-remote-api > "$TMP/short.log" 2>&1; then
  die "a 20-character SNAG_TOKEN was accepted in remote mode"
fi
grep -q 'at least 32 characters' "$TMP/short.log" || die "short token refused without the expected message: $(cat "$TMP/short.log")"

say "PASS"
