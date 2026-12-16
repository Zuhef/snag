#!/usr/bin/env bash
# Build, vet, test and scan every nested Go module (modules/*/), which the
# root module's ./... does not reach. govulncheck also scans the test files
# built with the integration tag and the test binaries, the only code that
# imports some of the modules' dependencies.
set -euo pipefail
cd "$(dirname "$0")/../modules"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
for d in */; do
  go -C "$d" build ./...
  go -C "$d" vet ./...
  go -C "$d" vet -tags integration ./...
  go -C "$d" test -race -count=1 ./...
  PATH="$(go env GOROOT)/bin:$PATH" go -C "$d" run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -test -tags integration ./...
  # -test misses modules that only a package's own test files import, so
  # scan the built test binaries too.
  mkdir -p "$t/$d"
  go -C "$d" test -c -tags integration -o "$t/$d" ./...
  for b in "$t/$d"*.test; do
    [ -e "$b" ] || continue
    go -C "$d" run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -mode=binary "$b"
  done
done
