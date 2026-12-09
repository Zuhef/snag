#!/usr/bin/env bash
# Measure snag's proxy overhead: HTTP requests/s and p50/p99 latency
# (direct, through snag with no rules, with a non-firing rule) and TCP
# throughput (direct vs through snag). The load generator is the Go test
# TestBenchOverhead in test/integration; no external tools are needed.
#
# Usage: scripts/bench.sh [OUTFILE]
#   SNAG_BENCH_DURATION  measuring time per scenario (default 10s)
#   SNAG_BENCH_CONC      HTTP workers (default 16)
# The results table is printed and, with OUTFILE, also written there.
# Runs without -race on purpose: race instrumentation would distort timing.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
out="${1:-}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "== machine"
echo "nproc: $(nproc)"
grep -m1 'model name' /proc/cpuinfo | sed 's/^model name\s*:\s*/cpu: /'
echo "mem: $(awk '/MemTotal/ {printf "%.1f GiB", $2/1048576}' /proc/meminfo)"
echo "kernel: $(uname -r)"
go version
echo "duration per scenario: ${SNAG_BENCH_DURATION:-10s}, http workers: ${SNAG_BENCH_CONC:-16}"
# The load average shows how busy the machine was; the run itself adds
# load, so the figure after it is high even on an idle machine.
echo "load average before: $(cut -d' ' -f1-3 /proc/loadavg)"
echo

status=0
SNAG_BENCH=1 SNAG_BENCH_OUT="$tmp/bench.md" \
  go test -tags integration -count=1 -timeout 30m -run '^TestBenchOverhead$' -v ./test/integration/ \
  >"$tmp/bench.log" 2>&1 || status=$?
grep -E '^(---|ok|FAIL|PASS)|_test\.go:[0-9]+: .*errors' "$tmp/bench.log" || true

if [ ! -s "$tmp/bench.md" ]; then
  echo "benchmark produced no results; go test output:" >&2
  tail -n 50 "$tmp/bench.log" >&2
  exit 1
fi
echo "load average after: $(cut -d' ' -f1-3 /proc/loadavg)"
echo
cat "$tmp/bench.md"
if [ -n "$out" ]; then
  cp "$tmp/bench.md" "$out"
fi
if [ "$status" -ne 0 ]; then
  echo "benchmark test failed (exit $status); the numbers above are not trustworthy" >&2
  exit "$status"
fi
