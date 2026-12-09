#!/usr/bin/env bash
# Build the web dashboard (web/) into internal/webui/dist, which the snag
# binary embeds. The Vite config writes the build there directly; this
# script installs locked dependencies, runs the build and checks the output.
#
# Usage: scripts/build-web.sh
# Needs Node.js and npm. Run "go build ./cmd/snag" afterwards to embed it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB="$ROOT/web"
DIST="$ROOT/internal/webui/dist"

die() { echo "build-web: $*" >&2; exit 1; }

[ -f "$WEB/package.json" ] || die "$WEB/package.json not found: the web dashboard sources are missing"
[ -f "$WEB/package-lock.json" ] || die "$WEB/package-lock.json not found: npm ci needs the lockfile"
command -v npm >/dev/null 2>&1 || die "npm not found in PATH: install Node.js"

# A marker older than the build proves dist/index.html was written by it
# (a placeholder index.html is committed so that go:embed always works).
MARKER="$(mktemp)"
trap 'rm -f "$MARKER"' EXIT

cd "$WEB"
npm ci --no-audit --no-fund
npm run build

[ -f "$DIST/index.html" ] || die "build finished but $DIST/index.html is missing: check the outDir of the Vite config"
[ "$DIST/index.html" -nt "$MARKER" ] || die "build finished but did not write $DIST/index.html: check the outDir of the Vite config"
echo "build-web: dashboard built into $DIST"
