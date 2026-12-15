//go:build integration

// Package integration holds end-to-end tests that build the real snag
// binary once and drive it only through its public surfaces: the config
// file, the CLI, pkg/client and the proxied protocols.
//
// Run with:
//
//	go test -tags integration -race -count=1 ./test/integration/...
//
// Postgres tests need SNAG_TEST_PG_DSN (scripts/pg-test-server.sh start
// prints one) and skip without it; Redis tests likewise need
// SNAG_TEST_REDIS_URL (scripts/redis-test-server.sh start). The upstream
// TLS one uses SNAG_TEST_REDIS_TLS_URL with the CA file in
// SNAG_TEST_REDIS_TLS_CA, or else starts a TLS redis-server of its own
// and skips only when there is none built with TLS.
// MySQL tests run on mysqld through SNAG_TEST_MYSQL_DSN
// (scripts/mysql-test-server.sh start) and fail without it; they never
// skip. Each shared case also runs on MariaDB through SNAG_TEST_MARIADB_DSN
// (scripts/mariadb-test-server.sh start, which needs a Docker daemon) and
// skips without it; scripts/integration.sh leaves it unset only when no
// Docker daemon answers. The MySQL tests need the mysql client and PHP
// with mysqli and pdo_mysql, and fail without them. They use scratch
// databases and accounts and never change a server-wide setting, since
// the internal/ live tests share the servers at the same time.
// The redis-cli and redis-benchmark tests skip when those tools are not on
// PATH. The redis-py one fails when the Python in SNAG_PYTHON is missing or
// cannot import redis; without SNAG_PYTHON it uses snag/venv/bin/python in
// the user's cache directory and skips when that one is not usable.
// The dev proxy test runs the Vite dev server of web/ and skips without
// node or web/node_modules. The local CA interop test skips each of
// openssl, node, python3 and java (with keytool) that is not on PATH; the
// trust commands test likewise skips each of curl, node, python3 (or its
// requests module), openssl, psql and java that is missing, and the HTTPS
// test skips its curl case when curl is not on PATH; the Postgres client
// TLS test skips its psql cases when psql is not on PATH.
// The soak test runs only when SNAG_SOAK is set to a duration; the
// overhead benchmark only when SNAG_BENCH=1. The trace export tests use a
// receiver of their own; the one through a real OpenTelemetry Collector
// runs only when SNAG_TEST_OTELCOL names an otelcol binary.
// SNAG_INTEG_BUILD_RACE=1 builds the snag binary itself with -race.
package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// snagBin is the path of the snag binary built by TestMain.
var snagBin string

// childEnv names the environment variable that turns the test binary into a
// helper process (the command "snag run" starts).
const childEnv = "SNAG_INTEG_CHILD"

func TestMain(m *testing.M) {
	if mode := os.Getenv(childEnv); mode != "" {
		os.Exit(runChild(mode))
	}
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "snag-integ-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration: temp dir:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	snagBin = filepath.Join(dir, "snag")
	root, err := moduleRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	args := []string{"build", "-o", snagBin}
	if os.Getenv("SNAG_INTEG_BUILD_RACE") == "1" {
		args = append(args, "-race")
	}
	args = append(args, "./cmd/snag")
	build := exec.Command(goTool(), args...)
	build.Dir = root
	build.Stdout = os.Stderr
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "integration: building snag:", err)
		return 1
	}
	return m.Run()
}

// moduleRoot returns the repository root (two levels above this package).
func moduleRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return "", fmt.Errorf("go.mod not found above %s", wd)
	}
	return root, nil
}

// goTool returns the go command of the toolchain running the tests.
func goTool() string {
	p := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return "go"
}
