//go:build integration && linux

package integration

import (
	"bytes"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The tests in this file run scripts/pg-test-server.sh and
// scripts/integration.sh against stub initdb, pg_ctl, su and go commands, so
// they never start a real Postgres or touch a running one.

const stubPGCtl = `#!/bin/bash
printf 'pg_ctl %s\n' "$*" >> "$STUB_LOG"
d=; cmd=
while [ $# -gt 0 ]; do
  case "$1" in
    -D) d=$2; shift 2 ;;
    -o|-l|-m) shift 2 ;;
    -*) shift ;;
    *) cmd=$1; shift ;;
  esac
done
case "$cmd" in
  start) touch "$d/stub-running" ;;
  stop) rm -f "$d/stub-running" ;;
  status)
    if [ -e "$d/stub-running" ]; then echo "pg_ctl: server is running"; exit 0; fi
    echo "pg_ctl: no server running"; exit 3 ;;
esac
`

const stubInitdb = `#!/bin/bash
printf 'initdb %s\n' "$*" >> "$STUB_LOG"
d=; pw=
while [ $# -gt 0 ]; do
  case "$1" in
    -D) d=$2; shift 2 ;;
    --pwfile=*) pw=${1#--pwfile=}; shift ;;
    *) shift ;;
  esac
done
if [ -n "${STUB_INITDB_FAIL:-}" ]; then exit 1; fi
mkdir -m 700 -p "$d"
cat "$pw" > "$STUB_PW"
`

// stubSu runs the -c command as the current user, so the script's root code
// path works in directories the postgres account cannot reach.
const stubSu = `#!/bin/bash
printf 'su %s\n' "$*" >> "$STUB_LOG"
while [ $# -gt 0 ]; do
  if [ "$1" = "-c" ]; then exec bash -c "$2"; fi
  shift
done
exit 1
`

const stubGo = `#!/bin/bash
printf 'go %s\n' "$*" >> "$STUB_LOG"
printf '%s' "${SNAG_TEST_PG_DSN:-}" > "$STUB_DSN"
exit "${STUB_GO_EXIT:-0}"
`

// stubDocker stands in for docker; "docker info" fails unless
// STUB_DOCKER_EXIT is 0.
const stubDocker = `#!/bin/bash
printf 'docker %s\n' "$*" >> "$STUB_LOG"
exit "${STUB_DOCKER_EXIT:-1}"
`

type scriptRig struct {
	t                 *testing.T
	dir, bin, pathDir string
	log, pw, dsnFile  string
	repo              string
}

func newScriptRig(t *testing.T) *scriptRig {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the test server scripts are Linux-only")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	d := t.TempDir()
	r := &scriptRig{t: t, dir: d, bin: filepath.Join(d, "pgbin"), pathDir: filepath.Join(d, "path"),
		log: filepath.Join(d, "stub.log"), pw: filepath.Join(d, "stub.pw"), dsnFile: filepath.Join(d, "stub.dsn"),
		repo: filepath.Join(d, "repo")}
	writeExec(t, filepath.Join(r.bin, "pg_ctl"), stubPGCtl)
	writeExec(t, filepath.Join(r.bin, "initdb"), stubInitdb)
	writeExec(t, filepath.Join(r.pathDir, "su"), stubSu)
	writeExec(t, filepath.Join(r.pathDir, "go"), stubGo)
	writeExec(t, filepath.Join(r.pathDir, "docker"), stubDocker)
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	// integration.sh runs from its parent directory: give it a copy with no
	// go.mod, so even a real go command could not run the suite again.
	for _, s := range []string{"pg-test-server.sh", "integration.sh"} {
		b, err := os.ReadFile(filepath.Join(root, "scripts", s))
		if err != nil {
			t.Fatal(err)
		}
		writeExec(t, filepath.Join(r.repo, "scripts", s), string(b))
	}
	return r
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// env returns a clean environment for the scripts: none of the caller's
// Postgres or test image settings leak in, and extra (KEY=VALUE) entries
// come last.
func (r *scriptRig) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, "SNAG_PG_"), strings.HasPrefix(k, "SNAG_TEST_"), strings.HasPrefix(k, "STUB_"),
			k == "PATH", k == "HOME", k == "XDG_STATE_HOME":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+r.pathDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+filepath.Join(r.dir, "home"),
		"XDG_STATE_HOME="+filepath.Join(r.dir, "state"),
		"SNAG_PG_BIN="+r.bin, "SNAG_PG_PORT=55987",
		"STUB_LOG="+r.log, "STUB_PW="+r.pw, "STUB_DSN="+r.dsnFile)
	return append(env, extra...)
}

func (r *scriptRig) run(script string, env []string, args ...string) (string, int) {
	r.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(r.repo, "scripts", script)}, args...)...)
	cmd.Env = env
	cmd.Dir = r.dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if err != nil {
		code = exitCode(err)
		if code < 0 {
			r.t.Fatalf("%s %v: %v", script, args, err)
		}
	}
	return out.String(), code
}

func (r *scriptRig) stubLog() string {
	b, _ := os.ReadFile(r.log)
	return string(b)
}

func modeOf(t *testing.T, path string) (os.FileMode, uint32) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode(), fi.Sys().(*syscall.Stat_t).Uid
}

// TestPGTestServerScript checks that scripts/pg-test-server.sh gives each
// data directory its own random superuser password (never the published
// "snagtest"), keeps it out of command lines, and refuses a data directory
// that another local user could have planted or can write to.
func TestPGTestServerScript(t *testing.T) {
	t.Run("random password", func(t *testing.T) {
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		env := r.env("SNAG_PG_DIR=" + pg)
		out, code := r.run("pg-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		dsn := strings.TrimSpace(out)
		u, err := url.Parse(dsn)
		if err != nil || u.User == nil {
			t.Fatalf("start printed %q, want a DSN", out)
		}
		pw, _ := u.User.Password()
		if pw == "snagtest" || len(pw) < 32 {
			t.Fatalf("password %q: want a random password of at least 32 characters", pw)
		}
		if u.Host != "127.0.0.1:55987" || u.User.Username() != "postgres" {
			t.Fatalf("DSN %q: unexpected user or address", dsn)
		}
		got, _ := os.ReadFile(r.pw)
		if strings.TrimSpace(string(got)) != pw {
			t.Fatalf("initdb got password %q, DSN has %q", got, pw)
		}
		if log := r.stubLog(); strings.Contains(log, pw) || strings.Contains(log, "snagtest") {
			t.Fatalf("password appears on a command line:\n%s", log)
		}
		if m, _ := modeOf(t, pg); m.Perm()&0o077 != 0 {
			t.Fatalf("data directory mode %v, want no group or other access", m)
		}
		ents, err := os.ReadDir(pg)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if m, _ := modeOf(t, filepath.Join(pg, e.Name())); m.Perm()&0o077 != 0 {
				t.Fatalf("%s mode %v, want no group or other access", e.Name(), m)
			}
		}

		// A second start while running prints the same DSN and does not
		// start another server.
		out2, code := r.run("pg-test-server.sh", env, "start")
		if code != 0 || strings.TrimSpace(out2) != dsn {
			t.Fatalf("second start: exit %d, %q; want %q", code, out2, dsn)
		}
		n := 0
		for _, l := range strings.Split(r.stubLog(), "\n") {
			if strings.HasPrefix(l, "pg_ctl ") && strings.HasSuffix(l, " start") {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("pg_ctl start ran %d times, want 1:\n%s", n, r.stubLog())
		}

		// Another data directory gets another password.
		out3, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg2")), "start")
		if code != 0 || strings.TrimSpace(out3) == dsn {
			t.Fatalf("second data directory: exit %d, DSN %q (first %q)", code, out3, dsn)
		}
	})

	t.Run("symlink refused", func(t *testing.T) {
		r := newScriptRig(t)
		victim := filepath.Join(r.dir, "victim")
		if err := os.Mkdir(victim, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(victim, 0o755); err != nil {
			t.Fatal(err)
		}
		_, uid := modeOf(t, victim)
		planted := filepath.Join(r.dir, "planted")
		if err := os.Symlink(victim, planted); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+planted), "start")
		if code == 0 {
			t.Fatalf("start through a symlink succeeded:\n%s", out)
		}
		m, uid2 := modeOf(t, victim)
		if m.Perm() != 0o755 || uid2 != uid {
			t.Fatalf("symlink target changed to %v uid %d (was 0755 uid %d)", m, uid2, uid)
		}
		if ents, _ := os.ReadDir(victim); len(ents) != 0 {
			t.Fatalf("symlink target got %d entries", len(ents))
		}
	})

	t.Run("foreign owner refused", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to create a directory owned by another user")
		}
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		if err := os.Mkdir(pg, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(pg, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "start")
		if code == 0 {
			t.Fatalf("start in another user's directory succeeded:\n%s", out)
		}
		if _, uid := modeOf(t, pg); uid != 65534 {
			t.Fatalf("directory owner changed to %d", uid)
		}
		if ents, _ := os.ReadDir(pg); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("group writable refused", func(t *testing.T) {
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		if err := os.Mkdir(pg, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pg, 0o770); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "start")
		if code == 0 {
			t.Fatalf("start in a group-writable directory succeeded:\n%s", out)
		}
		if m, _ := modeOf(t, pg); m.Perm() != 0o770 {
			t.Fatalf("directory mode changed to %v", m)
		}
	})

	t.Run("fixed-password data refused", func(t *testing.T) {
		// A data directory made by the old script has the published password
		// and no password file: refuse it instead of printing that DSN.
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		if err := os.MkdirAll(filepath.Join(pg, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "start")
		if code == 0 || strings.Contains(out, "snagtest") {
			t.Fatalf("start with an old data directory: exit %d\n%s", code, out)
		}
	})

	t.Run("retry after a failed initdb", func(t *testing.T) {
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		if out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg, "STUB_INITDB_FAIL=1"), "start"); code == 0 {
			t.Fatalf("start with a failing initdb succeeded:\n%s", out)
		}
		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "start")
		if code != 0 {
			t.Fatalf("start after a failed initdb: exit %d\n%s", code, out)
		}
		u, err := url.Parse(strings.TrimSpace(out))
		if err != nil || u.User == nil {
			t.Fatalf("start printed %q, want a DSN", out)
		}
		got, _ := os.ReadFile(r.pw)
		if pw, _ := u.User.Password(); strings.TrimSpace(string(got)) != pw {
			t.Fatalf("initdb got password %q, DSN has %q", got, pw)
		}
	})

	t.Run("default directory is per user", func(t *testing.T) {
		r := newScriptRig(t)
		out, _ := r.run("pg-test-server.sh", r.env(), "status")
		all := out + r.stubLog()
		if strings.Contains(all, "/var/tmp") || strings.Contains(all, os.TempDir()+"/snag") {
			t.Fatalf("default data directory is in a shared directory:\n%s", all)
		}
		want := filepath.Join(r.dir, "state", "snag", "pg-test")
		if os.Geteuid() == 0 {
			u, err := user.Lookup("postgres")
			if err != nil {
				t.Skip("no postgres account")
			}
			want = filepath.Join(u.HomeDir, "snag-test-pg")
		}
		if !strings.Contains(all, want) {
			t.Fatalf("default data directory: want %s in\n%s", want, all)
		}
	})
}

// TestIntegrationScript checks that scripts/integration.sh takes the DSN
// (with its random password) from pg-test-server.sh, stops a server it
// started when the suite ends, leaves one it did not start running, and
// passes on the exit status of go test.
func TestIntegrationScript(t *testing.T) {
	t.Run("starts and stops its own server", func(t *testing.T) {
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		out, code := r.run("integration.sh", r.env("SNAG_PG_DIR="+pg, "STUB_GO_EXIT=7"), "-run", "TestX")
		if code != 7 {
			t.Fatalf("exit %d, want go test's 7\n%s", code, out)
		}
		dsn, _ := os.ReadFile(r.dsnFile)
		u, err := url.Parse(string(dsn))
		if err != nil || u.User == nil {
			t.Fatalf("go test got SNAG_TEST_PG_DSN %q", dsn)
		}
		if pw, _ := u.User.Password(); pw == "snagtest" || len(pw) < 32 {
			t.Fatalf("go test got password %q, want the random one", pw)
		}
		log := r.stubLog()
		if !strings.Contains(log, "go test -tags integration -race -count=1 -timeout 30m -run TestX ./test/integration/...") {
			t.Fatalf("go test arguments:\n%s", log)
		}
		if _, err := os.Stat(filepath.Join(pg, "data", "stub-running")); err == nil {
			t.Fatalf("server still running after the suite:\n%s", log)
		}
	})

	t.Run("leaves a running server alone", func(t *testing.T) {
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		env := r.env("SNAG_PG_DIR=" + pg)
		out, code := r.run("pg-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		if out2, code := r.run("integration.sh", env); code != 0 {
			t.Fatalf("integration.sh: exit %d\n%s", code, out2)
		}
		if dsn, _ := os.ReadFile(r.dsnFile); string(dsn) != strings.TrimSpace(out) {
			t.Fatalf("go test got %q, want %q", dsn, strings.TrimSpace(out))
		}
		if _, err := os.Stat(filepath.Join(pg, "data", "stub-running")); err != nil {
			t.Fatalf("integration.sh stopped a server it did not start:\n%s", r.stubLog())
		}
	})

	t.Run("uses SNAG_TEST_PG_DSN as given", func(t *testing.T) {
		r := newScriptRig(t)
		const given = "postgres://u:p@127.0.0.1:1/db?sslmode=disable"
		out, code := r.run("integration.sh", r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN="+given))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if dsn, _ := os.ReadFile(r.dsnFile); string(dsn) != given {
			t.Fatalf("go test got %q, want %q", dsn, given)
		}
		if strings.Contains(r.stubLog(), "pg_ctl") {
			t.Fatalf("integration.sh touched the test server:\n%s", r.stubLog())
		}
		if !strings.Contains(out, "integration.sh: skipping modules/snagtc (no Docker daemon)") {
			t.Fatalf("no skip line without Docker:\n%s", out)
		}
	})

	t.Run("runs the module suite when Docker answers", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.MkdirAll(filepath.Join(r.repo, "modules", "snagtc"), 0o700); err != nil {
			t.Fatal(err)
		}
		env := r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN=postgres://u:p@127.0.0.1:1/db", "STUB_DOCKER_EXIT=0", "SNAG_TEST_IMAGE=snag:test")
		out, code := r.run("integration.sh", env, "-run", "TestX")
		if code != 0 || strings.Contains(out, "skipping") || strings.Contains(out, "SKIPPED") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if log := r.stubLog(); !strings.HasSuffix(log, "go test -tags integration -race -count=1 -timeout 30m -run TestX ./test/integration/...\ndocker info\ngo test -tags integration -race -count=1 -timeout 20m ./...\n") {
			t.Fatalf("commands:\n%s", log)
		}
	})

	t.Run("says loudly that the Docker tests skip without SNAG_TEST_IMAGE", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.MkdirAll(filepath.Join(r.repo, "modules", "snagtc"), 0o700); err != nil {
			t.Fatal(err)
		}
		env := r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN=postgres://u:p@127.0.0.1:1/db", "STUB_DOCKER_EXIT=0")
		out, code := r.run("integration.sh", env, "-run", "TestX")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		var line string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "integration.sh: Docker tests SKIPPED") {
				line = l
			}
		}
		if !strings.Contains(line, "SNAG_TEST_IMAGE is not set") || !strings.Contains(line, `"docker build -t snag:test ."`) {
			t.Fatalf("no SKIPPED line with the reason and the build command:\n%s", out)
		}
		if log := r.stubLog(); !strings.HasSuffix(log, "docker info\ngo test -tags integration -race -count=1 -timeout 20m ./...\n") {
			t.Fatalf("the module suite did not run:\n%s", log)
		}
	})
}
