//go:build integration && linux

package integration

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The tests in this file run scripts/pg-test-server.sh,
// scripts/redis-test-server.sh, scripts/integration.sh and
// scripts/modules.sh, and those in
// mysqlscripts_test.go run scripts/mysql-test-server.sh and
// scripts/mariadb-test-server.sh, against stub initdb, pg_ctl, su,
// redis-server, redis-cli, mysqld, mysql, mysqladmin, docker and go commands,
// so they never start a real server or container or touch a running one.
// The fake mysqld and docker start by default, because integration.sh
// fails before go test when SNAG_TEST_MYSQL_DSN is unset and no test
// MySQL starts, or when SNAG_TEST_MARIADB_DSN is unset, docker answers
// and no test MariaDB starts; only without a Docker daemon does it leave
// SNAG_TEST_MARIADB_DSN unset and go on.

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
printf '%s' "${SNAG_TEST_REDIS_URL-unset}" > "$STUB_REDIS_URL"
printf '%s' "${SNAG_TEST_MYSQL_DSN-unset}" > "$STUB_MYSQL_DSN"
printf '%s' "${SNAG_TEST_MARIADB_DSN-unset}" > "$STUB_MARIADB_DSN"
if [ -n "${STUB_GO_FAIL_ON:-}" ] && [[ "$*" == *"$STUB_GO_FAIL_ON"* ]]; then exit 9; fi
if [ "$*" = "env GOROOT" ]; then printf '%s\n' "${STUB_GOROOT:-}"; fi
exit "${STUB_GO_EXIT:-0}"
`

// stubRedisServer and stubRedisCLI log their command line and run the fakes
// of redisfake_test.go.
const stubRedisServer = `#!/bin/bash
printf 'redis-server %s\n' "$*" >> "$STUB_LOG"
SNAG_INTEG_CHILD=redis-server exec "$STUB_TESTBIN" "$@"
`

const stubRedisCLI = `#!/bin/bash
printf 'redis-cli auth=%s %s\n' "${REDISCLI_AUTH:+env}" "$*" >> "$STUB_LOG"
SNAG_INTEG_CHILD=redis-cli exec "$STUB_TESTBIN" "$@"
`

// The MySQL and Docker stubs run the fakes of mysqlfake_test.go; the
// mysqladmin and dockerd stubs only shadow the real commands, which the
// scripts must never run.
const stubMySQLD = `#!/bin/bash
printf 'mysqld %s\n' "$*" >> "$STUB_LOG"
SNAG_INTEG_CHILD=mysqld exec "$STUB_TESTBIN" "$@"
`

const stubMySQL = `#!/bin/bash
printf 'mysql pwd=%s %s\n' "${MYSQL_PWD+set}" "$*" >> "$STUB_LOG"
SNAG_INTEG_CHILD=mysql exec "$STUB_TESTBIN" "$@"
`

const stubDocker = `#!/bin/bash
printf 'docker %s\n' "$*" >> "$STUB_LOG"
SNAG_INTEG_CHILD=docker exec "$STUB_TESTBIN" "$@"
`

const stubForbidden = `#!/bin/bash
printf 'forbidden %s %s\n' "$(basename "$0")" "$*" >> "$STUB_LOG"
exit 1
`

type scriptRig struct {
	t                 *testing.T
	dir, bin, pathDir string
	log, pw, dsnFile  string
	repo              string
	// rdir is the test Redis directory. It lives in its own short temporary
	// directory, since its unix socket path must fit in a socket address.
	rdir, redisURL, redisPIDs string
	// mdir and mbdir are the test MySQL and MariaDB directories, next to
	// rdir; the fake mysqld and containers record their PIDs in the files
	// mysqldPIDs and dockerPIDs.
	mdir, mbdir, mysqlDSN, mariadbDSN, dockerDir, mysqldPIDs, dockerPIDs string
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
	writeExec(t, filepath.Join(r.pathDir, "redis-server"), stubRedisServer)
	writeExec(t, filepath.Join(r.pathDir, "redis-cli"), stubRedisCLI)
	writeExec(t, filepath.Join(r.pathDir, "mysqld"), stubMySQLD)
	writeExec(t, filepath.Join(r.pathDir, "mysql"), stubMySQL)
	writeExec(t, filepath.Join(r.pathDir, "docker"), stubDocker)
	writeExec(t, filepath.Join(r.pathDir, "mysqladmin"), stubForbidden)
	writeExec(t, filepath.Join(r.pathDir, "dockerd"), stubForbidden)
	short, err := os.MkdirTemp("", "snag-rd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	r.rdir = filepath.Join(short, "redis")
	r.redisURL = filepath.Join(d, "stub.redis-url")
	r.redisPIDs = filepath.Join(short, "pids")
	r.mdir, r.mbdir = filepath.Join(short, "mysql"), filepath.Join(short, "mariadb")
	r.mysqlDSN, r.mariadbDSN = filepath.Join(d, "stub.mysql-dsn"), filepath.Join(d, "stub.mariadb-dsn")
	r.dockerDir = filepath.Join(d, "docker")
	if err := os.Mkdir(r.dockerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.mysqldPIDs, r.dockerPIDs = filepath.Join(short, "mysqld-pids"), filepath.Join(short, "docker-pids")
	t.Cleanup(r.killFakes)
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	// integration.sh runs from its parent directory: give it a copy with no
	// go.mod, so even a real go command could not run the suite again.
	for _, s := range []string{"pg-test-server.sh", "redis-test-server.sh", "mysql-test-server.sh", "mariadb-test-server.sh", "integration.sh", "modules.sh"} {
		b, err := os.ReadFile(filepath.Join(root, "scripts", s))
		if err != nil {
			t.Fatal(err)
		}
		writeExec(t, filepath.Join(r.repo, "scripts", s), string(b))
	}
	// The fake docker answers, so integration.sh goes on to the module suite.
	if err := os.MkdirAll(filepath.Join(r.repo, "modules", "snagtc"), 0o700); err != nil {
		t.Fatal(err)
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
// Postgres, Redis, MySQL, MariaDB or test image settings leak in, and extra
// (KEY=VALUE) entries come last.
func (r *scriptRig) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, "SNAG_PG_"), strings.HasPrefix(k, "SNAG_TEST_"), strings.HasPrefix(k, "STUB_"),
			strings.HasPrefix(k, "SNAG_REDIS_"),
			strings.HasPrefix(k, "SNAG_MYSQL"), strings.HasPrefix(k, "MYSQL_"),
			strings.HasPrefix(k, "SNAG_MARIADB_"),
			k == "PATH", k == "HOME", k == "XDG_STATE_HOME":
			continue
		}
		env = append(env, kv)
	}
	testBin, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	env = append(env,
		"PATH="+r.pathDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+filepath.Join(r.dir, "home"),
		"XDG_STATE_HOME="+filepath.Join(r.dir, "state"),
		"SNAG_PG_BIN="+r.bin, "SNAG_PG_PORT=55987",
		"SNAG_REDIS_DIR="+r.rdir,
		"STUB_LOG="+r.log, "STUB_PW="+r.pw, "STUB_DSN="+r.dsnFile,
		"STUB_TESTBIN="+testBin, "STUB_REDIS_URL="+r.redisURL, "STUB_REDIS_PIDS="+r.redisPIDs,
		"SNAG_MYSQL_DIR="+r.mdir, "SNAG_MARIADB_DIR="+r.mbdir,
		"STUB_MYSQL_DSN="+r.mysqlDSN, "STUB_MARIADB_DSN="+r.mariadbDSN, "STUB_DOCKER_DIR="+r.dockerDir,
		"STUB_MYSQLD_PIDS="+r.mysqldPIDs, "STUB_DOCKER_PIDS="+r.dockerPIDs)
	return append(env, extra...)
}

// fakeRedisPIDs returns the fake Redis servers started so far that still
// run.
func (r *scriptRig) fakeRedisPIDs() []int { return r.fakePIDs(r.redisPIDs) }

// fakePIDs returns the fakes listed in file that still run.
func (r *scriptRig) fakePIDs(file string) []int {
	b, _ := os.ReadFile(file)
	testBin, _ := os.Executable()
	var pids []int
	for _, f := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(f)
		if err != nil || !procRunning(pid) {
			continue
		}
		// Only a process still running the test binary is one of ours.
		if cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil &&
			strings.HasPrefix(string(cmd), testBin+"\x00") {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (r *scriptRig) killFakes() {
	for _, f := range []string{r.redisPIDs, r.mysqldPIDs, r.dockerPIDs} {
		for _, pid := range r.fakePIDs(f) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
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

	t.Run("tls mode", func(t *testing.T) {
		if _, err := exec.LookPath("openssl"); err != nil {
			t.Skip("openssl not found")
		}
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		crt, key := filepath.Join(pg, "server.crt"), filepath.Join(pg, "server.key")
		starts := func() []string {
			var l []string
			for _, s := range strings.Split(r.stubLog(), "\n") {
				if strings.HasPrefix(s, "pg_ctl ") && strings.HasSuffix(s, " start") {
					l = append(l, s)
				}
			}
			return l
		}
		// Without SNAG_PG_TLS nothing about TLS changes.
		plain, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "start")
		if code != 0 || strings.Contains(strings.Join(starts(), ""), "ssl") {
			t.Fatalf("default start: exit %d\n%s\n%s", code, plain, r.stubLog())
		}
		if _, err := os.Stat(crt); err == nil {
			t.Fatal("default start made a certificate")
		}
		// A TLS start does not take over a server running without TLS.
		if out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg, "SNAG_PG_TLS=1"), "start"); code == 0 || !strings.Contains(out, "runs without TLS") {
			t.Fatalf("TLS start over a plaintext server: exit %d\n%s", code, out)
		}
		if _, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "stop"); code != 0 {
			t.Fatal("stop")
		}

		out, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg, "SNAG_PG_TLS=1"), "start")
		if code != 0 || out != plain {
			t.Fatalf("TLS start: exit %d, %q; want the DSN %q", code, out, plain)
		}
		l := starts()
		if len(l) != 2 || !strings.Contains(l[1], "-c ssl=on -c ssl_cert_file='"+crt+"' -c ssl_key_file='"+key+"' -c password_encryption=scram-sha-256") {
			t.Fatalf("pg_ctl start lines:\n%s", strings.Join(l, "\n"))
		}
		if m, _ := modeOf(t, key); m.Perm() != 0o600 {
			t.Fatalf("key mode %v, want 0600", m)
		}
		if b, err := os.ReadFile(key); err != nil || !strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(r.stubLog(), "PRIVATE KEY") {
			t.Fatalf("key: %v, or key material on a command line", err)
		}
		if b, err := exec.Command("openssl", "x509", "-in", crt, "-noout", "-ext", "subjectAltName").CombinedOutput(); err != nil ||
			!strings.Contains(string(b), "DNS:localhost") || !strings.Contains(string(b), "IP Address:127.0.0.1") {
			t.Fatalf("certificate names: %v\n%s", err, b)
		}
		// A second TLS start keeps the running server and its certificate.
		if out2, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg, "SNAG_PG_TLS=1"), "start"); code != 0 || out2 != out || len(starts()) != 2 {
			t.Fatalf("second TLS start: exit %d %q", code, out2)
		}
		if _, code := r.run("pg-test-server.sh", r.env("SNAG_PG_DIR="+pg), "stop"); code != 0 {
			t.Fatal("stop")
		}
		for _, f := range []string{crt, key} {
			if _, err := os.Lstat(f); !os.IsNotExist(err) {
				t.Fatalf("%s left after stop: %v", f, err)
			}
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
// (with its random password) from pg-test-server.sh, starts that server
// with TLS, says the tests of TLS to the server are SKIPPED when the server
// it reuses has none, stops a server it started when the suite
// ends, leaves one it did not start running, and passes on the exit status
// of go test.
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
		if !strings.Contains(log, "go test -tags integration -race -count=1 -timeout 30m -run TestX ./test/integration/... ./internal/...") {
			t.Fatalf("go test arguments:\n%s", log)
		}
		if _, err := os.Stat(filepath.Join(pg, "data", "stub-running")); err == nil {
			t.Fatalf("server still running after the suite:\n%s", log)
		}
		// The server it starts has TLS, so the tests of TLS between snag
		// and the server run.
		if _, err := exec.LookPath("openssl"); err == nil && (!strings.Contains(log, "-c ssl=on") || strings.Contains(out, "SKIPPED")) {
			t.Fatalf("no TLS server started:\n%s\n%s", log, out)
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
		out2, code := r.run("integration.sh", env)
		if code != 0 {
			t.Fatalf("integration.sh: exit %d\n%s", code, out2)
		}
		if dsn, _ := os.ReadFile(r.dsnFile); string(dsn) != strings.TrimSpace(out) {
			t.Fatalf("go test got %q, want %q", dsn, strings.TrimSpace(out))
		}
		if _, err := os.Stat(filepath.Join(pg, "data", "stub-running")); err != nil {
			t.Fatalf("integration.sh stopped a server it did not start:\n%s", r.stubLog())
		}
		// That server has no TLS: the script says the tests that need it skip.
		if !strings.Contains(out2, "integration.sh: Postgres tests of TLS between snag and the server SKIPPED") ||
			len(regexp.MustCompile(`(?m)^pg_ctl .* start$`).FindAllString(r.stubLog(), -1)) != 1 {
			t.Fatalf("no SKIPPED line, or a second start:\n%s\n%s", out2, r.stubLog())
		}
	})

	t.Run("uses SNAG_TEST_PG_DSN as given", func(t *testing.T) {
		r := newScriptRig(t)
		const given = "postgres://u:p@127.0.0.1:1/db?sslmode=disable"
		out, code := r.run("integration.sh", r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN="+given, "STUB_DOCKER_DOWN=1"))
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
		env := r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN=postgres://u:p@127.0.0.1:1/db", "SNAG_TEST_REDIS_URL=redis://127.0.0.1:1/0",
			"SNAG_TEST_MYSQL_DSN=u:p@tcp(127.0.0.1:1)/", "SNAG_TEST_MARIADB_DSN=u:p@tcp(127.0.0.1:2)/", "SNAG_TEST_IMAGE=snag:test")
		out, code := r.run("integration.sh", env, "-run", "TestX")
		if code != 0 || strings.Contains(out, "skipping") || strings.Contains(out, "SKIPPED") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if log := r.stubLog(); !strings.HasSuffix(log, "go test -tags integration -race -count=1 -timeout 30m -run TestX ./test/integration/... ./internal/...\n"+mysqlDriversLine+"\ndocker info\ngo test -tags integration -race -count=1 -timeout 20m ./...\n") {
			t.Fatalf("commands:\n%s", log)
		}
	})

	t.Run("says loudly that the Docker tests skip without SNAG_TEST_IMAGE", func(t *testing.T) {
		r := newScriptRig(t)
		env := r.env("SNAG_PG_DIR="+filepath.Join(r.dir, "pg"), "SNAG_TEST_PG_DSN=postgres://u:p@127.0.0.1:1/db", "SNAG_TEST_REDIS_URL=redis://127.0.0.1:1/0",
			"SNAG_TEST_MYSQL_DSN=u:p@tcp(127.0.0.1:1)/", "SNAG_TEST_MARIADB_DSN=u:p@tcp(127.0.0.1:2)/")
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

// TestModulesScript checks that scripts/modules.sh builds, vets, tests and
// scans every directory under modules/, and stops at the first failure.
func TestModulesScript(t *testing.T) {
	r := newScriptRig(t)
	if err := os.MkdirAll(filepath.Join(r.repo, "modules", "zz"), 0o700); err != nil {
		t.Fatal(err)
	}
	steps := func(d string) string {
		return fmt.Sprintf("go -C %[1]s/ build ./...\ngo -C %[1]s/ vet ./...\ngo -C %[1]s/ vet -tags integration ./...\n"+
			"go -C %[1]s/ test -race -count=1 ./...\ngo env GOROOT\n"+
			"go -C %[1]s/ run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -test -tags integration ./...\n"+
			"go -C %[1]s/ test -c -tags integration -o TMP/%[1]s/ ./...\n", d)
	}
	// The test binaries go to a temporary directory; the stub builds none,
	// so no binary scan is logged.
	tmp := regexp.MustCompile(`-o \S+/(\w+)/ `)
	// GOROOT/bin goes first on PATH for govulncheck: it must hold the stub
	// too, never a real go.
	goroot := filepath.Join(r.dir, "goroot")
	writeExec(t, filepath.Join(goroot, "bin", "go"), stubGo)
	out, code := r.run("modules.sh", r.env("STUB_GOROOT="+goroot))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if log := tmp.ReplaceAllString(r.stubLog(), "-o TMP/$1/ "); log != steps("snagtc")+steps("zz") {
		t.Fatalf("commands:\n%s", log)
	}
	if err := os.Remove(r.log); err != nil {
		t.Fatal(err)
	}
	out, code = r.run("modules.sh", r.env("STUB_GOROOT="+goroot, "STUB_GO_FAIL_ON=-C snagtc/ vet -tags"))
	if code == 0 || strings.Contains(r.stubLog(), "zz/") {
		t.Fatalf("a failing vet: exit %d, commands:\n%s\n%s", code, r.stubLog(), out)
	}
}

// redisURLOf parses the URL redis-test-server.sh prints and returns it with
// its password and port.
func redisURLOf(t *testing.T, out string) (u *url.URL, pw string, port int) {
	t.Helper()
	u, err := url.Parse(strings.TrimSpace(out))
	if err != nil || u.Scheme != "redis" || u.User == nil || u.Hostname() != "127.0.0.1" || u.Path != "/0" {
		t.Fatalf("start printed %q, want redis://:<password>@127.0.0.1:<port>/0", out)
	}
	pw, _ = u.User.Password()
	if u.User.Username() != "" || len(pw) < 64 || strings.Trim(pw, "0123456789abcdef") != "" {
		t.Fatalf("URL %q: want an empty user and a random password of 64 hex digits", out)
	}
	port, err = strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("URL %q: bad port", out)
	}
	return u, pw, port
}

// holdPort listens on a random loopback port for the rest of the test.
func holdPort(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

// stillAccepts checks that ln, held by the test, was left alone.
func stillAccepts(t *testing.T, ln net.Listener) {
	t.Helper()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("the test's own listener stopped accepting: %v", err)
	}
	c.Close()
}

func (r *scriptRig) countLines(prefix string) int {
	n := 0
	for _, l := range strings.Split(r.stubLog(), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// TestRedisTestServerScript checks that scripts/redis-test-server.sh gives
// each directory its own random password, keeps it out of command lines and
// in owner-only files, keeps its random port across restarts and picks
// another when that one is taken, prints the password only once it has
// checked that the listener on the port belongs to the server it started,
// stops only that server, and refuses a directory that another local user
// could have planted or can write to.
func TestRedisTestServerScript(t *testing.T) {
	t.Run("random password and port", func(t *testing.T) {
		r := newScriptRig(t)
		env := r.env()
		out, code := r.run("redis-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		_, pw, port := redisURLOf(t, out)
		if port < 20000 || port > 32767 {
			t.Fatalf("port %d outside 20000-32767", port)
		}
		log := r.stubLog()
		if strings.Contains(log, pw) {
			t.Fatalf("password appears on a command line:\n%s", log)
		}
		if strings.Contains(log, "redis-cli auth= ") {
			t.Fatalf("redis-cli ran without REDISCLI_AUTH:\n%s", log)
		}
		if m, _ := modeOf(t, r.rdir); m.Perm() != 0o700 {
			t.Fatalf("directory mode %v, want 0700", m)
		}
		ents, err := os.ReadDir(r.rdir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if m, _ := modeOf(t, filepath.Join(r.rdir, e.Name())); m.Perm()&0o077 != 0 {
				t.Fatalf("%s mode %v, want no group or other access", e.Name(), m)
			}
		}
		conf, err := os.ReadFile(filepath.Join(r.rdir, "redis.conf"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"bind 127.0.0.1", "port " + strconv.Itoa(port), "protected-mode yes", "requirepass " + pw,
			`save ""`, "appendonly no", "enable-debug-command local",
			"unixsocket " + filepath.Join(r.rdir, "redis.sock"), "unixsocketperm 700",
		} {
			if !strings.Contains("\n"+string(conf)+"\n", "\n"+want+"\n") {
				t.Fatalf("config lacks %q:\n%s", want, conf)
			}
		}
		if m, _ := modeOf(t, filepath.Join(r.rdir, "redis.conf")); m.Perm() != 0o600 {
			t.Fatalf("config mode %v, want 0600", m)
		}

		// A second start while running prints the same URL and does not
		// start another server.
		out2, code := r.run("redis-test-server.sh", env, "start")
		if code != 0 || out2 != out {
			t.Fatalf("second start: exit %d, %q; want %q", code, out2, out)
		}
		if n := r.countLines("redis-server "); n != 1 {
			t.Fatalf("redis-server ran %d times, want 1:\n%s", n, r.stubLog())
		}
		if out, code := r.run("redis-test-server.sh", env, "status"); code != 0 {
			t.Fatalf("status while running: exit %d\n%s", code, out)
		}
		pids := r.fakeRedisPIDs()
		if len(pids) != 1 {
			t.Fatalf("%d fake servers running, want 1", len(pids))
		}
		if out, code := r.run("redis-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if procRunning(pids[0]) {
			t.Fatalf("server pid %d still running after stop", pids[0])
		}
		if out, code := r.run("redis-test-server.sh", env, "status"); code == 0 {
			t.Fatalf("status after stop: exit 0\n%s", out)
		}
		if out, code := r.run("redis-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("second stop: exit %d\n%s", code, out)
		}

		// A restart keeps the password and the port.
		out3, code := r.run("redis-test-server.sh", env, "start")
		if code != 0 || out3 != out {
			t.Fatalf("restart: exit %d, %q; want %q", code, out3, out)
		}

		// Another directory gets another password.
		out4, code := r.run("redis-test-server.sh", r.env("SNAG_REDIS_DIR="+r.rdir+"2"), "start")
		t.Cleanup(func() { os.RemoveAll(r.rdir + "2") })
		if code != 0 {
			t.Fatalf("second directory: exit %d\n%s", code, out4)
		}
		if _, pw2, _ := redisURLOf(t, out4); pw2 == pw {
			t.Fatal("two directories got the same password")
		}
	})

	t.Run("busy port replaced", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		if err := os.Mkdir(r.rdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.rdir, "port"), []byte(strconv.Itoa(busy)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("redis-test-server.sh", r.env(), "start")
		if code != 0 {
			t.Fatalf("start with the kept port taken: exit %d\n%s", code, out)
		}
		_, _, port := redisURLOf(t, out)
		if port == busy || r.countLines("redis-server ") != 2 {
			t.Fatalf("URL names port %d (taken: %d); want a second attempt on another port:\n%s", port, busy, r.stubLog())
		}
		if b, _ := os.ReadFile(filepath.Join(r.rdir, "port")); strings.TrimSpace(string(b)) != strconv.Itoa(port) {
			t.Fatalf("kept port %q, want %d", b, port)
		}
		stillAccepts(t, ln)
	})

	t.Run("fixed busy port fails", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		out, code := r.run("redis-test-server.sh", r.env("SNAG_REDIS_PORT="+strconv.Itoa(busy)), "start")
		if code == 0 || strings.Contains(out, "redis://") || !strings.Contains(out, "did not start on port "+strconv.Itoa(busy)) {
			t.Fatalf("start on a taken SNAG_REDIS_PORT: exit %d\n%s", code, out)
		}
		if n := r.countLines("redis-server "); n != 1 {
			t.Fatalf("redis-server ran %d times on a fixed port, want 1", n)
		}
		stillAccepts(t, ln)
	})

	t.Run("foreign listener refused", func(t *testing.T) {
		// The server starts, but the port's listener belongs to another
		// process: the password must not be printed and the server stops.
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		out, code := r.run("redis-test-server.sh",
			r.env("SNAG_REDIS_PORT="+strconv.Itoa(busy), "STUB_REDIS_NOLISTEN=1"), "start")
		if code == 0 || strings.Contains(out, "redis://") || !strings.Contains(out, "does not belong") {
			t.Fatalf("start with a foreign listener: exit %d\n%s", code, out)
		}
		conf, _ := os.ReadFile(filepath.Join(r.rdir, "redis.conf"))
		if _, pw, ok := strings.Cut(string(conf), "requirepass "); !ok || strings.Contains(out, strings.Fields(pw)[0]) {
			t.Fatalf("password printed or missing from the config:\n%s", out)
		}
		if pids := r.fakeRedisPIDs(); len(pids) != 0 {
			t.Fatalf("server %v left running after a failed ownership check", pids)
		}
		stillAccepts(t, ln)
	})

	t.Run("failed start", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("redis-test-server.sh", r.env("STUB_REDIS_FAIL=1"), "start")
		if code == 0 || strings.Contains(out, "redis://") {
			t.Fatalf("start of a failing server: exit %d\n%s", code, out)
		}
		if n := r.countLines("redis-server "); n != 1 {
			t.Fatalf("redis-server ran %d times for a failure other than a taken port, want 1", n)
		}
	})

	t.Run("missing binary", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("redis-test-server.sh", r.env("SNAG_REDIS_BIN=/nonexistent/redis-server"), "start")
		if code == 0 || !strings.Contains(out, "SNAG_REDIS_BIN") {
			t.Fatalf("start without a server binary: exit %d\n%s", code, out)
		}
	})

	t.Run("stale pid file", func(t *testing.T) {
		// A pid file naming a process that is not this server (a recycled
		// PID) must never get that process killed.
		r := newScriptRig(t)
		other := exec.Command("sleep", "60")
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		if err := os.Mkdir(r.rdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.rdir, "pid"), []byte(strconv.Itoa(other.Process.Pid)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := r.env()
		if out, code := r.run("redis-test-server.sh", env, "status"); code == 0 {
			t.Fatalf("status with a stale pid file: exit 0\n%s", out)
		}
		if out, code := r.run("redis-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop with a stale pid file: exit %d\n%s", code, out)
		}
		out, code := r.run("redis-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start with a stale pid file: exit %d\n%s", code, out)
		}
		if out, code := r.run("redis-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if !procRunning(other.Process.Pid) {
			t.Fatal("the process named by the stale pid file was killed")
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
		if err := os.Symlink(victim, r.rdir); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("redis-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start through a symlink succeeded:\n%s", out)
		}
		if m, _ := modeOf(t, victim); m.Perm() != 0o755 {
			t.Fatalf("symlink target mode changed to %v", m)
		}
		if ents, _ := os.ReadDir(victim); len(ents) != 0 {
			t.Fatalf("symlink target got %d entries", len(ents))
		}
	})

	t.Run("group writable refused", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.Mkdir(r.rdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(r.rdir, 0o770); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("redis-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start in a group-writable directory succeeded:\n%s", out)
		}
		if ents, _ := os.ReadDir(r.rdir); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("foreign owner refused", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to create a directory owned by another user")
		}
		r := newScriptRig(t)
		if err := os.Mkdir(r.rdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(r.rdir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("redis-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start in another user's directory succeeded:\n%s", out)
		}
		if ents, _ := os.ReadDir(r.rdir); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("default directory is per user", func(t *testing.T) {
		r := newScriptRig(t)
		var env []string
		for _, kv := range r.env() {
			if !strings.HasPrefix(kv, "SNAG_REDIS_DIR=") {
				env = append(env, kv)
			}
		}
		out, code := r.run("redis-test-server.sh", env, "status")
		if code == 0 {
			t.Fatalf("status without a server: exit 0\n%s", out)
		}
		if want := filepath.Join(r.dir, "state", "snag", "redis-test"); !strings.Contains(out, want) {
			t.Fatalf("default directory: want %s in\n%s", want, out)
		}
	})
}

// TestIntegrationScriptRedis checks that scripts/integration.sh starts the
// test Redis when SNAG_TEST_REDIS_URL is unset, hands its URL to go test,
// stops it afterwards, leaves one it did not start running, and never fails
// the run because Redis is missing or does not start.
func TestIntegrationScriptRedis(t *testing.T) {
	gotURL := func(r *scriptRig) string {
		b, err := os.ReadFile(r.redisURL)
		if err != nil {
			t.Fatalf("go test did not run:\n%s", r.stubLog())
		}
		return string(b)
	}
	pgEnv := func(r *scriptRig, extra ...string) []string {
		return r.env(append([]string{"SNAG_PG_DIR=" + filepath.Join(r.dir, "pg")}, extra...)...)
	}

	t.Run("starts and stops its own server", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "STUB_GO_EXIT=7"))
		if code != 7 {
			t.Fatalf("exit %d, want go test's 7\n%s", code, out)
		}
		_, pw, _ := redisURLOf(t, gotURL(r))
		if strings.Contains(r.stubLog(), pw) {
			t.Fatalf("password appears on a command line:\n%s", r.stubLog())
		}
		if pids := r.fakeRedisPIDs(); len(pids) != 0 {
			t.Fatalf("server %v still running after the suite:\n%s", pids, r.stubLog())
		}
	})

	t.Run("leaves a running server alone", func(t *testing.T) {
		r := newScriptRig(t)
		env := pgEnv(r)
		out, code := r.run("redis-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		if out2, code := r.run("integration.sh", env); code != 0 {
			t.Fatalf("integration.sh: exit %d\n%s", code, out2)
		}
		if got := gotURL(r); got != strings.TrimSpace(out) {
			t.Fatalf("go test got %q, want %q", got, strings.TrimSpace(out))
		}
		if pids := r.fakeRedisPIDs(); len(pids) != 1 {
			t.Fatalf("integration.sh stopped a server it did not start:\n%s", r.stubLog())
		}
	})

	t.Run("uses SNAG_TEST_REDIS_URL as given", func(t *testing.T) {
		r := newScriptRig(t)
		const given = "redis://:p@127.0.0.1:1/0"
		out, code := r.run("integration.sh", pgEnv(r, "SNAG_TEST_REDIS_URL="+given))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if got := gotURL(r); got != given {
			t.Fatalf("go test got %q, want %q", got, given)
		}
		if strings.Contains(r.stubLog(), "redis-") {
			t.Fatalf("integration.sh touched the test server:\n%s", r.stubLog())
		}
	})

	t.Run("runs without a server binary", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "SNAG_REDIS_BIN=/nonexistent/redis-server", "STUB_GO_EXIT=0"))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if got := gotURL(r); got != "unset" {
			t.Fatalf("go test got SNAG_TEST_REDIS_URL %q, want it unset", got)
		}
	})

	t.Run("a failed start does not fail the run", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "STUB_REDIS_FAIL=1", "STUB_GO_EXIT=5"))
		if code != 5 {
			t.Fatalf("exit %d, want go test's 5\n%s", code, out)
		}
		if got := gotURL(r); got != "unset" {
			t.Fatalf("go test got SNAG_TEST_REDIS_URL %q, want it unset", got)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "pg", "data", "stub-running")); err == nil {
			t.Fatalf("Postgres still running after the suite:\n%s", r.stubLog())
		}
	})
}
