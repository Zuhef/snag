//go:build integration && linux

package integration

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// mysqlDSNOf parses the DSN mysql-test-server.sh or mariadb-test-server.sh
// prints and returns its password and port.
func mysqlDSNOf(t *testing.T, out string) (pw string, port int) {
	t.Helper()
	u, err := url.Parse(strings.TrimSpace(out))
	if err != nil || u.Scheme != "mysql" || u.User == nil || u.User.Username() != "root" || u.Hostname() != "127.0.0.1" || u.Path != "/" {
		t.Fatalf("start printed %q, want mysql://root:<password>@127.0.0.1:<port>/", out)
	}
	pw, _ = u.User.Password()
	if len(pw) != 64 || strings.Trim(pw, "0123456789abcdef") != "" {
		t.Fatalf("DSN %q: want a random password of 64 hex digits", out)
	}
	if port, err = strconv.Atoi(u.Port()); err != nil || port < 20000 || port > 32767 {
		t.Fatalf("DSN %q: port outside 20000-32767", out)
	}
	return pw, port
}

// noGroupAccess fails when dir or an entry in it gives group or others
// access (a unix socket is judged by its directory).
func noGroupAccess(t *testing.T, dir string) {
	t.Helper()
	if m, _ := modeOf(t, dir); m.Perm() != 0o700 {
		t.Fatalf("directory mode %v, want 0700", m)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if m, _ := modeOf(t, filepath.Join(dir, e.Name())); m&os.ModeSocket == 0 && m.Perm()&0o077 != 0 {
			t.Fatalf("%s mode %v, want no group or other access", e.Name(), m)
		}
	}
}

// mysqldStarts counts the server starts (not the initialize runs) of the
// stub mysqld.
func (r *scriptRig) mysqldStarts() int {
	n := 0
	for _, l := range strings.Split(r.stubLog(), "\n") {
		if strings.HasPrefix(l, "mysqld ") && !strings.Contains(l, "--initialize-insecure") {
			n++
		}
	}
	return n
}

// TestMySQLTestServerScript checks that scripts/mysql-test-server.sh gives
// each directory its own random root password (root never has an empty one
// while the server listens), keeps it out of command lines and in owner-only
// files, keeps its random port across restarts and picks another when that
// one is taken, prints the password only once it has checked that the
// server's only TCP listener is the one on 127.0.0.1 at the port, stops only
// that server, and refuses a directory that another local user could have
// planted or can write to.
func TestMySQLTestServerScript(t *testing.T) {
	t.Run("random password and port", func(t *testing.T) {
		r := newScriptRig(t)
		env := r.env()
		out, code := r.run("mysql-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		pw, port := mysqlDSNOf(t, out)
		log := r.stubLog()
		if strings.Contains(log, pw) || strings.Contains(log, "mysql pwd=set") || strings.Contains(log, "forbidden") {
			t.Fatalf("password on a command line or in MYSQL_PWD, or a forbidden command ran:\n%s", log)
		}
		user := ""
		if os.Geteuid() == 0 {
			user = " --user=root"
		}
		for _, want := range []string{
			"mysqld --no-defaults" + user + " --initialize-insecure --datadir=" + r.mdir + "/data --init-file=",
			"mysqld --no-defaults" + user + " --datadir=" + r.mdir + "/data --bind-address=127.0.0.1 --port=" + strconv.Itoa(port) +
				" --mysqlx=OFF --local-infile=1 --secure-file-priv=" + r.mdir + "/files --socket=" + r.mdir + "/mysql.sock --log-error=" +
				r.mdir + "/mysqld.log --pid-file=" + r.mdir + "/pid",
		} {
			if !strings.Contains(log, want) {
				t.Fatalf("stub log lacks %q:\n%s", want, log)
			}
		}
		noGroupAccess(t, r.mdir)
		noGroupAccess(t, filepath.Join(r.mdir, "files"))
		if _, err := os.Stat(filepath.Join(r.mdir, "init.sql")); err == nil {
			t.Fatal("the init file with the password is left after initialize")
		}

		// A second start while running prints the same DSN and does not
		// start another server.
		out2, code := r.run("mysql-test-server.sh", env, "start")
		if code != 0 || out2 != out {
			t.Fatalf("second start: exit %d, %q; want %q", code, out2, out)
		}
		if n := r.mysqldStarts(); n != 1 {
			t.Fatalf("mysqld started %d times, want 1:\n%s", n, r.stubLog())
		}
		if out, code := r.run("mysql-test-server.sh", env, "status"); code != 0 {
			t.Fatalf("status while running: exit %d\n%s", code, out)
		}
		pids := r.fakePIDs(r.mysqldPIDs)
		if len(pids) != 1 {
			t.Fatalf("%d fake servers running, want 1", len(pids))
		}
		if out, code := r.run("mysql-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if procRunning(pids[0]) {
			t.Fatalf("server pid %d still running after stop", pids[0])
		}
		if out, code := r.run("mysql-test-server.sh", env, "status"); code != 3 {
			t.Fatalf("status after stop: exit %d, want 3\n%s", code, out)
		}
		if out, code := r.run("mysql-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("second stop: exit %d\n%s", code, out)
		}

		// A restart keeps the data, the password and the port.
		out3, code := r.run("mysql-test-server.sh", env, "start")
		if code != 0 || out3 != out {
			t.Fatalf("restart: exit %d, %q; want %q", code, out3, out)
		}
		if n := r.countLines("mysqld ") - r.mysqldStarts(); n != 1 {
			t.Fatalf("initialize ran %d times, want 1:\n%s", n, r.stubLog())
		}

		// Another directory gets another password.
		out4, code := r.run("mysql-test-server.sh", r.env("SNAG_MYSQL_DIR="+r.mdir+"2"), "start")
		t.Cleanup(func() { os.RemoveAll(r.mdir + "2") })
		if code != 0 {
			t.Fatalf("second directory: exit %d\n%s", code, out4)
		}
		if pw2, _ := mysqlDSNOf(t, out4); pw2 == pw {
			t.Fatal("two directories got the same password")
		}
	})

	t.Run("busy port replaced", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		if err := os.Mkdir(r.mdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.mdir, "port"), []byte(strconv.Itoa(busy)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
		if code != 0 {
			t.Fatalf("start with the kept port taken: exit %d\n%s", code, out)
		}
		_, port := mysqlDSNOf(t, out)
		if port == busy || r.mysqldStarts() != 2 {
			t.Fatalf("DSN names port %d (taken: %d); want a second attempt on another port:\n%s", port, busy, r.stubLog())
		}
		if b, _ := os.ReadFile(filepath.Join(r.mdir, "port")); strings.TrimSpace(string(b)) != strconv.Itoa(port) {
			t.Fatalf("kept port %q, want %d", b, port)
		}
		stillAccepts(t, ln)
	})

	t.Run("fixed busy port fails", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		out, code := r.run("mysql-test-server.sh", r.env("SNAG_MYSQL_PORT="+strconv.Itoa(busy)), "start")
		if code == 0 || strings.Contains(out, "mysql://") || !strings.Contains(out, "did not start on port "+strconv.Itoa(busy)) {
			t.Fatalf("start on a taken SNAG_MYSQL_PORT: exit %d\n%s", code, out)
		}
		if n := r.mysqldStarts(); n != 1 {
			t.Fatalf("mysqld started %d times on a fixed port, want 1", n)
		}
		stillAccepts(t, ln)
	})

	for _, tc := range []struct{ name, env string }{
		// The server starts, but the port's listener belongs to another
		// process.
		{"foreign listener refused", "STUB_MYSQLD_NOLISTEN=1"},
		// The server listens on a second TCP port (the X Protocol).
		{"second listener refused", "STUB_MYSQLD_XPORT=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRig(t)
			env := r.env(tc.env)
			ln, busy := holdPort(t)
			if tc.env == "STUB_MYSQLD_NOLISTEN=1" {
				env = r.env(tc.env, "SNAG_MYSQL_PORT="+strconv.Itoa(busy))
			}
			out, code := r.run("mysql-test-server.sh", env, "start")
			if code == 0 || strings.Contains(out, "mysql://") || !strings.Contains(out, "does not belong") {
				t.Fatalf("start: exit %d\n%s", code, out)
			}
			pw, _ := os.ReadFile(filepath.Join(r.mdir, "password"))
			if len(strings.TrimSpace(string(pw))) != 64 || strings.Contains(out, strings.TrimSpace(string(pw))) {
				t.Fatalf("password printed or missing:\n%s", out)
			}
			if pids := r.fakePIDs(r.mysqldPIDs); len(pids) != 0 {
				t.Fatalf("server %v left running after a failed ownership check", pids)
			}
			if tc.env == "STUB_MYSQLD_NOLISTEN=1" {
				stillAccepts(t, ln)
			}
		})
	}

	t.Run("failed start", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("mysql-test-server.sh", r.env("STUB_MYSQLD_FAIL=1"), "start")
		if code == 0 || strings.Contains(out, "mysql://") {
			t.Fatalf("start of a failing server: exit %d\n%s", code, out)
		}
		if n := r.mysqldStarts(); n != 1 {
			t.Fatalf("mysqld started %d times for a failure other than a taken port, want 1", n)
		}
	})

	t.Run("retry after a failed initialize", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("mysql-test-server.sh", r.env("STUB_MYSQLD_INIT_FAIL=1"), "start")
		if code == 0 || strings.Contains(out, "mysql://") || r.mysqldStarts() != 0 {
			t.Fatalf("start with a failing initialize: exit %d\n%s\n%s", code, out, r.stubLog())
		}
		out, code = r.run("mysql-test-server.sh", r.env(), "start")
		if code != 0 {
			t.Fatalf("start after a failed initialize: exit %d\n%s", code, out)
		}
		mysqlDSNOf(t, out)
	})

	t.Run("interrupted initialize redone", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.MkdirAll(filepath.Join(r.mdir, "data", "mysql"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"init.sql", "password"} {
			if err := os.WriteFile(filepath.Join(r.mdir, f), []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
		if code != 0 {
			t.Fatalf("start after an interrupted initialize: exit %d\n%s", code, out)
		}
		mysqlDSNOf(t, out)
	})

	t.Run("data without a password refused", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.MkdirAll(filepath.Join(r.mdir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
		if code == 0 || strings.Contains(out, "mysql://") || r.countLines("mysqld ") != 0 {
			t.Fatalf("start with data but no password file: exit %d\n%s", code, out)
		}
	})

	t.Run("missing binary", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("mysql-test-server.sh", r.env("SNAG_MYSQLD_BIN=/nonexistent/mysqld"), "start")
		if code == 0 || !strings.Contains(out, "SNAG_MYSQLD_BIN") {
			t.Fatalf("start without a server binary: exit %d\n%s", code, out)
		}
	})

	t.Run("stale pid file", func(t *testing.T) {
		r := newScriptRig(t)
		other := exec.Command("sleep", "60")
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		if err := os.Mkdir(r.mdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.mdir, "pid"), []byte(strconv.Itoa(other.Process.Pid)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := r.env()
		if out, code := r.run("mysql-test-server.sh", env, "status"); code != 3 {
			t.Fatalf("status with a stale pid file: exit %d, want 3\n%s", code, out)
		}
		if out, code := r.run("mysql-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop with a stale pid file: exit %d\n%s", code, out)
		}
		out, code := r.run("mysql-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start with a stale pid file: exit %d\n%s", code, out)
		}
		if out, code := r.run("mysql-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if !procRunning(other.Process.Pid) {
			t.Fatal("the process named by the stale pid file was killed")
		}
	})

	t.Run("wedged server", func(t *testing.T) {
		r := newScriptRig(t)
		env := r.env()
		if out, code := r.run("mysql-test-server.sh", env, "start"); code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		pids := r.fakePIDs(r.mysqldPIDs)
		if len(pids) != 1 {
			t.Fatalf("%d fake servers running, want 1", len(pids))
		}
		// A stopped server still accepts on its socket but never answers.
		if err := syscall.Kill(pids[0], syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Kill(pids[0], syscall.SIGCONT) })
		// Every command names the server that runs on the directory but does
		// not answer, fails, and keeps its pid file, so a later stop finds it.
		before := r.mysqldStarts()
		for _, cmd := range []string{"status", "stop", "start"} {
			start := time.Now()
			out, code := r.run("mysql-test-server.sh", env, cmd)
			if d := time.Since(start); d > 10*time.Second || code != 1 || !strings.Contains(out, "server pid "+strconv.Itoa(pids[0])+" does not answer") {
				t.Fatalf("%s on a wedged server: exit %d after %v, want exit 1 naming pid %d within 10 s\n%s", cmd, code, d, pids[0], out)
			}
			if _, err := os.Stat(filepath.Join(r.mdir, "pid")); err != nil {
				t.Fatalf("%s on a wedged server removed the pid file: %v", cmd, err)
			}
		}
		if n := r.mysqldStarts(); n != before {
			t.Fatalf("start on a wedged server started %d more servers", n-before)
		}
		if !procRunning(pids[0]) {
			t.Fatal("a command killed the wedged server")
		}
		// Once it answers again, stop stops it.
		if err := syscall.Kill(pids[0], syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
		if out, code := r.run("mysql-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop after the server resumed: exit %d\n%s", code, out)
		}
		if procRunning(pids[0]) {
			t.Fatal("stop left the resumed server running")
		}
		r.killFakes()

		// A server that never answers fails start once the 30 s wait is over.
		start := time.Now()
		out, code := r.run("mysql-test-server.sh", r.env("STUB_MYSQLD_MUTE=1"), "start")
		if d := time.Since(start); code == 0 || d > 45*time.Second {
			t.Fatalf("start on a server that never answers: exit %d after %v, want a failure within 45 s\n%s", code, d, out)
		}
		if pids := r.fakePIDs(r.mysqldPIDs); len(pids) != 0 {
			t.Fatalf("fake servers %v left running after the failed start", pids)
		}
	})

	t.Run("client environment ignored", func(t *testing.T) {
		r := newScriptRig(t)
		// The password must never go to a listener these variables name.
		ln, port := holdPort(t)
		var mu sync.Mutex
		var got int
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				got++
				mu.Unlock()
				c.Close()
			}
		}()
		env := r.env("MYSQL_HOST=127.0.0.1", "MYSQL_TCP_PORT="+strconv.Itoa(port), "MYSQL_UNIX_PORT="+filepath.Join(r.dir, "other.sock"))
		for _, cmd := range []string{"start", "status", "stop"} {
			if out, code := r.run("mysql-test-server.sh", env, cmd); code != 0 {
				t.Fatalf("%s: exit %d\n%s", cmd, code, out)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if got != 0 {
			t.Fatalf("the mysql client connected %d times to MYSQL_HOST:MYSQL_TCP_PORT", got)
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
		if err := os.Symlink(victim, r.mdir); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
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
		if err := os.Mkdir(r.mdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(r.mdir, 0o770); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start in a group-writable directory succeeded:\n%s", out)
		}
		if ents, _ := os.ReadDir(r.mdir); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("foreign owner refused", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to create a directory owned by another user")
		}
		r := newScriptRig(t)
		if err := os.Mkdir(r.mdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(r.mdir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mysql-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start in another user's directory succeeded:\n%s", out)
		}
		if ents, _ := os.ReadDir(r.mdir); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("default directory is per user", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("mysql-test-server.sh", withoutEnv(r.env(), "SNAG_MYSQL_DIR="), "status")
		if code != 3 {
			t.Fatalf("status without a server: exit %d, want 3\n%s", code, out)
		}
		if want := filepath.Join(r.dir, "state", "snag", "mysql-test"); !strings.Contains(out, want) {
			t.Fatalf("default directory: want %s in\n%s", want, out)
		}
	})
}

// withoutEnv drops the entries of env that start with prefix.
func withoutEnv(env []string, prefix string) []string {
	var out []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

// TestMariaDBTestServerScript checks that scripts/mariadb-test-server.sh
// runs the pinned image with --pull=never, publishes it on 127.0.0.1 only,
// passes only the password hash and only through an owner-only env file,
// keeps the password and a random port, picks another port when docker
// reports it taken, prints the DSN only once the published port and an
// authenticated query name its own container, stops only that container,
// and never starts the Docker daemon: without a daemon or the image it
// fails with the reason.
func TestMariaDBTestServerScript(t *testing.T) {
	t.Run("random password and port", func(t *testing.T) {
		r := newScriptRig(t)
		env := r.env()
		out, code := r.run("mariadb-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		pw, port := mysqlDSNOf(t, out)
		log := r.stubLog()
		if strings.Contains(log, pw) || strings.Contains(log, nativeHash(pw)) || strings.Contains(log, "mysql pwd=set") || strings.Contains(log, "forbidden") {
			t.Fatalf("password or its hash on a command line, or a forbidden command ran:\n%s", log)
		}
		want := "docker run --rm -d --pull=never --env-file " + r.mbdir + "/env -p 127.0.0.1:" + strconv.Itoa(port) + ":3306 " + mariadbImage + " --max-allowed-packet=64M --plugin-load-add=auth_ed25519"
		if !strings.Contains(log, want) {
			t.Fatalf("stub log lacks %q:\n%s", want, log)
		}
		noGroupAccess(t, r.mbdir)
		if b, _ := os.ReadFile(filepath.Join(r.mbdir, "env")); string(b) != "MARIADB_ROOT_PASSWORD_HASH="+nativeHash(pw)+"\n" {
			t.Fatalf("env file %q: want only the password hash", b)
		}
		cid, _ := os.ReadFile(filepath.Join(r.mbdir, "cid"))

		out2, code := r.run("mariadb-test-server.sh", env, "start")
		if code != 0 || out2 != out {
			t.Fatalf("second start: exit %d, %q; want %q", code, out2, out)
		}
		if n := r.countLines("docker run "); n != 1 {
			t.Fatalf("docker run ran %d times, want 1:\n%s", n, r.stubLog())
		}
		if out, code := r.run("mariadb-test-server.sh", env, "status"); code != 0 {
			t.Fatalf("status while running: exit %d\n%s", code, out)
		}
		pids := r.fakePIDs(r.dockerPIDs)
		if len(pids) != 1 {
			t.Fatalf("%d fake containers running, want 1", len(pids))
		}
		if out, code := r.run("mariadb-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if procRunning(pids[0]) || !strings.Contains(r.stubLog(), "docker stop "+strings.TrimSpace(string(cid))) {
			t.Fatalf("container still running after stop:\n%s", r.stubLog())
		}
		if out, code := r.run("mariadb-test-server.sh", env, "status"); code != 3 {
			t.Fatalf("status after stop: exit %d, want 3\n%s", code, out)
		}
		if out, code := r.run("mariadb-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("second stop: exit %d\n%s", code, out)
		}
		out3, code := r.run("mariadb-test-server.sh", env, "start")
		if code != 0 || out3 != out {
			t.Fatalf("restart: exit %d, %q; want %q", code, out3, out)
		}
	})

	for _, tc := range []struct{ name, env, want string }{
		{"docker down", "STUB_DOCKER_DOWN=1", "docker info"},
		{"image absent", "STUB_DOCKER_NOIMAGE=1", mariadbImage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRig(t)
			out, code := r.run("mariadb-test-server.sh", r.env(tc.env), "start")
			if code == 0 || strings.Contains(out, "mysql://") || !strings.Contains(out, tc.want) {
				t.Fatalf("start: exit %d, want the reason %q in\n%s", code, tc.want, out)
			}
			if log := r.stubLog(); strings.Contains(log, "docker run") || strings.Contains(log, "forbidden") {
				t.Fatalf("ran a container or a forbidden command:\n%s", log)
			}
		})
	}

	t.Run("busy port replaced", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		if err := os.Mkdir(r.mbdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.mbdir, "port"), []byte(strconv.Itoa(busy)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mariadb-test-server.sh", r.env(), "start")
		if code != 0 {
			t.Fatalf("start with the kept port taken: exit %d\n%s", code, out)
		}
		if _, port := mysqlDSNOf(t, out); port == busy || r.countLines("docker run ") != 2 {
			t.Fatalf("DSN names port %d (taken: %d); want a second attempt on another port:\n%s", port, busy, r.stubLog())
		}
		stillAccepts(t, ln)
	})

	t.Run("fixed busy port fails", func(t *testing.T) {
		r := newScriptRig(t)
		ln, busy := holdPort(t)
		out, code := r.run("mariadb-test-server.sh", r.env("SNAG_MARIADB_PORT="+strconv.Itoa(busy)), "start")
		if code == 0 || strings.Contains(out, "mysql://") || !strings.Contains(out, "did not start on port "+strconv.Itoa(busy)) {
			t.Fatalf("start on a taken SNAG_MARIADB_PORT: exit %d\n%s", code, out)
		}
		if n := r.countLines("docker run "); n != 1 {
			t.Fatalf("docker run ran %d times on a fixed port, want 1", n)
		}
		stillAccepts(t, ln)
	})

	t.Run("container exits", func(t *testing.T) {
		r := newScriptRig(t)
		start := time.Now()
		out, code := r.run("mariadb-test-server.sh", r.env("STUB_MARIADB_EXIT=1"), "start")
		if code == 0 || strings.Contains(out, "mysql://") || time.Since(start) > 30*time.Second {
			t.Fatalf("start of a container that exits: exit %d after %v\n%s", code, time.Since(start), out)
		}
	})

	t.Run("foreign container left alone", func(t *testing.T) {
		// A cid file naming a container that is not published on the kept
		// port (another directory's) must never get that container stopped.
		r := newScriptRig(t)
		other := r.env("SNAG_MARIADB_DIR=" + r.mbdir + "2")
		t.Cleanup(func() { os.RemoveAll(r.mbdir + "2") })
		if out, code := r.run("mariadb-test-server.sh", other, "start"); code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		cid, _ := os.ReadFile(filepath.Join(r.mbdir+"2", "cid"))
		if err := os.Mkdir(r.mbdir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"cid": string(cid), "port": "20001\n", "password": strings.Repeat("ab", 32) + "\n"} {
			if err := os.WriteFile(filepath.Join(r.mbdir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env := r.env()
		if out, code := r.run("mariadb-test-server.sh", env, "status"); code != 3 {
			t.Fatalf("status with a foreign container id: exit %d, want 3\n%s", code, out)
		}
		if out, code := r.run("mariadb-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop with a foreign container id: exit %d\n%s", code, out)
		}
		if strings.Contains(r.stubLog(), "docker stop") || len(r.fakePIDs(r.dockerPIDs)) != 1 {
			t.Fatalf("the other directory's container was stopped:\n%s", r.stubLog())
		}
	})

	t.Run("unready container still stopped", func(t *testing.T) {
		// The kept container no longer answers with the password (an
		// interrupted start): status reports no server, but start and stop
		// still stop it.
		r := newScriptRig(t)
		env := r.env()
		if out, code := r.run("mariadb-test-server.sh", env, "start"); code != 0 {
			t.Fatalf("start: exit %d\n%s", code, out)
		}
		newPassword := func() {
			if err := os.WriteFile(filepath.Join(r.mbdir, "password"), []byte(strings.Repeat("cd", 32)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		newPassword()
		if out, code := r.run("mariadb-test-server.sh", env, "status"); code != 3 {
			t.Fatalf("status: exit %d, want 3\n%s", code, out)
		}
		first := r.fakePIDs(r.dockerPIDs)
		out, code := r.run("mariadb-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("restart: exit %d\n%s", code, out)
		}
		if pw, _ := mysqlDSNOf(t, out); pw != strings.Repeat("cd", 32) || len(first) != 1 || procRunning(first[0]) {
			t.Fatalf("restart kept the old container %v running or the old password:\n%s", first, r.stubLog())
		}
		if err := os.WriteFile(filepath.Join(r.mbdir, "password"), []byte(strings.Repeat("ef", 32)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, code := r.run("mariadb-test-server.sh", env, "stop"); code != 0 {
			t.Fatalf("stop: exit %d\n%s", code, out)
		}
		if pids := r.fakePIDs(r.dockerPIDs); len(pids) != 0 {
			t.Fatalf("container %v left running after stop:\n%s", pids, r.stubLog())
		}
	})

	t.Run("group writable refused", func(t *testing.T) {
		r := newScriptRig(t)
		if err := os.Mkdir(r.mbdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(r.mbdir, 0o770); err != nil {
			t.Fatal(err)
		}
		out, code := r.run("mariadb-test-server.sh", r.env(), "start")
		if code == 0 {
			t.Fatalf("start in a group-writable directory succeeded:\n%s", out)
		}
		if ents, _ := os.ReadDir(r.mbdir); len(ents) != 0 {
			t.Fatalf("directory got %d entries", len(ents))
		}
	})

	t.Run("default directory is per user", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("mariadb-test-server.sh", withoutEnv(r.env(), "SNAG_MARIADB_DIR="), "status")
		if code != 3 {
			t.Fatalf("status without a server: exit %d, want 3\n%s", code, out)
		}
		if want := filepath.Join(r.dir, "state", "snag", "mariadb-test"); !strings.Contains(out, want) {
			t.Fatalf("default directory: want %s in\n%s", want, out)
		}
	})
}

// mysqlDriversLine is how integration.sh runs the Go driver module.
const mysqlDriversLine = "go -C modules/mysqldrivers test -tags integration -race -count=1 -timeout 20m ./..."

// TestIntegrationScriptMySQL checks that scripts/integration.sh starts the
// test MySQL, and the test MariaDB when docker works, when their DSNs are
// unset, hands the DSNs to go test, stops what it started afterwards, leaves
// running servers alone and never starts the Docker daemon. It fails before
// go test when mysqld is missing or does not start, or when docker answers
// but the container does not start; only without a Docker daemon does it
// go on with the MariaDB tests not run.
func TestIntegrationScriptMySQL(t *testing.T) {
	got := func(r *scriptRig, file string) string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("go test did not run:\n%s", r.stubLog())
		}
		return string(b)
	}
	pgEnv := func(r *scriptRig, extra ...string) []string {
		return r.env(append([]string{"SNAG_PG_DIR=" + filepath.Join(r.dir, "pg")}, extra...)...)
	}

	t.Run("starts and stops its own servers", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "STUB_GO_EXIT=7"))
		if code != 7 {
			t.Fatalf("exit %d, want go test's 7\n%s", code, out)
		}
		mysqlDSNOf(t, got(r, r.mysqlDSN))
		mysqlDSNOf(t, got(r, r.mariadbDSN))
		if pids := append(r.fakePIDs(r.mysqldPIDs), r.fakePIDs(r.dockerPIDs)...); len(pids) != 0 {
			t.Fatalf("servers %v still running after the suite:\n%s", pids, r.stubLog())
		}
		if strings.Contains(r.stubLog(), "forbidden") {
			t.Fatalf("a forbidden command ran:\n%s", r.stubLog())
		}
	})

	t.Run("leaves running servers alone", func(t *testing.T) {
		r := newScriptRig(t)
		env := pgEnv(r)
		my, code := r.run("mysql-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, my)
		}
		mb, code := r.run("mariadb-test-server.sh", env, "start")
		if code != 0 {
			t.Fatalf("start: exit %d\n%s", code, mb)
		}
		if out, code := r.run("integration.sh", env); code != 0 {
			t.Fatalf("integration.sh: exit %d\n%s", code, out)
		}
		if got(r, r.mysqlDSN) != strings.TrimSpace(my) || got(r, r.mariadbDSN) != strings.TrimSpace(mb) {
			t.Fatalf("go test got %q and %q, want %q and %q", got(r, r.mysqlDSN), got(r, r.mariadbDSN), my, mb)
		}
		if len(r.fakePIDs(r.mysqldPIDs)) != 1 || len(r.fakePIDs(r.dockerPIDs)) != 1 {
			t.Fatalf("integration.sh stopped a server it did not start:\n%s", r.stubLog())
		}
	})

	t.Run("uses the DSNs as given", func(t *testing.T) {
		r := newScriptRig(t)
		const my, mb = "mysql://root:p@127.0.0.1:1/", "mysql://root:q@127.0.0.1:2/"
		out, code := r.run("integration.sh", pgEnv(r, "SNAG_TEST_MYSQL_DSN="+my, "SNAG_TEST_MARIADB_DSN="+mb))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if got(r, r.mysqlDSN) != my || got(r, r.mariadbDSN) != mb {
			t.Fatalf("go test got %q and %q", got(r, r.mysqlDSN), got(r, r.mariadbDSN))
		}
		// The one docker info is the module suite's Docker check.
		if log := strings.Replace(r.stubLog(), mysqlDriversLine, "", 1); strings.Contains(log, "mysqld") || strings.Contains(strings.Replace(log, "docker info\n", "", 1), "docker") {
			t.Fatalf("integration.sh touched the test servers:\n%s", log)
		}
	})

	t.Run("docker down leaves MariaDB not run", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "STUB_DOCKER_DOWN=1"))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if got(r, r.mariadbDSN) != "unset" || !strings.Contains(out, "integration.sh: MariaDB tests NOT RUN: no Docker daemon") {
			t.Fatalf("go test got SNAG_TEST_MARIADB_DSN %q, want it unset with a reason:\n%s", got(r, r.mariadbDSN), out)
		}
		mysqlDSNOf(t, got(r, r.mysqlDSN))
		if log := r.stubLog(); strings.Contains(log, "docker run") || strings.Contains(log, "forbidden") {
			t.Fatalf("ran a container or a forbidden command:\n%s", log)
		}
		// The driver module needs no Docker: it is the last go command, so
		// the MySQL DSN checked above is the one it got.
		if log := r.stubLog(); !strings.Contains(log, "\n"+mysqlDriversLine+"\ndocker info\n") {
			t.Fatalf("the driver module did not run without Docker:\n%s", log)
		}
	})

	t.Run("fails when the driver module fails", func(t *testing.T) {
		r := newScriptRig(t)
		out, code := r.run("integration.sh", pgEnv(r, "STUB_GO_FAIL_ON=-C modules/mysqldrivers"))
		if code != 9 {
			t.Fatalf("exit %d, want the driver module's 9\n%s\n%s", code, out, r.stubLog())
		}
		if strings.Contains(r.stubLog(), "docker info\ngo test") {
			t.Fatalf("went on after the driver module failed:\n%s", r.stubLog())
		}
		if pids := append(r.fakePIDs(r.mysqldPIDs), r.fakePIDs(r.dockerPIDs)...); len(pids) != 0 {
			t.Fatalf("servers %v still running:\n%s", pids, r.stubLog())
		}
	})

	// failsBeforeGoTest runs integration.sh with env and checks that it
	// fails with reason before go test runs, and stops the test Postgres
	// and test MySQL it started.
	failsBeforeGoTest := func(t *testing.T, reason string, env ...string) {
		t.Helper()
		r := newScriptRig(t)
		pg := filepath.Join(r.dir, "pg")
		out, code := r.run("integration.sh", r.env(append([]string{"SNAG_PG_DIR=" + pg}, env...)...))
		if code == 0 || !strings.Contains(out, reason) {
			t.Fatalf("exit %d, want a failure that says %q:\n%s", code, reason, out)
		}
		if strings.Contains(r.stubLog(), "go test") {
			t.Fatalf("go test ran:\n%s", r.stubLog())
		}
		if _, err := os.Stat(filepath.Join(pg, "data", "stub-running")); err == nil {
			t.Fatalf("the test Postgres still runs:\n%s", r.stubLog())
		}
		if pids := append(r.fakePIDs(r.mysqldPIDs), r.fakePIDs(r.dockerPIDs)...); len(pids) != 0 {
			t.Fatalf("servers %v still running:\n%s", pids, r.stubLog())
		}
		if strings.Contains(r.stubLog(), "forbidden") {
			t.Fatalf("a forbidden command ran:\n%s", r.stubLog())
		}
	}
	t.Run("fails when mysqld does not start", func(t *testing.T) {
		failsBeforeGoTest(t, "integration.sh: the test MySQL did not start", "STUB_MYSQLD_FAIL=1", "STUB_GO_EXIT=5")
	})
	t.Run("fails without mysqld", func(t *testing.T) {
		failsBeforeGoTest(t, "integration.sh: the test MySQL did not start", "SNAG_MYSQLD_BIN=/nonexistent/mysqld")
	})
	t.Run("fails when docker answers but the container does not start", func(t *testing.T) {
		failsBeforeGoTest(t, "integration.sh: Docker answers but the test MariaDB did not start", "STUB_DOCKER_NOIMAGE=1", "STUB_GO_EXIT=5")
	})
}
