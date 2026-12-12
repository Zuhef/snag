//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// The MySQL tests run the snag binary in front of the mysqld named by
// SNAG_TEST_MYSQL_DSN and the MariaDB named by SNAG_TEST_MARIADB_DSN
// (scripts/mysql-test-server.sh and scripts/mariadb-test-server.sh print
// them). They fail without the first and skip without the second. Each
// test works in a scratch database with scratch accounts of random names,
// dropped when it ends, and changes no server-wide setting: the internal/
// live tests use the same servers at the same time. Clients get their
// password from 0600 files, never from a command line or the environment.

// mysqlServer is a server of the suite and the account that administers it.
type mysqlServer struct {
	name       string // "mysqld" or "mariadb"
	addr       string
	user, pass string
}

// mysqlServerEnvs lists the servers every shared case runs on. On mysqld
// the admin account is snag_native (mysql_native_password, the password of
// root), so no direct login depends on the caching_sha2_password cache.
var mysqlServerEnvs = []struct{ name, env, admin, script string }{
	{"mysqld", "SNAG_TEST_MYSQL_DSN", "snag_native", "mysql"},
	{"mariadb", "SNAG_TEST_MARIADB_DSN", "", "mariadb"},
}

// forEachMySQL runs f as one subtest per server.
func forEachMySQL(t *testing.T, f func(t *testing.T, srv mysqlServer)) {
	for _, s := range mysqlServerEnvs {
		t.Run(s.name, func(t *testing.T) { f(t, mysqlFromEnv(t, s.name)) })
	}
}

// mysqlFromEnv returns the server called name. Without its DSN a mysqld
// test fails and a MariaDB test skips: scripts/integration.sh leaves the
// MariaDB DSN unset only when no Docker daemon answers.
func mysqlFromEnv(t testing.TB, name string) mysqlServer {
	t.Helper()
	for _, s := range mysqlServerEnvs {
		if s.name != name {
			continue
		}
		raw := os.Getenv(s.env)
		if raw == "" && name == "mariadb" {
			t.Skipf("MariaDB tests NOT RUN: %s not set (scripts/mariadb-test-server.sh start prints one; it needs a Docker daemon)", s.env)
		}
		if raw == "" {
			t.Fatalf("%s not set (scripts/mysql-test-server.sh start prints one); the mysql tests do not skip", s.env)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "mysql" || u.Host == "" || u.User == nil {
			t.Fatalf("%s must be mysql://user:password@host:port/", s.env)
		}
		srv := mysqlServer{name: name, addr: u.Host, user: s.admin}
		if srv.user == "" {
			srv.user = u.User.Username()
		}
		srv.pass, _ = u.User.Password()
		return srv
	}
	t.Fatalf("no MySQL server called %q", name)
	return mysqlServer{}
}

// mysqlAccount is a login.
type mysqlAccount struct{ user, pass string }

// mysqlEnv is a snag process with one mysql proxy, "db", in front of a
// server, a scratch database on that server and the proxy's event stream.
type mysqlEnv struct {
	srv   mysqlServer
	snag  *snagProc
	addr  string            // the proxy's address
	db    string            // the scratch database
	admin *mysqltest.Client // direct connection to the server, in db
	acct  mysqlAccount      // mysql_native_password, every privilege on db

	// secrets are values no event and no line of snag's log may hold:
	// passwords of the accounts, and markers the test sends as data.
	secrets []string

	mu      sync.Mutex
	evs     []client.Event // every event of proxy db, in order
	dropped uint64
}

// startMySQLSnag starts snag with a mysql proxy in front of srv, with
// log.mysql_statements on so that events name their statement. proxyExtra
// is appended to the proxy entry, extra to the config.
func startMySQLSnag(t *testing.T, srv mysqlServer, proxyExtra, extra string, args ...string) *mysqlEnv {
	t.Helper()
	e := &mysqlEnv{srv: srv, db: "snag_it_" + strings.ToLower(rand.Text()[:10])}
	admin, err := mysqltest.Dial(srv.addr, mysqltest.Config{User: srv.user, Password: srv.pass})
	if err != nil {
		t.Fatalf("%s: admin login: %v", srv.name, err)
	}
	e.admin = admin
	t.Cleanup(func() { admin.Query("DROP DATABASE IF EXISTS " + e.db); admin.Close() })
	e.exec(t, "CREATE DATABASE "+e.db)
	e.exec(t, "USE "+e.db)
	e.acct = e.account(t, "mysql_native_password")

	e.snag = startSnag(t, yamlf(`version: 1
seed: 11
log: {mysql_statements: true}
proxies:
  - name: db
    protocol: mysql
    listen: 127.0.0.1:0
    upstream: %s
%s%s`, srv.addr, proxyExtra, extra), args...)
	e.addr = e.snag.Addr("db")
	e.secrets = append(e.secrets, srv.pass)
	// Runs once the event stream below is drained.
	t.Cleanup(func() { e.wantNoSecrets(t) })

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := e.snag.Client.Events(ctx, client.Filter{Proxy: "db"})
	if err != nil {
		cancel()
		t.Fatalf("event stream: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for f := range stream.Frames() {
			e.mu.Lock()
			switch {
			case f.Event != nil:
				e.evs = append(e.evs, *f.Event)
			case f.Type == client.FrameDropped:
				e.dropped += f.N
			}
			e.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		cancel()
		stream.Close()
		<-done
		if e.dropped != 0 {
			t.Errorf("the event stream dropped %d events", e.dropped)
		}
	})
	return e
}

// exec runs sql on the admin connection.
func (e *mysqlEnv) exec(t testing.TB, sql string) *mysqltest.Result {
	t.Helper()
	res, err := e.admin.Query(sql)
	if err != nil {
		t.Fatalf("%s: %s: %v", e.srv.name, sql, err)
	}
	return res
}

// scalar runs sql on the admin connection and returns the first column of
// its only row, a value shorter than 251 bytes, or "NULL".
func (e *mysqlEnv) scalar(t testing.TB, sql string) string {
	t.Helper()
	res := e.exec(t, sql)
	if len(res.Rows) != 1 || len(res.Rows[0]) == 0 || (res.Rows[0][0] != 0xFB && int(res.Rows[0][0]) >= len(res.Rows[0])) {
		t.Fatalf("%s: %s: rows %q", e.srv.name, sql, res.Rows)
	}
	if res.Rows[0][0] == 0xFB {
		return "NULL"
	}
	return string(res.Rows[0][1 : 1+res.Rows[0][0]])
}

// account creates an account with plugin ("" for the server's default)
// and every privilege on the scratch database, dropped when the test ends.
func (e *mysqlEnv) account(t testing.TB, plugin string) mysqlAccount {
	t.Helper()
	a := mysqlAccount{user: "snag_it_" + strings.ToLower(rand.Text()[:12]), pass: rand.Text()}
	auth := "IDENTIFIED BY '" + a.pass + "'"
	switch {
	case plugin != "" && e.srv.name == "mariadb":
		auth = fmt.Sprintf("IDENTIFIED VIA %s USING PASSWORD('%s')", plugin, a.pass)
	case plugin != "":
		auth = fmt.Sprintf("IDENTIFIED WITH %s BY '%s'", plugin, a.pass)
	}
	// MariaDB sees the Docker bridge address, so the host is '%'.
	e.exec(t, fmt.Sprintf("CREATE USER '%s'@'%%' %s", a.user, auth))
	t.Cleanup(func() { e.admin.Query(fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", a.user)) })
	e.exec(t, fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO '%s'@'%%'", e.db, a.user))
	e.secrets = append(e.secrets, a.pass)
	return a
}

// wantNoSecrets checks that no event of the proxy and nothing snag logged
// holds one of e.secrets.
func (e *mysqlEnv) wantNoSecrets(t testing.TB) {
	t.Helper()
	logged := e.snag.stderr.String()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.secrets {
		if strings.Contains(logged, s) {
			t.Errorf("snag's log holds %q:\n%s", s, logged)
		}
		for _, ev := range e.evs {
			if j := evJSON(ev); strings.Contains(j, s) {
				t.Errorf("an event holds %q: %s", s, j)
			}
		}
	}
}

// writeSecret writes b to a new 0600 file in a temp directory of the test.
func writeSecret(t testing.TB, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// cnf writes a 0600 option file that logs a in to the proxy, in the
// scratch database, and returns its path. lines are appended to its
// [client] group, where a later line overrides an earlier one.
func (e *mysqlEnv) cnf(t testing.TB, a mysqlAccount, lines ...string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	s := fmt.Sprintf("[client]\nuser=%s\npassword=%s\nhost=%s\nport=%s\ndatabase=%s\n", a.user, a.pass, host, port, e.db)
	return writeSecret(t, "client.cnf", []byte(s+strings.Join(lines, "\n")+"\n"))
}

// clientEnv is the environment of the mysql and php clients: no SNAG_ or
// MYSQL_ variable, and a fresh HOME, so that no ~/.my.cnf is read.
func clientEnv(t testing.TB) []string {
	t.Helper()
	var env []string
	for _, kv := range baseEnv(t.TempDir()) {
		if !strings.HasPrefix(kv, "MYSQL_") {
			env = append(env, kv)
		}
	}
	return env
}

// runClient runs name with args and stdin and returns its trimmed combined
// output.
func runClient(t testing.TB, stdin, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = clientEnv(t)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// cli runs the mysql client in batch mode with the option file cnf and
// args, and returns its trimmed combined output.
func (e *mysqlEnv) cli(t testing.TB, cnf string, args ...string) (string, error) {
	t.Helper()
	return e.cliScript(t, cnf, "", args...)
}

// cliScript is cli with script on stdin. With --force the client goes on
// after an error, which it does not do inside one -e.
func (e *mysqlEnv) cliScript(t testing.TB, cnf, script string, args ...string) (string, error) {
	t.Helper()
	return runClient(t, script, "mysql", append([]string{"--defaults-extra-file=" + cnf, "--protocol=TCP", "-N", "-B"}, args...)...)
}

// mysqlPHPPrelude runs before each PHP script: mysqli errors throw, and $c
// holds host, port and db of the proxy, user and pass of the first
// account, and more, the other accounts as user/pass pairs.
const mysqlPHPPrelude = `mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$c = json_decode(file_get_contents($argv[1]), true);
`

// php runs code with php -r after mysqlPHPPrelude and returns its trimmed
// combined output. The logins are passed in a 0600 file.
func (e *mysqlEnv) php(t testing.TB, code string, accts ...mysqlAccount) (string, error) {
	t.Helper()
	host, port, err := net.SplitHostPort(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	type login struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	c := struct {
		Host string  `json:"host"`
		Port string  `json:"port"`
		DB   string  `json:"db"`
		User string  `json:"user"`
		Pass string  `json:"pass"`
		More []login `json:"more"`
	}{Host: host, Port: port, DB: e.db, User: accts[0].user, Pass: accts[0].pass}
	for _, a := range accts[1:] {
		c.More = append(c.More, login{a.user, a.pass})
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return runClient(t, "", "php", "-r", mysqlPHPPrelude+code, "--", writeSecret(t, "conn.json", b))
}

// mark returns the position in the event stream to look for events after.
func (e *mysqlEnv) mark() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.evs)
}

// connEvents waits for the first proxied connection that closes after
// position since and returns its events, conn_open first and conn_close
// last.
func (e *mysqlEnv) connEvents(t testing.TB, since int) []client.Event {
	t.Helper()
	var out []client.Event
	waitFor(t, "a proxied connection to close", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, ev := range e.evs[since:] {
			if ev.Kind != client.KindConnClose {
				continue
			}
			for _, x := range e.evs[since:] {
				if x.ConnID == ev.ConnID {
					out = append(out, x)
				}
			}
			return true
		}
		return false
	})
	return out
}

// statementLines checks the terminal and error events among evs, the events
// of one connection, and returns one line per event: "<kind> <command>
// <statement>" for a terminal event, followed by what is set of the
// applied actions, errno and SQLSTATE, "rollback" and "skipped=<why>";
// "error <detail>" for an error event. Every statement event must carry
// MySQL information, a ReqID of its own and a duration; a startup event
// has no ReqID.
func statementLines(t testing.TB, evs []client.Event) []string {
	t.Helper()
	var lines []string
	reqs := map[uint64]bool{}
	for _, ev := range evs {
		switch ev.Kind {
		case client.KindError:
			lines = append(lines, "error "+ev.Detail)
		case client.KindPass, client.KindFault:
			mi := ev.MySQL
			if mi == nil {
				t.Errorf("terminal event without MySQL info: %s", evJSON(ev))
				continue
			}
			if mi.Command == "startup" && ev.ReqID != 0 || mi.Command != "startup" && (ev.ReqID == 0 || reqs[ev.ReqID] || ev.DurMS <= 0) {
				t.Errorf("terminal event without a ReqID of its own or a duration: %s", evJSON(ev))
			}
			reqs[ev.ReqID] = true
			line := ev.Kind + " " + mi.Command + " " + ev.Detail
			if len(ev.Applied) > 0 {
				var names []string
				for _, a := range ev.Applied {
					names = append(names, a.Rule+"/"+a.Action)
				}
				line += " [" + strings.Join(names, ",") + "]"
			}
			if mi.Errno != 0 || ev.SQLState != "" {
				line += fmt.Sprintf(" %d %s", mi.Errno, ev.SQLState)
			}
			if mi.Rollback {
				line += " rollback"
			}
			if mi.Skipped != "" {
				line += " skipped=" + mi.Skipped
			}
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

// wantLines checks that statementLines of evs is want.
func wantLines(t testing.TB, evs []client.Event, want ...string) {
	t.Helper()
	if got := statementLines(t, evs); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// textRow decodes a text-protocol row; NULL is "NULL".
func textRow(t testing.TB, row []byte) []string {
	t.Helper()
	var out []string
	for len(row) > 0 {
		if row[0] == 0xFB {
			out, row = append(out, "NULL"), row[1:]
			continue
		}
		var v []byte
		v, row = lenencStr(t, row)
		out = append(out, string(v))
	}
	return out
}

// lenenc decodes a length-encoded integer.
func lenenc(t testing.TB, b []byte) (uint64, []byte) {
	t.Helper()
	if len(b) == 0 {
		t.Fatal("missing length-encoded integer")
	}
	n := map[byte]int{0xFC: 2, 0xFD: 3, 0xFE: 8}[b[0]]
	if b[0] < 0xFB {
		return uint64(b[0]), b[1:]
	}
	if n == 0 || len(b) < 1+n {
		t.Fatalf("bad length-encoded integer % x", b)
	}
	var v uint64
	for i := n; i >= 1; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, b[1+n:]
}

// lenencStr decodes a length-encoded string.
func lenencStr(t testing.TB, b []byte) ([]byte, []byte) {
	t.Helper()
	n, rest := lenenc(t, b)
	if uint64(len(rest)) < n {
		t.Fatalf("truncated string % x", b)
	}
	return rest[:n], rest[n:]
}

// sessionStatements returns the statements the server ran for the
// session of c, a connection through the proxy, oldest first. On mysqld it
// reads the session's statement history in performance_schema (the last
// 10) from the admin connection; MariaDB runs without performance_schema,
// so there c reads its own SHOW PROFILES, which needs profiling turned on
// by profile.
func (e *mysqlEnv) sessionStatements(t testing.TB, c *mysqltest.Client) []string {
	t.Helper()
	var res *mysqltest.Result
	col := 0
	if e.srv.name == "mariadb" {
		var err error
		if res, err = c.Query("SHOW PROFILES"); err != nil {
			t.Fatalf("SHOW PROFILES: %v", err)
		}
		col = 2
	} else {
		res = e.exec(t, fmt.Sprintf("SELECT h.SQL_TEXT FROM performance_schema.events_statements_history h "+
			"JOIN performance_schema.threads th USING (THREAD_ID) WHERE th.PROCESSLIST_ID = %d ORDER BY h.EVENT_ID", c.Greeting.ConnID))
	}
	var out []string
	for _, r := range res.Rows {
		out = append(out, textRow(t, r)[col])
	}
	return out
}

// profile turns profiling on in the session of c on MariaDB, for
// sessionStatements, and returns the event lines that adds.
func (e *mysqlEnv) profile(t testing.TB, c *mysqltest.Client) []string {
	t.Helper()
	if e.srv.name != "mariadb" {
		return nil
	}
	if _, err := c.Query("SET profiling = 1"); err != nil {
		t.Fatalf("SET profiling: %v", err)
	}
	return []string{"pass query SET profiling = ?"}
}

// dial connects to the proxy as a with the scripted client, in the scratch
// database; extra flags are asked for on top of the defaults.
func (e *mysqlEnv) dial(t testing.TB, a mysqlAccount, caps uint32) *mysqltest.Client {
	t.Helper()
	c, err := mysqltest.Dial(e.addr, mysqltest.Config{User: a.user, Password: a.pass, DB: e.db, Caps: mysqltest.DefaultCaps | caps})
	if err != nil {
		t.Fatalf("%s: login through snag: %v", e.srv.name, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// wantPassed checks that evs, the events of one connection, are exactly one
// pass event per line of want ("<command> <statement>"), in order, with
// nothing applied, and no error event.
func wantPassed(t testing.TB, evs []client.Event, want ...string) {
	t.Helper()
	got := statementLines(t, evs)
	exp := make([]string, len(want))
	for i, w := range want {
		exp[i] = "pass " + w
	}
	if strings.Join(got, "\n") != strings.Join(exp, "\n") {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(exp, "\n"))
	}
	for _, ev := range evs {
		if ev.Kind == client.KindPass && (len(ev.Applied) != 0 || ev.MySQL.Errno != 0 || ev.MySQL.Skipped != "" || ev.MySQL.Rollback) {
			t.Errorf("pass event with a fault outcome: %s", evJSON(ev))
		}
	}
}
