//go:build integration

// An external test package: govulncheck -test does not follow the imports
// of an in-package test, and would not scan the driver.
package mysqldrivers_test

import (
	"bufio"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// snagBin is the snag binary under test.
var snagBin string

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

// runTests builds snag from the repository root unless SNAG_BIN names a
// binary, then runs the tests.
func runTests(m *testing.M) int {
	if snagBin = os.Getenv("SNAG_BIN"); snagBin != "" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "snag-mysqldrivers-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mysqldrivers:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	snagBin = filepath.Join(dir, "snag")
	build := exec.Command("go", "-C", "../..", "build", "-o", snagBin, "./cmd/snag")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "mysqldrivers: building snag:", err)
		return 1
	}
	return m.Run()
}

// server is a server of the suite and the account that administers it.
type server struct{ name, addr, user, pass string }

// servers lists the servers every case runs on. On mysqld the admin
// account is snag_native, which scripts/mysql-test-server.sh creates with
// root's password and mysql_native_password, so the admin login never
// depends on the caching_sha2_password cache.
var servers = []struct{ name, env, admin string }{
	{"mysqld", "SNAG_TEST_MYSQL_DSN", "snag_native"},
	{"mariadb", "SNAG_TEST_MARIADB_DSN", ""},
}

// forEachServer runs f as one subtest per server. Without its DSN a mysqld
// subtest fails and a MariaDB subtest skips.
func forEachServer(t *testing.T, f func(t *testing.T, srv server)) {
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			raw := os.Getenv(s.env)
			switch {
			case raw == "" && s.name == "mariadb":
				t.Skipf("MariaDB tests NOT RUN: %s not set (scripts/mariadb-test-server.sh start prints one; it needs a Docker daemon)", s.env)
			case raw == "":
				t.Fatalf("%s not set (scripts/mysql-test-server.sh start prints one); the mysql tests do not skip", s.env)
			}
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "mysql" || u.Host == "" || u.User == nil {
				t.Fatalf("%s must be mysql://user:password@host:port/", s.env)
			}
			srv := server{name: s.name, addr: u.Host, user: s.admin}
			if srv.user == "" {
				srv.user = u.User.Username()
			}
			srv.pass, _ = u.User.Password()
			f(t, srv)
		})
	}
}

// env is a snag process with one mysql proxy, "db", in front of a server,
// a scratch database on that server and an account with every privilege
// on it.
type env struct {
	srv        server
	api, token string
	addr       string  // the proxy's address
	db         string  // the scratch database
	admin      *sql.DB // direct to the server
	user, pass string
	stderr     *syncBuffer // what snag logged
	secrets    []string    // passwords no event or log line may hold
}

// syncBuffer is a strings.Builder safe for concurrent use: os/exec writes
// snag's stderr from a goroutine of its own.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// start creates the scratch database and account on srv and starts snag
// in front of it with log.mysql_statements on and rules (a YAML rules:
// block, or ""). Everything is dropped or stopped when the test ends.
func start(t *testing.T, srv server, rules string) *env {
	t.Helper()
	return startProxy(t, srv, "", rules)
}

// startProxy is start with proxyExtra appended to the proxy's flow
// mapping (", key: value...") and args appended to snag up's arguments.
func startProxy(t *testing.T, srv server, proxyExtra, rules string, args ...string) *env {
	t.Helper()
	e := &env{srv: srv, db: "snag_dr_" + strings.ToLower(rand.Text()[:10]),
		user: "snag_dr_" + strings.ToLower(rand.Text()[:12]), pass: rand.Text(), stderr: &syncBuffer{}}
	e.secrets = []string{srv.pass, e.pass}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = srv.user, srv.pass, "tcp", srv.addr
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.admin = sql.OpenDB(conn)
	t.Cleanup(func() { e.admin.Close() })
	auth := fmt.Sprintf("IDENTIFIED WITH mysql_native_password BY '%s'", e.pass)
	if srv.name == "mariadb" {
		auth = fmt.Sprintf("IDENTIFIED VIA mysql_native_password USING PASSWORD('%s')", e.pass)
	}
	e.exec(t, "CREATE DATABASE "+e.db)
	t.Cleanup(func() { e.admin.Exec("DROP DATABASE IF EXISTS " + e.db) })
	// MariaDB sees the Docker bridge address, so the host is '%'.
	e.exec(t, fmt.Sprintf("CREATE USER '%s'@'%%' %s", e.user, auth))
	t.Cleanup(func() { e.admin.Exec(fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", e.user)) })
	e.exec(t, fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO '%s'@'%%'", e.db, e.user))

	dir := t.TempDir()
	path := filepath.Join(dir, "snag.yaml")
	yaml := fmt.Sprintf("version: 1\nlog: {mysql_statements: true}\nproxies:\n  - {name: db, protocol: mysql, listen: 127.0.0.1:0, upstream: %s%s}\n%s", srv.addr, proxyExtra, rules)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(snagBin, append([]string{"up", "-c", path, "--api", "127.0.0.1:0", "--no-ui"}, args...)...)
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !strings.HasPrefix(k, "SNAG_") && k != "HOME" && k != "XDG_STATE_HOME" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+dir, "XDG_STATE_HOME="+filepath.Join(dir, "state"))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := e.stderr
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	apiLine := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if line, ok := strings.CutPrefix(sc.Text(), "API: "); ok {
				select {
				case apiLine <- strings.TrimSpace(line):
				default:
				}
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
		done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("snag up exited with %v after SIGTERM\nstderr:\n%s", err, stderr.String())
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Errorf("snag up did not stop within 15s of SIGTERM; killed")
		}
	})
	select {
	case e.api = <-apiLine:
	case err := <-done:
		done <- err
		t.Fatalf("snag up exited early: %v\nstderr:\n%s", err, stderr.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("snag up did not print its API line within 30s\nstderr:\n%s", stderr.String())
	}
	tok, err := os.ReadFile(filepath.Join(dir, "state", "snag", "token"))
	if err != nil {
		t.Fatal(err)
	}
	e.token = strings.TrimSpace(string(tok))
	var p struct {
		Status struct {
			Listening bool   `json:"listening"`
			Addr      string `json:"addr"`
		} `json:"status"`
	}
	e.get(t, "/v1/proxies/db", &p)
	if !p.Status.Listening || p.Status.Addr == "" {
		t.Fatalf("proxy db is not listening: %+v", p.Status)
	}
	e.addr = p.Status.Addr
	return e
}

// exec runs sql on the admin connection.
func (e *env) exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := e.admin.Exec(sql, args...); err != nil {
		t.Fatalf("%s: %s: %v", e.srv.name, sql, err)
	}
}

// ints returns the first column of the rows of sql on the admin
// connection.
func (e *env) ints(t testing.TB, sql string) []int {
	t.Helper()
	rows, err := e.admin.Query(sql)
	if err != nil {
		t.Fatalf("%s: %s: %v", e.srv.name, sql, err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// get decodes the JSON answer of snag's API to GET path into v.
func (e *env) get(t testing.TB, path string, v any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.api+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.Fatalf("GET %s: %s: %s", path, resp.Status, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

// open returns a database/sql pool of at most one connection to the proxy,
// as the scratch account, in the scratch database. Callers close it with
// closed, which waits for its connections to end; the test's cleanup
// closes it otherwise.
func (e *env) open(t testing.TB, interpolate bool) *sql.DB {
	t.Helper()
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = e.user, e.pass, "tcp", e.addr, e.db
	cfg.InterpolateParams = interpolate
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// event is the part of a snag event the tests read.
type event struct {
	Seq      uint64  `json:"seq"`
	Kind     string  `json:"kind"`
	ConnID   uint64  `json:"conn_id"`
	ReqID    uint64  `json:"req_id"`
	Detail   string  `json:"detail"`
	SQLState string  `json:"sqlstate"`
	DurMS    float64 `json:"dur_ms"`
	Applied  []struct {
		Rule   string `json:"rule"`
		Action string `json:"action"`
	} `json:"applied"`
	MySQL *struct {
		Command  string `json:"command"`
		Errno    int    `json:"errno"`
		Rollback bool   `json:"rollback"`
		Skipped  string `json:"skipped"`
	} `json:"mysql"`
}

// closed closes db and waits until every proxied connection that opened
// has closed, then returns one line per statement and error event of
// each connection, connections in the order they opened: "<kind>
// <command> <statement>", then "[rule/action]", errno, SQLSTATE,
// "rollback" and "skipped=<why>" when set, or "error <detail>". Every
// statement event must carry a ReqID of its own and a duration. Neither
// the events nor snag's log may hold one of e.secrets.
func (e *env) closed(t testing.TB, db *sql.DB) [][]string {
	t.Helper()
	db.Close()
	var evs []event
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var log struct {
			Events []event `json:"events"`
		}
		e.get(t, "/v1/log?proxy=db&limit=10000", &log)
		evs = log.Events
		opened, closed := 0, 0
		for _, ev := range evs {
			switch ev.Kind {
			case "conn_open":
				opened++
			case "conn_close":
				closed++
			}
		}
		if opened > 0 && opened == closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d proxied connections closed within 10s", closed, opened)
		}
	}
	var raw json.RawMessage
	e.get(t, "/v1/log?proxy=db&limit=10000", &raw)
	logged := e.stderr.String()
	for _, s := range e.secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("an event holds %q", s)
		}
		if strings.Contains(logged, s) {
			t.Errorf("snag's log holds %q:\n%s", s, logged)
		}
	}
	var conns [][]string
	index := map[uint64]int{}
	reqs := map[uint64]bool{}
	for _, ev := range evs {
		if ev.Kind == "conn_open" {
			index[ev.ConnID] = len(conns)
			conns = append(conns, nil)
			continue
		}
		var line string
		switch {
		case ev.Kind == "error":
			line = "error " + ev.Detail
		case ev.MySQL != nil:
			if ev.ReqID == 0 || reqs[ev.ReqID] || ev.DurMS <= 0 {
				t.Errorf("%s event %q: ReqID %d (seen before: %v), DurMS %v", ev.Kind, ev.Detail, ev.ReqID, reqs[ev.ReqID], ev.DurMS)
			}
			reqs[ev.ReqID] = true
			line = ev.Kind + " " + ev.MySQL.Command + " " + ev.Detail
			for _, a := range ev.Applied {
				line += " [" + a.Rule + "/" + a.Action + "]"
			}
			if ev.MySQL.Errno != 0 {
				line += fmt.Sprintf(" %d %s", ev.MySQL.Errno, ev.SQLState)
			}
			if ev.MySQL.Rollback {
				line += " rollback"
			}
			if ev.MySQL.Skipped != "" {
				line += " skipped=" + ev.MySQL.Skipped
			}
		case ev.Kind == "conn_close":
			continue
		default:
			t.Errorf("unexpected %s event: %+v", ev.Kind, ev)
			continue
		}
		i, ok := index[ev.ConnID]
		if !ok {
			t.Fatalf("event of connection %d before its conn_open: %q", ev.ConnID, line)
		}
		conns[i] = append(conns[i], line)
	}
	return conns
}

// wantConns checks the lines closed returned against want.
func wantConns(t testing.TB, got [][]string, want ...[]string) {
	t.Helper()
	g, w := fmt.Sprintf("%q", got), fmt.Sprintf("%q", want)
	if g != w {
		t.Errorf("events per connection:\n got %s\nwant %s", g, w)
	}
}
