package engine

import (
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// These tests run an engine with a mysql proxy in front of the mysqld
// named by SNAG_TEST_MYSQL_DSN (scripts/mysql-test-server.sh start) and
// the MariaDB named by SNAG_TEST_MARIADB_DSN
// (scripts/mariadb-test-server.sh start). Each server skips without its
// variable.

// mysqlLive is a live server with a scratch database and an admin
// connection made to it directly, outside the proxy.
type mysqlLive struct {
	name, addr, user, pass, db string
	admin                      *mysqltest.Client
}

var mysqlLiveEnvs = []struct{ name, env, user string }{
	// root on mysqld uses caching_sha2_password, whose full
	// authentication the proxy refuses without TLS.
	{"mysqld", "SNAG_TEST_MYSQL_DSN", "snag_native"},
	{"mariadb", "SNAG_TEST_MARIADB_DSN", ""},
}

// mysqlLiveServer connects to the server in env, skipping when it is
// unset, and creates a scratch database dropped at cleanup.
func mysqlLiveServer(t *testing.T, name, env, user string) *mysqlLive {
	t.Helper()
	raw := os.Getenv(env)
	if raw == "" {
		t.Skipf("%s not set; run scripts/%s-test-server.sh start", env, map[string]string{"mysqld": "mysql", "mariadb": "mariadb"}[name])
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "mysql" || u.Host == "" {
		t.Fatalf("%s must be mysql://user:password@host:port/", env)
	}
	l := &mysqlLive{name: name, addr: u.Host, user: user}
	if l.user == "" {
		l.user = u.User.Username()
	}
	l.pass, _ = u.User.Password()
	l.db = "snag_engine_" + strings.ToLower(rand.Text()[:8])
	if l.admin, err = mysqltest.Dial(l.addr, mysqltest.Config{User: l.user, Password: l.pass}); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	mysqlExec(t, l.admin, "CREATE DATABASE "+l.db)
	mysqlExec(t, l.admin, "USE "+l.db)
	mysqlExec(t, l.admin, "CREATE TABLE t (id INT PRIMARY KEY, v INT) ENGINE=InnoDB")
	t.Cleanup(func() { l.admin.Query("DROP DATABASE " + l.db); l.admin.Close() })
	return l
}

func mysqlExec(t *testing.T, c *mysqltest.Client, sql string) *mysqltest.Result {
	t.Helper()
	r, err := c.Query(sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return r
}

// scalar is the first column of the only row of a text result.
func scalar(t *testing.T, r *mysqltest.Result) string {
	t.Helper()
	if len(r.Rows) != 1 || len(r.Rows[0]) == 0 || int(r.Rows[0][0]) >= len(r.Rows[0]) {
		t.Fatalf("result rows %q", r.Rows)
	}
	return string(r.Rows[0][1 : 1+r.Rows[0][0]])
}

// engine starts an engine with the proxy db in front of the server.
func (l *mysqlLive) engine(t *testing.T, ruleYAML string) *Engine {
	t.Helper()
	return newEngine(t, fmt.Sprintf("seed: 21\nlog: {mysql_statements: true}\n"+mysqlRigProxy+"rules:\n%s", l.addr, ruleYAML), Options{})
}

func (l *mysqlLive) dial(t *testing.T, e *Engine) (*mysqltest.Client, error) {
	t.Helper()
	c, err := mysqltest.Dial(status(t, e, "db").Addr, mysqltest.Config{User: l.user, Password: l.pass, DB: l.db})
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

func deleteRule(name string) func(c *rules.Config) error {
	return func(c *rules.Config) error {
		c.Rules = slices.DeleteFunc(c.Rules, func(r rules.Rule) bool { return r.Name == name })
		return nil
	}
}

// outcome renders what the client got: "ok", "row <v>", the server
// error's errno and SQLSTATE, or "lost" for a connection error.
func outcome(r *mysqltest.Result, err error) string {
	var se *mysqltest.ServerError
	switch {
	case errors.As(err, &se):
		return strings.TrimSpace(fmt.Sprintf("%d %s", se.Code, se.State))
	case err != nil:
		return "lost"
	case len(r.Rows) == 1 && len(r.Rows[0]) > 0 && int(r.Rows[0][0]) < len(r.Rows[0]):
		return "row " + string(r.Rows[0][1:1+r.Rows[0][0]])
	}
	return "ok"
}

// eventLine renders a terminal event without its timing and IDs.
func eventLine(ev events.Event) string {
	mi := ev.MySQL
	return strings.TrimSpace(fmt.Sprintf("%s %s %v errno=%d state=%s rollback=%v skipped=%s | %s",
		ev.Kind, mi.Command, appliedNames(ev), mi.Errno, ev.SQLState, mi.Rollback, mi.Skipped, ev.Detail))
}

// mysqlLiveScenario runs one script through an engine in front of l and
// returns what the clients got and what the events said. The checks that
// depend on the server's timing are made here; the transcript is the same
// on every server.
func mysqlLiveScenario(t *testing.T, l *mysqlLive) []string {
	checkGoroutines(t)
	e := l.engine(t, `
  - {name: dl, proxy: db, match: {statement: "^update t set"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: keep, proxy: db, match: {statement: "^delete from t"}, actions: [{mysql_error: {preset: mysql_lock_wait_timeout}}]}
  - {name: cm, proxy: db, match: {statement: "^commit"}, actions: [{mysql_error: {errno: 1180, sqlstate: HY000, message: commit refused}}]}
  - {name: ddl, proxy: db, match: {statement: "^create table t_ddl"}, actions: [{mysql_error: {errno: 1105}}]}
  - {name: nth, proxy: db, match: {statement: "^select v from t where id"}, trigger: {every_nth: 2}, scope: route, actions: [{mysql_error: {preset: mysql_query_interrupted}}]}
  - {name: term, proxy: db, match: {statement: "^insert into t values \\(9"}, actions: [mysql_terminate]}
  - {name: rb, proxy: db, match: {statement: "^select 'rb'"}, actions: [{mysql_error: {errno: 1105, rollback: true}}]}
  - {name: s, proxy: db, actions: [{mysql_error: {errno: 1040, phase: startup}}]}
`)
	var out []string
	sent := 0
	run := func(c *mysqltest.Client, sql string) string {
		t.Helper()
		sent++
		got := outcome(c.Query(sql))
		out = append(out, strings.ReplaceAll(sql, l.db, "<db>")+" -> "+got)
		return got
	}
	adminCount := func(where string) string {
		t.Helper()
		return scalar(t, mysqlExec(t, l.admin, "SELECT COUNT(*) FROM t WHERE "+where))
	}
	apply := func(f func(c *rules.Config) error) {
		t.Helper()
		if _, err := e.Apply(f); err != nil {
			t.Fatal(err)
		}
	}

	// A startup error refuses the login and is not a request.
	_, err := l.dial(t, e)
	out = append(out, "login -> "+outcome(nil, err))
	apply(deleteRule("s"))
	c, err := l.dial(t, e)
	if err != nil {
		t.Fatal(err)
	}

	// The preset rolls back (rollback: true) before raising 1213.
	run(c, "BEGIN")
	run(c, "INSERT INTO t VALUES (1, 1)")
	run(c, "UPDATE t SET v = 2 WHERE id = 1")
	run(c, "SELECT COUNT(*) FROM t WHERE id = 1")
	// The same rule on a prepared statement's execute.
	st, err := c.Prepare("UPDATE t SET v = ? WHERE id = ?")
	if err != nil {
		t.Fatal(err)
	}
	sent++
	out = append(out, "execute -> "+outcome(c.Execute(st, 3, 1)))

	// Without rollback the transaction stays open and keeps its row,
	// which the server shows only to this connection.
	run(c, "BEGIN")
	run(c, "INSERT INTO t VALUES (2, 2)")
	run(c, "DELETE FROM t WHERE id = 2")
	run(c, "SELECT COUNT(*) FROM t WHERE id = 2")
	out = append(out, "admin id=2 -> "+adminCount("id = 2"))
	run(c, "ROLLBACK")

	// A faulted COMMIT rolls back: a retry cannot commit attempt one.
	run(c, "BEGIN")
	run(c, "INSERT INTO t VALUES (3, 3)")
	run(c, "COMMIT")
	out = append(out, "admin id=3 -> "+adminCount("id = 3"))
	run(c, "SELECT COUNT(*) FROM t WHERE id = 3")

	// A faulted DDL statement commits earlier work, as a real one does,
	// and does not run.
	run(c, "BEGIN")
	run(c, "INSERT INTO t VALUES (4, 4)")
	run(c, "CREATE TABLE t_ddl (a INT)")
	out = append(out, "admin id=4 -> "+adminCount("id = 4"))
	out = append(out, "admin t_ddl -> "+fmt.Sprint(len(mysqlExec(t, l.admin, "SHOW TABLES LIKE 't_ddl'").Rows)))

	// An executable comment hides the statement's class: an error
	// without rollback is skipped and the statement runs; with rollback
	// it applies.
	apply(setRule(rules.Rule{Name: "uc", Proxy: "db", Enabled: true, Actions: []rules.Action{
		{MySQLError: &rules.MySQLErrorAction{Errno: 1105}}}}))
	run(c, "/*!40101 SELECT 5 */")
	apply(setRule(rules.Rule{Name: "uc", Proxy: "db", Enabled: true, Actions: []rules.Action{
		{MySQLError: &rules.MySQLErrorAction{Preset: "mysql_deadlock"}}}}))
	run(c, "/*!40101 SELECT 5 */")
	apply(deleteRule("uc"))

	// scope: route counts each statement fingerprint on its own.
	for _, q := range []string{"id = 1", "id > 0", "id = 2", "id > 5"} {
		run(c, "SELECT v FROM t WHERE "+q)
	}

	// A statement that runs long is timed end to end.
	start := time.Now()
	run(c, "SELECT SLEEP(0.2)")
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("SLEEP(0.2) took %v", d)
	}

	// A delay ends early when its rule is removed, and in panic mode.
	for _, release := range []string{"removal", "panic"} {
		apply(setRule(rules.Rule{Name: "slow", Proxy: "db", Enabled: true, Actions: []rules.Action{
			{MySQLDelay: &rules.MySQLDelayAction{MS: 60000}}}}))
		res := make(chan string, 1)
		start := time.Now()
		sent++
		go func() { res <- outcome(c.Query("SELECT 'slow'")) }()
		time.Sleep(200 * time.Millisecond)
		if release == "removal" {
			apply(deleteRule("slow"))
		} else {
			e.SetPanic(true)
		}
		out = append(out, "SELECT 'slow' ("+release+") -> "+<-res)
		if d := time.Since(start); d < 200*time.Millisecond || d > 10*time.Second {
			t.Fatalf("delay released by %s after %v", release, d)
		}
		if release == "panic" {
			e.SetPanic(false)
			apply(deleteRule("slow"))
		}
	}

	// mysql_terminate closes the connection; the server rolls back.
	run(c, "BEGIN")
	run(c, "INSERT INTO t VALUES (8, 8)")
	run(c, "INSERT INTO t VALUES (9, 9)")
	waitFor(t, "the server to end the terminated connection", func() bool {
		return scalar(t, mysqlExec(t, l.admin, fmt.Sprintf(
			"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB = '%s' AND ID <> CONNECTION_ID()", l.db))) == "0"
	})
	out = append(out, "admin id in (8, 9) -> "+adminCount("id IN (8, 9)"))

	// Inside an XA transaction the server refuses ROLLBACK. A faulted
	// COMMIT then gets the server's refusal instead of the injected error.
	c, err = l.dial(t, e)
	if err != nil {
		t.Fatal(err)
	}
	// XA transaction IDs are server-wide: the scratch database name keeps
	// them apart from other runs.
	xid := "'" + l.db + "'"
	run(c, "XA START "+xid)
	run(c, "COMMIT")
	run(c, "XA END "+xid)
	run(c, "XA ROLLBACK "+xid)
	// A refused rollback: true still answers with the injected error and
	// ends the connection: snag never claims a rollback that did not
	// happen.
	run(c, "XA START "+xid)
	run(c, "SELECT 'rb'")

	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 3 })
	evs := e.Bus().Recent(events.Query{Limit: 10000})
	var terminal []events.Event
	ids := map[uint64]bool{}
	faults := 0
	for _, ev := range evs {
		if ev.Kind != events.KindPass && ev.Kind != events.KindFault {
			continue
		}
		if ev.ReqID == 0 {
			if ev.Kind != events.KindFault || ev.Detail != "startup" || ev.MySQL.Command != "startup" {
				t.Fatalf("event without ReqID %+v", ev)
			}
			out = append(out, "event "+eventLine(ev))
			continue
		}
		if ids[ev.ReqID] {
			t.Fatalf("ReqID %d twice", ev.ReqID)
		}
		ids[ev.ReqID] = true
		if ev.Kind == events.KindFault {
			faults++
		}
		terminal = append(terminal, ev)
		out = append(out, "event "+eventLine(ev))
		switch ev.Detail {
		case "SELECT SLEEP(?)":
			if ev.DurMS < 200 {
				t.Fatalf("SLEEP dur_ms %v", ev.DurMS)
			}
		case "SELECT ?":
			if ev.Rule == "slow" && (ev.DurMS < 100 || ev.DurMS > 10000) {
				t.Fatalf("released delay dur_ms %v", ev.DurMS)
			}
		}
	}
	if len(terminal) != sent {
		t.Fatalf("%d terminal events for %d statements", len(terminal), sent)
	}
	ps := e.Bus().Lifetime().Proxies["db"]
	if ps.Requests != uint64(sent) || ps.Faults-ps.ConnFaults != uint64(faults) || ps.ConnFaults != 1 || ps.Latency.Count != uint64(sent) {
		t.Fatalf("stats %+v, want %d requests and %d faults", ps, sent, faults)
	}
	errs := recent(e, events.KindError)
	if len(errs) != 1 || errs[0].Detail != mysql.ErrRollbackRefused.Error() || errs[0].ReqID != 0 {
		t.Fatalf("error events %+v", errs)
	}
	return out
}

// mysqlLiveWant is the transcript of mysqlLiveScenario on every server.
const mysqlLiveWant = `login -> 1040
BEGIN -> ok
INSERT INTO t VALUES (1, 1) -> ok
UPDATE t SET v = 2 WHERE id = 1 -> 1213 40001
SELECT COUNT(*) FROM t WHERE id = 1 -> row 0
execute -> 1213 40001
BEGIN -> ok
INSERT INTO t VALUES (2, 2) -> ok
DELETE FROM t WHERE id = 2 -> 1205 HY000
SELECT COUNT(*) FROM t WHERE id = 2 -> row 1
admin id=2 -> 0
ROLLBACK -> ok
BEGIN -> ok
INSERT INTO t VALUES (3, 3) -> ok
COMMIT -> 1180 HY000
admin id=3 -> 0
SELECT COUNT(*) FROM t WHERE id = 3 -> row 0
BEGIN -> ok
INSERT INTO t VALUES (4, 4) -> ok
CREATE TABLE t_ddl (a INT) -> 1105 HY000
admin id=4 -> 1
admin t_ddl -> 0
/*!40101 SELECT 5 */ -> row 5
/*!40101 SELECT 5 */ -> 1213 40001
SELECT v FROM t WHERE id = 1 -> ok
SELECT v FROM t WHERE id > 0 -> row 4
SELECT v FROM t WHERE id = 2 -> 1317 70100
SELECT v FROM t WHERE id > 5 -> 1317 70100
SELECT SLEEP(0.2) -> row 0
SELECT 'slow' (removal) -> row slow
SELECT 'slow' (panic) -> row slow
BEGIN -> ok
INSERT INTO t VALUES (8, 8) -> ok
INSERT INTO t VALUES (9, 9) -> lost
admin id in (8, 9) -> 0
XA START '<db>' -> ok
COMMIT -> 1399 XAE07
XA END '<db>' -> ok
XA ROLLBACK '<db>' -> ok
XA START '<db>' -> ok
SELECT 'rb' -> 1105 HY000
event fault startup [s/mysql_error] errno=1040 state= rollback=false skipped= | startup
event pass query [] errno=0 state= rollback=false skipped= | BEGIN
event pass query [] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event fault query [dl/mysql_error] errno=1213 state=40001 rollback=true skipped= | UPDATE t SET v = ? WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | SELECT COUNT(*) FROM t WHERE id = ?
event fault execute [dl/mysql_error] errno=1213 state=40001 rollback=true skipped= | UPDATE t SET v = ? WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | BEGIN
event pass query [] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event fault query [keep/mysql_error] errno=1205 state=HY000 rollback=false skipped= | DELETE FROM t WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | SELECT COUNT(*) FROM t WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | ROLLBACK
event pass query [] errno=0 state= rollback=false skipped= | BEGIN
event pass query [] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event fault query [cm/mysql_error] errno=1180 state=HY000 rollback=true skipped= | COMMIT
event pass query [] errno=0 state= rollback=false skipped= | SELECT COUNT(*) FROM t WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | BEGIN
event pass query [] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event fault query [ddl/mysql_error] errno=1105 state=HY000 rollback=false skipped= | CREATE TABLE t_ddl (a INT)
event pass query [] errno=0 state= rollback=false skipped=unclassified |
event fault query [uc/mysql_error] errno=1213 state=40001 rollback=true skipped= |
event pass query [] errno=0 state= rollback=false skipped= | SELECT v FROM t WHERE id = ?
event pass query [] errno=0 state= rollback=false skipped= | SELECT v FROM t WHERE id > ?
event fault query [nth/mysql_error] errno=1317 state=70100 rollback=false skipped= | SELECT v FROM t WHERE id = ?
event fault query [nth/mysql_error] errno=1317 state=70100 rollback=false skipped= | SELECT v FROM t WHERE id > ?
event pass query [] errno=0 state= rollback=false skipped= | SELECT SLEEP(?)
event fault query [slow/mysql_delay] errno=0 state= rollback=false skipped= | SELECT ?
event fault query [slow/mysql_delay] errno=0 state= rollback=false skipped= | SELECT ?
event pass query [] errno=0 state= rollback=false skipped= | BEGIN
event pass query [] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event fault query [term/mysql_terminate] errno=0 state= rollback=false skipped= | INSERT INTO t VALUES (?, ?)
event pass query [] errno=0 state= rollback=false skipped= | XA START ?
event pass query [] errno=1399 state=XAE07 rollback=false skipped= | COMMIT
event pass query [] errno=0 state= rollback=false skipped= | XA END ?
event pass query [] errno=0 state= rollback=false skipped= | XA ROLLBACK ?
event pass query [] errno=0 state= rollback=false skipped= | XA START ?
event pass query [] errno=1105 state=HY000 rollback=false skipped= | SELECT ?`

// TestMySQLEngineLive runs one script through an engine on each server:
// both give the same transcript.
func TestMySQLEngineLive(t *testing.T) {
	for _, s := range mysqlLiveEnvs {
		t.Run(s.name, func(t *testing.T) {
			if got := strings.Join(mysqlLiveScenario(t, mysqlLiveServer(t, s.name, s.env, s.user)), "\n"); got != mysqlLiveWant {
				t.Fatalf("transcript:\n%s\nwant:\n%s", got, mysqlLiveWant)
			}
		})
	}
}

// TestMySQLAcceptedErrorsApplyLive checks on each server that every generated
// mysql_error action the rules accept is carried out: the client gets
// exactly the configured errno, SQLSTATE and message, and the event lists
// the action.
func TestMySQLAcceptedErrorsApplyLive(t *testing.T) {
	for _, s := range mysqlLiveEnvs {
		t.Run(s.name, func(t *testing.T) {
			checkGoroutines(t)
			l := mysqlLiveServer(t, s.name, s.env, s.user)
			e := l.engine(t, "")
			rng := mrand.New(mrand.NewPCG(7, 8))
			bounds := []rules.MySQLErrorAction{
				{Errno: 1}, {Errno: 1999}, {Errno: 3000}, {Errno: 65534},
				{Errno: 1105, SQLState: "02000"}, {Errno: 1105, SQLState: "ZZZZZ"}, {Errno: 1105, SQLState: "1E100"},
				{Errno: 1105, Message: strings.Repeat("x", 512)},
				{Errno: 1105, Message: strings.Repeat("é", 127) + "\U0001F600tail"},
				{Errno: 1105, Message: strings.Repeat("\U0001F600", 128)},
				{Errno: 1, Phase: rules.PhaseStartup}, {Errno: 65534, Phase: rules.PhaseStartup, Message: strings.Repeat("é", 256)},
			}
			sqls := []string{"SELECT 1", "COMMIT", "CREATE TABLE zz (a INT)", "INSERT INTO t VALUES (7, 7)"}
			accepted, startups, closed := 0, 0, 0
			var c *mysqltest.Client
			for i := 0; accepted < 80; i++ {
				var a rules.MySQLErrorAction
				if i < len(bounds) {
					a = bounds[i]
				} else {
					a = mysqlErrorCase(rng)
				}
				if _, err := e.Apply(setRule(rules.Rule{Name: "c", Proxy: "db", Enabled: true, Actions: []rules.Action{{MySQLError: &a}}})); err != nil {
					if i < len(bounds) {
						t.Fatalf("bound case %+v refused: %v", a, err)
					}
					continue
				}
				accepted++
				want := a
				if want.Message == "" {
					want.Message = "simulated error injected by snag"
				}
				if a.Phase == rules.PhaseStartup {
					startups++
					_, err := l.dial(t, e)
					if se := wantServerError(t, err, uint16(a.Errno), ""); se.Message != want.Message {
						t.Fatalf("case %d %+v: message %q", i, a, se.Message)
					}
					continue
				}
				if want.SQLState == "" {
					want.SQLState = "HY000"
				}
				if c == nil {
					if _, err := e.Apply(deleteRule("c")); err != nil {
						t.Fatal(err)
					}
					var err error
					if c, err = l.dial(t, e); err != nil {
						t.Fatal(err)
					}
					if _, err := e.Apply(setRule(rules.Rule{Name: "c", Proxy: "db", Enabled: true, Actions: []rules.Action{{MySQLError: &a}}})); err != nil {
						t.Fatal(err)
					}
				}
				sql := sqls[rng.IntN(len(sqls))]
				_, err := c.Query(sql)
				var se *mysqltest.ServerError
				if !errors.As(err, &se) || se.Code != uint16(a.Errno) || se.State != want.SQLState || se.Message != want.Message {
					t.Fatalf("case %d %+v on %q: got %v, want %d (%s) %q", i, a, sql, err, a.Errno, want.SQLState, want.Message)
				}
				if a.Close != nil && *a.Close {
					closed++
					c.Close()
					c = nil
				}
			}
			if c != nil {
				c.Close()
			}
			waitFor(t, "one fault event per case", func() bool { return len(recent(e, events.KindFault)) == accepted })
			if n := len(recent(e, events.KindError)); n != 0 || startups == 0 || closed == 0 {
				t.Fatalf("%d error events; %d of %d cases at startup, %d closing: %+v", n, startups, accepted, closed, recent(e, events.KindError))
			}
			for _, ev := range e.Bus().Recent(events.Query{Limit: 10000}) {
				if ev.Kind == events.KindPass && ev.MySQL != nil {
					t.Fatalf("an accepted error was not applied: %+v %+v", ev, ev.MySQL)
				}
				if ev.Kind == events.KindFault && ev.MySQL != nil && !slices.Equal(appliedNames(ev), []string{"c/mysql_error"}) {
					t.Fatalf("event %+v", ev)
				}
			}
		})
	}
}
