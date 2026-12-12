package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/rules"
	mysqllex "github.com/zuhef/snag/internal/sqllex/mysql"
)

// mysqlFake is a fake MySQL server that records the queries it gets and
// answers a SIGNAL with the error it raises, a prepare with PREPARE_OK and
// anything else with OK, unless answer returns a reply first.
type mysqlFake struct {
	srv *mysqltest.Server

	mu     sync.Mutex
	cmds   []string
	answer func(sql string) []byte
}

var signalRE = regexp.MustCompile(`^SIGNAL SQLSTATE '([0-9A-Z]{5})' SET MYSQL_ERRNO = (\d+),`)

func newMySQLFake(t *testing.T) *mysqlFake {
	t.Helper()
	f := &mysqlFake{}
	f.srv = &mysqltest.Server{Users: map[string]mysqltest.User{"u": {Password: "p"}}, Respond: f.respond}
	if err := f.srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.srv.Close() })
	return f
}

func (f *mysqlFake) respond(cmd []byte) []byte {
	switch cmd[0] {
	case 0x16: // COM_STMT_PREPARE
		return mysqltest.Packets(1, mysqltest.PrepareOK(1, 0, 0))
	case 0x03: // COM_QUERY
		sql := string(cmd[1:])
		f.mu.Lock()
		f.cmds = append(f.cmds, sql)
		answer := f.answer
		f.mu.Unlock()
		if answer != nil {
			if b := answer(sql); b != nil {
				return b
			}
		}
		if m := signalRE.FindStringSubmatch(sql); m != nil {
			errno, _ := strconv.Atoi(m[2])
			return mysqltest.Packets(1, mysqltest.Err(uint16(errno), m[1], "raised by SIGNAL"))
		}
	}
	return mysqltest.Packets(1, mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0))
}

func (f *mysqlFake) setAnswer(a func(sql string) []byte) {
	f.mu.Lock()
	f.answer = a
	f.mu.Unlock()
}

// queries returns the queries the fake got and forgets them.
func (f *mysqlFake) queries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := f.cmds
	f.cmds = nil
	return q
}

func (f *mysqlFake) got(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.cmds, func(s string) bool { return strings.HasPrefix(s, prefix) })
}

// mysqlRig is a mysqlHandler in front of a mysqlFake, with a settable rule
// set and a recorded event stream.
type mysqlRig struct {
	t    *testing.T
	fake *mysqlFake
	h    *mysqlHandler
	rs   atomic.Pointer[rules.RuleSet]
	log  atomic.Pointer[rules.LogConfig]
	reqs atomic.Uint64
	ids  atomic.Uint64
	// ended counts the ServeConn calls that returned.
	ended atomic.Int64

	addr string // the handler's listener, once listen ran

	mu  sync.Mutex
	evs []events.Event
}

const mysqlRigProxy = `proxies:
  - {name: db, protocol: mysql, listen: "127.0.0.1:0", upstream: %q}
`

func newMySQLRig(t *testing.T, ruleYAML string) *mysqlRig {
	t.Helper()
	r := &mysqlRig{t: t, fake: newMySQLFake(t)}
	cfg := r.load(ruleYAML)
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	r.rs.Store(rs)
	lc := cfg.Log
	r.log.Store(&lc)
	h, err := newMySQLHandler(r.env(cfg.Proxies[0]))
	if err != nil {
		t.Fatal(err)
	}
	r.h = h.(*mysqlHandler)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.h.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	return r
}

func (r *mysqlRig) load(ruleYAML string) *rules.Config {
	r.t.Helper()
	doc := fmt.Sprintf("seed: 11\n"+mysqlRigProxy, r.fake.srv.Addr())
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		r.t.Fatal(err)
	}
	return cfg
}

func (r *mysqlRig) env(spec rules.ProxySpec) *adapter.Env {
	return &adapter.Env{
		Spec:    spec,
		RuleSet: r.rs.Load,
		Log:     func() rules.LogConfig { return *r.log.Load() },
		Emit: func(e events.Event) {
			r.mu.Lock()
			r.evs = append(r.evs, e)
			r.mu.Unlock()
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", r.fake.srv.Addr())
		},
		NextReqID: func() uint64 { return r.reqs.Add(1) },
	}
}

// setRules replaces the rules, compiling against the current rule set so
// unchanged rules keep their generation.
func (r *mysqlRig) setRules(ruleYAML string) {
	r.t.Helper()
	r.setConfig(r.load(ruleYAML))
}

func (r *mysqlRig) setConfig(cfg *rules.Config) {
	r.t.Helper()
	prev := r.rs.Load()
	rs, err := rules.Compile(cfg, prev.Version()+1, prev)
	if err != nil {
		r.t.Fatal(err)
	}
	r.rs.Store(rs)
}

// addConn registers a connection as ServeConn does, for calls made
// directly on the Injector.
func (r *mysqlRig) addConn(id uint64) {
	r.h.mu.Lock()
	r.h.conns[id] = &mysqlConn{cancel: func() {}, rng: rand.New(rand.NewPCG(id, id))}
	r.h.mu.Unlock()
}

func (r *mysqlRig) events() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.evs)
}

func (r *mysqlRig) reset() {
	r.mu.Lock()
	r.evs = nil
	r.mu.Unlock()
}

func (r *mysqlRig) only(t *testing.T) events.Event {
	t.Helper()
	evs := r.events()
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1: %+v", len(evs), evs)
	}
	r.reset()
	return evs[0]
}

func (r *mysqlRig) kind(kind string) []events.Event {
	var out []events.Event
	for _, e := range r.events() {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// listen serves the handler on a loopback listener; each accepted
// connection gets the next connection ID.
func (r *mysqlRig) listen() string {
	r.t.Helper()
	if r.addr != "" {
		return r.addr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.t.Fatal(err)
	}
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := 1000 + r.ids.Add(1)
			go func() {
				r.h.ServeConn(r.t.Context(), c, id)
				r.ended.Add(1)
			}()
		}
	}()
	r.t.Cleanup(func() { ln.Close(); <-accepted })
	r.addr = ln.Addr().String()
	return r.addr
}

// client logs in through the handler.
func (r *mysqlRig) client() *mysqltest.Client {
	r.t.Helper()
	c, err := mysqltest.Dial(r.listen(), mysqltest.Config{User: "u", Password: "p"})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	return c
}

// waitEnded waits until n ServeConn calls returned.
func (r *mysqlRig) waitEnded(n int64) {
	r.t.Helper()
	waitFor(r.t, "ServeConn to return", func() bool { return r.ended.Load() >= n })
}

func (r *mysqlRig) waitTerminal(n int) []events.Event {
	r.t.Helper()
	var out []events.Event
	waitFor(r.t, fmt.Sprintf("%d terminal events", n), func() bool {
		out = out[:0]
		for _, e := range r.events() {
			if e.Kind == events.KindPass || e.Kind == events.KindFault {
				out = append(out, e)
			}
		}
		return len(out) >= n
	})
	return out
}

func stmt(sql string) mysql.StatementInfo {
	return mysql.StatementInfo{SQL: sql, Command: "query", Class: mysqllex.Classify(sql)}
}

func wantServerError(t *testing.T, err error, code uint16, state string) *mysqltest.ServerError {
	t.Helper()
	var se *mysqltest.ServerError
	if !errors.As(err, &se) || se.Code != code || se.State != state {
		t.Fatalf("error %v, want %d (%s)", err, code, state)
	}
	return se
}

// TestMySQLDecide checks the combination rule: delays add up, the first
// terminal action wins and later terminal actions are neither carried out
// nor listed; nothing is emitted before Done, which settles the event.
func TestMySQLDecide(t *testing.T) {
	r := newMySQLRig(t, `
  - {name: d1, proxy: db, actions: [{mysql_delay: {ms: 10, jitter_ms: 5}}]}
  - {name: e1, proxy: db, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: t1, proxy: db, actions: [mysql_terminate]}
  - {name: d2, proxy: db, actions: [{mysql_delay: {ms: 20}}]}
`)
	r.addConn(5)
	pre, _ := presets.MySQL("mysql_deadlock")
	f, tok := r.h.Statement(5, stmt("UPDATE t SET a = 1"))
	if f == nil || f.Terminate || f.Error == nil ||
		*f.Error != (mysql.ErrorSpec{Errno: 1213, SQLState: "40001", Message: pre.Message, Rollback: true}) {
		t.Fatalf("fault %+v", f)
	}
	if f.Delay < 25*time.Millisecond || f.Delay > 35*time.Millisecond {
		t.Fatalf("delay %v, want 30ms +/- 5ms", f.Delay)
	}
	if evs := r.events(); len(evs) != 0 {
		t.Fatalf("events before Done: %+v", evs)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Dur: 42 * time.Millisecond, Errno: 1213, SQLState: "40001"})
	ev := r.only(t)
	if ev.Kind != events.KindFault || ev.ReqID != 1 || ev.ConnID != 5 || ev.Method != "" || ev.DurMS != 42 ||
		ev.Rule != "d1" || ev.Action != "mysql_delay" || ev.Detail != "" || ev.SQLState != "40001" ||
		!slices.Equal(appliedNames(ev), []string{"d1/mysql_delay", "e1/mysql_error", "d2/mysql_delay"}) ||
		ev.MySQL == nil || *ev.MySQL != (events.MySQLInfo{Command: "query", Errno: 1213, Rollback: true}) {
		t.Fatalf("event %+v mysql %+v", ev, ev.MySQL)
	}

	// A terminate listed first wins over the error.
	r.setRules(`
  - {name: t1, proxy: db, actions: [mysql_terminate]}
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1205}}]}
`)
	f, tok = r.h.Statement(5, mysql.StatementInfo{SQL: "SELECT ?", Command: "execute", Class: mysqllex.Other})
	if f == nil || !f.Terminate || f.Error != nil || f.Delay != 0 {
		t.Fatalf("fault %+v", f)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeTerminated})
	ev = r.only(t)
	if !slices.Equal(appliedNames(ev), []string{"t1/mysql_terminate"}) || ev.ReqID != 2 ||
		*ev.MySQL != (events.MySQLInfo{Command: "execute"}) {
		t.Fatalf("event %+v mysql %+v", ev, ev.MySQL)
	}

	// The ERR's SQLSTATE defaults to HY000 and its message to the generic
	// one; a COMMIT rolls back without rollback: true.
	r.setRules(`
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1205}}]}
`)
	f, tok = r.h.Statement(5, stmt("COMMIT"))
	if f == nil || *f.Error != (mysql.ErrorSpec{Errno: 1205, SQLState: "HY000", Message: "simulated error injected by snag"}) {
		t.Fatalf("fault %+v", f)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"})
	if ev := r.only(t); *ev.MySQL != (events.MySQLInfo{Command: "query", Errno: 1205, Rollback: true}) {
		t.Fatalf("mysql %+v", ev.MySQL)
	}
}

// TestMySQLApplicability checks the errors the relay cannot apply: none
// to an execute whose parameters came as long data or whose types cannot
// be kept, Close included, and none without rollback to an unclassified
// statement. A skipped error is not listed, Skipped keeps the first
// reason, and a later terminal action that applies wins.
func TestMySQLApplicability(t *testing.T) {
	r := newMySQLRig(t, `
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1205, close: true}}]}
  - {name: e2, proxy: db, actions: [{mysql_error: {errno: 1213, sqlstate: "40001", rollback: true}}]}
  - {name: t1, proxy: db, actions: [mysql_terminate]}
`)
	r.addConn(6)
	exec := func(skip string) mysql.StatementInfo {
		return mysql.StatementInfo{SQL: "INSERT INTO t VALUES (?)", Command: "execute", Class: mysqllex.Other, Skip: skip}
	}
	for _, c := range []struct {
		name    string
		st      mysql.StatementInfo
		applied string
		skipped string
	}{
		{"applies", stmt("SELECT 1"), "e1/mysql_error", ""},
		{"long data", exec("long_data"), "t1/mysql_terminate", "long_data"},
		{"bind budget", exec("bind_budget"), "t1/mysql_terminate", "bind_budget"},
		{"unclassified", stmt("/*!50000 COMMIT */"), "e2/mysql_error", "unclassified"},
		{"empty", stmt(""), "e2/mysql_error", "unclassified"},
	} {
		f, tok := r.h.Statement(6, c.st)
		if f == nil || (f.Error != nil) == f.Terminate {
			t.Fatalf("%s: fault %+v", c.name, f)
		}
		k := mysql.OutcomeErrored
		if f.Terminate {
			k = mysql.OutcomeTerminated
		}
		r.h.Done(tok, mysql.Outcome{Kind: k})
		ev := r.only(t)
		if !slices.Equal(appliedNames(ev), []string{c.applied}) || ev.MySQL.Skipped != c.skipped || ev.Kind != events.KindFault {
			t.Fatalf("%s: event %+v mysql %+v", c.name, ev, ev.MySQL)
		}
	}

	// Nothing else applies: the event passes, saying why.
	r.setRules(`
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1205, close: true}}]}
  - {name: d1, proxy: db, match: {statement: "^insert"}, actions: [{mysql_delay: {ms: 5}}]}
`)
	f, tok := r.h.Statement(6, stmt("SET STATEMENT max_statement_time=1 FOR SELECT 1"))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); f != nil || ev.Kind != events.KindPass || len(ev.Applied) != 0 || ev.MySQL.Skipped != "unclassified" {
		t.Fatalf("fault %+v event %+v mysql %+v", f, ev, ev.MySQL)
	}
	f, tok = r.h.Statement(6, exec("long_data"))
	if f == nil || f.Error != nil || f.Delay != 5*time.Millisecond {
		t.Fatalf("fault %+v", f)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); ev.Kind != events.KindFault || !slices.Equal(appliedNames(ev), []string{"d1/mysql_delay"}) || ev.MySQL.Skipped != "long_data" {
		t.Fatalf("event %+v mysql %+v", ev, ev.MySQL)
	}

	// Startup-phase errors do not act on statements.
	r.setRules(`
  - {name: s1, proxy: db, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
`)
	f, tok = r.h.Statement(6, stmt("SELECT 1"))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); f != nil || ev.Kind != events.KindPass || ev.MySQL.Skipped != "" {
		t.Fatalf("fault %+v event %+v", f, ev)
	}
}

// TestMySQLDoneOutcomes checks the event of every Outcome the relay
// reports, with Applied finalised from Outcome.NotApplied and the errno
// and SQLSTATE the client got.
func TestMySQLDoneOutcomes(t *testing.T) {
	r := newMySQLRig(t, `
  - {name: e1, proxy: db, match: {statement: "^update"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: d1, proxy: db, match: {statement: "^update"}, actions: [{mysql_delay: {ms: 5}}]}
  - {name: c1, proxy: db, match: {statement: "^delete"}, actions: [{mysql_error: {preset: mysql_server_shutdown}}]}
  - {name: t1, proxy: db, match: {statement: "^insert"}, actions: [{mysql_delay: {ms: 5}}, mysql_terminate]}
  - {name: e2, proxy: db, match: {statement: "^commit"}, actions: [{mysql_error: {errno: 1205}}]}
  - {name: c2, proxy: db, match: {statement: "^replace"}, actions: [{mysql_error: {errno: 1205, rollback: true, close: true}}]}
`)
	type want struct {
		kind, rule, state string
		errno             int
		rollback          bool
		applied           []string
	}
	update := []string{"e1/mysql_error", "d1/mysql_delay"}
	cases := []struct {
		name, sql string
		out       mysql.Outcome
		want      want
	}{
		{"replied", "SELECT 1", mysql.Outcome{Kind: mysql.OutcomeReplied},
			want{kind: events.KindPass}},
		{"lost", "SELECT 1", mysql.Outcome{Kind: mysql.OutcomeClosed},
			want{kind: events.KindPass}},
		{"errored", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1213, SQLState: "40001"},
			want{kind: events.KindFault, rule: "e1", errno: 1213, state: "40001", rollback: true, applied: update}},
		{"server error in place of the SIGNAL's", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeErrored, NotApplied: true, Errno: 1053, SQLState: "08S01"},
			want{kind: events.KindFault, rule: "d1", errno: 1053, state: "08S01", rollback: true, applied: []string{"d1/mysql_delay"}}},
		{"rollback refused", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeErrored, NotApplied: true, Errno: 1213, SQLState: "40001"},
			want{kind: events.KindFault, rule: "d1", errno: 1213, state: "40001", applied: []string{"d1/mysql_delay"}}},
		{"error not applied", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeReplied, NotApplied: true},
			want{kind: events.KindFault, rule: "d1", applied: []string{"d1/mysql_delay"}}},
		{"error cut by the end", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeClosed, NotApplied: true},
			want{kind: events.KindFault, rule: "d1", applied: []string{"d1/mysql_delay"}}},
		{"commit", "COMMIT", mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"},
			want{kind: events.KindFault, rule: "e2", errno: 1205, state: "HY000", rollback: true, applied: []string{"e2/mysql_error"}}},
		{"commit's rollback refused", "COMMIT", mysql.Outcome{Kind: mysql.OutcomeErrored, NotApplied: true, Errno: 1399, SQLState: "XAE07"},
			want{kind: events.KindPass, errno: 1399, state: "XAE07"}},
		{"closing error", "DELETE FROM t", mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1053, SQLState: "08S01"},
			want{kind: events.KindFault, rule: "c1", errno: 1053, state: "08S01", applied: []string{"c1/mysql_error"}}},
		// The server rolls back when the connection closes; the event says
		// what was decided.
		{"closing error with rollback", "REPLACE INTO t VALUES (1)", mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"},
			want{kind: events.KindFault, rule: "c2", errno: 1205, state: "HY000", rollback: true, applied: []string{"c2/mysql_error"}}},
		{"terminated", "INSERT INTO t VALUES (1)", mysql.Outcome{Kind: mysql.OutcomeTerminated},
			want{kind: events.KindFault, rule: "t1", applied: []string{"t1/mysql_delay", "t1/mysql_terminate"}}},
		{"ended during the delay", "INSERT INTO t VALUES (1)", mysql.Outcome{Kind: mysql.OutcomeClosed, NotApplied: true},
			want{kind: events.KindFault, rule: "t1", applied: []string{"t1/mysql_delay"}}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := uint64(100 + i)
			r.addConn(id)
			_, tok := r.h.Statement(id, stmt(c.sql))
			c.out.Dur = 7500 * time.Microsecond
			r.h.Done(tok, c.out)
			ev := r.only(t)
			w := c.want
			if ev.Kind != w.kind || ev.Rule != w.rule || !slices.Equal(appliedNames(ev), w.applied) ||
				ev.DurMS != 7.5 || ev.ReqID == 0 || ev.ConnID != id || ev.Method != "" || ev.SQLState != w.state {
				t.Fatalf("event %+v", ev)
			}
			if w.kind == events.KindFault && ev.Action != strings.SplitN(w.applied[0], "/", 2)[1] {
				t.Fatalf("action %q", ev.Action)
			}
			if ev.MySQL == nil || *ev.MySQL != (events.MySQLInfo{Command: "query", Errno: w.errno, Rollback: w.rollback}) {
				t.Fatalf("mysql %+v", ev.MySQL)
			}
		})
	}
	// Tokens that are not the handler's are ignored.
	r.h.Done(nil, mysql.Outcome{Kind: mysql.OutcomeReplied})
	r.h.Done("other", mysql.Outcome{Kind: mysql.OutcomeReplied})
	if r.h.DelayActive(nil) != 0 || len(r.events()) != 0 {
		t.Fatal("foreign token used")
	}
}

// TestMySQLRelayOutcomes runs each outcome through the relay against a
// fake server: what the client gets, what the server runs, the statement's
// event and the connection's error events.
func TestMySQLRelayOutcomes(t *testing.T) {
	checkGoroutines(t)
	xa := mysqltest.Packets(1, mysqltest.Err(1399, "XAE07", "XAER_RMFAIL"))
	cases := []struct {
		name, rule, sql string
		answer          func(sql string) []byte
		code            uint16
		state           string
		closes          bool
		queries         []string
		want            events.MySQLInfo
		applied         []string
		errDetail       string
	}{
		{name: "applied", rule: `{name: e, proxy: db, match: {statement: "^update"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}`,
			sql: "UPDATE t SET a = 1", code: 1213, state: "40001",
			queries: []string{"ROLLBACK AND NO CHAIN NO RELEASE", "SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213,"},
			want:    events.MySQLInfo{Command: "query", Errno: 1213, Rollback: true}, applied: []string{"e/mysql_error"}},
		{name: "server error in place of the SIGNAL's", rule: `{name: e, proxy: db, match: {statement: "^select 1$"}, actions: [{mysql_error: {errno: 1205}}]}`,
			sql: "SELECT 1", code: 1053, state: "08S01",
			answer: func(sql string) []byte {
				if strings.HasPrefix(sql, "SIGNAL") {
					return mysqltest.Packets(1, mysqltest.Err(1053, "08S01", "Server shutdown in progress"))
				}
				return nil
			},
			queries: []string{"SIGNAL SQLSTATE 'HY000' SET MYSQL_ERRNO = 1205,"},
			want:    events.MySQLInfo{Command: "query", Errno: 1053}},
		{name: "server error in place of the SIGNAL's after the rollback", rule: `{name: e, proxy: db, match: {statement: "^update"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}`,
			sql: "UPDATE t SET a = 1", code: 1053, state: "08S01",
			answer: func(sql string) []byte {
				if strings.HasPrefix(sql, "SIGNAL") {
					return mysqltest.Packets(1, mysqltest.Err(1053, "08S01", "Server shutdown in progress"))
				}
				return nil
			},
			queries: []string{"ROLLBACK AND NO CHAIN NO RELEASE", "SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213,"},
			want:    events.MySQLInfo{Command: "query", Errno: 1053, Rollback: true}},
		{name: "commit's rollback refused", rule: `{name: e, proxy: db, match: {statement: "^commit$"}, actions: [{mysql_error: {errno: 1205}}]}`,
			sql: "COMMIT", code: 1399, state: "XAE07",
			answer: func(sql string) []byte {
				if strings.HasPrefix(sql, "ROLLBACK") {
					return xa
				}
				return nil
			},
			queries: []string{"ROLLBACK AND NO CHAIN NO RELEASE", "SIGNAL SQLSTATE 'HY000' SET MYSQL_ERRNO = 1205,"},
			want:    events.MySQLInfo{Command: "query", Errno: 1399}},
		{name: "rollback refused", rule: `{name: e, proxy: db, actions: [{mysql_error: {preset: mysql_deadlock}}]}`,
			sql: "INSERT INTO t VALUES (1)", code: 1213, state: "40001", closes: true,
			answer: func(sql string) []byte {
				if strings.HasPrefix(sql, "ROLLBACK") {
					return xa
				}
				return nil
			},
			queries:   []string{"ROLLBACK AND NO CHAIN NO RELEASE", "SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213,"},
			want:      events.MySQLInfo{Command: "query", Errno: 1213},
			errDetail: mysql.ErrRollbackRefused.Error()},
		{name: "closing error", rule: `{name: e, proxy: db, actions: [{mysql_error: {preset: mysql_server_shutdown}}]}`,
			sql: "DELETE FROM t", code: 1053, state: "08S01", closes: true,
			want: events.MySQLInfo{Command: "query", Errno: 1053}, applied: []string{"e/mysql_error"}},
		{name: "terminate", rule: `{name: e, proxy: db, actions: [mysql_terminate]}`,
			sql: "INSERT INTO t VALUES (1)", closes: true,
			want: events.MySQLInfo{Command: "query"}, applied: []string{"e/mysql_terminate"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newMySQLRig(t, "  - "+c.rule+"\n")
			r.fake.setAnswer(c.answer)
			cl := r.client()
			_, err := cl.Query(c.sql)
			if c.code != 0 {
				wantServerError(t, err, c.code, c.state)
			} else if err == nil || errors.As(err, new(*mysqltest.ServerError)) {
				t.Fatalf("terminated statement: %v", err)
			}
			if c.closes {
				if _, err := cl.Query("SELECT 2"); err == nil || errors.As(err, new(*mysqltest.ServerError)) {
					t.Fatalf("connection still open: %v", err)
				}
			} else if _, err := cl.Query("SELECT 2"); err != nil {
				t.Fatalf("connection lost: %v", err)
			}
			cl.Close()
			r.waitEnded(1)
			got := r.fake.queries()
			got = slices.DeleteFunc(got, func(s string) bool { return s == "SELECT 2" })
			if len(got) != len(c.queries) {
				t.Fatalf("server ran %q, want %q", got, c.queries)
			}
			for i, q := range c.queries {
				if !strings.HasPrefix(got[i], q) {
					t.Fatalf("server ran %q, want %q", got, c.queries)
				}
			}
			term := r.waitTerminal(1)
			ev := term[0]
			if ev.MySQL == nil || *ev.MySQL != c.want || !slices.Equal(appliedNames(ev), c.applied) || ev.SQLState != c.state ||
				(len(c.applied) == 0) != (ev.Kind == events.KindPass) || ev.ReqID == 0 {
				t.Fatalf("event %+v mysql %+v", ev, ev.MySQL)
			}
			errs := r.kind(events.KindError)
			if c.errDetail == "" && len(errs) != 0 || c.errDetail != "" && (len(errs) != 1 || errs[0].Detail != c.errDetail || errs[0].ReqID != 0) {
				t.Fatalf("error events %+v, want %q", errs, c.errDetail)
			}
		})
	}

	// A connection that ends during the delay of a terminal action: the
	// terminate is not listed.
	t.Run("ended during the delay", func(t *testing.T) {
		r := newMySQLRig(t, `
  - {name: e, proxy: db, actions: [{mysql_delay: {ms: 60000}}, mysql_terminate]}
`)
		cl := r.client()
		if err := cl.WritePacket(0, append([]byte{0x03}, "INSERT INTO t VALUES (1)"...)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_ = r.h.Shutdown(ctx)
		r.waitEnded(1)
		ev := r.waitTerminal(1)[0]
		if !slices.Equal(appliedNames(ev), []string{"e/mysql_delay"}) || r.fake.got("INSERT") || len(r.kind(events.KindError)) != 0 {
			t.Fatalf("event %+v errors %+v", ev, r.kind(events.KindError))
		}
	})
}

// TestMySQLDelayActive checks the delay still in force: 0 in panic mode,
// less once a contributing rule is removed, disabled or changed, unchanged
// by edits to other rules.
func TestMySQLDelayActive(t *testing.T) {
	const both = `
  - {name: d1, proxy: db, actions: [{mysql_delay: {ms: 100}}]}
  - {name: d2, proxy: db, actions: [{mysql_delay: {ms: 200}}]}
  - {name: other, proxy: db, match: {statement: nope}, actions: [{mysql_delay: {ms: 1}}]}
`
	r := newMySQLRig(t, both)
	r.addConn(4)
	f, tok := r.h.Statement(4, stmt("SELECT 1"))
	if f == nil || f.Delay != 300*time.Millisecond || f.Error != nil || f.Terminate {
		t.Fatalf("fault %+v", f)
	}
	check := func(what string, want time.Duration) {
		t.Helper()
		if got := r.h.DelayActive(tok); got != want {
			t.Fatalf("%s: DelayActive %v, want %v", what, got, want)
		}
	}
	check("unchanged", 300*time.Millisecond)
	cur := r.rs.Load()
	r.rs.Store(cur.WithPanic(true))
	check("panic", 0)
	r.rs.Store(cur)
	check("panic off", 300*time.Millisecond)
	r.setRules(strings.Replace(both, "ms: 1}", "ms: 2}", 1))
	check("other rule edited", 300*time.Millisecond)
	r.setRules(`
  - {name: d1, proxy: db, actions: [{mysql_delay: {ms: 100}}]}
`)
	check("d2 removed", 100*time.Millisecond)
	r.setRules(`
  - {name: d1, proxy: db, enabled: false, actions: [{mysql_delay: {ms: 100}}]}
`)
	check("d1 disabled", 0)
	r.setRules(`
  - {name: d1, proxy: db, actions: [{mysql_delay: {ms: 100}}]}
  - {name: d2, proxy: db, actions: [{mysql_delay: {ms: 200}}]}
`)
	check("re-added rules are new rules", 0)
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	r.only(t)

	// In panic mode nothing is decided at all.
	r.rs.Store(r.rs.Load().WithPanic(true))
	f, tok = r.h.Statement(4, stmt("SELECT 1"))
	if f != nil || r.h.DelayActive(tok) != 0 {
		t.Fatalf("panic: fault %+v", f)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); ev.Kind != events.KindPass || ev.ReqID == 0 {
		t.Fatalf("panic event %+v", ev)
	}
}

// TestMySQLErrorKeptAcrossSwap checks that the error a decision carries
// does not change when the rule set is replaced before Done.
func TestMySQLErrorKeptAcrossSwap(t *testing.T) {
	r := newMySQLRig(t, `
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1205, message: first, rollback: true}}]}
`)
	r.addConn(8)
	f, tok := r.h.Statement(8, stmt("SELECT 1"))
	r.setRules(`
  - {name: e1, proxy: db, actions: [{mysql_error: {errno: 1213, message: second}}]}
`)
	f2, tok2 := r.h.Statement(8, stmt("SELECT 1"))
	if f.Error.Errno != 1205 || f.Error.Message != "first" || !f.Error.Rollback || f2.Error.Errno != 1213 || f2.Error.Rollback {
		t.Fatalf("faults %+v %+v", f.Error, f2.Error)
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"})
	r.h.Done(tok2, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1213, SQLState: "HY000"})
	evs := r.events()
	if len(evs) != 2 || !evs[0].MySQL.Rollback || evs[1].MySQL.Rollback || evs[1].MySQL.Errno != 1213 {
		t.Fatalf("events %+v", evs)
	}
}

// TestMySQLStatementLog checks log.mysql_statements: off, events hold no
// statement text; on, its normalized form without literals.
func TestMySQLStatementLog(t *testing.T) {
	r := newMySQLRig(t, `
  - {name: e1, proxy: db, match: {statement: "secret"}, actions: [{mysql_error: {errno: 1205}}]}
`)
	r.addConn(3)
	st := stmt("SELECT * FROM t WHERE pw = 'secret-literal' AND n = 42")
	f, tok := r.h.Statement(3, st)
	if f == nil {
		t.Fatal("the rule does not see the statement")
	}
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"})
	b, _ := json.Marshal(r.only(t))
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "42") || strings.Contains(string(b), "FROM") {
		t.Fatalf("gate off: %s", b)
	}
	r.log.Store(&rules.LogConfig{MySQLStatements: true})
	_, tok = r.h.Statement(3, st)
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1205, SQLState: "HY000"})
	ev := r.only(t)
	if ev.Detail != events.NormalizeMySQL(st.SQL, 200) || !strings.HasPrefix(ev.Detail, "SELECT * FROM t WHERE pw = ?") ||
		strings.Contains(ev.Detail, "secret") || strings.Contains(ev.Detail, "42") {
		t.Fatalf("gate on: %q", ev.Detail)
	}
}

// TestMySQLJitterDeterminism checks that mysql_delay jitter comes from the
// connection's seeded generator: the same seed and connection ID give the
// same delays.
func TestMySQLJitterDeterminism(t *testing.T) {
	delays := func(connID uint64) []time.Duration {
		r := newMySQLRig(t, `
  - {name: j, proxy: db, actions: [{mysql_delay: {ms: 100, jitter_ms: 50}}]}
`)
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); r.h.ServeConn(t.Context(), b, connID) }()
		defer func() { a.Close(); waitDone(t, done) }()
		waitFor(t, "connection registered", func() bool { return r.h.conn(connID) != nil })
		var out []time.Duration
		for range 20 {
			f, tok := r.h.Statement(connID, stmt("SELECT 1"))
			out = append(out, f.Delay)
			r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
		}
		return out
	}
	a, b, c := delays(7), delays(7), delays(8)
	if !slices.Equal(a, b) {
		t.Fatalf("same seed and connection, different delays:\n%v\n%v", a, b)
	}
	if slices.Equal(a, c) {
		t.Fatalf("different connections, same delays: %v", a)
	}
	for _, d := range a {
		if d < 50*time.Millisecond || d > 150*time.Millisecond {
			t.Fatalf("delay %v out of 100ms +/- 50ms", d)
		}
	}
}

// TestMySQLDecisionDeterminism checks that the same seed and the same
// statements give the same (rule, action, errno) sequence, route scope
// counting by the statement's fingerprint.
func TestMySQLDecisionDeterminism(t *testing.T) {
	const rule = `
  - {name: p, proxy: db, trigger: {percent: 30}, actions: [{mysql_error: {preset: mysql_lock_wait_timeout}}]}
  - {name: n, proxy: db, match: {statement: "^update"}, trigger: {every_nth: 3}, scope: route, actions: [{mysql_error: {errno: 1213, sqlstate: "40001"}}]}
`
	run := func() []string {
		r := newMySQLRig(t, rule)
		r.addConn(2)
		var out []string
		for i := range 300 {
			sql := fmt.Sprintf("SELECT * FROM t WHERE id = %d", i)
			if i%4 == 0 {
				sql = fmt.Sprintf("UPDATE t%d SET a = %d", i%3, i)
			}
			f, tok := r.h.Statement(2, stmt(sql))
			out = append(out, fmt.Sprint(f != nil))
			if f != nil {
				r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: f.Error.Errno, SQLState: f.Error.SQLState})
			} else {
				r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
			}
		}
		for i, ev := range r.events() {
			out[i] = fmt.Sprintf("%s/%s/%d", ev.Rule, ev.Action, ev.MySQL.Errno)
		}
		return out
	}
	a, b := run(), run()
	if !slices.Equal(a, b) {
		t.Fatal("same seed, different decisions")
	}
	if !slices.Contains(a, "p/mysql_error/1205") || !slices.Contains(a, "n/mysql_error/1213") || !slices.Contains(a, "//0") {
		t.Fatalf("decisions %v", a)
	}
}

// mysqlCounting wraps a mysqlHandler and counts the tokens it hands out,
// the Done calls for each and the outcomes reported.
type mysqlCounting struct {
	*mysqlHandler
	mu    sync.Mutex
	done  map[mysql.Token]int
	order []mysql.Token
	outs  []mysql.Outcome
}

func (c *mysqlCounting) Statement(id uint64, st mysql.StatementInfo) (*mysql.Fault, mysql.Token) {
	f, tok := c.mysqlHandler.Statement(id, st)
	c.mu.Lock()
	c.done[tok] += 0
	c.order = append(c.order, tok)
	c.mu.Unlock()
	return f, tok
}

func (c *mysqlCounting) Done(tok mysql.Token, out mysql.Outcome) {
	c.mu.Lock()
	c.done[tok]++
	c.outs = append(c.outs, out)
	c.mu.Unlock()
	c.mysqlHandler.Done(tok, out)
}

// count installs a mysqlCounting in front of the rig's handler.
func (r *mysqlRig) count() *mysqlCounting {
	mc := &mysqlCounting{mysqlHandler: r.h, done: map[mysql.Token]int{}}
	r.h.relay = mysql.New(mysql.DialFunc(r.h.env.Dial), mc, mysql.Options{})
	return mc
}

// TestMySQLDoneOncePerToken runs random statements, rules, server
// refusals and client endings through the relay and checks that every
// token is settled exactly once, that each yields exactly one terminal
// event, that a connection reports at most one error, and that the relay
// never finds an error the handler chose inapplicable.
func TestMySQLDoneOncePerToken(t *testing.T) {
	checkGoroutines(t)
	r := newMySQLRig(t, "")
	mc := r.count()
	rng := rand.New(rand.NewPCG(1, 2))
	var mu sync.Mutex
	refuse := 0
	r.fake.setAnswer(func(sql string) []byte {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(sql, "NO RELEASE") && refuse > 0 && rng.IntN(refuse) == 0 {
			return mysqltest.Packets(1, mysqltest.Err(1399, "XAE07", "XAER_RMFAIL"))
		}
		return nil
	})
	sqls := []string{"SELECT 1", "UPDATE t SET a = 1", "COMMIT", "CREATE TABLE t (a INT)", "/*!50000 COMMIT */", "", "SELECT 1; COMMIT", "BEGIN"}
	actions := []string{
		"{mysql_delay: {ms: 5, jitter_ms: 3}}", "{mysql_error: {errno: 1205}}", "{mysql_error: {preset: mysql_deadlock}}",
		"{mysql_error: {preset: mysql_server_shutdown}}", "{mysql_error: {errno: 1213, rollback: true, close: true}}", "mysql_terminate",
	}
	conns := int64(0)
	for iter := range 40 {
		var rs strings.Builder
		for i := range 1 + rng.IntN(4) {
			fmt.Fprintf(&rs, "  - {name: r%d, proxy: db, trigger: {percent: %d}, actions: [%s]}\n",
				i, 10+rng.IntN(40), actions[rng.IntN(len(actions))])
		}
		r.setRules(rs.String())
		mu.Lock()
		refuse = rng.IntN(4)
		mu.Unlock()
		cl := r.client()
		conns++
		var st *mysqltest.Stmt
		for range 1 + rng.IntN(12) {
			var err error
			switch sql := sqls[rng.IntN(len(sqls))]; {
			case rng.IntN(4) == 0:
				if st, err = cl.Prepare(sql); err == nil {
					_, err = cl.Execute(st)
				}
			case rng.IntN(5) == 0 && st != nil:
				_, err = cl.Execute(st)
			default:
				_, err = cl.Query(sql)
			}
			if err != nil && !errors.As(err, new(*mysqltest.ServerError)) {
				break
			}
		}
		cl.Close()
		r.waitEnded(conns)
		if errs := r.kind(events.KindError); len(errs) > 1 {
			t.Fatalf("iteration %d: %d error events: %+v", iter, len(errs), errs)
		}
		r.mu.Lock()
		kept := slices.DeleteFunc(r.evs, func(e events.Event) bool { return e.Kind == events.KindError })
		r.evs = kept
		r.mu.Unlock()
	}
	mc.mu.Lock()
	defer mc.mu.Unlock()
	terminal := 0
	for _, e := range r.events() {
		if e.Kind == events.KindPass || e.Kind == events.KindFault {
			terminal++
			if e.ReqID == 0 || e.MySQL == nil {
				t.Fatalf("terminal event %+v", e)
			}
		}
	}
	if len(mc.order) == 0 || terminal != len(mc.order) || uint64(terminal) != r.reqs.Load() {
		t.Fatalf("%d tokens, %d request IDs, %d terminal events", len(mc.order), r.reqs.Load(), terminal)
	}
	for i, tok := range mc.order {
		if mc.done[tok] != 1 {
			t.Fatalf("token %d settled %d times", i, mc.done[tok])
		}
	}
	for _, o := range mc.outs {
		if o.Kind == mysql.OutcomeReplied && o.NotApplied {
			t.Fatalf("the relay found an error inapplicable that the handler chose: %+v", o)
		}
	}
}

// TestMySQLErrorEvents checks that a proxy error yields exactly one error
// event for its connection, worded without a package prefix, and that
// hangups yield none.
func TestMySQLErrorEvents(t *testing.T) {
	checkGoroutines(t)
	cases := []struct {
		name string
		env  func(env *adapter.Env)
		run  func(t *testing.T, addr string)
		want string // "" for no error event
	}{
		{"hangup before a byte", nil, func(t *testing.T, addr string) {
			c := dial(t, addr)
			c.Close()
		}, ""},
		{"hangup after the greeting", nil, func(t *testing.T, addr string) {
			c := dial(t, addr)
			if _, _, err := mysqltest.ReadPacket(c); err != nil {
				t.Fatal(err)
			}
			c.Close()
		}, ""},
		{"quit", nil, func(t *testing.T, addr string) {
			c, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p"})
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
		}, ""},
		{"client TLS", nil, func(t *testing.T, addr string) {
			_, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p", Caps: mysqltest.DefaultCaps | mysqltest.CapSSL, Force: true})
			wantServerError(t, err, 1043, "08S01")
		}, "TLS"},
		{"not a MySQL client", nil, func(t *testing.T, addr string) {
			c := dial(t, addr)
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			_, _ = io.Copy(io.Discard, c)
		}, "protocol violation"},
		{"upstream unavailable", func(env *adapter.Env) {
			addr := freePort(t)
			env.Dial = func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
		}, func(t *testing.T, addr string) {
			_, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p"})
			wantServerError(t, err, 1043, "")
		}, "upstream unavailable"},
		{"full authentication over upstream TLS", func(env *adapter.Env) {
			env.Dial, env.UpstreamTLS = fullAuthUpstream(t)
		}, func(t *testing.T, addr string) {
			c := dial(t, addr)
			if _, _, err := mysqltest.ReadPacket(c); err != nil {
				t.Fatal(err)
			}
			resp := binary.LittleEndian.AppendUint32(nil, 0x19bfa285) // the stock mysql client's flags
			resp = append(binary.LittleEndian.AppendUint32(resp, 1<<24), 45)
			resp = append(append(resp, make([]byte, 23)...), "root\x00"...)
			resp = append(append(resp, 20), make([]byte, 20)...)
			if _, err := mysqltest.WritePacket(c, 1, append(resp, "caching_sha2_password\x00"...)); err != nil {
				t.Fatal(err)
			}
			if _, p, err := mysqltest.ReadPacket(c); err != nil || string(p) != "\x01\x04" {
				t.Fatalf("client got % x %v", p, err)
			}
			if _, err := mysqltest.WritePacket(c, 3, []byte{0x02}); err != nil { // asks for the server's public key
				t.Fatal(err)
			}
			if _, p, err := mysqltest.ReadPacket(c); err != nil || p[0] != 0xFF {
				t.Fatalf("client got % x %v", p, err)
			}
		}, mysql.ErrFullAuthTLS.Error()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newMySQLRig(t, "")
			if c.env != nil {
				env := *r.h.env
				c.env(&env)
				h, err := newMySQLHandler(&env)
				if err != nil {
					t.Fatal(err)
				}
				r.h = h.(*mysqlHandler)
			}
			c.run(t, r.listen())
			r.waitEnded(1)
			errs := r.kind(events.KindError)
			if c.want == "" && len(errs) != 0 || c.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Detail, c.want)) {
				t.Fatalf("error events %+v, want one with %q", errs, c.want)
			}
			for _, e := range errs {
				if strings.HasPrefix(e.Detail, "mysql: ") || e.ReqID != 0 {
					t.Fatalf("error event %+v", e)
				}
			}
			if n := len(r.events()) - len(errs); n != 0 {
				t.Fatalf("%d other events: %+v", n, r.events())
			}
		})
	}
}

// fullAuthUpstream returns the dialer and TLS config of a server that
// takes TLS, asks for caching_sha2_password full authentication, reads the
// client's next packet as a password and refuses the login.
func fullAuthUpstream(t *testing.T) (func(context.Context) (net.Conn, error), *tls.Config) {
	ts := httptest.NewTLSServer(nil)
	t.Cleanup(ts.Close)
	cli := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cli.ServerName = "example.com"
	srvCfg := &tls.Config{Certificates: ts.TLS.Certificates}
	dial := func(ctx context.Context) (net.Conn, error) {
		up, c := net.Pipe()
		go func() {
			defer up.Close()
			g := append([]byte{10}, "8.0.46\x00"...)
			g = append(append(g, 7, 0, 0, 0), "abcdefgh\x00"...)
			g = binary.LittleEndian.AppendUint16(g, uint16(mysqltest.ServerCaps&0xFFFF))
			g = binary.LittleEndian.AppendUint16(append(g, 255), 2)
			g = append(binary.LittleEndian.AppendUint16(g, uint16(mysqltest.ServerCaps>>16)), 21)
			g = append(append(g, make([]byte, 10)...), "ijklmnopqrst\x00caching_sha2_password\x00"...)
			if _, err := mysqltest.WritePacket(up, 0, g); err != nil {
				return
			}
			if _, _, err := mysqltest.ReadPacket(up); err != nil { // SSLRequest
				return
			}
			tc := tls.Server(up, srvCfg)
			for _, reply := range [][]byte{{0x01, 0x04}, mysqltest.Err(1045, "28000", "Access denied")} {
				seq, _, err := mysqltest.ReadPacket(tc)
				if err != nil {
					return
				}
				if _, err := mysqltest.WritePacket(tc, seq+1, reply); err != nil {
					return
				}
			}
		}()
		return c, nil
	}
	return dial, cli
}

// TestMySQLStartupFault checks the startup fault: the error in place of
// the greeting, one fault event without ReqID, no error event.
func TestMySQLStartupFault(t *testing.T) {
	checkGoroutines(t)
	r := newMySQLRig(t, `
  - {name: s, proxy: db, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
`)
	pre, _ := presets.MySQL("mysql_too_many_connections")
	_, err := mysqltest.Dial(r.listen(), mysqltest.Config{User: "u", Password: "p"})
	if se := wantServerError(t, err, 1040, ""); se.Message != pre.Message {
		t.Fatalf("message %q", se.Message)
	}
	r.waitEnded(1)
	evs := r.events()
	if len(evs) != 1 {
		t.Fatalf("events %+v", evs)
	}
	ev := evs[0]
	if ev.Kind != events.KindFault || ev.ConnID != 1001 || ev.ReqID != 0 || ev.Detail != "startup" || ev.SQLState != "" ||
		ev.Rule != "s" || ev.Action != "mysql_error" || !slices.Equal(appliedNames(ev), []string{"s/mysql_error"}) ||
		ev.MySQL == nil || *ev.MySQL != (events.MySQLInfo{Command: "startup", Errno: 1040}) || r.reqs.Load() != 0 {
		t.Fatalf("event %+v mysql %+v", ev, ev.MySQL)
	}
	// A startup rule that does not fire lets the connection through and
	// emits nothing.
	r.setRules(`
  - {name: s, proxy: db, trigger: {percent: 0}, actions: [{mysql_error: {errno: 1040}}]}
`)
	r.reset()
	cl := r.client()
	if _, err := cl.Query("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	cl.Close()
	r.waitEnded(2)
	if evs := r.events(); len(evs) != 1 || evs[0].Kind != events.KindPass {
		t.Fatalf("events %+v", evs)
	}
}

// TestMySQLHandlerEnv checks that the handler refuses an incomplete Env
// and maps client_tls passthrough to a byte relay without inspection.
func TestMySQLHandlerEnv(t *testing.T) {
	if _, err := newMySQLHandler(nil); err == nil {
		t.Fatal("nil env accepted")
	}
	if _, err := newMySQLHandler(&adapter.Env{}); err == nil {
		t.Fatal("empty env accepted")
	}
	r := newMySQLRig(t, `
  - {name: e, proxy: db, actions: [{mysql_error: {errno: 1205}}]}
`)
	env := *r.h.env
	env.Spec.MySQL = &rules.MySQLOptions{ClientTLS: rules.ClientTLSPassthrough}
	h, err := newMySQLHandler(&env)
	if err != nil {
		t.Fatal(err)
	}
	r.h = h.(*mysqlHandler)
	cl := r.client()
	if _, err := cl.Query("SELECT 1"); err != nil {
		t.Fatalf("passthrough: %v", err)
	}
	cl.Close()
	r.waitEnded(1)
	if evs := r.events(); len(evs) != 0 {
		t.Fatalf("passthrough events %+v", evs)
	}
}

// TestMySQLStartupLogs checks the notices logged once when a mysql proxy
// starts: client TLS denied, and with tls.upstream the full-authentication
// warning; passthrough logs neither.
func TestMySQLStartupLogs(t *testing.T) {
	r := newMySQLRig(t, "")
	for _, c := range []struct {
		name string
		set  func(env *adapter.Env)
		want []string
	}{
		{"deny", func(env *adapter.Env) {}, []string{"INFO client TLS"}},
		{"deny with upstream TLS", func(env *adapter.Env) { env.UpstreamTLS = &tls.Config{} },
			[]string{"INFO client TLS", "WARN caching_sha2_password"}},
		{"passthrough", func(env *adapter.Env) {
			env.UpstreamTLS = &tls.Config{}
			env.Spec.MySQL = &rules.MySQLOptions{ClientTLS: rules.ClientTLSPassthrough}
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf strings.Builder
			env := *r.h.env
			env.Logger = slog.New(slog.NewTextHandler(&buf, nil)).With("proxy", "db")
			c.set(&env)
			if _, err := newMySQLHandler(&env); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if buf.Len() == 0 {
				lines = nil
			}
			if len(lines) != len(c.want) {
				t.Fatalf("logged %q, want %q", lines, c.want)
			}
			for i, w := range c.want {
				lvl, msg, _ := strings.Cut(w, " ")
				if !strings.Contains(lines[i], "level="+lvl) || !strings.Contains(lines[i], msg) || strings.Count(lines[i], "proxy=") != 1 {
					t.Fatalf("logged %q, want %q", lines, c.want)
				}
			}
		})
	}
}

// mysqlErrorCase generates a mysql_error action, valid or not, with
// values around every bound validation checks.
func mysqlErrorCase(rng *rand.Rand) rules.MySQLErrorAction {
	errnos := []int{0, 1, 2, 999, 1205, 1213, 1999, 2000, 2999, 3000, 65534, 65535, 70000, -1}
	states := []string{"", "40001", "HY000", "02000", "00000", "01000", "0100", "4000a", "XAE07", "ZZZZZ", "4000'", "400011", "1E100"}
	msgs := []string{"", "m", "é\U0001F600", strings.Repeat("x", 512), strings.Repeat("x", 513), "a\nb", "a\x7fb",
		strings.Repeat("é", 127) + "\U0001F600tail", strings.Repeat("\U0001F600", 128)}
	pick := rng.IntN
	flag := func() *bool {
		switch pick(3) {
		case 0:
			return nil
		case 1:
			return new(bool)
		}
		v := true
		return &v
	}
	a := rules.MySQLErrorAction{
		Errno: errnos[pick(len(errnos))], SQLState: states[pick(len(states))], Message: msgs[pick(len(msgs))],
		Rollback: flag(), Close: flag(),
	}
	if pick(5) == 0 {
		a.Errno = 1 + pick(65600)
	}
	if pick(6) == 0 {
		a.Phase = rules.PhaseStartup
		if pick(2) == 0 { // the fields startup refuses, so half are valid
			a.SQLState, a.Rollback, a.Close = "", nil, nil
		}
	}
	return a
}

// TestMySQLAcceptedErrorsApply generates mysql_error actions and checks that
// every one the rules accept is carried out by the relay: the server is
// asked to raise exactly the configured errno and SQLSTATE (none with
// close, which answers alone), and the client gets that error.
func TestMySQLAcceptedErrorsApply(t *testing.T) {
	checkGoroutines(t)
	r := newMySQLRig(t, "")
	rng := rand.New(rand.NewPCG(5, 6))
	pick := func(n int) int { return rng.IntN(n) }
	sqls := []string{"SELECT 1", "COMMIT", "CREATE TABLE t (a INT)", "INSERT INTO t VALUES (1)"}
	accepted, refused, startups, closed := 0, 0, 0, 0
	var cl *mysqltest.Client
	for i := range 400 {
		a := mysqlErrorCase(rng)
		cfg := r.load("")
		cfg.Rules = []rules.Rule{{Name: "c", Proxy: "db", Enabled: true, Actions: []rules.Action{{MySQLError: &a}}}}
		doc, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err = rules.Load(doc)
		if err != nil {
			refused++
			continue
		}
		accepted++
		r.setConfig(cfg)
		want := a
		if want.Message == "" {
			want.Message = "simulated error injected by snag"
		}
		if a.Phase == rules.PhaseStartup {
			startups++
			_, err := mysqltest.Dial(r.listen(), mysqltest.Config{User: "u", Password: "p"})
			if se := wantServerError(t, err, uint16(a.Errno), ""); se.Message != want.Message {
				t.Fatalf("case %d %+v: message %q", i, a, se.Message)
			}
			continue
		}
		if want.SQLState == "" {
			want.SQLState = "HY000"
		}
		if cl == nil {
			r.setRules("")
			cl = r.client()
			r.setConfig(cfg)
		}
		r.fake.queries()
		_, err = cl.Query(sqls[pick(len(sqls))])
		if se := wantServerError(t, err, uint16(a.Errno), want.SQLState); se.Message != want.Message {
			t.Fatalf("case %d %+v: message %q", i, a, se.Message)
		}
		sig := fmt.Sprintf("SIGNAL SQLSTATE '%s' SET MYSQL_ERRNO = %d,", want.SQLState, a.Errno)
		closes := a.Close != nil && *a.Close
		if got := r.fake.got(sig); got == closes {
			t.Fatalf("case %d %+v: server ran %q", i, a, r.fake.queries())
		}
		if closes {
			closed++
			cl.Close()
			cl = nil
		}
	}
	if accepted < 50 || refused < 50 || startups == 0 || closed == 0 {
		t.Fatalf("%d accepted (%d at startup, %d closing), %d refused", accepted, startups, closed, refused)
	}
	if n := len(r.kind(events.KindError)); n != 0 {
		t.Fatalf("%d error events: %+v", n, r.kind(events.KindError))
	}
	for _, e := range r.kind(events.KindPass) {
		if e.MySQL != nil && e.MySQL.Command != "startup" {
			t.Fatalf("an accepted error was not applied: %+v %+v", e, e.MySQL)
		}
	}
}

// mysqlEngine starts an engine with one mysql proxy in front of the fake.
func mysqlEngine(t *testing.T, fake *mysqlFake, extra string, opts Options) *Engine {
	t.Helper()
	doc := fmt.Sprintf("seed: 21\n%s\n"+mysqlRigProxy, extra, fake.srv.Addr())
	return newEngine(t, doc, opts)
}

func mysqlDial(t *testing.T, e *Engine) *mysqltest.Client {
	t.Helper()
	c, err := mysqltest.Dial(status(t, e, "db").Addr, mysqltest.Config{User: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestMySQLThroughEngine runs statements through an engine: faults reach
// the client, events carry the proxy, protocol and normalized statement,
// and every terminal event of a connection comes before its conn_close.
func TestMySQLThroughEngine(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e := mysqlEngine(t, fake, `log: {mysql_statements: true}
rules:
  - {name: dl, proxy: db, match: {statement: "^update"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: slow, proxy: db, match: {statement: "^select"}, actions: [{mysql_delay: {ms: 50}}]}
`, Options{})
	c := mysqlDial(t, e)
	_, err := c.Query("UPDATE t SET a = 'x' WHERE id = 7")
	wantServerError(t, err, 1213, "40001")
	if _, err := c.Query("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query("INSERT INTO t VALUES (2)"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	closeSeq := recent(e, events.KindConnClose)[0].Seq
	var got []string
	for _, ev := range e.Bus().Recent(events.Query{Limit: 100}) {
		if ev.Kind != events.KindPass && ev.Kind != events.KindFault {
			continue
		}
		if ev.Seq > closeSeq || ev.Proxy != "db" || ev.Protocol != "mysql" || ev.ReqID == 0 {
			t.Fatalf("event %+v after conn_close %d", ev, closeSeq)
		}
		got = append(got, ev.Kind+":"+ev.Detail)
		if ev.Rule == "slow" && ev.DurMS < 50 {
			t.Fatalf("select dur_ms %v, want the delay included", ev.DurMS)
		}
	}
	if !slices.Equal(got, []string{"fault:UPDATE t SET a = ? WHERE id = ?", "fault:SELECT ?", "pass:INSERT INTO t VALUES (?)"}) {
		t.Fatalf("events %q", got)
	}
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestMySQLL4FaultIsNotAnError checks that a connection an L4 fault ends
// gets no error event from the mysql handler.
func TestMySQLL4FaultIsNotAnError(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e := mysqlEngine(t, fake, `rules:
  - {name: rst, proxy: db, actions: [{reset_peer: {after_ms: 100}}]}
`, Options{})
	c := mysqlDial(t, e)
	for {
		if _, err := c.Query("SELECT 1"); err != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events for an L4 reset: %+v", errs)
	}
}

// TestMySQLCorruptBytes runs corrupt_bytes on the client's bytes of a
// mysql proxy. Corruption the relay can detect (a bad sequence id, a first
// packet that is not a MySQL client's) is a protocol violation, reported
// as one error event for the connection; other corruption shows only as
// client failures (timeouts, errors from the server). Connections are
// opened until one gets an error event: each one ends, statements keep one
// terminal event each, and nothing panics or leaks.
func TestMySQLCorruptBytes(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e := mysqlEngine(t, fake, `rules:
  - {name: c, proxy: db, actions: [{corrupt_bytes: {percent: 100, direction: up}}]}
`, Options{})
	addr := status(t, e, "db").Addr
	sent, conns := 0, 0
	for len(recent(e, events.KindError)) == 0 {
		if conns++; conns > 64 {
			t.Fatal("no protocol violation in 64 connections")
		}
		if c, err := mysqltest.Dial(addr, mysqltest.Config{User: "u", Password: "p", Timeout: 150 * time.Millisecond}); err == nil {
			for range 5 {
				sent++
				if _, err := c.Query("SELECT 1"); err != nil && !errors.As(err, new(*mysqltest.ServerError)) {
					break
				}
			}
			c.Close()
		}
		waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == conns })
	}
	perConn := map[uint64]int{}
	for _, ev := range recent(e, events.KindError) {
		if perConn[ev.ConnID]++; perConn[ev.ConnID] > 1 || !strings.HasPrefix(ev.Detail, "protocol violation: ") || ev.ReqID != 0 {
			t.Fatalf("connection %d: error events %+v", ev.ConnID, recent(e, events.KindError))
		}
	}
	reqs, corrupted := map[uint64]bool{}, 0
	for _, ev := range e.Bus().Recent(events.Query{Limit: 10000}) {
		switch {
		case ev.MySQL != nil:
			if ev.ReqID == 0 || reqs[ev.ReqID] {
				t.Fatalf("terminal event %+v", ev)
			}
			reqs[ev.ReqID] = true
		case ev.Kind == events.KindFault && ev.Action == "corrupt_bytes":
			corrupted++
		}
	}
	if corrupted == 0 || len(reqs) > sent {
		t.Fatalf("%d corrupt_bytes events, %d terminal events for %d statements", corrupted, len(reqs), sent)
	}
}

// TestMySQLConfigSwapCutsDelay changes a rule while its statement waits
// out the rule's delay: the delay ends early and the client still gets the
// error decided before the change.
func TestMySQLConfigSwapCutsDelay(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e := mysqlEngine(t, fake, `rules:
  - {name: e1, proxy: db, actions: [{mysql_delay: {ms: 5000}}, {mysql_error: {errno: 1205, message: first}}]}
`, Options{})
	c := mysqlDial(t, e)
	start := time.Now()
	res := make(chan error, 1)
	go func() { _, err := c.Query("SELECT 1"); res <- err }()
	time.Sleep(100 * time.Millisecond)
	if _, err := e.Apply(setRule(rules.Rule{Name: "e1", Proxy: "db", Enabled: true, Actions: []rules.Action{
		{MySQLDelay: &rules.MySQLDelayAction{MS: 10}},
		{MySQLError: &rules.MySQLErrorAction{Errno: 1213, Message: "second"}},
	}})); err != nil {
		t.Fatal(err)
	}
	if se := wantServerError(t, <-res, 1205, "HY000"); se.Message != "first" {
		t.Fatalf("message %q", se.Message)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("delay not cut by the rule change: %v", d)
	}
	_, err := c.Query("SELECT 1")
	wantServerError(t, err, 1213, "HY000")
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	faults := recent(e, events.KindFault)
	if len(faults) != 2 || faults[0].MySQL.Errno != 1205 || faults[1].MySQL.Errno != 1213 || fake.got("SELECT") {
		t.Fatalf("faults %+v", faults)
	}
}

// TestMySQLPanicReleasesDelay checks that panic mode ends a running
// mysql_delay and bypasses the rules from then on.
func TestMySQLPanicReleasesDelay(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e := mysqlEngine(t, fake, `rules:
  - {name: slow, proxy: db, actions: [{mysql_delay: {ms: 60000}}]}
  - {name: err, proxy: db, match: {statement: "^update"}, actions: [{mysql_error: {errno: 1205}}]}
`, Options{})
	c := mysqlDial(t, e)
	res := make(chan error, 1)
	go func() { _, err := c.Query("SELECT 1"); res <- err }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	e.SetPanic(true)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("panic did not end the delay: %v", d)
	}
	if _, err := c.Query("UPDATE t SET a = 1"); err != nil {
		t.Fatalf("panic mode faulted: %v", err)
	}
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	if f := recent(e, events.KindFault); len(f) != 1 || f[0].Rule != "slow" || len(recent(e, events.KindPass)) != 1 {
		t.Fatalf("faults %+v", f)
	}
}

// TestMySQLDelayEndsOnExpiry checks that a mysql_delay ends when its rule
// expires.
func TestMySQLDelayEndsOnExpiry(t *testing.T) {
	checkGoroutines(t)
	fake := newMySQLFake(t)
	e, fc := ttlEngine(t, fmt.Sprintf("version: 1\nseed: 7\n"+mysqlRigProxy+`rules:
  - {name: slow, proxy: db, ttl: 10s, actions: [{mysql_delay: {ms: 60000}}]}
`, fake.srv.Addr()), Options{ShutdownGrace: 200 * time.Millisecond, PollInterval: 10 * time.Millisecond})
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := mysqlDial(t, e)
	res := make(chan error, 1)
	go func() { _, err := c.Query("SELECT 1"); res <- err }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	fc.Advance(11 * time.Second)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("delay did not end on expiry: %v", d)
	}
	waitFor(t, "select event", func() bool { return len(recent(e, events.KindFault)) == 1 })
	if ev := recent(e, events.KindFault)[0]; !slices.Equal(appliedNames(ev), []string{"slow/mysql_delay"}) {
		t.Fatalf("event %+v", ev)
	}
}

// TestMySQLEngineDeterminism runs the same statements through two engines
// with the same seed: the same positions are faulted, with the same
// actions and errno.
func TestMySQLEngineDeterminism(t *testing.T) {
	checkGoroutines(t)
	run := func() []string {
		fake := newMySQLFake(t)
		e := mysqlEngine(t, fake, `rules:
  - {name: p, proxy: db, trigger: {percent: 25}, actions: [{mysql_error: {preset: mysql_lock_wait_timeout}}]}
  - {name: n, proxy: db, match: {statement: "^update"}, trigger: {every_nth: 4}, scope: route, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: j, proxy: db, trigger: {percent: 10}, actions: [{mysql_delay: {ms: 2, jitter_ms: 2}}]}
`, Options{})
		c := mysqlDial(t, e)
		for i := range 120 {
			sql := fmt.Sprint("SELECT ", i)
			if i%3 == 0 {
				sql = fmt.Sprint("UPDATE t SET n = ", i)
			}
			if _, err := c.Query(sql); err != nil && !errors.As(err, new(*mysqltest.ServerError)) {
				t.Fatal(err)
			}
		}
		c.Close()
		waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
		var out []string
		for _, ev := range e.Bus().Recent(events.Query{Limit: 1000}) {
			if ev.Kind == events.KindPass || ev.Kind == events.KindFault {
				out = append(out, fmt.Sprintf("%s:%v:%d", ev.Kind, appliedNames(ev), ev.MySQL.Errno))
			}
		}
		return out
	}
	a, b := run(), run()
	if len(a) != 120 || !slices.Equal(a, b) {
		t.Fatalf("different decisions:\n%v\n%v", a, b)
	}
	joined := strings.Join(a, " ")
	if !strings.Contains(joined, ":1205") || !strings.Contains(joined, ":1213") || !strings.Contains(joined, "pass:") {
		t.Fatalf("decisions %v", a)
	}
}

// TestMySQLEquivalentSpec checks that an empty mysql block equals an
// absent one, so a PUT that writes it does not restart the proxy.
func TestMySQLEquivalentSpec(t *testing.T) {
	a := rules.ProxySpec{Name: "db", Protocol: rules.ProtocolMySQL}
	b := a
	b.MySQL = &rules.MySQLOptions{}
	if !specEqual(a, b) {
		t.Fatal("empty mysql block differs from none")
	}
	b.MySQL.ClientTLS = rules.ClientTLSPassthrough
	if specEqual(a, b) {
		t.Fatal("client_tls change not seen")
	}
}

// TestScenarioAttributionMySQL: statement and startup faults carry the
// owner from the rule set that decided them, even once the next phase's
// rule set is in place by Done; an action dropped at Done takes its owner
// with it, and a statement left with none is a pass without an owner.
func TestScenarioAttributionMySQL(t *testing.T) {
	r := newMySQLRig(t, "")
	cfg := r.load(`
  - {name: e, proxy: db, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: d, proxy: db, match: {statement: '^update'}, actions: [{mysql_delay: {ms: 1}}]}
  - {name: boot, proxy: db, actions: [{mysql_error: {preset: mysql_too_many_connections, phase: startup}}]}
`)
	phase := func(p string) *rules.RuleSet {
		o := rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: p}
		rs, err := rules.CompileOverlay(cfg, rules.Overlay{"e": o, "boot": o}, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	a, b := phase("a"), phase("b")
	r.rs.Store(a)
	if f := r.h.Startup(5); f == nil {
		t.Fatal("no startup fault")
	}
	ev := r.only(t)
	if fmt.Sprint(ev.Applied) != fmt.Sprint([]events.Applied{{Rule: "boot", Action: "mysql_error", Scenario: "s", ScenarioPhase: "a"}}) ||
		ev.Scenario != "s" || ev.ScenarioPhase != "a" {
		t.Fatalf("startup event %+v", ev)
	}

	r.addConn(6)
	for _, c := range []struct {
		name, sql string
		out       mysql.Outcome
		want      []events.Applied
		sc        string
	}{
		{"applied", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1213, SQLState: "40001"},
			[]events.Applied{{Rule: "e", Action: "mysql_error", Scenario: "s", ScenarioPhase: "a"}, {Rule: "d", Action: "mysql_delay"}}, "s"},
		{"error not applied", "UPDATE t SET a = 1", mysql.Outcome{Kind: mysql.OutcomeReplied, NotApplied: true},
			[]events.Applied{{Rule: "d", Action: "mysql_delay"}}, ""},
		{"nothing left", "SELECT 1", mysql.Outcome{Kind: mysql.OutcomeReplied, NotApplied: true}, nil, ""},
	} {
		r.rs.Store(a)
		f, tok := r.h.Statement(6, stmt(c.sql))
		if f == nil || f.Error == nil {
			t.Fatalf("%s: fault %+v", c.name, f)
		}
		r.rs.Store(b) // the next phase lands before the outcome is known
		r.h.Done(tok, c.out)
		ev := r.only(t)
		rule := ""
		if len(c.want) > 0 {
			rule = c.want[0].Rule
		}
		if fmt.Sprint(ev.Applied) != fmt.Sprint(c.want) || ev.Rule != rule || ev.Scenario != c.sc ||
			ev.ScenarioPhase != map[string]string{"s": "a"}[c.sc] {
			t.Fatalf("%s: event %+v", c.name, ev)
		}
	}
}

// TestScenarioDelayMySQL: a delay decided in one phase stays in force when
// the next phase keeps its rule as it is, and is cut when a phase changes
// the rule's actions or turns it off.
func TestScenarioDelayMySQL(t *testing.T) {
	r := newMySQLRig(t, "")
	cfg := r.load(`
  - {name: d, proxy: db, enabled: false, actions: [{mysql_delay: {ms: 100}}]}
`)
	var prev *rules.RuleSet
	phase := func(name string, on bool, ms int) *rules.RuleSet {
		o := rules.OverlayRule{Enabled: on, Scenario: "s", ScenarioPhase: name}
		if ms != 0 {
			o.Override = &rules.RuleOverride{Actions: []rules.Action{{MySQLDelay: &rules.MySQLDelayAction{MS: ms}}}}
		}
		rs, err := rules.CompileOverlay(cfg, rules.Overlay{"d": o}, 1, prev)
		if err != nil {
			t.Fatal(err)
		}
		prev = rs
		return rs
	}
	r.addConn(4)
	for _, c := range []struct {
		next string
		on   bool
		ms   int
		want time.Duration
	}{
		{"same", true, 0, 100 * time.Millisecond},
		{"changed", true, 50, 0},
		{"off", false, 0, 0},
	} {
		prev = nil
		r.rs.Store(phase("a", true, 0))
		f, tok := r.h.Statement(4, stmt("SELECT 1"))
		if f == nil || f.Delay != 100*time.Millisecond {
			t.Fatalf("%s: fault %+v", c.next, f)
		}
		r.rs.Store(phase(c.next, c.on, c.ms))
		if got := r.h.DelayActive(tok); got != c.want {
			t.Fatalf("%s: DelayActive %v, want %v", c.next, got, c.want)
		}
		r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
		if ev := r.only(t); ev.Scenario != "s" || ev.ScenarioPhase != "a" {
			t.Fatalf("%s: event %+v", c.next, ev)
		}
	}
}
