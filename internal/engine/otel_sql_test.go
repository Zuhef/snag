package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// A sqlcommenter comment naming a client's span, as the tests send it.
const (
	sqlTrace   = "0af7651916cd43dd8448eb211c80319c"
	sqlSpan    = "b7ad6b7169203331"
	sqlComment = " /*traceparent='00-" + sqlTrace + "-" + sqlSpan + "-01'*/"
)

// pgRig is a pgHandler without a server: Statement and Startup are
// called directly, on a connection registered as ServeConn does.
type pgRig struct {
	h   *pgHandler
	log rules.LogConfig
	mu  sync.Mutex
	evs []events.Event
}

func newPGRig(t *testing.T, otelYAML, ruleYAML string, logStatements bool) *pgRig {
	t.Helper()
	doc := "seed: 9\nproxies:\n  - {name: db, protocol: pg, listen: \"127.0.0.1:1\", upstream: \"a:1\"}\n"
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	if otelYAML != "" {
		doc += "otel: " + otelYAML + "\n"
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := &pgRig{log: rules.LogConfig{PGStatements: logStatements}}
	var ids uint64
	h, err := newPGHandler(&adapter.Env{
		Spec:    cfg.Proxies[0],
		RuleSet: func() *rules.RuleSet { return rs },
		Log:     func() rules.LogConfig { return r.log },
		Emit: func(e events.Event) {
			r.mu.Lock()
			r.evs = append(r.evs, e)
			r.mu.Unlock()
		},
		Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
		NextReqID: func() uint64 { ids++; return ids },
	})
	if err != nil {
		t.Fatal(err)
	}
	r.h = h.(*pgHandler)
	s := connSeed(rs.Seed(), 3)
	r.h.conns[3] = &pgConn{cancel: func() {}, rng: rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))}
	return r
}

// stmt runs one statement on connection 3 and returns its event.
func (r *pgRig) stmt(t *testing.T, sql string) events.Event {
	t.Helper()
	r.h.Statement(3, sql, false)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.evs) == 0 {
		t.Fatal("no event")
	}
	return r.evs[len(r.evs)-1]
}

func TestPGSpanIDs(t *testing.T) {
	for _, c := range []struct {
		name, otel, sql string
		cont, ids       bool
	}{
		{"commenter", "{}", "select 1" + sqlComment + " ;\n", true, true},
		{"commenter off", "{sql_commenter: false}", "select 1" + sqlComment, false, true},
		{"no comment", "{}", "select 1", false, true},
		{"unsampled", "{}", "select 1 /*traceparent='00-" + sqlTrace + "-" + sqlSpan + "-00'*/", true, false},
		{"unsampled always_on", "{sampler: always_on}", "select 1 /*traceparent='00-" + sqlTrace + "-" + sqlSpan + "-00'*/", true, true},
		{"no block", "", "select 1" + sqlComment, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := newPGRig(t, c.otel, "", false).stmt(t, c.sql)
			if !c.ids {
				if ev.TraceID != "" || ev.SpanID != "" || ev.ParentSpanID != "" {
					t.Fatalf("IDs on %+v", ev)
				}
				return
			}
			if len(ev.TraceID) != 32 || len(ev.SpanID) != 16 || ev.SpanID == sqlSpan {
				t.Fatalf("IDs %q/%q", ev.TraceID, ev.SpanID)
			}
			if c.cont != (ev.TraceID == sqlTrace) || c.cont != (ev.ParentSpanID == sqlSpan) || !c.cont && ev.ParentSpanID != "" {
				t.Fatalf("IDs %s/%s/%s for %q", ev.TraceID, ev.SpanID, ev.ParentSpanID, c.sql)
			}
		})
	}
}

// Startup faults have no span; statement text reaches the event (and so
// db.query.text) only with log.pg_statements, without literals.
func TestPGSpanStartupAndText(t *testing.T) {
	r := newPGRig(t, "{}", "  - {name: s, proxy: db, actions: [{pg_error: {phase: startup, sqlstate: \"28000\"}}]}\n", false)
	r.h.conns[4] = &pgConn{cancel: func() {}}
	if f := r.h.Startup(4, "u", "d"); f == nil {
		t.Fatal("no startup fault")
	}
	ev := r.evs[0]
	if ev.Kind != events.KindFault || ev.TraceID != "" || ev.SpanID != "" {
		t.Fatalf("startup event %+v", ev)
	}
	const sql = "select * from t where pw = 'secret' and n = 42"
	if ev := r.stmt(t, sql+sqlComment); ev.Detail != "" || ev.SpanID == "" {
		t.Fatalf("log off: %+v", ev)
	}
	r.log.PGStatements = true
	if ev := r.stmt(t, sql); ev.Detail != "select * from t where pw = ? and n = ?" || ev.SpanID == "" {
		t.Fatalf("log on: %q", ev.Detail)
	}
}

// The same seed and statements give the same decisions and delays with
// tracing off and on.
func TestPGOTelDeterminism(t *testing.T) {
	const rs = `
  - {name: slow, proxy: db, trigger: {percent: 50}, actions: [{pg_delay: {ms: 0, jitter_ms: 50}}]}
  - {name: fail, proxy: db, trigger: {percent: 30}, actions: [{pg_error: {sqlstate: "40001"}}]}
`
	run := func(otelYAML string) []string {
		r := newPGRig(t, otelYAML, rs, false)
		var out []string
		for i := range 60 {
			f := r.h.Statement(3, fmt.Sprintf("select %d%s", i, sqlComment), false)
			ev := r.evs[len(r.evs)-1]
			d := "-"
			if f != nil {
				d = f.Delay.String()
			}
			out = append(out, fmt.Sprintf("%s/%s/%s/%v/%s", ev.Rule, ev.Action, ev.SQLState, ev.DurMS, d))
		}
		return out
	}
	off, on := run(""), run("{sampler: always_on}")
	if !slices.Equal(off, on) {
		t.Fatalf("decisions differ with tracing on:\noff %q\non  %q", off, on)
	}
	if !slices.ContainsFunc(off, func(s string) bool { return strings.HasPrefix(s, "slow/") && !strings.HasSuffix(s, "/0s") }) ||
		!slices.ContainsFunc(off, func(s string) bool { return strings.Contains(s, "/40001/") }) {
		t.Fatalf("decisions %q", off)
	}
}

// otelMySQLRig is a mysqlRig whose config has an otel block.
func otelMySQLRig(t *testing.T, ruleYAML string, o *rules.OTelConfig) *mysqlRig {
	t.Helper()
	r := newMySQLRig(t, ruleYAML)
	cfg := r.load(ruleYAML)
	cfg.OTel = o
	r.setConfig(cfg)
	return r
}

// A statement gets its span IDs also when no rule wants it, and an error
// (injected or the server's) leaves the event with its errno.
func TestMySQLSpanIDs(t *testing.T) {
	r := otelMySQLRig(t, "", &rules.OTelConfig{})
	r.addConn(2)
	_, tok := r.h.Statement(2, stmt("SELECT 1"+sqlComment))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: 1146, SQLState: "42S02"})
	ev := r.only(t)
	if ev.TraceID != sqlTrace || ev.ParentSpanID != sqlSpan || len(ev.SpanID) != 16 || ev.MySQL.Errno != 1146 || ev.Detail != "" {
		t.Fatalf("event %+v %+v", ev, ev.MySQL)
	}
	_, tok = r.h.Statement(2, stmt("SELECT 1"))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); ev.TraceID == "" || ev.TraceID == sqlTrace || ev.ParentSpanID != "" || ev.MySQL.Errno != 0 {
		t.Fatalf("event %+v %+v", ev, ev.MySQL)
	}

	off := new(false)
	r = otelMySQLRig(t, "  - {name: e, proxy: db, actions: [{mysql_error: {errno: 1205}}]}\n", &rules.OTelConfig{SQLCommenter: off})
	r.addConn(2)
	r.log.Store(&rules.LogConfig{MySQLStatements: true})
	f, tok := r.h.Statement(2, stmt("SELECT 'secret'"+sqlComment))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeErrored, Errno: f.Error.Errno, SQLState: f.Error.SQLState})
	ev = r.only(t)
	if ev.TraceID == sqlTrace || ev.ParentSpanID != "" || ev.SpanID == "" || ev.MySQL.Errno != 1205 || ev.Rule != "e" ||
		ev.Detail != events.NormalizeMySQL("SELECT 'secret'"+sqlComment, 200) {
		t.Fatalf("event %+v %+v", ev, ev.MySQL)
	}

	r = newMySQLRig(t, "")
	r.addConn(2)
	_, tok = r.h.Statement(2, stmt("SELECT 1"+sqlComment))
	r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
	if ev := r.only(t); ev.TraceID != "" || ev.SpanID != "" {
		t.Fatalf("IDs without an otel block: %+v", ev)
	}
}

// The same seed and statements give the same decisions with tracing off
// and on.
func TestMySQLOTelDeterminism(t *testing.T) {
	const rs = `
  - {name: p, proxy: db, trigger: {percent: 30}, actions: [{mysql_error: {errno: 1205}}]}
  - {name: j, proxy: db, trigger: {percent: 50}, actions: [{mysql_delay: {ms: 0, jitter_ms: 50}}]}
`
	run := func(o *rules.OTelConfig) []string {
		r := otelMySQLRig(t, rs, o)
		r.addConn(2)
		var out []string
		for i := range 60 {
			f, tok := r.h.Statement(2, stmt(fmt.Sprintf("SELECT %d%s", i, sqlComment)))
			d := "-"
			if f != nil {
				d = f.Delay.String()
			}
			r.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
			ev := r.only(t)
			out = append(out, fmt.Sprintf("%s/%s/%s", ev.Rule, ev.Action, d))
		}
		return out
	}
	off, on := run(nil), run(&rules.OTelConfig{Sampler: rules.OTelSamplerAlwaysOn})
	if !slices.Equal(off, on) {
		t.Fatalf("decisions differ with tracing on:\noff %q\non  %q", off, on)
	}
	if !slices.ContainsFunc(off, func(s string) bool { return strings.HasPrefix(s, "j/") && !strings.HasSuffix(s, "/0s") }) ||
		!slices.ContainsFunc(off, func(s string) bool { return strings.HasPrefix(s, "p/") }) {
		t.Fatalf("decisions %q", off)
	}
}

// With no otel block, a statement allocates as it did before tracing.
func TestSQLStatementAllocsWithoutOTel(t *testing.T) {
	pr := newPGRig(t, "", "  - {name: d, proxy: db, actions: [{pg_delay: {ms: 0}}]}\n", false)
	if n := testing.AllocsPerRun(200, func() { pr.h.Statement(3, "select 1", false); pr.evs = pr.evs[:0] }); n > 4 {
		t.Errorf("pg statement: %v allocations, want <= 4", n)
	}
	mr := newMySQLRig(t, "  - {name: d, proxy: db, actions: [{mysql_delay: {ms: 0}}]}\n")
	mr.addConn(2)
	st := stmt("SELECT 1")
	if n := testing.AllocsPerRun(200, func() {
		_, tok := mr.h.Statement(2, st)
		mr.h.Done(tok, mysql.Outcome{Kind: mysql.OutcomeReplied})
		mr.reset()
	}); n > 8 {
		t.Errorf("mysql statement: %v allocations, want <= 8", n)
	}
}
