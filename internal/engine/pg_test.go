package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/pg"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// pgEngine starts an engine with one pg proxy in front of SNAG_TEST_PG_DSN
// and returns it. It skips the test
// when SNAG_TEST_PG_DSN is unset.
func pgEngine(t *testing.T, ruleYAML string, logStatements bool) *Engine {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	upstream := net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	doc := fmt.Sprintf(`
seed: 9
log: {pg_statements: %v}
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:0", upstream: %q}
`, logStatements, upstream)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	return newEngine(t, doc, Options{})
}

func pgConnect(t *testing.T, ctx context.Context, e *Engine, mode pgx.QueryExecMode) (*pgx.Conn, error) {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(status(t, e, "db").Addr)
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port = host, uint16(p)
	cfg.DefaultQueryExecMode = mode
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Close(context.Background()) })
	}
	return c, err
}

func wantSQLState(t *testing.T, err error, code string) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("want SQLSTATE %s, got %v", code, err)
	}
}

func TestPGErrorAndDelayThroughEngine(t *testing.T) {
	checkGoroutines(t)
	e := pgEngine(t, `
  - {name: deadlock, proxy: db, match: {statement: "update_marker"}, actions: [{pg_error: {sqlstate: "40001", message: "injected serialization failure"}}]}
  - {name: slow, proxy: db, match: {statement: "slow_marker"}, actions: [{pg_delay: {ms: 300}}]}
`, true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeSimpleProtocol, pgx.QueryExecModeCacheStatement} {
		t.Run(mode.String(), func(t *testing.T) {
			c, err := pgConnect(t, ctx, e, mode)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Exec(ctx, "SELECT 1 AS update_marker")
			wantSQLState(t, err, "40001")
			var v int
			if err := c.QueryRow(ctx, "SELECT 41 + 1").Scan(&v); err != nil || v != 42 {
				t.Fatalf("next query: %v %v", v, err)
			}
			start := time.Now()
			if err := c.QueryRow(ctx, "SELECT 7 AS slow_marker").Scan(&v); err != nil || v != 7 {
				t.Fatalf("delayed query: %v %v", v, err)
			}
			if d := time.Since(start); d < 290*time.Millisecond {
				t.Fatalf("pg_delay: query took %v", d)
			}
		})
	}

	faults := recent(e, events.KindFault)
	var errs, delays int
	for _, f := range faults {
		if f.ReqID == 0 || f.Proxy != "db" || f.Protocol != "pg" || f.ConnID == 0 {
			t.Fatalf("fault event %+v", f)
		}
		switch f.Rule {
		case "deadlock":
			errs++
			if f.Action != "pg_error" || f.SQLState != "40001" || len(f.Applied) != 1 {
				t.Fatalf("pg_error event %+v", f)
			}
			if !strings.Contains(f.Detail, "update_marker") || strings.Contains(f.Detail, "1 AS") {
				t.Fatalf("statement detail not normalized: %q", f.Detail)
			}
		case "slow":
			delays++
			if f.Action != "pg_delay" || f.DurMS != 300 {
				t.Fatalf("pg_delay event %+v", f)
			}
		}
	}
	if errs != 2 || delays != 2 {
		t.Fatalf("fault events: %d pg_error, %d pg_delay, want 2 and 2 (%+v)", errs, delays, faults)
	}
	// Every pass event is a statement with its own ReqID.
	seen := map[uint64]bool{}
	for _, ev := range append(recent(e, events.KindPass), faults...) {
		if ev.ReqID == 0 || seen[ev.ReqID] {
			t.Fatalf("duplicate or missing ReqID: %+v", ev)
		}
		seen[ev.ReqID] = true
	}
	if n := len(recent(e, events.KindPass)); n < 2 {
		t.Fatalf("%d pass events", n)
	}
	st := e.Bus().Stats().Proxies["db"]
	if st.Faults != 4 || st.ConnsOpened < 2 {
		t.Fatalf("stats %+v", st)
	}
}

func TestPGStartupErrorAndTerminate(t *testing.T) {
	checkGoroutines(t)
	e := pgEngine(t, `
  - {name: booting, proxy: db, actions: [{pg_error: {preset: cannot_connect_now}}]}
`, false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := pgConnect(t, ctx, e, pgx.QueryExecModeSimpleProtocol)
	if err == nil {
		t.Fatal("connected despite a startup fault")
	}
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Severity != "FATAL" {
		t.Fatalf("startup error %v", err)
	}
	waitFor(t, "startup fault event", func() bool { return len(recent(e, events.KindFault)) == 1 })
	f := recent(e, events.KindFault)[0]
	if f.Rule != "booting" || f.Action != "pg_error" || f.SQLState != pe.Code || f.ReqID != 0 || !strings.Contains(f.Detail, "user=") {
		t.Fatalf("startup fault event %+v", f)
	}
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("startup fault reported as error: %+v", errs)
	}

	// Replace it with pg_terminate on a statement.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = []rules.Rule{{Name: "kill", Proxy: "db", Enabled: true,
			Match:   rules.Match{Statement: "kill_marker"},
			Actions: []rules.Action{{PGTerminate: &rules.Empty{}}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgConnect(t, ctx, e, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "SELECT 1 AS kill_marker")
	wantSQLState(t, err, "57P01")
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) >= 2 })
	var kill *events.Event
	for _, f := range recent(e, events.KindFault) {
		if f.Rule == "kill" {
			kill = &f
		}
	}
	if kill == nil || kill.SQLState != "57P01" || kill.Action != "pg_terminate" || kill.Detail != "" {
		t.Fatalf("terminate event %+v", kill)
	}
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("injected terminate reported as a proxy error: %+v", errs)
	}
}

// TestPGPooledConnGetsNewLatencyRule is the pooled-connection case on a
// real Postgres session: a latency rule added by Apply slows down a
// connection that was opened before it, and disabling it removes the
// effect, all through the shaped connection the pg relay reads from.
func TestPGPooledConnGetsNewLatencyRule(t *testing.T) {
	checkGoroutines(t)
	e := pgEngine(t, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgConnect(t, ctx, e, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		t.Fatal(err)
	}
	timed := func() time.Duration {
		start := time.Now()
		if _, err := c.Exec(ctx, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	if d := timed(); d > 400*time.Millisecond {
		t.Fatalf("baseline query %v", d)
	}
	if _, err := e.Apply(setRule(latencyRule("lag", "db", 300, true))); err != nil {
		t.Fatal(err)
	}
	if d := timed(); d < 590*time.Millisecond {
		t.Fatalf("query on pooled conn after adding 300ms latency: %v", d)
	}
	if _, err := e.Apply(setRule(latencyRule("lag", "db", 300, false))); err != nil {
		t.Fatal(err)
	}
	if d := timed(); d > 400*time.Millisecond {
		t.Fatalf("query after disabling the rule: %v", d)
	}
}

// TestPGConnIDMatchesManager checks that the pg bridge reports the proxy
// manager's connection ID in its events.
func TestPGConnIDMatchesManager(t *testing.T) {
	checkGoroutines(t)
	e := pgEngine(t, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgConnect(t, ctx, e, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	open := recent(e, events.KindConnOpen)
	pass := recent(e, events.KindPass)
	if len(open) != 1 || len(pass) == 0 || pass[0].ConnID != open[0].ConnID || pass[0].Detail != "" {
		t.Fatalf("conn_open %+v, pass %+v", open, pass)
	}
}

// TestPGDecide checks the mapping from fired rules to a pg.Fault and the
// event, without a server.
func TestPGDecide(t *testing.T) {
	cfg, err := rules.Load([]byte(`
seed: 1
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:1", upstream: "a:1"}
rules:
  - {name: d1, proxy: db, actions: [{pg_delay: {ms: 10, jitter_ms: 5}}]}
  - {name: e1, proxy: db, actions: [{pg_error: {sqlstate: "40P01"}}]}
  - {name: t1, proxy: db, actions: [pg_terminate]}
  - {name: d2, proxy: db, actions: [{pg_delay: {ms: 20}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var got []events.Event
	h, err := newPGHandler(&adapter.Env{
		Spec:      cfg.Proxies[0],
		RuleSet:   func() *rules.RuleSet { return rs },
		Emit:      func(e events.Event) { got = append(got, e) },
		Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
		NextReqID: func() uint64 { return 77 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ph := h.(*pgHandler)
	var f *pg.Fault = ph.Statement(5, "select 1", false)
	if f == nil || f.Error == nil || f.Error.SQLState != "40P01" || f.Terminate {
		t.Fatalf("fault %+v", f)
	}
	if f.Delay < 25*time.Millisecond || f.Delay > 35*time.Millisecond {
		t.Fatalf("delay %v, want 30ms +/- 5ms", f.Delay)
	}
	if len(got) != 1 || got[0].ReqID != 77 || got[0].Kind != events.KindFault || len(got[0].Applied) != 3 ||
		got[0].Applied[1].Rule != "e1" || got[0].Applied[2].Rule != "d2" || got[0].SQLState != "40P01" {
		t.Fatalf("event %+v", got)
	}
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}
