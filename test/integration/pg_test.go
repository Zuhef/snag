//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// pgEnv is a snag process with a pg proxy in front of the test server, a
// direct connection for checking what was really committed, and a scratch
// table.
type pgEnv struct {
	snag   *snagProc
	dsn    string
	direct *pgx.Conn
	table  string
}

func startPG(t *testing.T) *pgEnv {
	t.Helper()
	dsn := pgDSN(t)
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("SNAG_TEST_PG_DSN: %v", err)
	}
	upstream := net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	snag := startSnag(t, yamlf(`version: 1
seed: 5
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: ser-fail
    proxy: db
    match: { statement: 'snag_it_40001' }
    actions:
      - pg_error: { preset: serialization_failure }
  - name: slow
    proxy: db
    match: { statement: 'snag_it_delay' }
    actions:
      - pg_delay: { ms: 300 }
  - name: commit-fail
    proxy: db
    enabled: false
    match: { statement: '^\s*commit' }
    actions:
      - pg_error: { sqlstate: "40001", message: "could not serialize access (injected at commit)" }
  - name: reset
    proxy: db
    enabled: false
    actions:
      - reset_peer: { after_ms: 1000 }
`, upstream))
	direct, err := pgx.Connect(ctxFor(t, 10*time.Second), dsn)
	if err != nil {
		t.Fatalf("direct connection: %v", err)
	}
	table := fmt.Sprintf("snag_integ_%d", time.Now().UnixNano())
	if _, err := direct.Exec(ctxFor(t, 10*time.Second), "CREATE TABLE "+table+" (id int)"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = direct.Exec(ctx, "DROP TABLE IF EXISTS "+table)
		_ = direct.Close(ctx)
	})
	return &pgEnv{snag: snag, dsn: dsn, direct: direct, table: table}
}

// connect opens a pgx connection through the proxy.
func (e *pgEnv) connect(t *testing.T) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(e.dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(e.snag.Addr("db"))
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port = host, uint16(p)
	cfg.ConnectTimeout = 10 * time.Second
	c, err := pgx.ConnectConfig(ctxFor(t, 10*time.Second), cfg)
	if err != nil {
		t.Fatalf("connect through snag: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c
}

// rows returns how many rows with id exist, read over the direct connection.
func (e *pgEnv) rows(t *testing.T, id int) int {
	t.Helper()
	var n int
	if err := e.direct.QueryRow(ctxFor(t, 10*time.Second), "SELECT count(*) FROM "+e.table+" WHERE id = $1", id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// sqlState returns the SQLSTATE of err ("" when it is not a server error).
func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// simple runs sql with the simple query protocol.
func simple(ctx context.Context, c *pgx.Conn, sql string) error {
	_, err := c.PgConn().Exec(ctx, sql).ReadAll()
	return err
}

// extended runs sql with the extended query protocol (Parse/Bind/Execute).
func extended(ctx context.Context, c *pgx.Conn, sql string, args ...[]byte) error {
	return c.PgConn().ExecParams(ctx, sql, args, nil, nil, nil).Read().Err
}

// mustWork runs a trivial query and fails the test if it does not return 1.
func mustWork(t *testing.T, c *pgx.Conn) {
	t.Helper()
	var one int
	if err := c.QueryRow(ctxFor(t, 10*time.Second), "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("follow-up query failed: %v (got %d)", err, one)
	}
}

func wantTx(t *testing.T, c *pgx.Conn, want byte) {
	t.Helper()
	if got := c.PgConn().TxStatus(); got != want {
		t.Errorf("transaction status %q, want %q", got, want)
	}
}

func TestPostgres(t *testing.T) {
	e := startPG(t)

	t.Run("simple protocol 40001", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		err := simple(ctx, c, "SELECT 1 AS snag_it_40001")
		if sqlState(err) != "40001" {
			t.Fatalf("err = %v, want SQLSTATE 40001", err)
		}
		wantTx(t, c, 'I')
		mustWork(t, c)
		if err := simple(ctx, c, "SELECT 2 AS snag_it_40001"); sqlState(err) != "40001" {
			t.Errorf("second faulted statement: %v", err)
		}
		mustWork(t, c)
	})

	t.Run("extended protocol 40001", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		err := extended(ctx, c, "SELECT $1::int AS snag_it_40001", []byte("1"))
		if sqlState(err) != "40001" {
			t.Fatalf("ExecParams: err = %v, want 40001", err)
		}
		wantTx(t, c, 'I')
		mustWork(t, c)
		// pgx's default mode: cached prepared statement, faulted on every
		// execution.
		for i := 0; i < 3; i++ {
			var v int
			err := c.QueryRow(ctx, "SELECT $1::int AS snag_it_40001", i).Scan(&v)
			if sqlState(err) != "40001" {
				t.Errorf("cached statement execution %d: err = %v, want 40001", i, err)
			}
			mustWork(t, c)
		}
	})

	t.Run("inside a transaction", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		for _, proto := range []string{"simple", "extended"} {
			id := 10
			if proto == "extended" {
				id = 11
			}
			if err := simple(ctx, c, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			if err := simple(ctx, c, fmt.Sprintf("INSERT INTO %s VALUES (%d)", e.table, id)); err != nil {
				t.Fatal(err)
			}
			wantTx(t, c, 'T')
			var err error
			if proto == "simple" {
				err = simple(ctx, c, "SELECT 1 AS snag_it_40001")
			} else {
				err = extended(ctx, c, "SELECT 1 AS snag_it_40001")
			}
			if sqlState(err) != "40001" {
				t.Fatalf("%s: err = %v, want 40001", proto, err)
			}
			// Client and server agree the transaction failed.
			wantTx(t, c, 'E')
			if err := simple(ctx, c, "SELECT 1"); sqlState(err) != "25P02" {
				t.Errorf("%s: statement in failed transaction: err = %v, want 25P02", proto, err)
			}
			if err := simple(ctx, c, "ROLLBACK"); err != nil {
				t.Fatalf("%s: rollback: %v", proto, err)
			}
			wantTx(t, c, 'I')
			mustWork(t, c)
			if n := e.rows(t, id); n != 0 {
				t.Errorf("%s: %d rows of the rolled back transaction exist", proto, n)
			}
		}
	})

	t.Run("pipelined batch", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		b := &pgx.Batch{}
		b.Queue("INSERT INTO "+e.table+" VALUES ($1)", 20)
		b.Queue("SELECT $1::int AS snag_it_40001", 1)
		b.Queue("INSERT INTO "+e.table+" VALUES ($1)", 21)
		err := c.SendBatch(ctx, b).Close()
		if sqlState(err) != "40001" {
			t.Fatalf("batch: err = %v, want 40001", err)
		}
		wantTx(t, c, 'I')
		mustWork(t, c)
		// A real failure aborts the batch's implicit transaction: the
		// insert before the faulted statement rolls back, the one after
		// never runs.
		if n20, n21 := e.rows(t, 20), e.rows(t, 21); n20 != 0 || n21 != 0 {
			t.Errorf("rows after failed batch: id 20 -> %d, id 21 -> %d, want 0 and 0", n20, n21)
		}
	})

	t.Run("pg_delay", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		start := time.Now()
		if err := simple(ctx, c, "SELECT 1 AS snag_it_delay"); err != nil {
			t.Fatal(err)
		}
		within(t, "delayed statement", time.Since(start), 295*time.Millisecond, 3*time.Second)
		start = time.Now()
		if err := simple(ctx, c, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 200*time.Millisecond {
			t.Errorf("undelayed statement took %s", d)
		}
	})

	t.Run("COMMIT fault", func(t *testing.T) {
		c := e.connect(t)
		ctx := ctxFor(t, 20*time.Second)
		if _, err := e.snag.Client.EnableRule(ctx, "commit-fail"); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := e.snag.Client.DisableRule(context.Background(), "commit-fail"); err != nil {
				t.Error(err)
			}
		}()

		// Simple protocol: the transaction really rolls back and the
		// session ends idle, as after a commit-time serialization failure.
		if err := simple(ctx, c, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if err := simple(ctx, c, fmt.Sprintf("INSERT INTO %s VALUES (30)", e.table)); err != nil {
			t.Fatal(err)
		}
		err := simple(ctx, c, "COMMIT")
		if sqlState(err) != "40001" {
			t.Fatalf("simple COMMIT: err = %v, want 40001", err)
		}
		wantTx(t, c, 'I')
		mustWork(t, c)
		if n := e.rows(t, 30); n != 0 {
			t.Errorf("simple COMMIT fault: %d rows committed, want 0", n)
		}

		// Extended protocol (documented limitation): the transaction is
		// left failed on both sides until the client's ROLLBACK.
		if err := simple(ctx, c, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if err := simple(ctx, c, fmt.Sprintf("INSERT INTO %s VALUES (31)", e.table)); err != nil {
			t.Fatal(err)
		}
		err = extended(ctx, c, "COMMIT")
		if sqlState(err) != "40001" {
			t.Fatalf("extended COMMIT: err = %v, want 40001", err)
		}
		wantTx(t, c, 'E')
		if err := simple(ctx, c, "ROLLBACK"); err != nil {
			t.Fatal(err)
		}
		wantTx(t, c, 'I')
		mustWork(t, c)
		if n := e.rows(t, 31); n != 0 {
			t.Errorf("extended COMMIT fault: %d rows committed, want 0", n)
		}

		// A COMMIT without the fault commits.
		if _, err := e.snag.Client.DisableRule(ctx, "commit-fail"); err != nil {
			t.Fatal(err)
		}
		if err := simple(ctx, c, fmt.Sprintf("BEGIN; INSERT INTO %s VALUES (32); COMMIT", e.table)); err != nil {
			t.Fatal(err)
		}
		if n := e.rows(t, 32); n != 1 {
			t.Errorf("unfaulted COMMIT: %d rows, want 1", n)
		}
	})

	t.Run("connection reset", func(t *testing.T) {
		ctx := ctxFor(t, 20*time.Second)
		if _, err := e.snag.Client.EnableRule(ctx, "reset"); err != nil {
			t.Fatal(err)
		}
		// after_ms leaves plenty of time for startup and a first query.
		start := time.Now()
		c := e.connect(t)
		mustWork(t, c)
		if d := time.Since(start); d > 900*time.Millisecond {
			t.Logf("connect and first query took %s (reset fires 1s after accept)", d)
		}
		// Poll until the reset arrives instead of sleeping a fixed time.
		var err error
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if err = simple(ctx, c, "SELECT 1"); err != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err == nil {
			t.Fatalf("queries kept succeeding 5s after reset_peer was due")
		}
		if d := time.Since(start); d < 950*time.Millisecond {
			t.Errorf("connection failed after %s, before reset_peer's after_ms of 1s: %v", d, err)
		}
		if sqlState(err) != "" {
			t.Errorf("reset should be a connection error, got server error %v", err)
		}
		if !c.IsClosed() {
			t.Errorf("connection not marked closed after reset: %v", err)
		}
		t.Logf("error after reset_peer: %v", err)
		if _, err := e.snag.Client.DisableRule(ctx, "reset"); err != nil {
			t.Fatal(err)
		}
		// With the rule off, a new connection outlives after_ms. Waiting
		// is the point here: it proves the absence of the reset.
		c2 := e.connect(t)
		mustWork(t, c2)
		time.Sleep(1300 * time.Millisecond)
		mustWork(t, c2)
	})
}
