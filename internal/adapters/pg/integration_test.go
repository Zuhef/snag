package pg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

var execModes = []struct {
	name string
	mode pgx.QueryExecMode
}{
	{"simple", pgx.QueryExecModeSimpleProtocol},
	{"extended-cache", pgx.QueryExecModeCacheStatement},
	{"extended-describe", pgx.QueryExecModeDescribeExec},
	{"extended-exec", pgx.QueryExecModeExec},
}

func connect(t *testing.T, dsn string, mode pgx.QueryExecMode) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = mode
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func tctx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func wantSQLState(t *testing.T, err error, code string) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		t.Fatalf("want PgError %s, got %v", code, err)
	}
	if pe.Code != code {
		t.Fatalf("want SQLSTATE %s, got %s (%s)", code, pe.Code, pe.Message)
	}
}

func scalar(t *testing.T, ctx context.Context, c *pgx.Conn, sql string, args ...any) int64 {
	t.Helper()
	var v int64
	if err := c.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// makeTable creates a fresh table directly on the server.
func makeTable(t *testing.T, e *relayEnv) (string, *pgx.Conn) {
	t.Helper()
	ctx := tctx(t)
	direct := connect(t, e.directDSN(), pgx.QueryExecModeSimpleProtocol)
	name := fmt.Sprintf("snag_t_%d", time.Now().UnixNano())
	if _, err := direct.Exec(ctx, "CREATE TABLE "+name+" (v int)"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = direct.Exec(context.Background(), "DROP TABLE IF EXISTS "+name) })
	return name, direct
}

func TestPGPassThrough(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	for _, m := range execModes {
		t.Run(m.name, func(t *testing.T) {
			ctx := tctx(t)
			c := connect(t, e.dsn(""), m.mode)
			for i := range 3 {
				if got := scalar(t, ctx, c, "SELECT $1::int8 + 1", int64(i)); got != int64(i)+1 {
					t.Fatalf("got %d", got)
				}
			}
			rows, err := c.Query(ctx, "SELECT g FROM generate_series(1, 1000) g")
			if err != nil {
				t.Fatal(err)
			}
			var sum int64
			for rows.Next() {
				var g int64
				_ = rows.Scan(&g)
				sum += g
			}
			if rows.Err() != nil || sum != 500500 {
				t.Fatalf("sum %d err %v", sum, rows.Err())
			}
			big := strings.Repeat("x", 3<<20)
			var got string
			if err := c.QueryRow(ctx, "SELECT $1::text", big).Scan(&got); err != nil || got != big {
				t.Fatalf("big value round trip failed: %v", err)
			}
			// Real errors pass through untouched.
			_, err = c.Exec(ctx, "SELECT 1/0")
			wantSQLState(t, err, "22012")
			if scalar(t, ctx, c, "SELECT 7") != 7 {
				t.Fatal("after real error")
			}
		})
	}
}

func TestPGInjectOutsideTx(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	for _, m := range execModes {
		t.Run(m.name, func(t *testing.T) {
			ctx := tctx(t)
			c := connect(t, e.dsn(""), m.mode)
			for i := range 3 {
				if scalar(t, ctx, c, "SELECT 1") != 1 {
					t.Fatal("before")
				}
				_, err := c.Exec(ctx, "SELECT 1 AS snag_inject")
				wantSQLState(t, err, "40001")
				var v int64
				err = c.QueryRow(ctx, "SELECT $1::int8 AS snag_inject", int64(i)).Scan(&v)
				wantSQLState(t, err, "40001")
				if scalar(t, ctx, c, "SELECT 2") != 2 {
					t.Fatal("after")
				}
				if st := c.PgConn().TxStatus(); st != 'I' {
					t.Fatalf("tx status %c", st)
				}
			}
		})
	}
}

// TestPGInjectCachedStatement injects into the second execution of a
// statement that is already prepared and cached by the driver.
func TestPGInjectCachedStatement(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	n := 0
	e.inj.setStatement(func(sql string, _ bool) *Fault {
		if strings.Contains(sql, "snag_cached") {
			n++
			if n%2 == 0 {
				return serialization()
			}
		}
		return nil
	})
	ctx := tctx(t)
	c := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)
	for i := range 6 {
		var v int64
		err := c.QueryRow(ctx, "SELECT $1::int8 AS snag_cached", int64(i)).Scan(&v)
		if i%2 == 1 {
			wantSQLState(t, err, "40001")
		} else if err != nil || v != int64(i) {
			t.Fatalf("exec %d: %v %d", i, err, v)
		}
	}
}

func TestPGInjectInsideTx(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	for _, m := range execModes {
		t.Run(m.name, func(t *testing.T) {
			ctx := tctx(t)
			table, direct := makeTable(t, e)
			c := connect(t, e.dsn(""), m.mode)

			// Injected error, then COMMIT: the server rolls back.
			tx, err := c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO "+table+" VALUES ($1)", 1); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, "UPDATE "+table+" SET v = v WHERE v = $1 AND 'snag_inject' <> ''", 1)
			wantSQLState(t, err, "40001")
			if st := c.PgConn().TxStatus(); st != 'E' {
				t.Fatalf("client tx status %c, want E", st)
			}
			// The server agrees: anything but ROLLBACK fails with 25P02.
			_, err = tx.Exec(ctx, "SELECT 1")
			wantSQLState(t, err, "25P02")
			err = tx.Commit(ctx)
			if !errors.Is(err, pgx.ErrTxCommitRollback) {
				t.Fatalf("commit: want ErrTxCommitRollback, got %v", err)
			}

			// Injected error, then explicit ROLLBACK.
			tx, err = c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO "+table+" VALUES ($1)", 2); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, "SELECT 1 AS snag_inject")
			wantSQLState(t, err, "40001")
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}

			// The next transaction on the same connection works.
			tx, err = c.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO "+table+" VALUES ($1)", 3); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if got := scalar(t, ctx, direct, "SELECT coalesce(sum(v), 0) FROM "+table); got != 3 {
				t.Fatalf("server rows sum %d, want 3 (only the committed row)", got)
			}
		})
	}
}

// TestPGInjectCommit makes COMMIT itself fail: like a real commit-time
// serialization failure, the transaction is rolled back and the session is
// idle afterwards.
func TestPGInjectCommit(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	var armed bool
	e.inj.setStatement(func(sql string, inTx bool) *Fault {
		if armed && isCommit(sql) {
			armed = false
			return serialization()
		}
		return nil
	})
	ctx := tctx(t)
	table, direct := makeTable(t, e)
	c := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)
	for _, state := range []string{"T", "E", "I"} {
		if state != "I" {
			if _, err := c.Exec(ctx, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Exec(ctx, "INSERT INTO "+table+" VALUES (1)"); err != nil {
				t.Fatal(err)
			}
		}
		if state == "E" {
			_, err := c.Exec(ctx, "SELECT 1/0")
			wantSQLState(t, err, "22012")
		}
		e.inj.mu.Lock()
		armed = true
		e.inj.mu.Unlock()
		_, err := c.Exec(ctx, "COMMIT")
		wantSQLState(t, err, "40001")
		if st := c.PgConn().TxStatus(); st != 'I' {
			t.Fatalf("%s: tx status after failed commit %c, want I", state, st)
		}
		if scalar(t, ctx, c, "SELECT 5") != 5 {
			t.Fatal("after commit failure")
		}
	}
	if got := scalar(t, ctx, direct, "SELECT count(*) FROM "+table); got != 0 {
		t.Fatalf("rows committed despite failed COMMIT: %d", got)
	}

	// Extended-protocol COMMIT: documented to leave the transaction failed
	// ('E') instead of ended; client and server still agree, and ROLLBACK
	// ends it.
	if _, err := c.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "INSERT INTO "+table+" VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	e.inj.mu.Lock()
	armed = true
	e.inj.mu.Unlock()
	_, err := c.PgConn().ExecParams(ctx, "COMMIT", nil, nil, nil, nil).Close()
	wantSQLState(t, err, "40001")
	if st := c.PgConn().TxStatus(); st != 'E' {
		t.Fatalf("tx status after extended COMMIT fault %c, want E", st)
	}
	_, err = c.Exec(ctx, "SELECT 1")
	wantSQLState(t, err, "25P02")
	if _, err := c.Exec(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if got := scalar(t, ctx, direct, "SELECT count(*) FROM "+table); got != 0 {
		t.Fatalf("rows committed despite failed extended COMMIT: %d", got)
	}
}

func TestPGBatch(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	for _, m := range execModes[1:] {
		t.Run(m.name, func(t *testing.T) {
			ctx := tctx(t)
			table, direct := makeTable(t, e)
			c := connect(t, e.dsn(""), m.mode)
			b := &pgx.Batch{}
			b.Queue("INSERT INTO "+table+" VALUES ($1)", 1)
			b.Queue("SELECT $1::int8 AS snag_inject", 2)
			b.Queue("INSERT INTO "+table+" VALUES ($1)", 3)
			br := c.SendBatch(ctx, b)
			if _, err := br.Exec(); err != nil {
				t.Fatalf("first: %v", err)
			}
			_, err := br.Exec()
			wantSQLState(t, err, "40001")
			if _, err := br.Exec(); err == nil {
				t.Fatal("third statement ran after the error")
			}
			if err := br.Close(); err == nil {
				t.Fatal("batch close: want error")
			}
			if scalar(t, ctx, c, "SELECT 9") != 9 {
				t.Fatal("after batch")
			}
			// The whole batch ran in one implicit transaction: the first
			// INSERT must have been rolled back with it.
			if got := scalar(t, ctx, direct, "SELECT count(*) FROM "+table); got != 0 {
				t.Fatalf("rows after failed batch: %d, want 0", got)
			}
		})
	}
}

// TestPGPipeline sends several Sync-separated segments at once; the fault
// in the middle one must not disturb the others or reorder responses.
func TestPGPipeline(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	ctx := tctx(t)
	table, direct := makeTable(t, e)
	c := connect(t, e.dsn(""), pgx.QueryExecModeExec)
	p := c.PgConn().StartPipeline(ctx)
	p.SendQueryParams("INSERT INTO "+table+" VALUES ($1)", [][]byte{[]byte("1")}, nil, nil, nil)
	p.SendPipelineSync()
	p.SendQueryParams("SELECT $1::int8 AS snag_inject", [][]byte{[]byte("2")}, nil, nil, nil)
	p.SendQueryParams("INSERT INTO "+table+" VALUES ($1)", [][]byte{[]byte("20")}, nil, nil, nil)
	p.SendPipelineSync()
	p.SendQueryParams("SELECT $1::int8", [][]byte{[]byte("3")}, nil, nil, nil)
	p.SendPipelineSync()
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	var errs []string
	var values []string
	for {
		r, err := p.GetResults()
		if err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) {
				errs = append(errs, pe.Code)
				continue
			}
			t.Fatal(err)
		}
		if r == nil {
			break
		}
		switch rr := r.(type) {
		case *pgconn.ResultReader:
			res := rr.Read()
			if res.Err != nil {
				var pe *pgconn.PgError
				if errors.As(res.Err, &pe) {
					errs = append(errs, pe.Code)
					continue
				}
				t.Fatal(res.Err)
			}
			for _, row := range res.Rows {
				values = append(values, string(row[0]))
			}
		case *pgconn.PipelineSync:
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(errs, ",") != "40001" {
		t.Fatalf("errors %v, want [40001]", errs)
	}
	if strings.Join(values, ",") != "3" {
		t.Fatalf("values %v, want [3]", values)
	}
	if got := scalar(t, ctx, direct, "SELECT coalesce(sum(v),0) FROM "+table); got != 1 {
		t.Fatalf("server sum %d, want 1", got)
	}
}

func TestPGCancel(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	ctx := tctx(t)
	c := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)

	// Explicit CancelRequest through the relay: only a delivered cancel
	// yields 57014.
	go func() {
		time.Sleep(300 * time.Millisecond)
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.PgConn().CancelRequest(cctx)
	}()
	start := time.Now()
	_, err := c.Exec(ctx, "SELECT pg_sleep(20)")
	wantSQLState(t, err, "57014")
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("cancel took %v", d)
	}
	if scalar(t, ctx, c, "SELECT 4") != 4 {
		t.Fatal("after cancel")
	}

	// Context timeout: pgx sends a CancelRequest itself.
	c2 := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)
	qctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, err = c2.Exec(qctx, "SELECT pg_sleep(20)")
	if err == nil {
		t.Fatal("want error")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("timeout took %v", d)
	}
	// The server backend must be idle again, not still sleeping.
	direct := connect(t, e.directDSN(), pgx.QueryExecModeSimpleProtocol)
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := scalar(t, ctx, direct, "SELECT count(*) FROM pg_stat_activity WHERE query = 'SELECT pg_sleep(20)' AND state = 'active'")
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d backends still sleeping", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPGStartupFatal(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.mu.Lock()
	e.inj.startup = func(user, database string) *Fault {
		if user != e.cfg.User || database != e.cfg.Database {
			t.Errorf("startup saw user=%q database=%q", user, database)
		}
		return &Fault{Error: &ErrorSpec{SQLState: "53300", Message: "sorry, too many clients already"}}
	}
	e.inj.mu.Unlock()
	ctx := tctx(t)
	_, err := pgx.Connect(ctx, e.dsn(""))
	wantSQLState(t, err, "53300")
	if n := e.dials.Load(); n != 0 {
		t.Fatalf("upstream dialed %d times for a startup fault", n)
	}
}

func TestPGTerminateAndFatal(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(func(sql string, _ bool) *Fault {
		switch {
		case strings.Contains(sql, "snag_kill"):
			return &Fault{Terminate: true}
		case strings.Contains(sql, "snag_fatal"):
			return &Fault{Error: &ErrorSpec{Severity: "FATAL", SQLState: "25P03", Message: "idle timeout"}}
		}
		return nil
	})
	ctx := tctx(t)
	c := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)
	_, err := c.Exec(ctx, "SELECT 'snag_kill'")
	wantSQLState(t, err, "57P01")
	if !c.IsClosed() {
		t.Fatal("connection still open after terminate")
	}
	c = connect(t, e.dsn(""), pgx.QueryExecModeSimpleProtocol)
	_, err = c.Exec(ctx, "SELECT 'snag_fatal'")
	wantSQLState(t, err, "25P03")
}

func TestPGDelay(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(func(sql string, _ bool) *Fault {
		if strings.Contains(sql, "snag_slow") {
			return &Fault{Delay: 300 * time.Millisecond}
		}
		return nil
	})
	ctx := tctx(t)
	for _, m := range execModes {
		c := connect(t, e.dsn(""), m.mode)
		start := time.Now()
		if scalar(t, ctx, c, "SELECT 1 AS snag_slow") != 1 {
			t.Fatal("value")
		}
		if d := time.Since(start); d < 300*time.Millisecond {
			t.Fatalf("%s: delay not applied (%v)", m.name, d)
		}
	}
}

func TestPGClientTLSDeny(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	ctx := tctx(t)
	c := connect(t, strings.Replace(e.dsn(""), "sslmode=disable", "sslmode=prefer", 1), pgx.QueryExecModeCacheStatement)
	if scalar(t, ctx, c, "SELECT 1") != 1 {
		t.Fatal("prefer")
	}
	cfg, err := pgx.ParseConfig(strings.Replace(e.dsn(""), "sslmode=disable", "sslmode=require", 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pgx.ConnectConfig(ctx, cfg); err == nil {
		t.Fatal("sslmode=require succeeded against a relay that denies TLS")
	}
}

// TestPGFramingViolation sends an out-of-bounds length after login.
func TestPGFramingViolation(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	ctx := tctx(t)
	pc, err := pgconn.Connect(ctx, e.dsn(""))
	if err != nil {
		t.Fatal(err)
	}
	h, err := pc.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Conn.Close()
	if _, err := h.Conn.Write([]byte{'Q', 0x7f, 0xff, 0xff, 0xff}); err != nil {
		t.Fatal(err)
	}
	_ = h.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	msg, err := h.Frontend.Receive()
	if err != nil {
		t.Fatal(err)
	}
	er, ok := msg.(*pgproto3.ErrorResponse)
	if !ok || er.Code != "08P01" || er.Severity != "FATAL" {
		t.Fatalf("got %#v, want FATAL 08P01", msg)
	}
	_, err = h.Frontend.Receive()
	if err == nil {
		t.Fatal("connection not closed after protocol violation")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("relay kept the connection open")
	}
}
