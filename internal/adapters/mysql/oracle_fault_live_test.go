package mysql

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc64"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	sqlmysql "github.com/zuhef/snag/internal/sqllex/mysql"
)

// The fault oracle: a random workload of transaction statements, inserts,
// prepared inserts, DDL and reads runs through the relay with random
// faults on its statements, against a model of the table that knows what
// each fault does to the open transaction. Each statement must give the
// client the configured error, or the server's own result as the model
// predicts it; the connection must stay usable after an error; Done must
// settle each token once with the outcome the fault implies; InTx must be
// the transaction state; a transaction retried after a faulted COMMIT
// must write its row once; and the table must end as the model says.
// SNAG_TEST_FAULT_SEED replays a run; each run logs its seed.

// foStmt is a workload statement and its transaction class, which picks
// the step that goes before an injected error.
type foStmt struct{ sql, class string }

var (
	foBegin    = foStmt{"BEGIN", sqlmysql.Implicit}
	foCommit   = foStmt{"COMMIT", sqlmysql.Commit}
	foRollback = foStmt{"ROLLBACK", sqlmysql.Other}
	foSelect   = foStmt{"SELECT COUNT(*), COALESCE(SUM(v), 0) FROM snag_fo", sqlmysql.Other}
	foDDL      = foStmt{"CREATE TABLE IF NOT EXISTS snag_fo2 (a INT)", sqlmysql.Implicit}
	foPrepared = foStmt{"INSERT INTO snag_fo VALUES (?, ?)", sqlmysql.Other}
)

func foInsert(k int) foStmt {
	return foStmt{fmt.Sprintf("INSERT INTO snag_fo VALUES (%d, %d)", k, k%7), sqlmysql.Other}
}

// foSpecs are the errors injected: a deadlock, a lock wait timeout with a
// multibyte message, and a class 02 SQLSTATE.
var foSpecs = []ErrorSpec{
	{Errno: 1213, SQLState: "40001", Message: "snag: deadlock"},
	{Errno: 1205, SQLState: "HY000", Message: "snag: lock wait é \U0001F600"},
	{Errno: 1329, SQLState: "02000", Message: "snag: no data"},
}

// foInjector answers the decision the workload planned, and records what
// each decision saw and how it ended.
type foInjector struct {
	t      *testing.T
	mu     sync.Mutex
	next   foStmt
	f      *Fault
	faults []*Fault
	inTx   []bool
	outs   map[int]Outcome
}

func (j *foInjector) Startup(uint64) *Fault { return nil }

func (j *foInjector) Statement(_ uint64, st StatementInfo) (*Fault, Token) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if st.SQL != j.next.sql || st.Class != j.next.class {
		j.t.Errorf("decision %q (%s), want %q (%s)", st.SQL, st.Class, j.next.sql, j.next.class)
	}
	j.next = foStmt{sql: "(none)"}
	j.faults, j.inTx = append(j.faults, j.f), append(j.inTx, st.InTx)
	return j.f, len(j.faults) - 1
}

func (j *foInjector) DelayActive(tok Token) time.Duration {
	j.mu.Lock()
	defer j.mu.Unlock()
	if f := j.faults[tok.(int)]; f != nil {
		return f.Delay
	}
	return 0
}

func (j *foInjector) Done(tok Token, out Outcome) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.outs[tok.(int)] = out
}

// foModel is the table as the workload's connection sees it.
type foModel struct {
	committed, pending map[int]int
	inTx               bool
}

func (m *foModel) end(commit bool) {
	if commit {
		for k, v := range m.pending {
			m.committed[k] = v
		}
	}
	clear(m.pending)
	m.inTx = false
}

// foRun drives one mode's workload.
type foRun struct {
	t     *testing.T
	m     liveMode
	addr  string
	res   <-chan error
	ends  <-chan string
	inj   *foInjector
	rnd   *rand.Rand
	c     *mysqltest.Client
	ins   *mysqltest.Stmt
	model foModel
	key   int
	// Per decision: the outcome Done must get and the InTx it must see.
	want   []string
	wantTx []bool
	conns  int
}

func (r *foRun) dial() {
	r.c, r.ins = r.m.dialAddr(r.t, r.addr), nil
	r.conns++
}

// lost checks that the relay ended the connection on purpose.
func (r *foRun) lost(what string) {
	r.t.Helper()
	r.c.Close()
	if err := result(r.t, r.res); err != nil {
		r.t.Errorf("%s: HandleConn: %v", what, err)
	}
	select {
	case <-r.ends:
	case <-time.After(testIO):
		r.t.Errorf("%s: no session ended", what)
	}
	r.model.end(false) // the server rolls back
	r.dial()
}

// fault picks a random fault for a statement.
func (r *foRun) fault() *Fault {
	e := foSpecs[r.rnd.IntN(len(foSpecs))]
	switch n := r.rnd.IntN(40); {
	case n < 20:
		return nil
	case n < 25:
		return &Fault{Delay: time.Duration(1+r.rnd.IntN(10)) * time.Millisecond}
	case n < 33:
		return &Fault{Error: &e}
	case n < 36:
		e.Rollback = true
		return &Fault{Error: &e, Delay: time.Duration(r.rnd.IntN(2)) * time.Millisecond}
	case n < 38:
		e.Close = true
		return &Fault{Error: &e}
	}
	return &Fault{Terminate: true}
}

// step runs st (the prepared insert with args when args is set) under a
// random fault and checks what the client got against the model, which
// it then updates. It reports whether the statement ran.
func (r *foRun) step(st foStmt, args ...any) bool {
	t := r.t
	t.Helper()
	if args != nil && r.ins == nil {
		var err error
		if r.ins, err = r.c.Prepare(foPrepared.sql); err != nil {
			t.Fatalf("%s: prepare: %v", r.m.key(), err)
		}
	}
	f := r.fault()
	r.inj.mu.Lock()
	r.inj.next, r.inj.f = st, f
	r.inj.mu.Unlock()
	r.wantTx = append(r.wantTx, r.model.inTx)
	var res *mysqltest.Result
	var err error
	if args != nil {
		res, err = r.c.Execute(r.ins, args...)
	} else {
		res, err = r.c.Query(st.sql)
	}
	what := fmt.Sprintf("%s: %q with %+v", r.m.key(), st.sql, f)
	var se *mysqltest.ServerError
	switch {
	case f != nil && f.Terminate:
		r.want = append(r.want, "3/false/0/")
		if err == nil || errors.As(err, &se) {
			t.Fatalf("%s: %v %v, want the connection lost", what, res, err)
		}
		r.lost(what)
		return false
	case f != nil && f.Error != nil:
		e := f.Error
		r.want = append(r.want, fmt.Sprintf("4/false/%d/%s", e.Errno, e.SQLState))
		if !errors.As(err, &se) || se.Code != e.Errno || se.State != e.SQLState || se.Message != e.Message {
			t.Fatalf("%s: %v %v, want the configured error", what, res, err)
		}
		switch {
		case e.Close:
			if _, err := r.c.Query("SELECT 1"); err == nil {
				t.Fatalf("%s: the connection carried on", what)
			}
			r.lost(what)
		case e.Rollback || st.class == sqlmysql.Commit:
			r.model.end(false)
		case st.class == sqlmysql.Implicit:
			r.model.end(true)
		}
		return false
	}
	r.want = append(r.want, "1/false/0/")
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	switch {
	case st == foBegin:
		r.model.inTx = true
	case st == foCommit, st == foDDL:
		r.model.end(true)
	case st == foRollback:
		r.model.end(false)
	case st == foSelect:
		n, sum := 0, 0
		for _, m := range []map[int]int{r.model.committed, r.model.pending} {
			for _, v := range m {
				n, sum = n+1, sum+v
			}
		}
		if want := mysqltest.TextRow(strconv.Itoa(n), strconv.Itoa(sum)); len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], want) {
			t.Fatalf("%s: rows %q, want %q", what, res.Rows, want)
		}
	default: // an insert
		if res.Affected != 1 {
			t.Fatalf("%s: %d rows affected", what, res.Affected)
		}
		k := r.key
		if args != nil {
			k = args[0].(int)
		}
		if r.model.inTx {
			r.model.pending[k] = k % 7
		} else {
			r.model.committed[k] = k % 7
		}
	}
	return true
}

// retry runs BEGIN, an insert and COMMIT, rolling back and starting over
// when a statement fails, as an application retries a transaction.
func (r *foRun) retry() {
	r.key++
	for range 4 {
		if r.step(foBegin) && r.step(foInsert(r.key)) && r.step(foCommit) {
			return
		}
		for r.model.inTx {
			r.step(foRollback)
		}
	}
}

// dialAddr is dial with the connection made to addr.
func (m liveMode) dialAddr(t *testing.T, addr string) *mysqltest.Client {
	t.Helper()
	caps := mysqltest.DefaultCaps
	if !m.de {
		caps &^= mysqltest.CapDeprecateEOF
	}
	return m.srv.dialAt(t, addr, mysqltest.Config{Caps: caps})
}

func TestLiveFaultOracle(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	if v := os.Getenv("SNAG_TEST_FAULT_SEED"); v != "" {
		var err error
		if seed, err = strconv.ParseUint(v, 10, 64); err != nil {
			t.Fatalf("SNAG_TEST_FAULT_SEED: %v", err)
		}
	}
	t.Logf("SNAG_TEST_FAULT_SEED=%d", seed)
	for _, st := range []foStmt{foBegin, foCommit, foRollback, foSelect, foDDL, foPrepared, foInsert(1)} {
		if c := sqlmysql.Classify(st.sql); c != st.class {
			t.Fatalf("%q is %s to the lexer, the workload assumes %s", st.sql, c, st.class)
		}
	}
	ms := liveModes(t)
	ends := trackerEnds(t)
	for _, m := range ms {
		t.Run(m.key(), func(t *testing.T) {
			d := m.srv.dial(t, mysqltest.Config{})
			liveQuery(t, d, "DROP TABLE IF EXISTS snag_fo")
			liveQuery(t, d, "CREATE TABLE snag_fo (k INT PRIMARY KEY, v INT) ENGINE=InnoDB")
			inj := &foInjector{t: t, outs: map[int]Outcome{}}
			addr, res := startRelay(t, dialAddr(m.srv.addr), inj, Options{})
			r := &foRun{t: t, m: m, addr: addr, res: res, ends: ends, inj: inj,
				rnd: rand.New(rand.NewPCG(seed, crc64.Checksum([]byte(m.key()), crc64.MakeTable(crc64.ISO)))), model: foModel{committed: map[int]int{}, pending: map[int]int{}}}
			r.dial()
			for range 150 {
				switch r.rnd.IntN(9) {
				case 0:
					if !r.model.inTx {
						r.step(foBegin)
					}
				case 1:
					if r.model.inTx {
						r.step(foCommit)
					}
				case 2:
					if r.model.inTx {
						r.step(foRollback)
					}
				case 3:
					r.key++
					r.step(foInsert(r.key))
				case 4:
					r.key++
					r.step(foPrepared, r.key, r.key%7)
				case 5:
					r.step(foSelect)
				case 6:
					r.step(foDDL)
				default:
					if !r.model.inTx {
						r.retry()
					}
				}
			}
			r.c.Close()
			relayEnded(t, res, ends, m.key())
			r.model.end(false)

			got := map[int]int{}
			for _, row := range liveQuery(t, d, "SELECT k, v FROM snag_fo").Rows {
				var kv [2]int
				for i, rest := 0, row; i < 2; i++ {
					var v []byte
					v, rest, _ = readLenencString(rest, 32)
					kv[i], _ = strconv.Atoi(string(v))
				}
				got[kv[0]] = kv[1]
			}
			if !maps.Equal(got, r.model.committed) {
				t.Errorf("table %v, want %v", got, r.model.committed)
			}
			inj.mu.Lock()
			defer inj.mu.Unlock()
			outs := make([]Outcome, len(inj.faults))
			for i := range outs {
				outs[i] = inj.outs[i]
			}
			if g := outcomesOf(outs); !slices.Equal(g, r.want) {
				t.Errorf("outcomes\n%q\nwant\n%q", g, r.want)
			}
			if !slices.Equal(inj.inTx, r.wantTx) {
				t.Errorf("InTx\n%v\nwant\n%v", inj.inTx, r.wantTx)
			}
			t.Logf("%d decisions over %d connections, %d rows", len(r.want), r.conns, len(got))
		})
	}
}
