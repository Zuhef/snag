package pg

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// testInjector is a configurable Injector for tests.
type testInjector struct {
	mu        sync.Mutex
	startup   func(user, database string) *Fault
	statement func(sql string, inTx bool) *Fault
	seen      []string
	// ids records the connection ID of every Startup and Statement call.
	ids []uint64
}

func (t *testInjector) Startup(connID uint64, user, database string) *Fault {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ids = append(t.ids, connID)
	if t.startup == nil {
		return nil
	}
	return t.startup(user, database)
}

func (t *testInjector) Statement(connID uint64, sql string, inTx bool) *Fault {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ids = append(t.ids, connID)
	t.seen = append(t.seen, sql)
	if t.statement == nil {
		return nil
	}
	return t.statement(sql, inTx)
}

func (t *testInjector) setStatement(f func(sql string, inTx bool) *Fault) {
	t.mu.Lock()
	t.statement = f
	t.mu.Unlock()
}

func serialization() *Fault {
	return &Fault{Error: &ErrorSpec{SQLState: "40001", Message: "could not serialize access due to concurrent update"}}
}

// matchFault injects 40001 into every statement matching re.
func matchFault(re string) func(string, bool) *Fault {
	rx := regexp.MustCompile("(?i)" + re)
	return func(sql string, _ bool) *Fault {
		if rx.MatchString(sql) {
			return serialization()
		}
		return nil
	}
}

// relayEnv is a running relay in front of the test Postgres server.
type relayEnv struct {
	addr  string
	dials *atomic.Int64
	inj   *testInjector
	cfg   *pgconn.Config // upstream config
}

func testDSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set; run scripts/pg-test-server.sh start")
	}
	return dsn
}

// startRelay starts a relay on 127.0.0.1:0 dialing upstreamAddr.
func startRelay(t testing.TB, upstreamAddr string, inj Injector, opts Options) (addr string, dials *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dials = new(atomic.Int64)
	dial := func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstreamAddr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Server(ctx, ln, dial, inj, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Server: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("Server did not stop")
		}
	})
	return ln.Addr().String(), dials
}

func newPGRelay(t testing.TB) *relayEnv {
	t.Helper()
	dsn := testDSN(t)
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	e := &relayEnv{inj: &testInjector{}, cfg: cfg}
	addr, dials := startRelay(t, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), e.inj, Options{})
	e.addr = addr
	e.dials = dials
	return e
}

// dsn returns a DSN that connects through the relay.
func (e *relayEnv) dsn(extra string) string {
	host, port, _ := net.SplitHostPort(e.addr)
	d := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable", e.cfg.User, e.cfg.Password, host, port, e.cfg.Database)
	if extra != "" {
		d += "&" + extra
	}
	return d
}

// directDSN connects straight to the server, bypassing the relay.
func (e *relayEnv) directDSN() string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", e.cfg.User, e.cfg.Password,
		net.JoinHostPort(e.cfg.Host, strconv.Itoa(int(e.cfg.Port))), e.cfg.Database)
}

// checkGoroutines fails if goroutines started during the test are still
// running shortly after it ended.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			n := runtime.NumGoroutine()
			if n <= before {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("goroutine leak: %d before, %d after\n%s", before, n, buf)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}
