//go:build drivers

package pg

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// driverInjector fails statements containing "snag_inject" and every
// second execution, per connection, of statements containing
// "snag_every2". The driver scripts rely on exactly this behaviour.
type driverInjector struct {
	mu    sync.Mutex
	every map[uint64]int
}

func (d *driverInjector) Startup(uint64, string, string) *Fault { return nil }

func (d *driverInjector) Statement(connID uint64, sql string, _ bool) *Fault {
	switch {
	case strings.Contains(sql, "snag_inject"):
		return serialization()
	case strings.Contains(sql, "snag_every2"):
		d.mu.Lock()
		defer d.mu.Unlock()
		d.every[connID]++
		if d.every[connID]%2 == 0 {
			return serialization()
		}
	}
	return nil
}

// substStats counts the substitutes a relay sent to the server, by kind.
type substStats struct {
	simple, exec, commit atomic.Int64
}

// nonceRx matches a substitute nonce as the relay generates it.
var nonceRx = regexp.MustCompile(`^snag_[0-9a-f]{12}_[0-9]+z$`)

// sniffConn parses the relay-to-server byte stream and counts substitute
// messages, so a test can prove which injection paths a driver exercised.
type sniffConn struct {
	net.Conn
	st      *substStats
	buf     []byte
	started bool
}

func (c *sniffConn) Write(p []byte) (int, error) {
	c.buf = append(c.buf, p...)
	if !c.started {
		if len(c.buf) < 4 || len(c.buf) < int(binary.BigEndian.Uint32(c.buf)) {
			return c.Conn.Write(p)
		}
		c.buf = c.buf[binary.BigEndian.Uint32(c.buf):]
		c.started = true
	}
	for len(c.buf) >= 5 {
		n := int(binary.BigEndian.Uint32(c.buf[1:5]))
		if len(c.buf) < 1+n {
			break
		}
		body := c.buf[5 : 1+n]
		switch c.buf[0] {
		case 'Q':
			sql := strings.TrimSuffix(string(body), "\x00")
			switch {
			case nonceRx.MatchString(sql):
				c.st.simple.Add(1)
			case strings.HasPrefix(sql, "ROLLBACK; SELECT 'snag_"):
				c.st.commit.Add(1)
			}
		case 'E':
			if portal, _, ok := cstring(body); ok && nonceRx.MatchString(portal) {
				c.st.exec.Add(1)
			}
		}
		c.buf = c.buf[1+n:]
	}
	return c.Conn.Write(p)
}

// startSniffRelay starts a relay whose upstream connections are sniffed.
func startSniffRelay(t *testing.T, upstreamAddr string, inj Injector) (string, *substStats) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	st := &substStats{}
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", upstreamAddr)
		if err != nil {
			return nil, err
		}
		return &sniffConn{Conn: c, st: st}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Server(ctx, ln, dial, inj, Options{}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Server: %v", err)
		}
	})
	return ln.Addr().String(), st
}

// TestDrivers runs the psycopg 3, node-postgres and pgJDBC checks in
// test/integration/drivers, each against its own relay in front of the
// test server, and checks that each driver exercised both the
// simple-protocol and the extended-protocol injection path. The Python
// interpreter and pgJDBC jar come from SNAG_PYTHON and SNAG_JDBC_JAR, or
// default to the user's cache directory (see driverTools).
func TestDrivers(t *testing.T) {
	e := newPGRelay(t)
	upstream := net.JoinHostPort(e.cfg.Host, strconv.Itoa(int(e.cfg.Port)))
	root, err := filepath.Abs("../../../test/integration/drivers")
	if err != nil {
		t.Fatal(err)
	}
	// env starts a relay for one driver and returns the environment that
	// points the driver at it.
	env := func(t *testing.T) ([]string, *substStats) {
		addr, st := startSniffRelay(t, upstream, &driverInjector{every: map[uint64]int{}})
		host, port, _ := net.SplitHostPort(addr)
		return append(os.Environ(),
			"SNAG_PG_HOST="+host, "SNAG_PG_PORT="+port,
			"SNAG_PG_USER="+e.cfg.User, "SNAG_PG_PASSWORD="+e.cfg.Password, "SNAG_PG_DB="+e.cfg.Database,
			"SNAG_PG_PARAMS=", "SNAG_PG_CHECK="), st
	}
	bothPaths := func(t *testing.T, st *substStats) {
		t.Helper()
		s, x, c := st.simple.Load(), st.exec.Load(), st.commit.Load()
		t.Logf("substitutes sent: simple Query %d, extended Execute %d, COMMIT %d", s, x, c)
		if s == 0 || x == 0 {
			t.Fatalf("driver did not exercise both injection paths (simple %d, extended %d)", s, x)
		}
	}

	python, jdbc, err := driverTools()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("psycopg", func(t *testing.T) {
		need(t, python)
		env, st := env(t)
		run(t, env, root, 120*time.Second, python, "-I", filepath.Join(root, "python", "check.py"))
		bothPaths(t, st)
	})
	t.Run("node-postgres", func(t *testing.T) {
		node := lookPath(t, "node")
		env, st := env(t)
		run(t, env, filepath.Join(root, "node"), 120*time.Second, node, "check.mjs")
		bothPaths(t, st)
	})
	t.Run("pgjdbc", func(t *testing.T) {
		need(t, jdbc)
		javac := lookPath(t, "javac")
		java := lookPath(t, "java")
		env, st := env(t)
		classes := t.TempDir()
		run(t, env, root, 180*time.Second, javac, "-d", classes, "-cp", jdbc, filepath.Join(root, "java", "Check.java"))
		run(t, env, root, 180*time.Second, java, "-cp", classes+string(os.PathListSeparator)+jdbc, "Check")
		bothPaths(t, st)
	})
}

func run(t *testing.T, env []string, dir string, timeout time.Duration, name string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	t.Logf("%s:\n%s", filepath.Base(name), out)
	if ctx.Err() != nil {
		t.Fatalf("%s timed out after %v (a protocol desync shows up as a hang)", name, timeout)
	}
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func need(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("missing %s: %v", path, err)
	}
}

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s not found: %v", name, err)
	}
	return p
}
