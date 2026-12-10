//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// The driver tests run real Redis clients through a snag redis proxy and
// skip when the client is not installed. The Python one uses redis-py from
// SNAG_PYTHON, and fails when that is set but unusable, or else the per-user
// venv snag/venv in the user's cache directory, never a shared path.

// runToolErr runs name with args and env added to the environment (stdin
// from in) and returns stdout, stderr and the exit error. It fails the test
// on a hang, which is how a desynchronised client shows.
func runToolErr(t *testing.T, timeout time.Duration, env []string, in string, name string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(in)
	cmd.WaitDelay = 5 * time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s timed out after %v (a protocol desync shows as a hang)\nstdout:\n%s\nstderr:\n%s", filepath.Base(name), timeout, &out, &errOut)
	}
	return out.String(), errOut.String(), err
}

// runTool is runToolErr that fails the test when the tool fails.
func runTool(t *testing.T, timeout time.Duration, env []string, in string, name string, args ...string) string {
	t.Helper()
	out, errOut, err := runToolErr(t, timeout, env, in, name, args...)
	if err != nil {
		t.Fatalf("%s: %v\nstdout:\n%s\nstderr:\n%s", filepath.Base(name), err, out, errOut)
	}
	return out
}

// lookTool returns the path of a client tool or skips the test.
func lookTool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not installed", name)
	}
	return p
}

// connMethods returns the methods of the terminal events of each
// connection of proxy cache after since, in order.
func (e *redisEnv) connMethods(t testing.TB, since uint64) map[uint64][]string {
	t.Helper()
	evs, err := e.snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "cache", SinceSeq: since, Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	m := map[uint64][]string{}
	for _, ev := range evs {
		if ev.Kind == client.KindPass || ev.Kind == client.KindFault {
			m[ev.ConnID] = append(m[ev.ConnID], ev.Method)
		}
	}
	return m
}

// noErrorEvents fails when proxy cache reported a proxy error after since.
func (e *redisEnv) noErrorEvents(t testing.TB, since uint64) {
	t.Helper()
	evs, err := e.snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "cache", SinceSeq: since, Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Kind == client.KindError {
			t.Errorf("proxy error event: %s", evJSON(ev))
		}
	}
}

// TestRedisCLI runs redis-cli in RESP2 and RESP3 (-3) through the proxy and
// directly: the output must be the same, except for the one reply a rule
// faults, and the connection must start with HELLO only in RESP3.
func TestRedisCLI(t *testing.T) {
	cli := lookTool(t, "redis-cli")
	e := startRedisSnag(t, "", "")
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			k := e.key(t, "")
			script := strings.Join([]string{
				"PING", "SET " + k + "s v", "GET " + k + "s", "INCR " + k + "n", "INCRBY " + k + "n 41",
				"RPUSH " + k + "l a b c", "LRANGE " + k + "l 0 -1", "HSET " + k + "h f1 v1 f2 v2", "HGETALL " + k + "h",
				"ZADD " + k + "z 1.5 m", "ZRANGE " + k + "z 0 -1 WITHSCORES", "EXISTS " + k + "missing", "GET " + k + "missing",
				"TYPE " + k + "l", "ECHO hello", "GET " + k + "faulted", "DEL " + k + "s " + k + "n " + k + "l " + k + "h " + k + "z",
			}, "\n") + "\n"
			host, port, _ := net.SplitHostPort(e.addr)
			dhost, dport, _ := net.SplitHostPort(e.srv.addr)
			args := func(h, p string) []string {
				a := []string{"-h", h, "-p", p, "--user", e.srv.user, "-n", redisTestDB, "--no-auth-warning"}
				if proto == 3 {
					a = append(a, "-3")
				}
				return a
			}
			env := []string{"REDISCLI_AUTH=" + e.srv.pass}
			direct := runTool(t, 30*time.Second, env, script, cli, args(dhost, dport)...)

			e.addRule(t, fmt.Sprintf(`{name: cli, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k+"faulted"))
			since := e.lastSeq(t)
			proxied := runTool(t, 30*time.Second, env, script, cli, args(host, port)...)

			// redis-cli prints an error reply as its text and an empty line.
			const ro = "READONLY You can't write against a read only replica.\n"
			if strings.Count(proxied, ro) != 1 {
				t.Errorf("want one faulted reply\nsnag:\n%s", proxied)
			}
			if p := strings.Replace(proxied, ro, "", 1); p != direct {
				t.Errorf("redis-cli output through snag differs beyond the faulted reply\nsnag:\n%s\ndirect:\n%s", proxied, direct)
			}
			e.noErrorEvents(t, since)
			conns := e.connMethods(t, since)
			if len(conns) != 1 {
				t.Fatalf("redis-cli used %d connections: %v", len(conns), conns)
			}
			// redis-cli logs in and selects the database before the script
			// runs, and switches protocol only for -3.
			for _, m := range conns {
				t.Logf("redis-cli RESP%d sent: %s", proto, strings.Join(m, " "))
				if slices.Contains(m, "hello") != (proto == 3) {
					t.Errorf("redis-cli RESP%d sent %v", proto, m)
				}
			}
		})
	}
}

// TestRedisBenchmark runs redis-benchmark -P 16 (8 clients) through the
// proxy. With no rule, the counter it increments must end exactly at the
// number of requests. redis-benchmark exits at the first error reply, so
// under a rule faulting 1% of its INCRs each run must end on exactly the
// injected error, never on a protocol error or a hang, and the counter
// must stay within what snag forwarded.
func TestRedisBenchmark(t *testing.T) {
	bench := lookTool(t, "redis-benchmark")
	e := startRedisSnag(t, "", "")
	// redis-benchmark takes a password only on its command line, so it logs
	// in as a throwaway user that may touch only its own counter.
	pw := make([]byte, 16)
	if _, err := rand.Read(pw); err != nil {
		t.Fatal(err)
	}
	user, pass := fmt.Sprintf("snagbench-%d", os.Getpid()), hex.EncodeToString(pw)
	ctr := e.key(t, "ctr")
	admin := e.direct(t, 2)
	admin.expect("+OK\r\n", "ACL", "SETUSER", user, "reset", "on", ">"+pass, "+incr", "+select", "+ping", "~"+ctr)
	t.Cleanup(func() { admin.do("ACL", "DELUSER", user) })
	host, port, _ := net.SplitHostPort(e.addr)
	run := func(n int) (string, string, error) {
		return runToolErr(t, 3*time.Minute, nil, "", bench, "-h", host, "-p", port, "--user", user, "-a", pass,
			"--dbnum", redisTestDB, "-n", strconv.Itoa(n), "-c", "8", "-P", "16", "-q", "INCR", ctr)
	}
	stats := func() client.ProxyStats {
		s, err := e.snag.Client.Stats(ctxFor(t, 10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return s.Proxies["cache"]
	}
	counter := func() uint64 {
		r := admin.do("GET", ctr)
		if r == "$-1\r\n" {
			return 0
		}
		_, v, _ := strings.Cut(strings.TrimSpace(r), "\r\n")
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("GET counter: %q", r)
		}
		return n
	}
	since := e.lastSeq(t)

	t.Run("clean", func(t *testing.T) {
		const n = 100000
		before, c0 := stats(), counter()
		out, errOut, err := run(n)
		t.Logf("redis-benchmark: %s", strings.TrimSpace(out))
		if err != nil {
			t.Fatalf("redis-benchmark: %v\n%s", err, errOut)
		}
		if got := counter() - c0; got != n {
			t.Errorf("counter grew by %d after %d INCRs", got, n)
		}
		if a := stats(); a.Requests-before.Requests < n || a.Faults != before.Faults {
			t.Errorf("%d requests and %d faults counted, want at least %d and none", a.Requests-before.Requests, a.Faults-before.Faults, n)
		}
	})
	t.Run("one-percent-errors", func(t *testing.T) {
		e.addRule(t, `{name: bench, proxy: cache, match: {redis_command: incr}, trigger: {percent: 1}, actions: [{redis_error: {code: ERR, message: injected by snag}}]}`)
		before, c0 := stats(), counter()
		const runs = 30
		for i := 0; i < runs; i++ {
			_, errOut, err := run(100000)
			if err == nil {
				t.Fatalf("run %d: redis-benchmark finished 100000 INCRs without seeing an injected error", i)
			}
			var lines []string
			for _, l := range strings.Split(strings.TrimSpace(errOut), "\n") {
				if l != "WARNING: Could not fetch server CONFIG" {
					lines = append(lines, l)
				}
			}
			if len(lines) != 1 || lines[0] != "Error from server: ERR injected by snag" {
				t.Fatalf("run %d: redis-benchmark stopped with %q, want only the injected error", i, lines)
			}
		}
		// The connections are gone and every event is settled.
		waitFor(t, "the benchmark connections to close", func() bool { return stats().ConnsActive == 0 })
		a := stats()
		faults, passes := a.FaultsByAction["redis_error"]-before.FaultsByAction["redis_error"], a.Passes-before.Passes
		grew := counter() - c0
		t.Logf("%d runs: %d commands passed (logins included), %d INCRs faulted, counter grew by %d", runs, passes, faults, grew)
		if faults < runs {
			t.Errorf("%d faults over %d runs", faults, runs)
		}
		// Every INCR the server ran was a pass; the passes also count each
		// connection's AUTH and SELECT, and at most the 8x16 INCRs in flight
		// when a run stopped may have been passed on without running.
		if grew > passes || grew+runs*8*16 < passes {
			t.Errorf("counter grew by %d with %d INCRs passed", grew, passes)
		}
	})
	e.noErrorEvents(t, since)
}

// TestRedisPy runs drivers/python/redis_check.py with redis-py through the
// proxy in RESP2 and RESP3. It checks the commands the driver sends when it
// connects, read from the bytes snag sends the server, and that Pub/Sub
// holds a connection of the pool while subscribed, so that publishing goes
// out on another one.
func TestRedisPy(t *testing.T) {
	// A Python named in SNAG_PYTHON must work; the default one may be
	// missing.
	python := os.Getenv("SNAG_PYTHON")
	missing := t.Fatalf
	if python == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			t.Skip("no user cache directory:", err)
		}
		python = filepath.Join(cache, "snag", "venv", "bin", "python")
		missing = t.Skipf
	}
	if _, err := os.Stat(python); err != nil {
		missing("no Python interpreter at %s (set SNAG_PYTHON): %v", python, err)
	}
	if err := exec.Command(python, "-I", "-c", "import redis").Run(); err != nil {
		missing("redis-py is not importable by %s: %v", python, err)
	}
	script, err := filepath.Abs(filepath.Join("drivers", "python", "redis_check.py"))
	if err != nil {
		t.Fatal(err)
	}
	srv := redisFromEnv(t)
	sniff := startRedisSniffer(t, srv.addr)
	srv.addr = sniff.up.Addr()
	e := startRedisSnagAt(t, srv, "", "")
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			k := e.key(t, "")
			e.addRule(t, fmt.Sprintf(`{name: py, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k+"faulted"))
			since, sentBefore := e.lastSeq(t), len(sniff.sent())
			host, port, _ := net.SplitHostPort(e.addr)
			env := []string{"SNAG_REDIS_HOST=" + host, "SNAG_REDIS_PORT=" + port, "SNAG_REDIS_USER=" + e.srv.user,
				"SNAG_REDIS_PASSWORD=" + e.srv.pass, "SNAG_REDIS_DB=" + redisTestDB, "SNAG_REDIS_PROTOCOL=" + strconv.Itoa(proto),
				"SNAG_REDIS_PREFIX=" + k}
			out := runTool(t, 2*time.Minute, env, "", python, "-I", script)
			t.Logf("redis_check.py:\n%s", out)
			// The script prints "redis-py <version> RESP<n> ok".
			f := strings.Fields(out)
			if len(f) != 4 || f[0] != "redis-py" {
				t.Fatalf("redis_check.py printed %q", out)
			}
			e.noErrorEvents(t, since)

			// Every connection logs in, names the library and its version
			// with CLIENT SETINFO and selects the database before anything
			// else; HELLO only in RESP3, where it carries the login.
			first := "AUTH"
			if proto == 3 {
				first = "HELLO"
			}
			sent := sniff.sent()[sentBefore:]
			if len(sent) == 0 {
				t.Fatal("redis-py opened no connection")
			}
			substitutes := 0
			for i, b := range sent {
				cmds := parseRequests(b)
				var names []string
				lib := map[string]string{}
				handshake := true
				for _, argv := range cmds {
					name := strings.ToUpper(argv[0])
					if name == "CLIENT" && len(argv) > 1 {
						name += " " + strings.ToUpper(argv[1])
					}
					if strings.HasPrefix(name, "SNAG.") {
						name = "SNAG.<nonce>"
						substitutes++
					}
					names = append(names, name)
					switch {
					case name == "CLIENT SETINFO" && len(argv) == 4:
						if !handshake {
							t.Errorf("upstream connection %d: CLIENT SETINFO after the first ordinary command", i)
						}
						lib[strings.ToUpper(argv[2])] = argv[3]
					case name == "AUTH" || name == "HELLO" || name == "SELECT" || strings.HasPrefix(name, "CLIENT "):
					default:
						handshake = false
					}
				}
				t.Logf("upstream connection %d sent: %s", i, strings.Join(names, ", "))
				if len(names) == 0 || names[0] != first || slices.Contains(names, "HELLO") != (proto == 3) {
					t.Errorf("upstream connection %d in RESP%d starts with %v", i, proto, names)
				}
				if lib["LIB-NAME"] != "redis-py" || lib["LIB-VER"] != f[1] {
					t.Errorf("upstream connection %d: CLIENT SETINFO gave %v, want LIB-NAME redis-py and LIB-VER %s", i, lib, f[1])
				}
			}

			// The three faulted GETs (alone, in the pipeline and queued in
			// MULTI) reach the server as snag's substitute command.
			if substitutes != 3 {
				t.Errorf("%d substitute commands reached the server, want 3", substitutes)
			}

			conns := e.connMethods(t, since)
			var subConn, pubConn []uint64
			for id, m := range conns {
				t.Logf("connection %d sent: %s", id, strings.Join(m, " "))
				if slices.Contains(m, "subscribe") {
					subConn = append(subConn, id)
				}
				if slices.Contains(m, "publish") {
					pubConn = append(pubConn, id)
				}
			}
			if len(conns) != len(sent) {
				t.Errorf("%d client connections, %d to the server", len(conns), len(sent))
			}
			if len(subConn) != 1 || len(pubConn) != 1 || subConn[0] == pubConn[0] {
				t.Errorf("SUBSCRIBE on connections %v, PUBLISH on %v: want one each, not the same", subConn, pubConn)
			}
		})
	}
}

// redisSniffer forwards connections to a Redis server and records the
// start of what each sends to it.
type redisSniffer struct {
	up  *fakeUpstream
	mu  sync.Mutex
	rec []*[]byte
}

// redisSniffLimit bounds what is recorded of each connection.
const redisSniffLimit = 64 << 10

func startRedisSniffer(t *testing.T, server string) *redisSniffer {
	t.Helper()
	s := &redisSniffer{}
	s.up = startFakeUpstream(t, func(c net.Conn) {
		u, err := net.DialTimeout("tcp", server, redisIO)
		if err != nil {
			return
		}
		defer u.Close()
		rec := new([]byte)
		s.mu.Lock()
		s.rec = append(s.rec, rec)
		s.mu.Unlock()
		down := make(chan struct{})
		go func() {
			defer close(down)
			_, _ = io.Copy(c, u)
			c.Close()
		}()
		buf := make([]byte, 32<<10)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				s.mu.Lock()
				*rec = append(*rec, buf[:min(n, redisSniffLimit-len(*rec))]...)
				s.mu.Unlock()
				if _, err := u.Write(buf[:n]); err != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// Pass the end on and let the server's last replies through.
		_ = u.(*net.TCPConn).CloseWrite()
		select {
		case <-down:
		case <-time.After(redisIO):
		}
	})
	return s
}

// sent returns a copy of what each connection sent so far, in the order
// the connections were accepted.
func (s *redisSniffer) sent() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.rec))
	for i, r := range s.rec {
		out[i] = slices.Clone(*r)
	}
	return out
}

// parseRequests returns the multibulk requests at the start of b, up to the
// first one it cannot read whole.
func parseRequests(b []byte) [][]string {
	br := bufio.NewReader(bytes.NewReader(b))
	var cmds [][]string
	for {
		argv, err := readFakeCommand(br)
		if err != nil {
			return cmds
		}
		cmds = append(cmds, argv)
	}
}
