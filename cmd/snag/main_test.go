package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// Environment of the child helper: when envChild is set, the test binary
// acts as the command snag run starts instead of running tests.
const (
	envChild     = "SNAG_TEST_CHILD"      // helper mode: "env"
	envChildOut  = "SNAG_TEST_CHILD_OUT"  // file the helper writes its findings to
	envChildExit = "SNAG_TEST_CHILD_EXIT" // exit code of the helper
	envChildDial = "SNAG_TEST_CHILD_DIAL" // proxy whose listener the helper sends bytes through
	// The following steps run in this order after the dial step.
	envChildHTTP  = "SNAG_TEST_CHILD_HTTP"  // "PROXY:N[:PATH]": N GET requests through an http proxy
	envChildRedis = "SNAG_TEST_CHILD_REDIS" // "PROXY:N[:CMD]": N commands (default PING) through a redis proxy
	envChildMySQL = "SNAG_TEST_CHILD_MYSQL" // "PROXY:N[:SQL]": N queries (default SELECT 1) through a mysql proxy, as "app"
	envChildReset = "SNAG_TEST_CHILD_RESET" // non-empty: reset rules and statistics (snag reset)
	envChildPut   = "SNAG_TEST_CHILD_PUT"   // non-empty: PUT back the config without its expect block
	envChildSleep = "SNAG_TEST_CHILD_SLEEP" // duration to sleep before exiting
	envChildChdir = "SNAG_TEST_CHILD_CHDIR" // directory the helper changes to first
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(envChild); mode != "" {
		os.Exit(childMain(mode))
	}
	// os/signal starts its delivery goroutine on first use and never
	// stops it; start it now so goroutine baselines stay stable.
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	signal.Stop(c)

	code := m.Run()
	cleanupBinary()
	os.Exit(code)
}

// childMain is the helper command of snag run tests. It records the
// SNAG_API and SNAG_TOKEN it got, proves they work by reading the state
// through the client, optionally pushes bytes through a proxy, and exits
// with SNAG_TEST_CHILD_EXIT.
func childMain(mode string) int {
	if mode != "env" {
		fmt.Fprintln(os.Stderr, "unknown child mode", mode)
		return 99
	}
	var b strings.Builder
	if d := os.Getenv(envChildChdir); d != "" {
		if err := os.Chdir(d); err != nil {
			fmt.Fprintf(&b, "error=%v\n", err)
		}
	}
	fmt.Fprintf(&b, "api=%s\n", os.Getenv(client.EnvAPI))
	fmt.Fprintf(&b, "token=%s\n", os.Getenv(client.EnvToken))
	fmt.Fprintf(&b, "ca_cert=%s\n", os.Getenv(envCACert))
	if p := os.Getenv(envCACert); p != "" {
		fmt.Fprintf(&b, "ca_file=%s\n", describeCAFile(p))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := client.FromEnv()
	if err != nil {
		fmt.Fprintf(&b, "error=%v\n", err)
	} else {
		defer c.Close()
		st, err := c.State(ctx)
		if err != nil {
			fmt.Fprintf(&b, "error=%v\n", err)
		} else {
			fmt.Fprintf(&b, "seed=%d\n", st.Seed)
			if info, err := c.CA(ctx); err == nil {
				fmt.Fprintf(&b, "ca_api=%s %s\n", info.Source, info.SHA256)
			}
			if cfg, err := c.Config(ctx); err != nil {
				fmt.Fprintf(&b, "error=%v\n", err)
			} else {
				fmt.Fprintf(&b, "api_listen=%s\n", cfg.API.Listen)
			}
			if name := os.Getenv(envChildDial); name != "" {
				for _, p := range st.Proxies {
					if p.Name == name {
						if err := echoOnce(ctx, p.Status.Addr); err != nil {
							fmt.Fprintf(&b, "error=%v\n", err)
						} else {
							b.WriteString("dial=ok\n")
						}
					}
				}
			}
			childSteps(ctx, c, st.Proxies, &b)
		}
	}
	if out := os.Getenv(envChildOut); out != "" {
		if err := os.WriteFile(out, []byte(b.String()), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 98
		}
	}
	code, _ := strconv.Atoi(os.Getenv(envChildExit))
	return code
}

// childSteps runs the optional HTTP, Redis, MySQL, reset, config and sleep steps
// of the helper and records their outcome in b.
func childSteps(ctx context.Context, c *client.Client, proxies []client.ProxyView, b *strings.Builder) {
	if spec := os.Getenv(envChildHTTP); spec != "" {
		parts := strings.SplitN(spec, ":", 3)
		n, _ := strconv.Atoi(parts[1])
		path := "/"
		if len(parts) == 3 {
			path = parts[2]
		}
		for _, p := range proxies {
			if p.Name != parts[0] {
				continue
			}
			hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
			statuses := map[int]int{}
			for i := 0; i < n; i++ {
				resp, err := hc.Get("http://" + p.Status.Addr + path)
				if err != nil {
					fmt.Fprintf(b, "error=%v\n", err)
					break
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				statuses[resp.StatusCode]++
			}
			hc.CloseIdleConnections()
			fmt.Fprintf(b, "http=%v\n", statuses)
		}
	}
	if spec := os.Getenv(envChildRedis); spec != "" {
		parts := strings.SplitN(spec, ":", 3)
		n, _ := strconv.Atoi(parts[1])
		args := []string{"PING"}
		if len(parts) == 3 {
			args = strings.Fields(parts[2])
		}
		for _, p := range proxies {
			if p.Name == parts[0] {
				replies, err := redisCommands(ctx, p.Status.Addr, args, n)
				if err != nil {
					fmt.Fprintf(b, "error=%v\n", err)
				}
				fmt.Fprintf(b, "redis=%v\n", replies)
			}
		}
	}
	if spec := os.Getenv(envChildMySQL); spec != "" {
		parts := strings.SplitN(spec, ":", 3)
		n, _ := strconv.Atoi(parts[1])
		sql := "SELECT 1"
		if len(parts) == 3 {
			sql = parts[2]
		}
		for _, p := range proxies {
			if p.Name == parts[0] {
				replies, err := mysqlQueries(p.Status.Addr, sql, n)
				if err != nil {
					fmt.Fprintf(b, "error=%v\n", err)
				}
				fmt.Fprintf(b, "mysql=%v\n", replies)
			}
		}
	}
	if os.Getenv(envChildReset) != "" {
		if _, err := c.Reset(ctx); err != nil {
			fmt.Fprintf(b, "error=%v\n", err)
		} else {
			b.WriteString("reset=ok\n")
		}
	}
	if os.Getenv(envChildPut) != "" {
		cfg, err := c.Config(ctx)
		if err == nil {
			cfg.Expect = nil
			_, err = c.PutConfig(ctx, cfg)
		}
		if err != nil {
			fmt.Fprintf(b, "error=%v\n", err)
		} else {
			b.WriteString("put=ok\n")
		}
	}
	if d, err := time.ParseDuration(os.Getenv(envChildSleep)); err == nil {
		time.Sleep(d)
	}
	childScenarioSteps(ctx, c, b)
}

// echoOnce sends a few bytes to an echo server at addr and reads them back.
func echoOnce(ctx context.Context, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	msg := []byte("ping through snag")
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

// redisCommands sends the command args n times over one connection to
// addr, one at a time, and counts the replies by their first word.
func redisCommands(ctx context.Context, addr string, args []string, n int) (map[string]int, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var req bytes.Buffer
	fmt.Fprintf(&req, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&req, "$%d\r\n%s\r\n", len(a), a)
	}
	br := bufio.NewReader(conn)
	replies := map[string]int{}
	for range n {
		if _, err := conn.Write(req.Bytes()); err != nil {
			return replies, err
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return replies, err
		}
		replies[strings.Fields(line)[0]]++
	}
	return replies, nil
}

// mysqlQueries logs in to addr as "app" and runs sql n times, counting the
// answers: "OK", or the error number.
func mysqlQueries(addr, sql string, n int) (map[string]int, error) {
	c, err := mysqltest.Dial(addr, mysqltest.Config{User: "app"})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	replies := map[string]int{}
	for range n {
		_, err := c.Query(sql)
		var se *mysqltest.ServerError
		switch {
		case err == nil:
			replies["OK"]++
		case errors.As(err, &se):
			replies[strconv.Itoa(int(se.Code))]++
		default:
			return replies, err
		}
	}
	return replies, nil
}

// signalRe reads the SIGNAL the mysql relay sends in place of a statement
// it fails.
var signalRe = regexp.MustCompile(`^\x03SIGNAL SQLSTATE '([0-9A-Z]{5})' SET MYSQL_ERRNO = ([0-9]+),`)

// startMySQLUpstream runs a fake MySQL server on loopback until the test
// ends, with the account "app" and no password. It raises the error a
// SIGNAL names, as a real server does, refuses with 1064 any statement
// that mentions "faulted", which a faulted statement must never reach,
// and answers everything else OK.
func startMySQLUpstream(t *testing.T) string {
	t.Helper()
	srv := &mysqltest.Server{Users: map[string]mysqltest.User{"app": {}}, Respond: func(cmd []byte) []byte {
		if m := signalRe.FindSubmatch(cmd); m != nil {
			n, _ := strconv.Atoi(string(m[2]))
			return mysqltest.Packets(1, mysqltest.Err(uint16(n), string(m[1]), "raised"))
		}
		if bytes.Contains(cmd, []byte("faulted")) {
			return mysqltest.Packets(1, mysqltest.Err(1064, "42000", "a faulted statement reached the server"))
		}
		return mysqltest.Packets(1, mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0))
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		if err := srv.Err(); err != nil {
			t.Error(err)
		}
	})
	return srv.Addr()
}

// startRedisUpstream runs a RESP server on loopback until the test ends.
// It answers every command +OK, except the unknown command snag.<nonce>
// the relay sends in place of a command it fails, which gets the error
// Redis sends for an unknown command (naming it).
func startRedisUpstream(t *testing.T) string {
	t.Helper()
	return startServer(t, func(c net.Conn) {
		r := resp.NewCommandReader(c)
		for {
			k, err := r.Next()
			if err != nil || k == resp.Inline {
				return
			}
			if k != resp.Multibulk {
				continue
			}
			reply := "+OK\r\n"
			if ok, err := r.ReadArg(); err != nil {
				return
			} else if ok && bytes.HasPrefix(r.Arg(0), []byte("snag.")) {
				reply = fmt.Sprintf("-ERR unknown command '%s', with args beginning with: \r\n", r.Arg(0))
			}
			if r.WriteRest(io.Discard) != nil {
				return
			}
			if _, err := io.WriteString(c, reply); err != nil {
				return
			}
		}
	})
}

// startEcho runs a TCP echo server on loopback until the test ends.
func startEcho(t *testing.T) string {
	t.Helper()
	return startServer(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
}

// startServer runs a TCP server on loopback that handles each connection
// with serve until the test ends.
func startServer(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					c.Close()
				}()
				serve(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// isolateHome points HOME and XDG_STATE_HOME at a fresh directory so that
// nothing reads or writes the real token file, and clears SNAG_*.
func isolateHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv(client.EnvAPI, "")
	t.Setenv(client.EnvToken, "")
	t.Setenv(client.EnvAPIHost, "")
	t.Setenv(envPrintToken, "")
	return dir
}

// result is the outcome of one in-process CLI execution.
type result struct {
	code           int
	stdout, stderr string
}

// runCLI executes snag in-process with args.
func runCLI(t *testing.T, args ...string) result {
	t.Helper()
	return runCLIInput(t, "", args...)
}

// runCLIInput executes snag in-process with args and stdin.
func runCLIInput(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	// A bound, so a command that should fail early but serves instead
	// (snag up) fails the test rather than hanging the package. The parent
	// is not t.Context(): some tests call this from their own goroutine.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code := execute(ctx, args, strings.NewReader(stdin), &out, &errb)
	if ctx.Err() != nil {
		t.Errorf("snag %s: still running after %v", strings.Join(args, " "), time.Minute)
	}
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

// mustCLI executes snag and fails the test unless it exits 0.
func mustCLI(t *testing.T, args ...string) string {
	t.Helper()
	r := runCLI(t, args...)
	if r.code != 0 {
		t.Fatalf("snag %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
	}
	return r.stdout
}

// startInstance boots an engine and API in-process for cfg (YAML) and
// points SNAG_API/SNAG_TOKEN at it. The instance is closed when the test
// ends.
func startInstance(t *testing.T, cfgYAML string) *instance {
	t.Helper()
	return startInstanceRoot(t, cfgYAML, nil)
}

// startInstanceRoot is startInstance with root as the files root (nil:
// none).
func startInstanceRoot(t *testing.T, cfgYAML string, root *os.Root) *instance {
	t.Helper()
	cfg, err := rules.Load([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := api.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	// The persistent CA of the test's state dir, read only by a proxy that
	// terminates client TLS, as for snag up.
	ca, _ := localCA(slog.New(slog.DiscardHandler))
	in, err := boot(context.Background(), bootOptions{cfg: cfg, listen: "127.0.0.1:0", token: tok, filesRoot: root, ca: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := in.close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	t.Setenv(client.EnvAPI, in.baseURL())
	t.Setenv(client.EnvToken, tok)
	return in
}

// checkGoroutines fails the test if goroutines started after the baseline
// do not exit within a few seconds.
func checkGoroutines(t *testing.T) {
	t.Helper()
	base := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			n := runtime.NumGoroutine()
			if n <= base {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("goroutine leak: %d running, baseline %d\n%s", n, base, buf)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}
