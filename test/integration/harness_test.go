//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// startTimeout bounds how long snag up may take to print its API line.
const startTimeout = 15 * time.Second

// stopTimeout bounds a graceful shutdown before the process is killed.
const stopTimeout = 10 * time.Second

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// snagProc is a running "snag up" started by a test.
type snagProc struct {
	t      testing.TB
	cmd    *exec.Cmd
	PID    int
	API    string // http://127.0.0.1:port
	Token  string
	State  string // XDG_STATE_HOME of the process
	Client *client.Client
	stdout *syncBuffer
	stderr *syncBuffer
	done   chan struct{}
	err    error // from Wait, valid after done is closed
	once   sync.Once
}

// baseEnv returns the environment for snag processes: the test's own
// environment without any SNAG_* variable, with HOME and XDG_STATE_HOME
// pointing into dir.
func baseEnv(dir string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, "SNAG_"), k == "HOME", k == "XDG_STATE_HOME":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "HOME="+dir, "XDG_STATE_HOME="+filepath.Join(dir, "state"))
}

// startSnag writes cfg to a temp file and runs "snag up -c FILE --api
// 127.0.0.1:0 --no-ui ARGS...". It returns once the control API is up. The
// process is stopped (SIGTERM, then SIGKILL) when the test ends.
func startSnag(t testing.TB, cfg string, args ...string) *snagProc {
	t.Helper()
	return startSnagIn(t, t.TempDir(), cfg, args...)
}

// startSnagIn is startSnag with dir as the process's home (its state
// directory is dir/state), for tests that prepare files there first.
func startSnagIn(t testing.TB, dir, cfg string, args ...string) *snagProc {
	t.Helper()
	path := filepath.Join(dir, "snag.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	full := append([]string{"up", "-c", path, "--api", "127.0.0.1:0", "--no-ui"}, args...)
	cmd := exec.Command(snagBin, full...)
	cmd.Env = baseEnv(dir)
	p := &snagProc{t: t, cmd: cmd, State: filepath.Join(dir, "state"), stdout: &syncBuffer{}, stderr: &syncBuffer{}, done: make(chan struct{})}
	pr, pw := io.Pipe()
	cmd.Stdout = io.MultiWriter(p.stdout, pw)
	cmd.Stderr = p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start snag: %v", err)
	}
	p.PID = cmd.Process.Pid
	go func() {
		p.err = cmd.Wait()
		pw.Close()
		close(p.done)
	}()
	t.Cleanup(p.Stop)

	apiLine := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(pr)
		sent := false
		for sc.Scan() {
			if line := sc.Text(); !sent && strings.HasPrefix(line, "API: ") {
				apiLine <- strings.TrimSpace(strings.TrimPrefix(line, "API: "))
				sent = true
			}
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	select {
	case p.API = <-apiLine:
	case <-p.done:
		t.Fatalf("snag up exited early: %v\nstdout:\n%s\nstderr:\n%s", p.err, p.stdout, p.stderr)
	case <-time.After(startTimeout):
		t.Fatalf("snag up did not print its API line within %s\nstdout:\n%s\nstderr:\n%s", startTimeout, p.stdout, p.stderr)
	}
	tok, err := os.ReadFile(filepath.Join(p.State, "snag", "token"))
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	p.Token = strings.TrimSpace(string(tok))
	c, err := client.New(p.API, p.Token)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p.Client = c
	return p
}

// Stop ends the process: SIGTERM, then SIGKILL after stopTimeout. It
// reports a non-zero exit of a graceful shutdown as a test error.
func (p *snagProc) Stop() {
	p.once.Do(func() {
		select {
		case <-p.done:
			return
		default:
		}
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
			if p.err != nil {
				p.t.Errorf("snag up (pid %d) exited with %v after SIGTERM\nstderr:\n%s", p.PID, p.err, p.stderr)
			}
		case <-time.After(stopTimeout):
			_ = p.cmd.Process.Kill()
			<-p.done
			p.t.Errorf("snag up (pid %d) did not stop within %s of SIGTERM; killed\nstderr:\n%s", p.PID, stopTimeout, p.stderr)
		}
	})
}

// Stderr returns what the process wrote to stderr so far.
func (p *snagProc) Stderr() string { return p.stderr.String() }

// Addr returns the bound address of proxy name.
func (p *snagProc) Addr(name string) string {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := p.Client.Proxy(ctx, name)
	if err != nil {
		p.t.Fatalf("proxy %s: %v", name, err)
	}
	if !v.Status.Listening || v.Status.Addr == "" {
		p.t.Fatalf("proxy %s is not listening: %+v", name, v.Status)
	}
	return v.Status.Addr
}

// CLI runs a snag client command against this process and returns its
// stdout. It fails the test when the command fails.
func (p *snagProc) CLI(args ...string) string {
	p.t.Helper()
	out, errOut, err := p.TryCLI(args...)
	if err != nil {
		p.t.Fatalf("snag %s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, out, errOut)
	}
	return out
}

// TryCLI runs a snag client command and returns stdout, stderr and the
// exit error.
func (p *snagProc) TryCLI(args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, snagBin, args...)
	cmd.Env = append(baseEnv(filepath.Dir(p.State)), "SNAG_API="+p.API, "SNAG_TOKEN="+p.Token)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.String(), errOut.String(), err
}

// ctxFor returns a context bounded by d that is cancelled when the test ends.
func ctxFor(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// exitCode returns the exit status of a finished command (or -1).
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// runSnagOnce runs snag with args (not as a client) and returns its exit
// code and combined output. It fails the test if snag runs longer than
// timeout, which the refusal tests use to catch a missing refusal.
func runSnagOnce(t testing.TB, timeout time.Duration, env []string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(snagBin, args...)
	cmd.Env = env
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return exitCode(err), out.String()
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("snag %s still running after %s (expected it to exit); output:\n%s", strings.Join(args, " "), timeout, out.String())
		return 0, ""
	}
}

// tcpEcho is an upstream that echoes every byte back.
type tcpEcho struct {
	ln    net.Listener
	conns atomic.Int64
	wg    sync.WaitGroup
	mu    sync.Mutex
	open  map[net.Conn]struct{}
}

// startEcho starts a TCP echo server on 127.0.0.1:0.
func startEcho(t testing.TB) *tcpEcho {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &tcpEcho{ln: ln, open: map[net.Conn]struct{}{}}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.conns.Add(1)
			e.mu.Lock()
			e.open[c] = struct{}{}
			e.mu.Unlock()
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				_, _ = io.Copy(c, c)
				c.Close()
				e.mu.Lock()
				delete(e.open, c)
				e.mu.Unlock()
			}()
		}
	}()
	t.Cleanup(e.Close)
	return e
}

// Addr returns the listen address.
func (e *tcpEcho) Addr() string { return e.ln.Addr().String() }

// Close stops the server and closes every connection.
func (e *tcpEcho) Close() {
	e.ln.Close()
	e.mu.Lock()
	for c := range e.open {
		c.Close()
	}
	e.mu.Unlock()
	e.wg.Wait()
}

// pgDSN returns SNAG_TEST_PG_DSN or skips the test.
func pgDSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start prints one)")
	}
	return dsn
}

// within reports an error when d is outside [lo, hi].
func within(t testing.TB, what string, d, lo, hi time.Duration) {
	t.Helper()
	if d < lo || d > hi {
		t.Errorf("%s took %s, want between %s and %s", what, d.Round(time.Millisecond), lo, hi)
	}
}

// yamlf is fmt.Sprintf, named for readability of config templates.
func yamlf(format string, args ...any) string { return fmt.Sprintf(format, args...) }
