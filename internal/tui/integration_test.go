package tui

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

const integrationToken = "tui-integration-token-0123456789-abcdef"

// checkGoroutines fails the test if goroutines started during it are
// still running shortly after it ends. Register it first so that it runs
// after every other cleanup.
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

// isolateHome points every state/home directory at a temp dir, so no
// token file is ever read from or written to the real home.
func isolateHome(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(d, "state"))
	t.Setenv("HOME", d)
	t.Setenv("TMPDIR", t.TempDir())
}

// echoServer runs a TCP echo server on loopback and returns its address.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					c.Close()
				}()
				_, _ = io.Copy(c, c)
			})
		}
	})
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

// harness is a real engine with a tcp proxy, the real control API on
// 127.0.0.1:0 and a client.
type harness struct {
	t        *testing.T
	eng      *engine.Engine
	srv      *api.Server
	c        *client.Client
	shutOnce sync.Once
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	isolateHome(t)
	up := echoServer(t)
	doc := `version: 1
seed: 7
proxies:
  - name: db
    protocol: tcp
    listen: 127.0.0.1:0
    upstream: ` + up + `
rules:
  - name: slow
    proxy: db
    actions:
      - latency: { ms: 100 }
  - name: sometimes
    proxy: db
    trigger: { percent: 10 }
    actions:
      - reset_peer: { after_ms: 50 }
`
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	eng, err := engine.New(cfg, engine.Options{Logger: logger, ShutdownGrace: 100 * time.Millisecond, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(eng, api.Options{Listen: "127.0.0.1:0", Token: integrationToken, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, eng: eng, srv: srv}
	t.Cleanup(h.shutdown)
	c, err := client.New("http://"+addr, integrationToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	h.c = c
	return h
}

func (h *harness) shutdown() {
	h.shutOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.srv.Shutdown(ctx); err != nil {
			h.t.Errorf("shutdown: %v", err)
		}
	})
}

// dial opens and closes one connection through proxy db.
func (h *harness) dial() {
	h.t.Helper()
	var addr string
	for _, st := range h.eng.Status() {
		if st.Name == "db" {
			addr = st.Addr
		}
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	_, _ = io.ReadFull(c, buf)
	c.Close()
}

// drive runs cmd and every command its messages lead to, feeding each
// message to the model, as the Bubble Tea runtime would (sequentially).
func drive(t *testing.T, m *model, cmd tea.Cmd) {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 1000 {
			t.Fatal("command loop does not settle")
		}
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		default:
			_, next := m.Update(msg)
			queue = append(queue, next)
		}
	}
}

// press sends a key and drives what it starts.
func press(t *testing.T, m *model, k string) {
	t.Helper()
	_, cmd := m.Update(kp(k))
	drive(t, m, cmd)
}

func liveModel(t *testing.T, h *harness) (*model, *int) {
	t.Helper()
	m := newModel(t.Context(), h.c, modelOptions{
		getenv: noEnv,
		schedule: func(_ time.Duration, msg tea.Msg) tea.Cmd {
			return func() tea.Msg { return msg }
		},
	})
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	st, err := h.c.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	m.applyState(st)
	drive(t, m, m.Init())
	patches := new(int)
	m.onPatch = func(string, map[string]any) { *patches++ }
	return m, patches
}

func TestIntegrationAgainstRealAPI(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	ctx := t.Context()
	m, patches := liveModel(t, h)
	if m.ruleName != "slow" || m.proxyName != "db" {
		t.Fatalf("selection %q/%q", m.proxyName, m.ruleName)
	}

	// Toggle the selected rule off and on.
	press(t, m, "space")
	if r, err := h.c.Rule(ctx, "slow"); err != nil || r.Enabled {
		t.Fatalf("after toggle: %+v %v", r, err)
	}
	press(t, m, "space")
	if r, _ := h.c.Rule(ctx, "slow"); !r.Enabled {
		t.Fatal("rule not re-enabled")
	}

	// Three slider presses become one PATCH with the final value.
	var last tea.Cmd
	for range 3 {
		_, last = m.Update(kp("+"))
	}
	drive(t, m, last)
	if *patches != 1 {
		t.Errorf("%d patches for three presses", *patches)
	}
	r, err := h.c.Rule(ctx, "slow")
	if err != nil || r.Actions[0].Latency.MS != 130 {
		t.Fatalf("latency after slider: %+v %v", r, err)
	}
	if m.pend["slow"].state != pendApplied {
		t.Errorf("pending state %v", m.pend["slow"].state)
	}
	// Shift steps ten at a time.
	_, last = m.Update(kp("_"))
	drive(t, m, last)
	if r, _ := h.c.Rule(ctx, "slow"); r.Actions[0].Latency.MS != 30 {
		t.Fatalf("latency after shift step: %v", r.Actions[0].Latency.MS)
	}

	// The trigger knob of the percent rule.
	press(t, m, "j")
	if m.ruleName != "sometimes" {
		t.Fatalf("selected %q", m.ruleName)
	}
	press(t, m, "tab") // reset_peer.after_ms -> trigger.percent
	_, last = m.Update(kp(">"))
	drive(t, m, last)
	if r, _ := h.c.Rule(ctx, "sometimes"); r.Trigger.Percent == nil || *r.Trigger.Percent != 20 {
		t.Fatalf("percent after slider: %+v", r.Trigger)
	}
	// Past the limit, the server is never asked for an invalid value.
	for range 10 {
		_, last = m.Update(kp(">"))
		drive(t, m, last)
	}
	if r, _ := h.c.Rule(ctx, "sometimes"); *r.Trigger.Percent != 100 {
		t.Fatalf("percent clamps at 100: %v", *r.Trigger.Percent)
	}

	// Panic on and off.
	press(t, m, "P")
	if st, _ := h.c.State(ctx); !st.Panic || !m.panic {
		t.Fatal("panic not on")
	}
	press(t, m, "P")
	if st, _ := h.c.State(ctx); st.Panic || m.panic {
		t.Fatal("panic not off")
	}

	// Add a rule from a network preset.
	press(t, m, "n")
	if m.mode != modePresetPick {
		t.Fatalf("mode %d, status %q", m.mode, m.status)
	}
	first := m.presets[0]
	press(t, m, "enter")
	if m.mode != modeProxyPick || m.proxyChoices[m.pickIdx] != "db" {
		t.Fatalf("proxy pick %v", m.proxyChoices)
	}
	press(t, m, "enter")
	press(t, m, "ctrl+u")
	typeText(m, "net-preset")
	press(t, m, "enter")
	typeText(m, "10m")
	press(t, m, "enter")
	nr, err := h.c.Rule(ctx, "net-preset")
	if err != nil || !nr.Enabled || nr.Proxy != "db" || len(nr.Actions) != 1 || nr.Actions[0].Profile == nil || nr.Actions[0].Profile.Name != first.name {
		t.Fatalf("preset rule %+v %v (status %q)", nr, err, m.status)
	}
	if m.ruleName != "net-preset" || m.ruleByName("net-preset") == nil {
		t.Errorf("new rule not selected: %q", m.ruleName)
	}
	if nr.ExpiresAt == nil || nr.TTL != nil {
		t.Fatalf("preset rule with a ttl: expires_at %v ttl %v", nr.ExpiresAt, nr.TTL)
	}
	if left := time.Until(nr.ExpiresAt.Time()); left < 9*time.Minute || left > 10*time.Minute+time.Second {
		t.Errorf("deadline %v away", left)
	}
	if out := view(m); !regexp.MustCompile(`net-preset.* exp (9m5\ds|10m0s)`).MatchString(out) {
		t.Errorf("no countdown on the rule:\n%s", out)
	}

	// An edit the server rejects shows its field path.
	bad := []byte("name: net-preset\nproxy: db\nenabled: true\nactions:\n  - latency: { ms: -5 }\n")
	_, cmd := m.Update(editorDoneMsg{rule: "net-preset", data: bad, orig: []byte("x")})
	drive(t, m, cmd)
	if m.mode != modeEditErrors || !strings.Contains(strings.Join(m.editErrs, "\n"), "actions[0].latency.ms") {
		t.Fatalf("edit errors %v (status %q)", m.editErrs, m.status)
	}
	m.mode = modeNormal
	good := []byte("name: net-preset\nproxy: db\nenabled: true\nactions:\n  - latency: { ms: 7 }\n")
	_, cmd = m.Update(editorDoneMsg{rule: "net-preset", data: good, orig: []byte("x")})
	drive(t, m, cmd)
	if r, err := h.c.Rule(ctx, "net-preset"); err != nil || r.Actions[0].Latency == nil || r.Actions[0].Latency.MS != 7 {
		t.Fatalf("edited rule %+v %v (status %q)", r, err, m.status)
	}

	// Delete it.
	press(t, m, "d")
	press(t, m, "y")
	if _, err := h.c.Rule(ctx, "net-preset"); !client.IsNotFound(err) {
		t.Fatalf("rule not deleted: %v", err)
	}

	// Export the running config.
	out := filepath.Join(t.TempDir(), "export.yaml")
	press(t, m, "s")
	press(t, m, "ctrl+u")
	typeText(m, out)
	press(t, m, "enter")
	data, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(data), "name: sometimes") {
		t.Fatalf("export %q %v (status %q)", data, err, m.status)
	}

	// Events reach the log through a backfill.
	h.dial()
	time.Sleep(50 * time.Millisecond)
	drive(t, m, m.fetchLog(m.logFilter, m.lastSeq, false))
	if !strings.Contains(view(m), "open ") {
		t.Errorf("connection events not in the log:\n%s", view(m))
	}

	// Reset disables every rule.
	press(t, m, "r")
	press(t, m, "y")
	rs, err := h.c.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Enabled {
			t.Errorf("rule %s still enabled after reset", r.Name)
		}
	}
	if m.ruleByName("slow").Enabled {
		t.Error("model not refreshed after reset")
	}
}

// syncBuffer is an io.Writer safe for the renderer goroutine.
type syncBuffer struct {
	mu sync.Mutex
	n  int
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.n += len(p)
	b.mu.Unlock()
	return len(p), nil
}

func (b *syncBuffer) written() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.n
}

// headless runs the full program on a pipe; seen receives every batch
// the model gets.
//
// The input is an OS pipe (an *os.File, like a terminal) so that a child
// process started with tea.ExecProcess inherits it directly.
func headless(t *testing.T, ctx context.Context, c *client.Client, getenv func(string) string, probe func(*model)) (input *os.File, out *syncBuffer, seen chan batchMsg, done chan error) {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pw.Close(); pr.Close() })
	out = &syncBuffer{}
	seen = make(chan batchMsg, 1024)
	done = make(chan error, 1)
	go func() {
		done <- run(ctx, c, runOptions{
			input: pr, output: out, env: []string{"TERM=xterm-256color"},
			width: 100, height: 30, noSignals: true, getenv: getenv,
			backoffMin: 20 * time.Millisecond, backoffMax: 100 * time.Millisecond,
			filter: func(tm tea.Model, msg tea.Msg) tea.Msg {
				// The filter runs on the event loop, like Update, so the
				// model can be inspected here without a race.
				if mm, ok := tm.(*model); ok && probe != nil {
					probe(mm)
				}
				if b, ok := msg.(batchMsg); ok {
					select {
					case seen <- b:
					default:
					}
				}
				return msg
			},
		})
	}()
	return pw, out, seen, done
}

// waitBatch waits for a batch satisfying ok.
func waitBatch(t *testing.T, seen chan batchMsg, what string, ok func(batchMsg) bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case b := <-seen:
			if ok(b) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func waitDone(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	return nil
}

func TestProgramHeadlessQuit(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	views := make(chan string, 1)
	in, out, seen, done := headless(t, t.Context(), h.c, func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	}, func(m *model) {
		select {
		case views <- m.View().Content:
		default:
		}
	})
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	h.dial()
	waitBatch(t, seen, "an event frame", func(b batchMsg) bool { return len(b.events) > 0 })
	waitBatch(t, seen, "a stats frame", func(b batchMsg) bool { return b.stats != nil })
	if _, err := in.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run after q: %v", err)
	}
	if out.written() == 0 {
		t.Error("nothing rendered")
	}
	select {
	case v := <-views:
		assertNoColor(t, v) // NO_COLOR=1 in the program's environment
	default:
		t.Error("no view captured")
	}
	in.Close()
}

func TestProgramReconnectsAndCancels(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, _, seen, done := headless(t, ctx, h.c, noEnv, nil)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	// The server goes away: the UI reports it and keeps retrying.
	h.shutdown()
	waitBatch(t, seen, "a disconnect", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connDown })
	waitBatch(t, seen, "a retry", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connConnecting })
	cancel()
	if err := waitDone(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run after cancel: %v", err)
	}
}

func TestRunUnreachableAPI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	c, err := client.New("http://"+addr, integrationToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = Run(t.Context(), c)
	if err == nil || !strings.Contains(err.Error(), "cannot reach the control API") {
		t.Fatalf("Run: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Run(ctx, c); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run with a cancelled context: %v", err)
	}
	if err := Run(t.Context(), nil); err == nil {
		t.Fatal("nil client accepted")
	}
}

// TestProgramEditorRoundTrip runs a real "editor" (a shell script that
// edits the file) through tea.ExecProcess and checks the rule was PUT and
// the temporary files are gone.
func TestProgramEditorRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	checkGoroutines(t)
	h := newHarness(t)
	script := filepath.Join(t.TempDir(), "edit.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsed -i.bak 's/ms: 100/ms: 345/' \"$1\" && rm -f \"$1.bak\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"VISUAL": sh + " " + script}
	in, _, seen, done := headless(t, t.Context(), h.c, func(k string) string { return env[k] }, nil)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	if _, err := in.Write([]byte("e")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		r, err := h.c.Rule(t.Context(), "slow")
		if err == nil && r.Actions[0].Latency != nil && r.Actions[0].Latency.MS == 345 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rule not edited: %+v %v", r, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := in.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "snag-edit-*")); len(left) != 0 {
		t.Errorf("edit files left behind: %v", left)
	}
}

func TestRunWrongToken(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	c, err := client.New(h.c.BaseURL(), "wrong-token-0123456789-abcdefghijkl")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = Run(t.Context(), c)
	if !client.IsUnauthorized(err) || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("Run with a wrong token: %v", err)
	}
}

// TestProgramReconnectsToRestartedServer replaces the whole server (a new
// engine and API on the same address, so versions and event sequence
// numbers start again) and checks the running UI reconnects and shows the
// new server's rules and events.
func TestProgramReconnectsToRestartedServer(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	addr := strings.TrimPrefix(h.c.BaseURL(), "http://")
	var mu sync.Mutex
	var rulesSeen []string
	var logSeen string
	probe := func(m *model) {
		mu.Lock()
		defer mu.Unlock()
		rulesSeen = rulesSeen[:0]
		for _, r := range m.rules {
			rulesSeen = append(rulesSeen, r.Name)
		}
		logSeen = view(m)
	}
	in, _, seen, done := headless(t, t.Context(), h.c, noEnv, probe)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	h.shutdown()
	waitBatch(t, seen, "a disconnect", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connDown })

	up := echoServer(t)
	cfg, err := rules.Load([]byte("version: 1\nproxies:\n  - name: db\n    protocol: tcp\n    listen: 127.0.0.1:0\n    upstream: " + up +
		"\nrules:\n  - name: fresh\n    proxy: db\n    actions:\n      - latency: { ms: 1 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	eng, err := engine.New(cfg, engine.Options{Logger: logger, ShutdownGrace: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	var srv *api.Server
	deadline := time.Now().Add(5 * time.Second)
	for {
		srv, err = api.New(eng, api.Options{Listen: addr, Token: integrationToken, Logger: logger})
		if err == nil {
			if _, err = srv.Start(t.Context()); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Skipf("cannot rebind %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	waitBatch(t, seen, "the stream live again", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	// Traffic on the new server reaches the log.
	var paddr string
	for _, st := range eng.Status() {
		paddr = st.Addr
	}
	if c, err := net.DialTimeout("tcp", paddr, 5*time.Second); err == nil {
		c.Close()
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		ok := slices.Equal(rulesSeen, []string{"fresh"}) && strings.Contains(logSeen, "open  db")
		got, lg := slices.Clone(rulesSeen), logSeen
		mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("new server not shown: rules %v\n%s", got, lg)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := in.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run: %v", err)
	}
}
