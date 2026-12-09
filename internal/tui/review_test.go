package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

// TestStaleStateFrameIsNotARestart: the stream polls the server's version
// (every 250 ms) and the pump batches frames for 50 ms, so a state frame
// can arrive after a REST state that is already newer. That is not a
// restart: the log, sequence and pending edits must survive.
func TestStaleStateFrameIsNotARestart(t *testing.T) {
	m, _ := testModel(t)
	m.Update(batchMsg{conn: &connStatus{phase: connLive}, state: &stateFrame{version: 7}})
	m.stateBusy = false
	m.Update(batchMsg{events: []client.Event{{Seq: 1, Kind: client.KindPass, Path: "/kept"}, {Seq: 2, Kind: client.KindPass}}})
	m.pend["flaky"] = &pending{actions: true, gen: 2}
	// A REST state (after deleting a rule, say) is already at version 9.
	st := sampleState()
	st.Version = 9
	m.Update(stateMsg{st: st})
	if m.version != 9 {
		t.Fatalf("version %d", m.version)
	}
	// The frame for version 8, polled before that, arrives now.
	m.Update(batchMsg{state: &stateFrame{version: 8}})
	if m.log.len() != 2 || m.lastSeq != 2 || m.pend["flaky"] == nil {
		t.Fatalf("stale frame taken for a restart: %d events, lastSeq %d, pend %v", m.log.len(), m.lastSeq, m.pend)
	}
	if !strings.Contains(view(m), "/kept") {
		t.Error("log wiped")
	}
	if strings.Contains(m.status, "restarted") {
		t.Errorf("status %q", m.status)
	}
}

// TestQuitFlushesSliderEdits: a slider value set less than the debounce
// interval before quitting still reaches the server, including one queued
// behind a PATCH in flight.
func TestQuitFlushesSliderEdits(t *testing.T) {
	m, ticks := testModel(t)
	var patches []map[string]any
	m.onPatch = func(_ string, p map[string]any) { patches = append(patches, p) }
	m.Update(kp("+"))
	_, cmd := m.Update(kp("q"))
	if isQuit(cmd) || cmd == nil {
		t.Fatal("q dropped the pending slider value")
	}
	if len(patches) != 1 || patches[0]["actions"].([]client.Action)[0].Delay.MS != 3010 {
		t.Fatalf("patches %v", patches)
	}
	// The debounce tick arriving now does not send it again.
	if _, cmd := m.Update(ticks.msgs[0]); cmd != nil {
		t.Error("tick after the quit flush sent another PATCH")
	}
	r := sampleState().Rules[0]
	r.Actions[0].Delay.MS = 3010
	if _, cmd := m.Update(patchMsg{rule: r.Name, gen: 1, r: &r}); !isQuit(cmd) {
		t.Fatal("no quit after the last PATCH returned")
	}

	// In flight plus a newer local value.
	m, ticks = testModel(t)
	patches = nil
	m.onPatch = func(_ string, p map[string]any) { patches = append(patches, p) }
	m.Update(kp("+"))
	m.Update(ticks.msgs[0]) // PATCH 1 (3010) in flight
	m.Update(kp("+"))       // 3020, its tick not yet delivered
	if _, cmd := m.Update(kp("q")); isQuit(cmd) {
		t.Fatal("quit with an edit queued behind a PATCH in flight")
	}
	if len(patches) != 1 {
		t.Fatalf("sent %d patches while one is in flight", len(patches))
	}
	r.Actions[0].Delay.MS = 3010
	_, cmd = m.Update(patchMsg{rule: r.Name, gen: 1, r: &r})
	if isQuit(cmd) || len(patches) != 2 || patches[1]["actions"].([]client.Action)[0].Delay.MS != 3020 {
		t.Fatalf("queued value not sent before quitting: %d patches", len(patches))
	}
	// A failing last PATCH still quits.
	if _, cmd := m.Update(patchMsg{rule: r.Name, gen: 2, err: &client.APIError{Status: 503, Message: "busy"}}); !isQuit(cmd) {
		t.Fatal("no quit after the last PATCH failed")
	}

	// A second q, or the grace timeout, quits at once.
	m, _ = testModel(t)
	m.Update(kp("+"))
	m.Update(kp("q"))
	if _, cmd := m.Update(kp("q")); !isQuit(cmd) {
		t.Error("second q did not quit")
	}
	m, _ = testModel(t)
	m.Update(kp("+"))
	m.Update(kp("ctrl+c"))
	if _, cmd := m.Update(quitTimeoutMsg{}); !isQuit(cmd) {
		t.Error("grace timeout did not quit")
	}
	// Nothing pending: q quits immediately.
	m, _ = testModel(t)
	if _, cmd := m.Update(kp("q")); !isQuit(cmd) {
		t.Error("q with nothing pending did not quit")
	}
}

// TestCombiningMarkFloodIsBounded: a name of one base character and
// thousands of combining marks is one cell wide, so width-based
// truncation alone would keep all of it.
func TestCombiningMarkFloodIsBounded(t *testing.T) {
	flood := "a" + strings.Repeat("́", 10000) + "b" + strings.Repeat("⃝", 10000)
	out := fit(flood, 10)
	if n := utf8.RuneCountInString(out); n > 10+2*maxMarks {
		t.Fatalf("%d runes survive in 10 cells", n)
	}
	if !strings.HasPrefix(out, "á") || !strings.Contains(out, "b") {
		t.Errorf("base characters lost: %q", out)
	}
	// Ordinary accented text is untouched.
	if got := clean("étẹ̀"); got != "étẹ̀" {
		t.Errorf("clean %q", got)
	}
}

// TestEventBodiesAreNotRetained: captured bodies (up to log.max_body_bytes
// each, 64 MiB at most) are never drawn, so they must not be kept in the
// pump's inbox or the log ring.
func TestEventBodiesAreNotRetained(t *testing.T) {
	c, err := client.New("http://127.0.0.1:9", unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := newPump(c, func(tea.Msg) {})
	big := strings.Repeat("x", 1<<16)
	p.ingest(client.Frame{Type: client.FrameEvent, Event: &client.Event{Seq: 1, Body: &client.BodyDiff{Before: big, After: big}}})
	b, _ := p.take()
	if len(b.events) != 1 || b.events[0].Body != nil {
		t.Fatalf("inbox kept the body: %+v", b.events)
	}
	m, _ := testModel(t)
	m.Update(batchMsg{events: []client.Event{{Seq: 1, Body: &client.BodyDiff{Before: big}}}})
	m.Update(logMsg{events: []client.Event{{Seq: 2, Body: &client.BodyDiff{After: big}}}})
	for i := range m.log.len() {
		if m.log.at(i).Body != nil {
			t.Errorf("log entry %d kept its body", i)
		}
	}
}

// TestRetryAfterIsHonoured: a 429 on the stream's upgrade waits at least
// the server's Retry-After before the next attempt.
func TestRetryAfterIsHonoured(t *testing.T) {
	p := &pump{backoffMin: 10 * time.Millisecond, backoffMax: 50 * time.Millisecond}
	if d := p.retryDelay(20*time.Millisecond, &client.APIError{Status: 429, RetryAfter: 3 * time.Second}); d != 3*time.Second {
		t.Errorf("delay %v", d)
	}
	if d := p.retryDelay(20*time.Millisecond, &client.APIError{Status: 429, RetryAfter: time.Hour}); d != maxRetryAfter {
		t.Errorf("delay %v not capped", d)
	}
	if d := p.retryDelay(20*time.Millisecond, &client.APIError{Status: 503}); d != 20*time.Millisecond {
		t.Errorf("delay %v", d)
	}
}

// TestStreamBackoffOnHTTPErrors runs the pump against a server whose
// event stream answers 401, 429 (with Retry-After), 503 and 421: every
// failure is reported with its status, attempts stay bounded and a
// Retry-After holds off the next attempt.
func TestStreamBackoffOnHTTPErrors(t *testing.T) {
	for _, tc := range []struct {
		status     int
		retryAfter string
		maxCalls   int64
	}{
		{401, "", 12},
		{429, "1", 2},
		{503, "", 12},
		{421, "", 12},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"error":"no \u001b[2J way"}`)
			}))
			defer srv.Close()
			c, err := client.New(srv.URL, unitToken)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var mu sync.Mutex
			var downs []connStatus
			p := newPump(c, func(m tea.Msg) {
				if b, ok := m.(batchMsg); ok && b.conn != nil && b.conn.phase == connDown {
					mu.Lock()
					downs = append(downs, *b.conn)
					mu.Unlock()
				}
			})
			p.backoffMin, p.backoffMax = 10*time.Millisecond, 100*time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), 900*time.Millisecond)
			defer cancel()
			p.run(ctx)
			if n := calls.Load(); n < 1 || n > tc.maxCalls {
				t.Errorf("%d attempts in 0.9s", n)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(downs) == 0 || !strings.Contains(downs[0].err, strconv.Itoa(tc.status)) {
				t.Fatalf("outage not reported with its status: %+v", downs)
			}
			m, _ := testModel(t)
			m.Update(batchMsg{conn: &downs[0]})
			out := view(m)
			assertPlain(t, "disconnected view", out)
			if !strings.Contains(out, "disconnected — retrying") {
				t.Errorf("view:\n%s", out)
			}
		})
	}
}

// TestOverlaysScroll: the help overlay (and a long list of validation
// errors) is taller than a 30-row terminal; every line must be reachable
// from the keyboard.
func TestOverlaysScroll(t *testing.T) {
	m, _ := testModel(t)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(kp("?"))
	if strings.Contains(view(m), "quit") {
		t.Skip("the help fits; nothing to scroll")
	}
	for range 40 {
		m.Update(kp("down"))
	}
	out := view(m)
	if !strings.Contains(out, "q/ctrl+c") || !strings.Contains(out, "Log kinds") {
		t.Fatalf("end of the help unreachable:\n%s", out)
	}
	m.Update(kp("home"))
	if !strings.Contains(view(m), "select the previous proxy") {
		t.Error("home did not return to the top")
	}
	m.Update(kp("esc"))
	if m.mode != modeNormal {
		t.Fatal("esc did not close the help")
	}
	// Edit errors.
	var errs []string
	for i := range 60 {
		errs = append(errs, fmt.Sprintf("actions[%d].delay.ms: must be 0..3600000", i))
	}
	m.showEditErrors("flaky", []byte("x"), errs)
	if strings.Contains(view(m), "actions[59]") {
		t.Fatal("60 errors fit; test is wrong")
	}
	m.Update(kp("end"))
	if out := view(m); !strings.Contains(out, "actions[59]") {
		t.Fatalf("last error unreachable:\n%s", out)
	}
	m.Update(kp("esc"))
	if m.mode != modeNormal {
		t.Error("esc did not close the errors")
	}
}

// TestSliderKeepsOtherActionsAgainstRealAPI moves knobs of a rule with
// several actions and a counting trigger on a real server: the merge
// patch replaces the actions array whole, so every other action and
// every other field must come back unchanged.
func TestSliderKeepsOtherActionsAgainstRealAPI(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	ctx := t.Context()
	n := int64(3)
	_, err := h.c.AddRule(ctx, client.Rule{Name: "multi", Proxy: "db", Enabled: true,
		Trigger: client.Trigger{EveryNth: &n}, Scope: client.ScopeConnection,
		Match: client.Match{Direction: client.DirectionUp},
		Actions: []client.Action{
			{Latency: &client.LatencyAction{MS: 50, JitterMS: 5, Dist: client.DistNormal, Direction: client.DirectionUp}},
			{Bandwidth: &client.BandwidthAction{Kbps: 500, Direction: client.DirectionDown}},
			{Slicer: &client.SlicerAction{AvgBytes: 64, VarBytes: 8, DelayUS: 100}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	m, patches := liveModel(t, h)
	for m.ruleName != "multi" {
		before := m.ruleName
		press(t, m, "down")
		if m.ruleName == before {
			t.Fatalf("rule multi not reachable (at %q)", before)
		}
	}
	// Knobs: latency.ms, latency.jitter_ms, bandwidth.kbps, slicer.avg_bytes,
	// slicer.delay_us, trigger.every_nth.
	press(t, m, "tab")
	press(t, m, "tab")
	press(t, m, "+")
	press(t, m, "+")
	// liveModel delivers each debounce tick at once: one PATCH per press.
	if *patches != 2 {
		t.Errorf("%d patches", *patches)
	}
	r, err := h.c.Rule(ctx, "multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Actions) != 3 || r.Actions[1].Bandwidth == nil || r.Actions[1].Bandwidth.Kbps != 600 ||
		r.Actions[1].Bandwidth.Direction != client.DirectionDown {
		t.Fatalf("bandwidth not patched: %+v", r.Actions)
	}
	if l := r.Actions[0].Latency; l == nil || l.MS != 50 || l.JitterMS != 5 || l.Dist != client.DistNormal || l.Direction != client.DirectionUp {
		t.Errorf("latency changed: %+v", r.Actions[0].Latency)
	}
	if s := r.Actions[2].Slicer; s == nil || s.AvgBytes != 64 || s.VarBytes != 8 || s.DelayUS != 100 {
		t.Errorf("slicer changed: %+v", r.Actions[2].Slicer)
	}
	if r.Trigger.EveryNth == nil || *r.Trigger.EveryNth != 3 || r.Scope != client.ScopeConnection || r.Match.Direction != client.DirectionUp || !r.Enabled {
		t.Errorf("rule fields changed: %+v", r)
	}
	// The trigger knob patches only the trigger.
	press(t, m, "shift+tab")
	press(t, m, "shift+tab")
	press(t, m, "shift+tab") // wraps to trigger.every_nth
	press(t, m, "+")
	r, err = h.c.Rule(ctx, "multi")
	if err != nil {
		t.Fatal(err)
	}
	if r.Trigger.EveryNth == nil || *r.Trigger.EveryNth != 4 || len(r.Actions) != 3 || r.Actions[1].Bandwidth.Kbps != 600 {
		t.Fatalf("trigger patch: %+v %+v", r.Trigger, r.Actions)
	}
}

// TestProgramEditorFailureCleansUp: an editor that exits non-zero leaves
// the rule untouched, reports the failure and removes its files.
func TestProgramEditorFailureCleansUp(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	checkGoroutines(t)
	h := newHarness(t)
	script := filepath.Join(t.TempDir(), "edit.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsed -i 's/ms: 100/ms: 999/' \"$1\"\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"EDITOR": sh + " " + script}
	var mu sync.Mutex
	var status string
	probe := func(m *model) {
		mu.Lock()
		status = m.status
		mu.Unlock()
	}
	in, _, seen, done := headless(t, t.Context(), h.c, func(k string) string { return env[k] }, probe)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	if _, err := in.Write([]byte("e")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		s := status
		mu.Unlock()
		if strings.Contains(s, "exit status 3") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("editor failure not reported: %q", s)
		}
		// Keep messages flowing so the probe runs.
		if _, err := in.Write([]byte("f")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if r, err := h.c.Rule(t.Context(), "slow"); err != nil || r.Actions[0].Latency.MS != 100 {
		t.Errorf("rule changed by a failed edit: %+v %v", r, err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "snag-edit-*")); len(left) != 0 {
		t.Errorf("edit files left behind: %v", left)
	}
	if _, err := in.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// TestRunLeavesNoTimersBehind: quitting right after a slider move sends
// the value and ends the program at once. Neither the debounce timer nor
// the quit grace timer may outlive Run (Bubble Tea does not wait for
// commands, so a sleeping tick command would linger for seconds).
func TestRunLeavesNoTimersBehind(t *testing.T) {
	h := newHarness(t)
	in, _, seen, done := headless(t, t.Context(), h.c, noEnv, nil)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	if _, err := in.Write([]byte("+")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := in.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run after + q: %v", err)
	}
	r, err := h.c.Rule(t.Context(), "slow")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Actions[0].Latency.MS; got != 110 {
		t.Fatalf("latency.ms = %v after + q, want 110", got)
	}
	// Within a short time (much less than quitGrace) nothing of the
	// program may still run.
	deadline := time.Now().Add(time.Second)
	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		var left []string
		for g := range strings.SplitSeq(string(buf), "\n\n") {
			if strings.Contains(g, "charm.land/bubbletea/v2.") || strings.Contains(g, "internal/tui.(*") {
				left = append(left, g)
			}
		}
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d program goroutines still running 1s after Run returned:\n%s", len(left), strings.Join(left, "\n\n"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestStatsBarTCPAndLongNames: a tcp proxy has no requests, only
// connection-level faults, and the bar must still show that faults are
// being injected; a long proxy name must not push the numbers off the
// screen.
func TestStatsBarTCPAndLongNames(t *testing.T) {
	m, _ := testModel(t)
	long := strings.Repeat("a", 63)
	st := sampleState()
	st.Proxies = []client.ProxyView{{ProxySpec: client.ProxySpec{Name: long, Protocol: client.ProtocolTCP, Enabled: true},
		Status: client.ProxyStatus{Listening: true}}}
	st.Rules = nil
	m.applyState(st)
	for range 3 {
		m.Update(batchMsg{stats: &client.Snapshot{Proxies: map[string]client.ProxyStats{long: {
			Faults: 7, ConnFaults: 7, ConnsOpened: 9, ConnsActive: 2,
		}}}})
	}
	bar := func() string {
		for l := range strings.SplitSeq(view(m), "\n") {
			if strings.Contains(l, "req/s") {
				return l
			}
		}
		return ""
	}
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	for _, want := range []string{"req/s 0", "p50 –", "p99 –", "injected –  conn faults 7", "errors 0", "conns 2", "(60s)"} {
		if !strings.Contains(bar(), want) {
			t.Errorf("120 columns: stats bar lacks %q: %q", want, bar())
		}
	}
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if b := bar(); !strings.Contains(b, "conn faults 7") || strings.Contains(b, strings.Repeat("a", 21)) {
		t.Errorf("80 columns: the name must be cut and the faults shown: %q", b)
	}
}

// TestCancelWhileEditing: the context ends while $EDITOR runs (a signal
// reaches snag). The editor is the user's: it is not killed, Run returns
// ctx.Err() as soon as it exits, the edit is not applied and the
// temporary files are gone.
func TestCancelWhileEditing(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	checkGoroutines(t)
	h := newHarness(t)
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	script := filepath.Join(dir, "edit.sh")
	body := "#!/bin/sh\n: > '" + started + "'\nsleep 1\nsed -i 's/ms: 100/ms: 999/' \"$1\"\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"EDITOR": sh + " " + script}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	in, _, seen, done := headless(t, ctx, h.c, func(k string) string { return env[k] }, nil)
	waitBatch(t, seen, "a live stream", func(b batchMsg) bool { return b.conn != nil && b.conn.phase == connLive })
	if _, err := in.Write([]byte("e")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("editor did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := waitDone(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run after cancel during edit: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "snag-edit-*")); len(left) != 0 {
		t.Errorf("edit files left behind: %v", left)
	}
	if r, err := h.c.Rule(t.Context(), "slow"); err != nil || r.Actions[0].Latency.MS != 100 {
		t.Errorf("edit applied after cancel: %+v %v", r, err)
	}
}
