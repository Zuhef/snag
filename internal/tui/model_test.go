package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/zuhef/snag/pkg/client"
)

const unitToken = "tui-unit-test-token-0123456789abcdef"

// kp builds a key press as the terminal would report it.
func kp(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "right":
		return tea.KeyPressMsg{Code: tea.KeyRight}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	case "ctrl+u":
		return tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	}
	r := []rune(s)
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

// typeText sends each rune of s as a key press.
func typeText(m *model, s string) {
	for _, r := range s {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func i64(v int64) *int64       { return &v }
func f64(v float64) *float64   { return &v }
func strp(v string) *string    { return &v }
func intp(v int) *int          { return &v }
func boolp(v bool) *bool       { return &v }
func fixedNow() time.Time      { return time.Date(2026, 12, 8, 17, 42, 3, 0, time.UTC) }
func noEnv(string) string      { return "" }
func isQuit(cmd tea.Cmd) bool  { return cmd != nil && isQuitMsg(cmd()) }
func isQuitMsg(m tea.Msg) bool { _, ok := m.(tea.QuitMsg); return ok }

func sampleState() *client.State {
	return &client.State{
		Version: 7,
		Seed:    42,
		Proxies: []client.ProxyView{
			{ProxySpec: client.ProxySpec{Name: "payments-api", Protocol: client.ProtocolHTTP, Listen: "127.0.0.1:18080", Upstream: "127.0.0.1:8080", Enabled: true},
				Status: client.ProxyStatus{Listening: true, Addr: "127.0.0.1:18080", ActiveConns: 2}},
			{ProxySpec: client.ProxySpec{Name: "orders-grpc", Protocol: client.ProtocolGRPC, Listen: "127.0.0.1:19090", Upstream: "127.0.0.1:9090", Enabled: true},
				Status: client.ProxyStatus{Listening: true, Addr: "127.0.0.1:19090"}},
			{ProxySpec: client.ProxySpec{Name: "pg-main", Protocol: client.ProtocolPG, Listen: "127.0.0.1:15432", Upstream: "127.0.0.1:5432", Enabled: true},
				Status: client.ProxyStatus{Error: "listen tcp: address already in use"}},
		},
		Rules: []client.Rule{
			{Name: "slow-every-4th-charge", Proxy: "payments-api", Enabled: true,
				Trigger: client.Trigger{EveryNth: i64(4)},
				Actions: []client.Action{{Delay: &client.DelayAction{MS: 3000}}}},
			{Name: "flaky", Proxy: "payments-api", Enabled: true,
				Trigger: client.Trigger{Percent: f64(5)},
				Actions: []client.Action{{Abort: &client.AbortAction{Status: 503}}}},
			{Name: "mobile-3g", Proxy: "*", Enabled: false,
				Actions: []client.Action{{Profile: &client.ProfileAction{Name: "3g"}}}},
			{Name: "pg-deadlock", Proxy: "pg-main", Enabled: true,
				Trigger: client.Trigger{Percent: f64(10)},
				Actions: []client.Action{{PGError: &client.PGErrorAction{SQLState: "40P01"}}}},
		},
	}
}

// testModel returns a model over sampleState whose debounce ticks are
// recorded instead of scheduled.
type tickLog struct{ msgs []sliderTickMsg }

func testModel(t *testing.T) (*model, *tickLog) {
	t.Helper()
	c, err := client.New("http://127.0.0.1:9", unitToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	ticks := &tickLog{}
	m := newModel(t.Context(), c, modelOptions{
		color:  false,
		getenv: noEnv,
		now:    fixedNow,
		schedule: func(d time.Duration, msg tea.Msg) tea.Cmd {
			if d != sliderDebounce {
				t.Errorf("debounce %v, want %v", d, sliderDebounce)
			}
			ticks.msgs = append(ticks.msgs, msg.(sliderTickMsg))
			return func() tea.Msg { return msg }
		},
	})
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.applyState(sampleState())
	m.st = styles{} // no escape sequences at all: the output is plain text
	return m, ticks
}

func view(m *model) string { return m.View().Content }

func TestInitialRender(t *testing.T) {
	m, _ := testModel(t)
	out := view(m)
	assertPlain(t, "view", out)
	for _, want := range []string{"3 proxies", "seed 42", "PROXIES", "payments-api", "RULES (payments-api)",
		"[x] slow-every-4th-charge", "every 4th", "delay 3000ms", "[ ] mobile-3g (*)", "delay.ms", "3000 ms", "LOG"} {
		if !strings.Contains(out, want) {
			t.Errorf("view lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "pg-deadlock") {
		t.Errorf("rules of another proxy are shown:\n%s", out)
	}
}

func TestLayoutAtEverySize(t *testing.T) {
	m, _ := testModel(t)
	sizes := [][2]int{{0, 0}, {1, 1}, {10, 3}, {59, 30}, {120, 15}, {60, 16}, {61, 17}, {80, 24}, {120, 40}, {200, 60}, {300, 80}}
	for _, mode := range []mode{modeNormal, modeHelp, modeEditErrors} {
		m.mode = mode
		m.editErrs = []string{strings.Repeat("actions[0].delay.ms: must be 0..3600000 ", 10)}
		for _, sz := range sizes {
			m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
			out := view(m)
			assertPlain(t, fmt.Sprintf("view %dx%d", sz[0], sz[1]), out)
			if out == "" {
				if sz[0] > 0 && sz[1] > 0 {
					t.Errorf("empty view at %dx%d", sz[0], sz[1])
				}
				continue
			}
			lines := strings.Split(out, "\n")
			if len(lines) > sz[1] {
				t.Errorf("%dx%d: %d lines", sz[0], sz[1], len(lines))
			}
			for i, l := range lines {
				if w := width(l); w > sz[0] {
					t.Errorf("%dx%d mode %d: line %d is %d cells: %q", sz[0], sz[1], mode, i, w, l)
				}
			}
			if sz[0] >= minWidth && sz[1] >= minHeight && len(lines) != sz[1] {
				t.Errorf("%dx%d: %d lines, want the full height", sz[0], sz[1], len(lines))
			}
		}
	}
	m.mode = modeNormal
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 10})
	if out := view(m); !strings.Contains(out, "terminal too small") {
		t.Errorf("tiny terminal: %q", out)
	}
}

// TestHostileServerStrings puts escape sequences, controls and bidi
// overrides in every server-provided field and checks the screen stays
// plain text of the right size.
func TestHostileServerStrings(t *testing.T) {
	m, _ := testModel(t)
	evil := strings.Join(hostile, "|")
	st := sampleState()
	st.Proxies[0].Name = "api\x1b[2J" + evil
	st.Proxies[0].Upstream = evil
	st.Proxies[0].Protocol = client.Protocol(evil)
	st.Proxies[1].Status.Error = evil
	st.Proxies[1].Status.Addr = evil
	for i := range st.Rules {
		st.Rules[i].Name = fmt.Sprintf("r%d\x1b]0;x\x07%s", i, evil)
		st.Rules[i].Proxy = st.Proxies[0].Name
	}
	st.Rules[0].Trigger = client.Trigger{Header: strp(evil)}
	st.Rules[1].Actions = []client.Action{{PGError: &client.PGErrorAction{Preset: evil}}}
	st.Rules[2].Actions = []client.Action{{Profile: &client.ProfileAction{Name: evil}}}
	st.Version = 8
	m.applyState(st)
	ev := client.Event{Seq: 1, Time: fixedNow(), Kind: client.KindFault, Proxy: evil, Rule: evil, Action: evil,
		Detail: evil, Method: evil, Path: "/v1/\x1b[31mcharges\u202e", SQLState: evil, Status: 503, DurMS: 12,
		Applied: []client.Applied{{Rule: evil, Action: evil}}}
	ev2 := ev
	ev2.Seq, ev2.Kind, ev2.Detail = 2, client.KindError, "SELECT '\x1b]52;c;cHduZWQ=\x07' FROM users -- \u2066"
	ev3 := ev
	ev3.Seq, ev3.Kind = 3, evil
	m.Update(batchMsg{
		events: []client.Event{ev, ev2, ev3},
		conn:   &connStatus{phase: connDown, err: evil, retryAt: fixedNow().Add(time.Second)},
		stats: &client.Snapshot{Proxies: map[string]client.ProxyStats{st.Proxies[0].Name: {Requests: 10, Faults: 2,
			Latency: client.Histogram{BoundsMS: []float64{1, 10}, Counts: []uint64{1, 5, 10}, Count: 10}}}},
	})
	m.setErr(evil)
	m.presets = buildPresets(&client.PresetCatalog{
		Network: []client.NetworkProfile{{Name: evil, RTTMS: 1}},
		PG:      []client.PGPreset{{Name: evil, SQLState: evil, Description: evil}},
	})
	m.editRule, m.editErrs = evil, []string{evil, evil}
	m.proxyChoices = []string{evil, "*"}
	m.input = newLineInput(evil, evil)
	m.inputErr = evil
	m.confirmTarget = evil
	for _, md := range []mode{modeNormal, modeHelp, modePresetPick, modeProxyPick, modeEditErrors, modeFilter, modeConfirm} {
		m.mode = md
		for _, sz := range [][2]int{{60, 16}, {97, 31}, {200, 50}} {
			m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
			out := view(m)
			assertPlain(t, fmt.Sprintf("mode %d at %dx%d", md, sz[0], sz[1]), out)
			for i, l := range strings.Split(out, "\n") {
				if width(l) != sz[0] {
					t.Errorf("mode %d %dx%d line %d: %d cells", md, sz[0], sz[1], i, width(l))
				}
			}
		}
	}
	// With real styles, the only escape sequences are SGR from the styles.
	m.st = newStyles(true)
	m.mode = modeNormal
	out := ansi.Strip(view(m))
	assertPlain(t, "styled view", out)
}

func TestNavigationAndFocus(t *testing.T) {
	m, _ := testModel(t)
	if m.focus != paneRules || m.ruleName != "slow-every-4th-charge" {
		t.Fatalf("initial focus %v rule %q", m.focus, m.ruleName)
	}
	m.Update(kp("j"))
	if m.ruleName != "flaky" {
		t.Errorf("j selected %q", m.ruleName)
	}
	m.Update(kp("down"))
	m.Update(kp("down"))
	if m.ruleName != "mobile-3g" {
		t.Errorf("down clamps at the last rule, got %q", m.ruleName)
	}
	m.Update(kp("h"))
	if m.focus != paneProxies {
		t.Fatal("h did not focus proxies")
	}
	m.Update(kp("down"))
	m.Update(kp("down"))
	if m.proxyName != "pg-main" {
		t.Fatalf("proxy %q", m.proxyName)
	}
	out := view(m)
	for _, want := range []string{"RULES (pg-main)", "pg-deadlock", "mobile-3g (*)", "error: listen tcp: address already in use"} {
		if !strings.Contains(out, want) {
			t.Errorf("view lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "flaky") {
		t.Error("payments rules shown under pg-main")
	}
	m.Update(kp("l"))
	if m.focus != paneRules {
		t.Error("l did not focus rules")
	}
	m.Update(kp("?"))
	if m.mode != modeHelp || !strings.Contains(view(m), "panic: bypass every rule") {
		t.Error("? did not open help")
	}
	m.Update(kp("esc"))
	if m.mode != modeNormal {
		t.Error("esc did not close help")
	}
}

func TestSelectionSurvivesStateChanges(t *testing.T) {
	m, _ := testModel(t)
	m.Update(kp("j")) // flaky
	st := sampleState()
	st.Version = 9
	// A new rule is inserted before the selected one.
	st.Rules = append([]client.Rule{{Name: "aaa", Proxy: "payments-api", Enabled: true,
		Actions: []client.Action{{Delay: &client.DelayAction{MS: 1}}}}}, st.Rules...)
	m.Update(stateMsg{st: st})
	if m.ruleName != "flaky" {
		t.Errorf("selection moved to %q", m.ruleName)
	}
	// The selected rule disappears: the selection stays in range.
	st = sampleState()
	st.Version = 10
	st.Rules = st.Rules[:1]
	m.Update(stateMsg{st: st})
	if m.ruleName != "mobile-3g" && m.ruleName != "slow-every-4th-charge" {
		t.Errorf("selection after delete: %q", m.ruleName)
	}
	// An older state never overwrites a newer one.
	old := sampleState()
	old.Version = 3
	m.Update(stateMsg{st: old})
	if m.version != 10 {
		t.Errorf("version went back to %d", m.version)
	}
}

func TestQuitKeys(t *testing.T) {
	m, _ := testModel(t)
	if _, cmd := m.Update(kp("q")); !isQuit(cmd) {
		t.Error("q does not quit")
	}
	m.Update(kp("/"))
	_, cmd := m.Update(kp("q"))
	if isQuit(cmd) || m.mode != modeFilter {
		t.Error("q typed into a prompt quit the program")
	}
	if !strings.Contains(m.input.Value(), "q") {
		t.Errorf("prompt value %q", m.input.Value())
	}
	if _, cmd := m.Update(kp("ctrl+c")); !isQuit(cmd) {
		t.Error("ctrl+c does not quit from a prompt")
	}
}

func TestToggleOptimisticAndRevert(t *testing.T) {
	m, _ := testModel(t)
	_, cmd := m.Update(kp("space"))
	if cmd == nil {
		t.Fatal("space sent nothing")
	}
	if r := m.ruleByName("slow-every-4th-charge"); r.Enabled {
		t.Fatal("toggle is not optimistic")
	}
	if !strings.Contains(view(m), "[ ] slow-every-4th-charge") {
		t.Error("view does not show the rule off")
	}
	// A second press while in flight does nothing.
	if _, cmd := m.Update(kp("space")); cmd != nil {
		t.Error("second toggle while in flight sent a request")
	}
	// A state refetch during the toggle keeps the local value.
	st := sampleState()
	st.Version = 8
	m.Update(stateMsg{st: st})
	if m.ruleByName("slow-every-4th-charge").Enabled {
		t.Error("state overwrote an in-flight toggle")
	}
	// The server refuses: the rule is back on and the error shows.
	m.Update(toggleMsg{rule: "slow-every-4th-charge", want: false,
		err: &client.APIError{Status: 404, Message: "no rule \x1b[31mslow"}})
	if !m.ruleByName("slow-every-4th-charge").Enabled {
		t.Error("failed toggle not reverted")
	}
	out := view(m)
	if !strings.Contains(out, "404 no rule slow") {
		t.Errorf("error not shown:\n%s", out)
	}
	assertPlain(t, "view", out)
}

func TestSliderCoalescesIntoOnePatch(t *testing.T) {
	m, ticks := testModel(t)
	var patches []map[string]any
	m.onPatch = func(rule string, p map[string]any) {
		if rule != "slow-every-4th-charge" {
			t.Errorf("patched %q", rule)
		}
		patches = append(patches, p)
	}
	for range 5 {
		if _, cmd := m.Update(kp("+")); cmd == nil {
			t.Fatal("+ scheduled nothing")
		}
	}
	m.Update(kp("_")) // -10 steps
	m.Update(kp(">")) // +10 steps
	if got := m.ruleByName("slow-every-4th-charge").Actions[0].Delay.MS; got != 3050 {
		t.Fatalf("local value %d, want 3050", got)
	}
	if !strings.Contains(view(m), "● pending") {
		t.Error("pending state not shown")
	}
	if len(ticks.msgs) != 7 {
		t.Fatalf("%d ticks scheduled", len(ticks.msgs))
	}
	// Stale ticks are ignored.
	for _, tk := range ticks.msgs[:6] {
		if _, cmd := m.Update(tk); cmd != nil {
			t.Errorf("stale tick %d sent a patch", tk.gen)
		}
	}
	if len(patches) != 0 {
		t.Fatalf("patches before the last tick: %v", patches)
	}
	_, cmd := m.Update(ticks.msgs[6])
	if cmd == nil || len(patches) != 1 {
		t.Fatalf("last tick: cmd=%v patches=%d", cmd != nil, len(patches))
	}
	acts, ok := patches[0]["actions"].([]client.Action)
	if !ok || len(acts) != 1 || acts[0].Delay.MS != 3050 || patches[0]["trigger"] != nil {
		t.Fatalf("patch %#v", patches[0])
	}
	if !strings.Contains(view(m), "… applying") {
		t.Error("applying state not shown")
	}

	// More presses while the PATCH is in flight queue behind it.
	m.Update(kp("+"))
	if _, cmd := m.Update(ticks.msgs[len(ticks.msgs)-1]); cmd != nil {
		t.Error("tick during a PATCH in flight sent another")
	}
	// A state refetch meanwhile keeps the local value.
	st := sampleState()
	st.Version = 8
	m.Update(stateMsg{st: st})
	if got := m.ruleByName("slow-every-4th-charge").Actions[0].Delay.MS; got != 3060 {
		t.Fatalf("state overwrote a pending slider: %d", got)
	}
	// The first PATCH returns: the queued value goes out at once.
	srv := sampleState().Rules[0]
	srv.Actions[0].Delay.MS = 3050
	if _, cmd := m.Update(patchMsg{rule: "slow-every-4th-charge", gen: 7, r: &srv}); cmd == nil || len(patches) != 2 {
		t.Fatalf("queued edit not flushed (patches %d)", len(patches))
	}
	if got := patches[1]["actions"].([]client.Action)[0].Delay.MS; got != 3060 {
		t.Errorf("second patch %d", got)
	}
	srv.Actions[0].Delay.MS = 3060
	m.Update(patchMsg{rule: "slow-every-4th-charge", gen: 8, r: &srv})
	if !strings.Contains(view(m), "✓ applied") {
		t.Errorf("applied not shown:\n%s", view(m))
	}
	// Now the server wins on refetch.
	st = sampleState()
	st.Version = 9
	st.Rules[0].Actions[0].Delay.MS = 4000
	m.Update(stateMsg{st: st})
	if got := m.ruleByName("slow-every-4th-charge").Actions[0].Delay.MS; got != 4000 {
		t.Errorf("server value not applied: %d", got)
	}
}

func TestSliderValidationErrorShowsField(t *testing.T) {
	m, ticks := testModel(t)
	m.Update(kp("tab")) // the trigger knob (every_nth)
	m.Update(kp("+"))
	m.Update(ticks.msgs[0])
	ve := &client.APIError{Status: 422, Message: "validation failed", Field: "trigger.every_nth",
		Errors: []client.FieldError{{Field: "trigger.every_nth", Message: "must be >= 1"}}}
	_, cmd := m.Update(patchMsg{rule: "slow-every-4th-charge", gen: 1, err: ve})
	if cmd == nil {
		t.Error("failed patch does not refetch the state")
	}
	out := view(m)
	if !strings.Contains(out, "trigger.every_nth: must be >= 1") {
		t.Errorf("field error not shown:\n%s", out)
	}
}

func TestKnobCyclingAndLimits(t *testing.T) {
	m, _ := testModel(t)
	r := m.selectedRule()
	ks := knobsFor(r)
	if len(ks) != 3 || ks[0].label != "delay.ms" || ks[1].label != "delay.jitter_ms" || ks[2].label != "trigger.every_nth" {
		t.Fatalf("knobs %v", ks)
	}
	m.Update(kp("]"))
	m.Update(kp("]"))
	if !strings.Contains(view(m), "trigger.every_nth") {
		t.Error("] did not reach the trigger knob")
	}
	m.Update(kp("["))
	if m.knobIdx != 1 {
		t.Errorf("[ went to %d", m.knobIdx)
	}
	m.Update(kp("shift+tab"))
	m.Update(kp("shift+tab"))
	if m.knobIdx != 2 {
		t.Errorf("shift+tab wraps to %d", m.knobIdx)
	}
	// every_nth cannot go below 1.
	for range 5 {
		m.Update(kp("-"))
	}
	if got := *m.selectedRule().Trigger.EveryNth; got != 1 {
		t.Errorf("every_nth = %d", got)
	}
	if _, cmd := m.Update(kp("-")); cmd != nil {
		t.Error("move at the limit scheduled a patch")
	}
	// A rule without numeric parameters says so.
	m.Update(kp("j"))
	m.Update(kp("j"))
	if !strings.Contains(view(m), "no adjustable value") {
		t.Error("mobile-3g should have no knob")
	}
	m.Update(kp("+"))
	if !strings.Contains(m.status, "no adjustable value") {
		t.Errorf("status %q", m.status)
	}
}

func TestKnobsForEveryAction(t *testing.T) {
	acts := []client.Action{
		{Latency: &client.LatencyAction{MS: 10}}, {Bandwidth: &client.BandwidthAction{Kbps: 100}},
		{Slicer: &client.SlicerAction{AvgBytes: 10, VarBytes: 10}}, {Stall: &client.StallAction{}},
		{ResetPeer: &client.ResetPeerAction{}}, {SlowClose: &client.SlowCloseAction{}},
		{LimitData: &client.LimitDataAction{}}, {CorruptBytes: &client.CorruptBytesAction{}},
		{AcceptDelay: &client.AcceptDelayAction{}}, {Delay: &client.DelayAction{}},
		{RateLimit: &client.RateLimitAction{Requests: 1, Per: client.Duration(time.Second)}},
		{DelayBody: &client.DelayBodyAction{}}, {Truncate: &client.TruncateAction{Fraction: f64(0.5)}},
		{Truncate: &client.TruncateAction{Bytes: i64(5)}}, {CorruptBody: &client.CorruptBodyAction{}},
		{Deadline: &client.DeadlineAction{}}, {PGDelay: &client.PGDelayAction{}},
		{Abort: &client.AbortAction{Status: 503, Code: intp(14)}}, {Refuse: &client.Empty{}},
	}
	r := &client.Rule{Name: "x", Actions: acts, Trigger: client.Trigger{AfterN: i64(0)}}
	ks := knobsFor(r)
	if len(ks) < len(acts)-2 {
		t.Fatalf("only %d knobs", len(ks))
	}
	for _, k := range ks {
		v := k.value(r)
		up := k.adjust(v, 1000000)
		down := k.adjust(v, -1000000)
		if up > k.max || down < k.min || up < down {
			t.Errorf("%s: range [%v, %v] outside [%v, %v]", k.label, down, up, k.min, k.max)
		}
		k.set(r, k.adjust(v, 1))
		if k.value(r) == v && v < k.max {
			t.Errorf("%s did not move from %v", k.label, v)
		}
		if f := k.fraction(k.value(r)); f < 0 || f > 1 {
			t.Errorf("%s fraction %v", k.label, f)
		}
	}
	// slicer var_bytes stays <= avg_bytes when avg shrinks.
	sk := actionKnobs(2, acts[2])[0]
	sk.set(r, 1)
	if r.Actions[2].Slicer.VarBytes > r.Actions[2].Slicer.AvgBytes {
		t.Error("slicer var_bytes above avg_bytes")
	}
	if s := actionsSummary(acts); !strings.Contains(s, "abort 503/code 14") || !strings.Contains(s, "refuse") {
		t.Errorf("summary %q", s)
	}
	for _, tr := range []client.Trigger{{}, {Always: boolp(true)}, {Percent: f64(2.5)}, {EveryNth: i64(1)},
		{EveryNth: i64(22)}, {FirstN: i64(3)}, {AfterN: i64(4)}, {Header: strp("x-fault")},
		{Window: &client.Window{On: client.Duration(time.Second), Off: client.Duration(time.Minute)}}} {
		if triggerSummary(tr) == "" {
			t.Errorf("empty summary for %+v", tr)
		}
	}
}

func TestStateVersionRefetchIsSingleFlight(t *testing.T) {
	m, _ := testModel(t)
	_, cmd := m.Update(batchMsg{state: &stateFrame{version: 8}})
	if cmd == nil || !m.stateBusy {
		t.Fatal("new version did not fetch the state")
	}
	if _, cmd := m.Update(batchMsg{state: &stateFrame{version: 9}}); cmd != nil {
		t.Error("second fetch while one is in flight")
	}
	st := sampleState()
	st.Version = 8
	_, cmd = m.Update(stateMsg{st: st})
	if cmd == nil {
		t.Error("newer version seen meanwhile was not fetched")
	}
	st = sampleState()
	st.Version = 9
	if _, cmd := m.Update(stateMsg{st: st}); cmd != nil {
		t.Error("up to date, yet fetching again")
	}
	if m.version != 9 {
		t.Errorf("version %d", m.version)
	}
	// Same version: no fetch.
	if _, cmd := m.Update(batchMsg{state: &stateFrame{version: 9, panic: true}}); cmd != nil || !m.panic {
		t.Errorf("panic frame: cmd=%v panic=%v", cmd != nil, m.panic)
	}
}

func TestConnectionStates(t *testing.T) {
	m, _ := testModel(t)
	if !strings.Contains(view(m), "connecting") {
		t.Error("initial connecting state not shown")
	}
	_, cmd := m.Update(batchMsg{conn: &connStatus{phase: connLive}})
	if cmd == nil {
		t.Error("going live does not catch up")
	}
	if !strings.Contains(view(m), "● live") {
		t.Error("live not shown")
	}
	m.Update(batchMsg{conn: &connStatus{phase: connDown, err: "connection refused", retryAt: fixedNow().Add(2 * time.Second)}})
	out := view(m)
	if !strings.Contains(out, "disconnected — retrying in 2s") || !strings.Contains(out, "connection refused") {
		t.Errorf("disconnected state:\n%s", out)
	}
	// REST errors land in the status line.
	m.Update(stateMsg{err: errors.New("dial tcp 127.0.0.1:9: connection refused")})
	if !m.statusErr || !strings.Contains(view(m), "state: dial tcp") {
		t.Error("REST error not shown")
	}
}

func TestLogRingIsBoundedAndOrdered(t *testing.T) {
	m, _ := testModel(t)
	var evs []client.Event
	for i := 1; i <= 2000; i++ {
		evs = append(evs, client.Event{Seq: uint64(i), Kind: client.KindPass, Proxy: "payments-api", Path: fmt.Sprintf("/p%d", i)})
	}
	m.Update(batchMsg{events: evs, dropped: 3})
	if m.log.len() != logCapacity {
		t.Fatalf("log holds %d", m.log.len())
	}
	if m.log.at(0).Seq != 1501 || m.log.at(logCapacity-1).Seq != 2000 {
		t.Errorf("ring range %d..%d", m.log.at(0).Seq, m.log.at(logCapacity-1).Seq)
	}
	// Duplicates are skipped.
	m.Update(batchMsg{events: evs[1990:]})
	if m.log.len() != logCapacity || m.lastSeq != 2000 {
		t.Error("duplicates were appended")
	}
	out := view(m)
	if !strings.Contains(out, "/p2000") || !strings.Contains(out, "3 dropped") {
		t.Errorf("newest event or dropped count missing:\n%s", out)
	}
	lines := strings.Split(out, "\n")
	last := -1
	for i, l := range lines {
		if strings.Contains(l, "/p2000") {
			last = i
		}
		if strings.Contains(l, "/p1999") && last >= 0 {
			t.Error("newest event is not last")
		}
	}
	// Backfill merges older events in order.
	m.Update(logMsg{events: []client.Event{{Seq: 1499, Kind: client.KindFault}, {Seq: 2001, Kind: client.KindFault}}})
	if m.log.at(logCapacity-1).Seq != 2001 || m.lastSeq != 2001 {
		t.Errorf("backfill tail %d", m.log.at(logCapacity-1).Seq)
	}
	// Scrolling back and following.
	m.Update(kp("pgup"))
	if m.logScroll == 0 || !strings.Contains(view(m), "scrolled back") {
		t.Error("pgup did not scroll")
	}
	m.Update(kp("f"))
	if m.logScroll != 0 {
		t.Error("f did not follow")
	}
}

func TestLogFilter(t *testing.T) {
	m, _ := testModel(t)
	m.Update(batchMsg{events: []client.Event{
		{Seq: 1, Kind: client.KindPass, Proxy: "payments-api", Path: "/ok"},
		{Seq: 2, Kind: client.KindFault, Proxy: "payments-api", Path: "/bad", Applied: []client.Applied{{Rule: "flaky", Action: "abort"}}},
		{Seq: 3, Kind: client.KindFault, Proxy: "pg-main", Rule: "pg-deadlock"},
	}})
	m.Update(kp("/"))
	m.Update(kp("ctrl+u"))
	typeText(m, "kind=bogus")
	m.Update(kp("enter"))
	if m.mode != modeFilter || !strings.Contains(view(m), "kind must be") {
		t.Fatal("invalid filter accepted")
	}
	m.Update(kp("ctrl+u"))
	typeText(m, "rule=flaky kind=fault")
	_, cmd := m.Update(kp("enter"))
	if cmd == nil || m.mode != modeNormal {
		t.Fatal("filter not applied")
	}
	if m.logFilter != (client.Filter{Rule: "flaky", Kind: client.KindFault}) {
		t.Fatalf("filter %+v", m.logFilter)
	}
	out := view(m)
	if !strings.Contains(out, "/bad") || strings.Contains(out, "/ok") || strings.Contains(out, "pg-deadlock  ") {
		t.Errorf("filtered log:\n%s", out)
	}
	// A backfill for an older filter is ignored; one for this filter
	// replaces the log.
	m.Update(logMsg{replace: true, filter: client.Filter{Kind: client.KindPass}, events: []client.Event{{Seq: 9, Kind: client.KindPass}}})
	if m.lastSeq == 9 {
		t.Error("stale backfill applied")
	}
	m.Update(logMsg{replace: true, filter: m.logFilter, events: []client.Event{{Seq: 1, Kind: client.KindFault, Rule: "flaky", Path: "/older"}}})
	if !strings.Contains(view(m), "/older") || !strings.Contains(view(m), "/bad") {
		t.Errorf("replace backfill:\n%s", view(m))
	}
	for _, s := range []string{"proxy", "proxy=", "nope=x", "kind=x"} {
		if _, err := parseFilter(s); err == nil {
			t.Errorf("parseFilter(%q) accepted", s)
		}
	}
	if f, err := parseFilter(""); err != nil || f != (client.Filter{}) {
		t.Error("empty filter")
	}
}

func TestPanicToggle(t *testing.T) {
	m, _ := testModel(t)
	_, cmd := m.Update(kp("P"))
	if cmd == nil || !m.panic {
		t.Fatal("P did not turn panic on")
	}
	out := view(m)
	if !strings.Contains(out, "PANIC MODE ON") || !strings.Contains(out, "PANIC ON") {
		t.Errorf("panic not loud:\n%s", out)
	}
	// A state frame during the request does not flip it back.
	m.Update(batchMsg{state: &stateFrame{version: 7, panic: false}})
	if !m.panic {
		t.Error("frame overrode the pending panic change")
	}
	m.Update(panicMsg{want: true, err: errors.New("boom")})
	if m.panic {
		t.Error("failed panic not reverted")
	}
	m.Update(kp("P"))
	m.Update(panicMsg{want: true, st: &client.PanicState{Panic: true, Version: 8}})
	if !m.panic || m.want != 8 {
		t.Error("panic result not applied")
	}
	// The tiny-terminal notice still says so.
	m.Update(tea.WindowSizeMsg{Width: 30, Height: 5})
	if !strings.Contains(view(m), "PANIC MODE ON") {
		t.Error("panic hidden on a tiny terminal")
	}
}

func TestDeleteAndResetConfirm(t *testing.T) {
	m, _ := testModel(t)
	m.Update(kp("d"))
	if m.mode != modeConfirm || !strings.Contains(view(m), "Delete rule slow-every-4th-charge? (y/n)") {
		t.Fatal("no delete confirmation")
	}
	if _, cmd := m.Update(kp("n")); cmd != nil || m.mode != modeNormal {
		t.Error("n did not cancel")
	}
	m.Update(kp("d"))
	if _, cmd := m.Update(kp("y")); cmd == nil {
		t.Error("y did not delete")
	}
	m.pend["slow-every-4th-charge"] = &pending{}
	m.Update(deleteMsg{rule: "slow-every-4th-charge"})
	if m.pend["slow-every-4th-charge"] != nil || !strings.Contains(m.status, "deleted") {
		t.Error("delete result")
	}
	m.Update(kp("r"))
	if m.mode != modeConfirm || !strings.Contains(view(m), "Reset") {
		t.Fatal("no reset confirmation")
	}
	if _, cmd := m.Update(kp("y")); cmd == nil {
		t.Error("y did not reset")
	}
	m.Update(resetMsg{version: 9})
	if !strings.Contains(m.status, "reset") {
		t.Errorf("status %q", m.status)
	}
}

func TestPresetFlow(t *testing.T) {
	m, _ := testModel(t)
	_, cmd := m.Update(kp("n"))
	if cmd == nil || !m.presetsBusy {
		t.Fatal("n did not load presets")
	}
	cat := &client.PresetCatalog{
		Network: []client.NetworkProfile{{Name: "3g", RTTMS: 300, DownKbps: 1600, UpKbps: 768}},
		HTTP: []client.HTTPPresetInfo{{Name: "flaky_503", Description: "5% 503",
			Trigger: client.Trigger{Percent: f64(5)}, Actions: []client.Action{{Abort: &client.AbortAction{Status: 503}}}}},
		PG: []client.PGPreset{{Name: "serialization_failure", SQLState: "40001", Description: "retry"}},
	}
	m.Update(presetsMsg{cat: cat})
	if m.mode != modePresetPick || !strings.Contains(view(m), "flaky_503") {
		t.Fatalf("picker not shown:\n%s", view(m))
	}
	m.Update(kp("down")) // flaky_503
	m.Update(kp("enter"))
	if m.mode != modeProxyPick {
		t.Fatal("no proxy picker")
	}
	if len(m.proxyChoices) != 1 || m.proxyChoices[0] != "payments-api" {
		t.Fatalf("http preset offered on %v", m.proxyChoices)
	}
	m.Update(kp("esc"))
	if m.mode != modePresetPick || m.pickIdx != 1 {
		t.Fatal("esc did not go back to the preset")
	}
	m.Update(kp("up")) // 3g: any proxy, and "*"
	m.Update(kp("enter"))
	if len(m.proxyChoices) != 4 || m.proxyChoices[3] != "*" {
		t.Fatalf("network preset choices %v", m.proxyChoices)
	}
	m.Update(kp("enter"))
	if m.mode != modeRuleName || m.input.Value() != "3g" {
		t.Fatalf("name prompt %d %q", m.mode, m.input.Value())
	}
	m.Update(kp("ctrl+u"))
	typeText(m, "Bad Name")
	m.Update(kp("enter"))
	if m.mode != modeRuleName || m.inputErr == "" {
		t.Fatal("invalid name accepted")
	}
	m.Update(kp("ctrl+u"))
	typeText(m, "flaky")
	m.Update(kp("enter"))
	if !strings.Contains(m.inputErr, "already exists") {
		t.Fatal("duplicate name accepted")
	}
	m.Update(kp("ctrl+u"))
	typeText(m, "mobile")
	m.Update(kp("enter"))
	if m.mode != modeRuleTTL || m.input.Value() != "" {
		t.Fatalf("ttl prompt %d %q", m.mode, m.input.Value())
	}
	// esc goes back to the name, which is kept.
	m.Update(kp("esc"))
	if m.mode != modeRuleName || m.input.Value() != "mobile" {
		t.Fatalf("esc from the ttl prompt: %d %q", m.mode, m.input.Value())
	}
	m.Update(kp("enter"))
	typeText(m, "soon")
	m.Update(kp("enter"))
	if m.mode != modeRuleTTL || m.inputErr == "" {
		t.Fatal("invalid ttl accepted")
	}
	m.Update(kp("ctrl+u"))
	// An empty ttl adds a rule that does not expire.
	if _, cmd := m.Update(kp("enter")); cmd == nil || m.mode != modeNormal {
		t.Fatal("rule not added")
	}
	m.Update(addRuleMsg{r: &client.Rule{Name: "mobile", Proxy: "payments-api"}})
	if m.ruleName != "mobile" || !strings.Contains(m.status, "added") {
		t.Error("new rule not selected")
	}
	// A pg preset is only offered on the pg proxy.
	m.Update(kp("n"))
	m.Update(kp("down"))
	m.Update(kp("down"))
	m.Update(kp("enter"))
	if len(m.proxyChoices) != 1 || m.proxyChoices[0] != "pg-main" {
		t.Errorf("pg choices %v", m.proxyChoices)
	}
}

func TestEditFlowErrors(t *testing.T) {
	m, _ := testModel(t)
	orig, err := ruleYAML(*m.selectedRule())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(orig), "every_nth: 4") || !strings.Contains(string(orig), "ms: 3000") {
		t.Fatalf("yaml:\n%s", orig)
	}
	back, err := decodeRuleYAML(orig)
	if err != nil || back.Name != "slow-every-4th-charge" || back.Actions[0].Delay.MS != 3000 {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	// Unchanged.
	m.Update(editorDoneMsg{rule: "slow-every-4th-charge", data: orig, orig: orig})
	if m.status != "no changes" {
		t.Errorf("status %q", m.status)
	}
	// Broken YAML keeps the draft and lists the problem.
	bad := []byte(strings.Replace(string(orig), "ms: 3000", "ms: [oops", 1))
	m.Update(editorDoneMsg{rule: "slow-every-4th-charge", data: bad, orig: orig})
	if m.mode != modeEditErrors || string(m.editDraft) != string(bad) {
		t.Fatal("decode error not shown")
	}
	m.Update(kp("esc"))
	if m.editDraft != nil || m.mode != modeNormal {
		t.Error("esc did not discard")
	}
	// Renaming is refused.
	ren := []byte(strings.Replace(string(orig), "name: slow-every-4th-charge", "name: other", 1))
	m.Update(editorDoneMsg{rule: "slow-every-4th-charge", data: ren, orig: orig})
	if m.mode != modeEditErrors || !strings.Contains(strings.Join(m.editErrs, " "), "cannot be changed") {
		t.Error("rename not refused")
	}
	m.mode = modeNormal
	// Unknown field.
	unk := append(append([]byte(nil), orig...), []byte("bogus: 1\n")...)
	m.Update(editorDoneMsg{rule: "slow-every-4th-charge", data: unk, orig: orig})
	if m.mode != modeEditErrors || !strings.Contains(strings.Join(m.editErrs, " "), "bogus") {
		t.Errorf("unknown field: %v", m.editErrs)
	}
	m.mode = modeNormal
	// A valid edit is PUT; the server's 422 lists field paths.
	good := []byte(strings.Replace(string(orig), "ms: 3000", "ms: 99999999", 1))
	if _, cmd := m.Update(editorDoneMsg{rule: "slow-every-4th-charge", data: good, orig: orig}); cmd == nil {
		t.Fatal("valid edit not sent")
	}
	ve := &client.APIError{Status: 422, Message: "validation failed",
		Errors: []client.FieldError{{Field: "actions[0].delay.ms", Message: "must be 0..3600000"}}}
	m.Update(putRuleMsg{rule: "slow-every-4th-charge", data: good, err: ve})
	out := view(m)
	if m.mode != modeEditErrors || !strings.Contains(out, "actions[0].delay.ms: must be 0..3600000") {
		t.Errorf("validation errors:\n%s", out)
	}
	// Success clears the draft.
	m.mode = modeNormal
	r := sampleState().Rules[0]
	m.Update(putRuleMsg{rule: r.Name, data: good, r: &r})
	if m.editDraft != nil || !strings.Contains(m.status, "saved") {
		t.Error("save result")
	}
	// An editor that fails to start is reported.
	m.Update(editorDoneMsg{rule: r.Name, orig: orig, err: errors.New(`editor "nope": exec: not found`)})
	if !m.statusErr {
		t.Error("editor failure not shown")
	}
}

func TestEditorArgvAndSession(t *testing.T) {
	env := map[string]string{"EDITOR": "code  -w"}
	if got := editorArgv(func(k string) string { return env[k] }); strings.Join(got, "|") != "code|-w" {
		t.Errorf("argv %q", got)
	}
	env["VISUAL"] = "nano"
	if got := editorArgv(func(k string) string { return env[k] }); got[0] != "nano" {
		t.Errorf("VISUAL ignored: %q", got)
	}
	if got := editorArgv(noEnv); got[0] != "vi" {
		t.Errorf("default %q", got)
	}
	t.Setenv("TMPDIR", t.TempDir())
	s, err := newEditSession([]byte("name: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(s.dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v %v", di.Mode(), err)
	}
	fi, err := os.Stat(s.file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v %v", fi.Mode(), err)
	}
	if data, err := s.read(); err != nil || string(data) != "name: x\n" {
		t.Errorf("read %q %v", data, err)
	}
	// The editor replacing the file with a link is refused.
	os.Remove(s.file)
	if err := os.Symlink("/etc/passwd", s.file); err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(); err == nil {
		t.Error("symlink read")
	}
	s.remove()
	if _, err := os.Stat(s.dir); !os.IsNotExist(err) {
		t.Error("session dir left behind")
	}
	// startEdit creates the session and a command; the model remembers it
	// so Run can clean up if the editor never runs.
	m, _ := testModel(t)
	cmd := m.editSelected()
	if cmd == nil || m.editing == nil {
		t.Fatal("no edit command")
	}
	if _, err := os.Stat(m.editing.file); err != nil {
		t.Fatal(err)
	}
	m.editing.remove()
	if matches, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "snag-edit-*")); len(matches) != 0 {
		t.Errorf("left behind: %v", matches)
	}
}

func TestExportWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out.yaml")
	if err := writeExport(p, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if err := writeExport(p, []byte("version: 1\nseed: 2\n")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "version: 1\nseed: 2\n" {
		t.Errorf("content %q", b)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeExport(link, []byte("x")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlink: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Error("symlink target modified")
	}
	if err := writeExport(dir, []byte("x")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
	if err := writeExport(filepath.Join(dir, "missing", "x.yaml"), []byte("x")); err == nil {
		t.Error("missing directory")
	}
	if err := writeExport("", nil); err == nil {
		t.Error("empty path")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".snag-export-") {
			t.Errorf("temp file left: %s", e.Name())
		}
	}
	// The prompt offers the default path.
	m, _ := testModel(t)
	m.Update(kp("s"))
	if m.mode != modeExport || m.input.Value() != defaultExportPath {
		t.Errorf("export prompt %q", m.input.Value())
	}
	if _, cmd := m.Update(kp("enter")); cmd == nil {
		t.Error("export not started")
	}
	m.Update(exportMsg{path: "x.yaml", err: errors.New("x.yaml is a symbolic link; refusing to follow it")})
	if !m.statusErr {
		t.Error("export error not shown")
	}
}

func TestStatsBar(t *testing.T) {
	m, _ := testModel(t)
	if !strings.Contains(view(m), "waiting for statistics") {
		t.Error("no empty stats state")
	}
	bounds := []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}
	snap := func(counts []uint64, rate float64) *client.Snapshot {
		n := counts[len(counts)-1]
		return &client.Snapshot{Proxies: map[string]client.ProxyStats{"payments-api": {
			Requests: n, Faults: n / 10, Errors: 2, ConnsActive: 3,
			Latency: client.Histogram{BoundsMS: bounds, Counts: counts, Count: n},
			Rates:   client.Rates{Requests: rate, Errors: 0.5},
		}}}
	}
	m.Update(batchMsg{stats: snap([]uint64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0)})
	m.Update(batchMsg{stats: snap([]uint64{0, 0, 50, 50, 50, 90, 90, 90, 100, 100, 100, 100, 100}, 42)})
	out := view(m)
	for _, want := range []string{"req/s 42", "p50 10ms", "p99 950ms", "injected 10%", "errors 2", "conns 3", "(60s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("stats bar lacks %q:\n%s", want, out)
		}
	}
	// Live connection counts come from the stats frame.
	if !strings.Contains(out, "up    3") {
		t.Errorf("proxy conns not from stats:\n%s", out)
	}
	// The window is fixed.
	for range 200 {
		m.Update(batchMsg{stats: snap([]uint64{0, 0, 50, 50, 50, 90, 90, 90, 100, 100, 100, 100, 100}, 1)})
	}
	if len(m.hists) != sparkWindow+1 || m.spark["payments-api"].n != sparkWindow {
		t.Errorf("window grew: %d hists, %d samples", len(m.hists), m.spark["payments-api"].n)
	}
}

func TestHistogramQuantiles(t *testing.T) {
	h := hist{bounds: []float64{1, 10, 100}, counts: []uint64{10, 10, 60, 100}}
	if v, inf, ok := h.quantile(0.5); !ok || inf || v < 10 || v > 100 {
		t.Errorf("p50 %v %v %v", v, inf, ok)
	}
	if v, _, _ := h.quantile(0.05); v > 1 {
		t.Errorf("p5 %v", v)
	}
	if v, inf, _ := h.quantile(0.99); !inf || v != 100 {
		t.Errorf("p99 %v %v", v, inf)
	}
	if _, _, ok := (hist{}).quantile(0.5); ok {
		t.Error("empty histogram has a quantile")
	}
	old := hist{bounds: h.bounds, counts: []uint64{5, 5, 5, 5}}
	if d, ok := h.sub(old); !ok || d.total() != 95 {
		t.Errorf("sub %v %v", d, ok)
	}
	if _, ok := old.sub(h); ok {
		t.Error("reset counters subtracted")
	}
	if s := sparkline([]float64{0, 1, 2, 4}, 6); width(s) != 6 || !strings.HasSuffix(s, "█") {
		t.Errorf("sparkline %q", s)
	}
	if got := fmtMS(3100); got != "3.1s" {
		t.Errorf("fmtMS %q", got)
	}
	if got := fmtFixed(10, 0); got != "10" {
		t.Errorf("fmtFixed %q", got)
	}
}

func TestLineInput(t *testing.T) {
	in := newLineInput("> ", "abc")
	in.update(kp("left"))
	in.update(kp("X"))
	in.update(tea.PasteMsg{Content: "\x1b[31mred\nline\u202e"})
	if got := in.Value(); got != "abXred linec" {
		t.Errorf("value %q", got)
	}
	in.update(kp("backspace"))
	in.update(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	in.update(kp("Z"))
	if got := in.Value(); got != "ZabXred lin"+"c" {
		t.Errorf("value %q", got)
	}
	in.update(tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	if got := in.Value(); got != "Z" {
		t.Errorf("ctrl+k %q", got)
	}
	in.set(strings.Repeat("x", 5000))
	if len(in.value) != maxInputRunes {
		t.Errorf("input not bounded: %d", len(in.value))
	}
	v := in.view(20, func(s string) string { return "[" + s + "]" })
	if width(v) != 22 { // the cursor wrapper adds two cells in this test
		t.Errorf("view %q (%d)", v, width(v))
	}
}

func TestPumpStopsWithContext(t *testing.T) {
	c, err := client.New("http://127.0.0.1:9", unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msgs := make(chan tea.Msg, 64)
	p := newPump(c, func(m tea.Msg) {
		select {
		case msgs <- m:
		default:
		}
	})
	p.backoffMin, p.backoffMax = 5*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.run(ctx); close(done) }()
	// Wait for a disconnected report with a retry.
	deadline := time.After(5 * time.Second)
	for down := false; !down; {
		select {
		case m := <-msgs:
			if b, ok := m.(batchMsg); ok && b.conn != nil && b.conn.phase == connDown && b.conn.err != "" {
				down = true
			}
		case <-deadline:
			t.Fatal("no disconnected report")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pump did not stop")
	}
	// Inbox overflow keeps the newest events and counts the rest.
	p.inboxCap = 3
	for i := 1; i <= 5; i++ {
		p.ingest(client.Frame{Type: client.FrameEvent, Event: &client.Event{Seq: uint64(i)}})
	}
	p.ingest(client.Frame{Type: client.FrameDropped, N: 4})
	b, ok := p.take()
	if !ok || len(b.events) != 3 || b.events[0].Seq != 3 || b.dropped != 6 {
		t.Errorf("batch %+v", b)
	}
	if _, ok := p.take(); ok {
		t.Error("inbox not emptied")
	}
}

// TestServerRestartResyncs reconnects to a new server process whose
// version and event sequence start low again: its state and events must
// replace the old ones, with a bounded number of fetches.
func TestServerRestartResyncs(t *testing.T) {
	m, _ := testModel(t)
	var old []client.Event
	for i := 1; i <= 50; i++ {
		old = append(old, client.Event{Seq: uint64(i), Kind: client.KindPass, Path: "/old"})
	}
	// A stream's first batch always carries its first state frame.
	m.Update(batchMsg{conn: &connStatus{phase: connLive}, state: &stateFrame{version: 7}, events: old})
	m.stateBusy = false // the catch-up fetch is not driven in this test
	m.pend["flaky"] = &pending{actions: true, gen: 3}
	m.Update(batchMsg{conn: &connStatus{phase: connDown, err: "going away"}})

	_, cmd := m.Update(batchMsg{
		conn:   &connStatus{phase: connLive},
		state:  &stateFrame{version: 1},
		events: []client.Event{{Seq: 1, Kind: client.KindFault, Path: "/new1"}, {Seq: 2, Kind: client.KindFault, Path: "/new2"}},
	})
	if cmd == nil {
		t.Fatal("reconnect fetched nothing")
	}
	if m.log.len() != 2 || m.lastSeq != 2 || m.pend["flaky"] != nil {
		t.Fatalf("after restart: %d events, lastSeq %d, pend %v", m.log.len(), m.lastSeq, m.pend)
	}
	out := view(m)
	if strings.Contains(out, "/old") || !strings.Contains(out, "/new2") {
		t.Errorf("log after restart:\n%s", out)
	}
	st := &client.State{Version: 1, Seed: 99, Proxies: sampleState().Proxies,
		Rules: []client.Rule{{Name: "fresh", Proxy: "payments-api", Enabled: true,
			Actions: []client.Action{{Delay: &client.DelayAction{MS: 5}}}}}}
	fetches := 0
	_, cmd = m.Update(stateMsg{st: st})
	for cmd != nil && fetches < 5 {
		fetches++
		_, cmd = m.Update(stateMsg{st: st})
	}
	if fetches > 1 {
		t.Errorf("%d extra state fetches after the restart", fetches)
	}
	if m.version != 1 || m.seed != 99 || m.ruleByName("fresh") == nil || m.ruleByName("flaky") != nil {
		t.Fatalf("new server state not applied: v%d seed %d rules %v", m.version, m.seed, m.rules)
	}
	// A stats frame whose sequence went back is detected too.
	m.Update(batchMsg{stats: &client.Snapshot{Seq: 2}, events: []client.Event{{Seq: 3}}})
	if _, cmd := m.Update(batchMsg{stats: &client.Snapshot{Seq: 1}}); cmd == nil || m.lastSeq != 0 {
		t.Errorf("stats restart: lastSeq %d", m.lastSeq)
	}
}

// TestNoColorStyles checks that without colour the view uses text
// attributes only.
func TestNoColorStyles(t *testing.T) {
	m, _ := testModel(t)
	m.st = newStyles(false)
	m.Update(batchMsg{events: []client.Event{{Seq: 1, Kind: client.KindFault}, {Seq: 2, Kind: client.KindError}}})
	m.Update(kp("P"))
	assertNoColor(t, view(m))
	m.st = newStyles(true)
	if !hasColor(view(m)) {
		t.Error("colour styles produce no colour")
	}
}

// sgrParams returns the parameters of every SGR sequence in s.
func sgrParams(s string) [][]string {
	var out [][]string
	for {
		i := strings.Index(s, "\x1b[")
		if i < 0 {
			return out
		}
		s = s[i+2:]
		j := strings.IndexFunc(s, func(r rune) bool { return r >= 0x40 && r <= 0x7e })
		if j < 0 {
			return out
		}
		if s[j] == 'm' {
			out = append(out, strings.FieldsFunc(s[:j], func(r rune) bool { return r == ';' }))
		}
		s = s[j+1:]
	}
}

func hasColor(s string) bool {
	for _, ps := range sgrParams(s) {
		for _, p := range ps {
			p, _, _ = strings.Cut(p, ":")
			switch {
			case len(p) == 2 && (p[0] == '3' || p[0] == '4' || p[0] == '9') && p[1] != '9' || p == "39" || p == "49":
				return true
			case len(p) == 3 && p[0] == '1' && p[1] == '0':
				return true
			}
		}
	}
	return false
}

func assertNoColor(t *testing.T, s string) {
	t.Helper()
	if hasColor(s) {
		t.Errorf("colour escape in a NO_COLOR view: %q", sgrParams(s))
	}
	if len(sgrParams(s)) == 0 {
		t.Error("no attributes at all: the panic banner should still stand out")
	}
}
