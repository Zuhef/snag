package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

func TestRuleCountdownUsesServerClock(t *testing.T) {
	m, _ := testModel(t)
	local := fixedNow()
	m.now = func() time.Time { return local }
	st := sampleState()
	// The server's clock is 10s ahead of the local one.
	st.Now = fixedNow().Add(10 * time.Second)
	exp := client.Timestamp(st.Now.Add(4*time.Minute + 12*time.Second))
	st.Rules[1].ExpiresAt = &exp
	m.applyState(st)
	out := view(m)
	if !strings.Contains(out, "flaky") || !strings.Contains(out, "exp 4m12s") {
		t.Fatalf("no countdown:\n%s", out)
	}
	if strings.Count(out, " exp ") != 1 {
		t.Errorf("a rule without a deadline shows a countdown:\n%s", out)
	}
	// The countdown follows the clock between state fetches.
	local = local.Add(12 * time.Second)
	if out := view(m); !strings.Contains(out, "exp 4m0s") {
		t.Errorf("countdown did not move:\n%s", out)
	}
	local = local.Add(time.Hour)
	if out := view(m); !strings.Contains(out, "exp 0s") {
		t.Errorf("a passed deadline is not shown as 0s:\n%s", out)
	}
	// A narrow terminal still shows the countdown.
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if out := view(m); !strings.Contains(out, "exp 0s") {
		t.Errorf("countdown cut on a narrow terminal:\n%s", out)
	}
}

func TestTimedPanicPrompt(t *testing.T) {
	m, _ := testModel(t)
	m.Update(kp("T"))
	if m.mode != modePanicTTL || m.input.Value() != "30s" {
		t.Fatalf("prompt %d %q", m.mode, m.input.Value())
	}
	if out := view(m); !strings.Contains(out, "panic for… (re-enables faults when it ends)") {
		t.Fatalf("prompt not shown:\n%s", out)
	}
	for _, bad := range []string{"", "soon", "-5s"} {
		m.Update(kp("ctrl+u"))
		typeText(m, bad)
		if _, cmd := m.Update(kp("enter")); cmd != nil || m.inputErr == "" || m.mode != modePanicTTL {
			t.Errorf("%q accepted", bad)
		}
	}
	m.Update(kp("esc"))
	if m.mode != modeNormal || m.panic {
		t.Fatal("esc did not cancel")
	}
	m.Update(kp("T"))
	if _, cmd := m.Update(kp("enter")); cmd == nil || !m.panic || !m.panicBusy {
		t.Fatal("timed panic not sent")
	}
	until := fixedNow().Add(30 * time.Second)
	m.Update(panicMsg{want: true, st: &client.PanicState{Panic: true, Version: 8, ExpiresAt: &until}})
	out := view(m)
	if !strings.Contains(out, "PANIC (auto-off 30s)") || !strings.Contains(out, "faults return in 30s") {
		t.Errorf("timed panic not shown:\n%s", out)
	}
	// The server turning it off is picked up from the next frame.
	m.Update(batchMsg{state: &stateFrame{version: 9, panic: false}})
	if out := view(m); m.panic || m.panicUntil != nil || !strings.Contains(out, "panic off") {
		t.Errorf("auto-off not applied:\n%s", out)
	}
	// A frame carries the deadline too.
	m.Update(batchMsg{state: &stateFrame{version: 9, panic: true, panicUntil: &until}})
	if out := view(m); !strings.Contains(out, "PANIC (auto-off 30s)") {
		t.Errorf("frame deadline not shown:\n%s", out)
	}
	// P turns it off at once and forgets the deadline.
	m.Update(kp("P"))
	if m.panic || m.panicUntil != nil {
		t.Error("P did not end timed panic")
	}
}

func TestEditorExpiry(t *testing.T) {
	r := sampleState().Rules[0]
	exp := client.Timestamp(time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC))
	r.ExpiresAt = &exp
	doc, err := ruleYAML(r)
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	for _, want := range []string{"# ttl: 10m sets a new deadline; expires_at: null removes it.", `expires_at: "2026-12-09T18:00:00.000Z"`} {
		if !strings.Contains(text, want) {
			t.Errorf("editor document lacks %q:\n%s", want, text)
		}
	}
	back, err := decodeRuleYAML(doc)
	if err != nil || back.ExpiresAt == nil || !back.ExpiresAt.Time().Equal(exp.Time()) {
		t.Fatalf("round trip: %v %v", back.ExpiresAt, err)
	}

	m, _ := testModel(t)
	data := []byte(strings.Replace(text, "ms: 3000", "ms: 10", 1))
	m.Update(putRuleMsg{rule: r.Name, data: data, err: &client.APIError{Status: 404, Message: "rule expired"}})
	if !m.statusErr || m.status != "rule expired while editing; the draft is kept" {
		t.Errorf("status %q", m.status)
	}
	if string(m.editDraft) != string(data) || m.editRule != r.Name {
		t.Error("draft not kept")
	}

	// Usually the rule is gone before the save: a plain 404 after the
	// deadline the rule had when the edit started means the same.
	m, _ = testModel(t)
	st := sampleState()
	st.Now = fixedNow()
	soon := client.Timestamp(fixedNow().Add(time.Minute))
	st.Rules[0].ExpiresAt = &soon
	m.applyState(st)
	m.getenv = func(k string) string {
		if k == "VISUAL" {
			return "true"
		}
		return ""
	}
	m.editSelected()
	if m.editExpires == nil {
		t.Fatal("deadline of the edited rule not kept")
	}
	m.editing.remove()
	m.editing = nil
	notFound := &client.APIError{Status: 404, Message: "rule not found"}
	m.Update(putRuleMsg{rule: r.Name, data: data, err: notFound})
	if strings.Contains(m.status, "expired") {
		t.Errorf("a 404 before the deadline reported as expired: %q", m.status)
	}
	m.now = func() time.Time { return fixedNow().Add(2 * time.Minute) }
	m.Update(putRuleMsg{rule: r.Name, data: data, err: notFound})
	if m.status != "rule expired while editing; the draft is kept" {
		t.Errorf("status %q", m.status)
	}
}

// TestEditorKeepsAndClearsDeadline edits a rule with a deadline through
// the real API: an edit that leaves expires_at alone keeps it, and
// "expires_at: null" removes it.
func TestEditorKeepsAndClearsDeadline(t *testing.T) {
	checkGoroutines(t)
	h := newHarness(t)
	ctx := t.Context()
	before, err := h.c.SetRuleTTL(ctx, "slow", time.Hour)
	if err != nil || before.ExpiresAt == nil {
		t.Fatalf("set ttl: %+v %v", before, err)
	}
	m, _ := liveModel(t, h)
	r := m.ruleByName("slow")
	if r == nil || r.ExpiresAt == nil {
		t.Fatal("deadline not in the state")
	}
	orig, err := ruleYAML(*r)
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the line (an older habit) keeps the deadline too.
	var kept []string
	for _, l := range strings.Split(string(orig), "\n") {
		if !strings.HasPrefix(l, "expires_at:") {
			kept = append(kept, l)
		}
	}
	for _, edit := range []string{
		strings.Replace(string(orig), "ms: 100", "ms: 250", 1),
		strings.Replace(strings.Join(kept, "\n"), "ms: 250", "ms: 300", 1),
	} {
		_, cmd := m.Update(editorDoneMsg{rule: "slow", data: []byte(edit), orig: orig})
		drive(t, m, cmd)
		got, err := h.c.Rule(ctx, "slow")
		if err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Time().Equal(before.ExpiresAt.Time()) {
			t.Fatalf("deadline after an edit: %+v %v (status %q)", got, err, m.status)
		}
	}
	cur, err := ruleYAML(*m.ruleByName("slow"))
	if err != nil {
		t.Fatal(err)
	}
	var cleared []string
	for _, l := range strings.Split(string(cur), "\n") {
		if strings.HasPrefix(l, "expires_at:") {
			l = "expires_at: null"
		}
		cleared = append(cleared, l)
	}
	_, cmd := m.Update(editorDoneMsg{rule: "slow", data: []byte(strings.Join(cleared, "\n")), orig: cur})
	drive(t, m, cmd)
	got, err := h.c.Rule(ctx, "slow")
	if err != nil || got.ExpiresAt != nil {
		t.Fatalf("expires_at: null did not clear: %+v %v (status %q)", got, err, m.status)
	}
	// ttl in the editor gives a new deadline.
	cur, _ = ruleYAML(*got)
	_, cmd = m.Update(editorDoneMsg{rule: "slow", data: append(cur, []byte("ttl: 10m\n")...), orig: cur})
	drive(t, m, cmd)
	got, err = h.c.Rule(ctx, "slow")
	if err != nil || got.ExpiresAt == nil {
		t.Fatalf("ttl in the editor: %+v %v (status %q)", got, err, m.status)
	}
	if left := time.Until(got.ExpiresAt.Time()); left < 9*time.Minute || left > 10*time.Minute+time.Second {
		t.Errorf("deadline %v away", left)
	}
}
