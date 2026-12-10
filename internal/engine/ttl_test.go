package engine

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

var ttlT0 = time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC)

const ttlBase = "version: 1\nseed: 7\nrules:\n"

func ttlRuleYAML(name, extra string) string {
	return fmt.Sprintf("  - {name: %s, proxy: '*', actions: [{delay: {ms: 1}}]%s}\n", name, extra)
}

// ttlEngine builds an engine on a Fake clock at ttlT0 (not started: no
// proxies are needed for rule expiry).
func ttlEngine(t *testing.T, doc string, opts Options) (*Engine, *clock.Fake) {
	t.Helper()
	cfg, err := rules.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	fc := clock.NewFake(ttlT0)
	if opts.Clock == nil {
		opts.Clock = fc
	} else {
		fc = opts.Clock.(*clock.Fake)
	}
	e, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e, fc
}

func ruleNames(e *Engine) []string {
	var out []string
	for _, r := range e.Config().Rules {
		out = append(out, r.Name)
	}
	return out
}

func findRule(e *Engine, name string) (rules.Rule, bool) {
	for _, r := range e.Config().Rules {
		if r.Name == name {
			return r, true
		}
	}
	return rules.Rule{}, false
}

func configEvents(e *Engine) []events.Event {
	return e.Bus().Recent(events.Query{Kind: events.KindConfig, Limit: 1000})
}

func addRule(t *testing.T, e *Engine, doc string) ApplyResult {
	t.Helper()
	var r rules.Rule
	if err := rules.DecodeYAML([]byte(doc), &r); err != nil {
		t.Fatal(err)
	}
	r.ApplyDefaults()
	res, err := e.ApplyReport(func(c *rules.Config) error {
		c.Rules = append(c.Rules, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ts(t time.Time) *rules.Timestamp {
	v := rules.NewTimestamp(t)
	return &v
}

func TestTTLResolvesToExpiresAtAndExpiryDeletes(t *testing.T) {
	checkGoroutines(t)
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("keep", "")+ttlRuleYAML("r", ", ttl: 1s"), Options{})
	r, ok := findRule(e, "r")
	if !ok {
		t.Fatal("rule r missing")
	}
	if r.TTL != nil {
		t.Fatalf("Config() kept ttl %v", r.TTL)
	}
	if r.ExpiresAt == nil || !r.ExpiresAt.Time().Equal(ttlT0.Add(time.Second)) {
		t.Fatalf("expires_at = %v, want %v", r.ExpiresAt, ttlT0.Add(time.Second))
	}
	v := e.Version()
	before := len(configEvents(e))

	fc.Advance(999 * time.Millisecond)
	if _, ok := findRule(e, "r"); !ok {
		t.Fatal("rule expired early")
	}
	if e.Version() != v || len(configEvents(e)) != before {
		t.Fatal("a commit happened before the deadline")
	}
	fc.Advance(time.Millisecond)
	if _, ok := findRule(e, "r"); ok {
		t.Fatal("rule not deleted at its deadline")
	}
	if e.Version() != v+1 {
		t.Fatalf("version %d, want %d", e.Version(), v+1)
	}
	if e.RuleSet().Rule("r") != nil {
		t.Fatal("rule still in the rule set")
	}
	evs := configEvents(e)
	if len(evs) != before+1 {
		t.Fatalf("%d config events, want %d", len(evs), before+1)
	}
	ev := evs[len(evs)-1]
	if len(ev.Applied) != 1 || ev.Applied[0] != (events.Applied{Rule: "r", Action: "expire"}) {
		t.Fatalf("applied = %+v", ev.Applied)
	}
	if ev.Rule != "r" || ev.Action != "expire" {
		t.Fatalf("rule/action = %q/%q", ev.Rule, ev.Action)
	}
	if want := fmt.Sprintf("expire v%d: deleted r (ttl reached)", v+1); ev.Detail != want {
		t.Fatalf("detail %q, want %q", ev.Detail, want)
	}
	// An expire entry is not a fire.
	if st := e.Bus().Stats(); st.Rules["r"].Fired != 0 {
		t.Fatalf("expiry counted as fired: %+v", st.Rules["r"])
	}
	if fc.Pending() != 0 {
		t.Fatalf("%d timers pending with no deadline left", fc.Pending())
	}
}

func TestTTLRoundsUpToTheMillisecond(t *testing.T) {
	fc := clock.NewFake(ttlT0.Add(500 * time.Microsecond))
	e, _ := ttlEngine(t, ttlBase+ttlRuleYAML("r", ", ttl: 10ms"), Options{Clock: fc})
	r, _ := findRule(e, "r")
	if want := ttlT0.Add(11 * time.Millisecond); !r.ExpiresAt.Time().Equal(want) {
		t.Fatalf("expires_at %v, want %v", r.ExpiresAt.Time(), want)
	}
	fc.Advance(10 * time.Millisecond)
	if _, ok := findRule(e, "r"); ok {
		t.Fatal("rule outlived its ttl")
	}
}

func TestTTLWinsOverExpiresAt(t *testing.T) {
	e, _ := ttlEngine(t, ttlBase, Options{})
	addRule(t, e, `{name: r, proxy: '*', ttl: 1m, expires_at: "2026-12-09T20:00:00Z", actions: [refuse]}`)
	r, _ := findRule(e, "r")
	if !r.ExpiresAt.Time().Equal(ttlT0.Add(time.Minute)) {
		t.Fatalf("expires_at %v, want now+1m", r.ExpiresAt.Time())
	}
}

func TestApplyWithConfigKeepsDeadlines(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("a", ", ttl: 1s")+ttlRuleYAML("b", ", ttl: 5s"), Options{})
	snap := e.Config()
	fc.Advance(500 * time.Millisecond)
	if _, err := e.Apply(func(c *rules.Config) error { *c = *snap; return nil }); err != nil {
		t.Fatal(err)
	}
	a, _ := findRule(e, "a")
	if !a.ExpiresAt.Time().Equal(ttlT0.Add(time.Second)) {
		t.Fatalf("deadline moved: %v", a.ExpiresAt.Time())
	}
	fc.Advance(500 * time.Millisecond)
	if got := ruleNames(e); len(got) != 1 || got[0] != "b" {
		t.Fatalf("rules %v, want [b]", got)
	}
}

// expireFirstThenHold expires rule "first" by timer, which arms the next
// timer at least 100ms later, then moves 1ms on so that "due" (deadline
// 1ms after "first") is due but not yet pruned.
func expireFirstThenHold(t *testing.T, fc *clock.Fake, e *Engine) {
	t.Helper()
	fc.Advance(time.Second)
	if _, ok := findRule(e, "first"); ok {
		t.Fatal("first not expired")
	}
	fc.Advance(time.Millisecond)
	if _, ok := findRule(e, "due"); !ok {
		t.Fatal("due pruned within the re-arm floor")
	}
}

func TestUnrelatedApplyPrunesDueRuleWithoutError(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("first", ", ttl: 1s")+ttlRuleYAML("due", ", ttl: 1001ms"), Options{})
	expireFirstThenHold(t, fc, e)
	res := addRule(t, e, `{name: other, proxy: '*', actions: [refuse]}`)
	if len(res.Expired) != 1 || res.Expired[0] != "due" {
		t.Fatalf("expired = %v, want [due]", res.Expired)
	}
	if got := ruleNames(e); strings.Join(got, ",") != "other" {
		t.Fatalf("rules %v", got)
	}
	ev := configEvents(e)
	last := ev[len(ev)-1]
	if !strings.HasPrefix(last.Detail, fmt.Sprintf("apply v%d: 0 proxies, 1 rules", res.Version)) || !strings.HasSuffix(last.Detail, "; expired due") {
		t.Fatalf("detail %q", last.Detail)
	}
	if len(last.Applied) != 1 || last.Applied[0].Rule != "due" || last.Applied[0].Action != "expire" {
		t.Fatalf("applied %+v", last.Applied)
	}
}

func TestStaleTimerGenerationDoesNotDeleteRenewedRule(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("r", ", ttl: 1s"), Options{})
	e.mu.Lock()
	gen := e.timerGen
	e.mu.Unlock()
	fc.Advance(900 * time.Millisecond)
	if _, err := e.Apply(func(c *rules.Config) error {
		d := rules.Duration(10 * time.Second)
		c.Rules[0].TTL = &d
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v := e.Version()
	fc.Advance(100 * time.Millisecond)
	e.onTimer(gen) // a late callback of the old timer
	if _, ok := findRule(e, "r"); !ok {
		t.Fatal("renewed rule deleted")
	}
	if e.Version() != v {
		t.Fatal("stale timer committed")
	}
	fc.Advance(10 * time.Second)
	if _, ok := findRule(e, "r"); ok {
		t.Fatal("renewed rule did not expire at its new deadline")
	}
}

// Work in flight (an event stream, a Retry-After entry) reads a rule's
// generation when its request arrives and stops applying the rule once
// RuleActive reports false for it, checking for changes by rule set
// pointer. Expiry swaps in a new rule set in which the expired rule's
// generation is no longer active while other rules keep theirs, and a rule
// added back under the same name does not revive it.
func TestExpiryEndsRuleGeneration(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("keep", "")+ttlRuleYAML("r", ", ttl: 200ms"), Options{})
	rs0 := e.RuleSet()
	gr, gk := rs0.RuleGen("r"), rs0.RuleGen("keep")
	if !rs0.RuleActive("r", gr) || !rs0.RuleActive("keep", gk) {
		t.Fatal("rules not active before the deadline")
	}
	fc.Advance(199 * time.Millisecond)
	if e.RuleSet() != rs0 {
		t.Fatal("rule set replaced before the deadline")
	}
	fc.Advance(time.Millisecond)
	rs1 := e.RuleSet()
	if rs1 == rs0 {
		t.Fatal("rule set not replaced at the deadline")
	}
	if rs1.RuleActive("r", gr) {
		t.Fatal("expired rule still active")
	}
	if !rs1.RuleActive("keep", gk) {
		t.Fatal("rule without a deadline no longer active")
	}
	addRule(t, e, `{name: r, proxy: '*', actions: [refuse]}`)
	rs2 := e.RuleSet()
	if rs2.RuleActive("r", gr) || !rs2.RuleActive("r", rs2.RuleGen("r")) {
		t.Fatal("re-added rule shares the expired rule's generation")
	}
}

func TestNothingDueNoCommit(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("r", ", ttl: 1h"), Options{})
	v, n := e.Version(), len(configEvents(e))
	fc.Advance(time.Minute)
	e.mu.Lock()
	gen := e.timerGen
	e.mu.Unlock()
	e.onTimer(gen)
	if e.Version() != v || len(configEvents(e)) != n {
		t.Fatal("timer with nothing due committed or emitted")
	}
	if fc.Pending() != 1 {
		t.Fatalf("pending timers %d, want 1 (re-armed)", fc.Pending())
	}
}

func TestDisabledRulesAndPanicDoNotStopExpiry(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+
		"  - {name: off, proxy: '*', enabled: false, ttl: 1s, actions: [refuse]}\n"+
		ttlRuleYAML("on", ", ttl: 2s"), Options{})
	e.SetPanic(true)
	fc.Advance(time.Second)
	if _, ok := findRule(e, "off"); ok {
		t.Fatal("disabled rule did not expire")
	}
	fc.Advance(time.Second)
	if _, ok := findRule(e, "on"); ok {
		t.Fatal("rule did not expire during panic")
	}
	if !e.Panic() {
		t.Fatal("expiry turned panic off")
	}
}

func TestResetPrunesAndKeepsDeadlinesAndPanic(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("first", ", ttl: 1s")+ttlRuleYAML("due", ", ttl: 1001ms")+
		ttlRuleYAML("later", ", ttl: 1h"), Options{})
	e.SetPanicTTL(10 * time.Minute)
	pd, _ := e.PanicExpiresAt()
	expireFirstThenHold(t, fc, e)
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := ruleNames(e); strings.Join(got, ",") != "later" {
		t.Fatalf("rules after reset %v", got)
	}
	r, _ := findRule(e, "later")
	if r.Enabled || r.ExpiresAt == nil || !r.ExpiresAt.Time().Equal(ttlT0.Add(time.Hour)) {
		t.Fatalf("survivor %+v", r)
	}
	if !e.Panic() {
		t.Fatal("reset turned panic off")
	}
	if got, ok := e.PanicExpiresAt(); !ok || !got.Equal(pd) {
		t.Fatalf("panic deadline %v %v, want %v", got, ok, pd)
	}
	ev := configEvents(e)
	if last := ev[len(ev)-1]; !strings.HasSuffix(last.Detail, "; expired due") || len(last.Applied) != 1 {
		t.Fatalf("reset event %+v", last)
	}
	fc.Advance(time.Hour)
	if len(ruleNames(e)) != 0 {
		t.Fatal("survivor did not expire")
	}
	if e.Panic() {
		t.Fatal("timed panic still on after its deadline")
	}
}

func TestPanicTTL(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("r", ""), Options{})
	v := e.Version()
	e.SetPanicTTL(30 * time.Second)
	if !e.Panic() {
		t.Fatal("timed panic not on")
	}
	got, ok := e.PanicExpiresAt()
	if !ok || !got.Equal(ttlT0.Add(30*time.Second)) {
		t.Fatalf("PanicExpiresAt = %v, %v", got, ok)
	}
	fc.Advance(29 * time.Second)
	if !e.Panic() {
		t.Fatal("panic off early")
	}
	fc.Advance(time.Second)
	if e.Panic() {
		t.Fatal("panic still on after its ttl")
	}
	if _, ok := e.PanicExpiresAt(); ok {
		t.Fatal("deadline kept after auto-off")
	}
	if e.Version() != v {
		t.Fatal("panic changed the version")
	}
	ev := configEvents(e)
	if last := ev[len(ev)-1]; last.Detail != "panic off (ttl reached)" {
		t.Fatalf("detail %q", last.Detail)
	}

	// Plain SetPanic(true) clears a deadline: it is indefinite.
	e.SetPanicTTL(time.Minute)
	e.SetPanic(true)
	if _, ok := e.PanicExpiresAt(); ok {
		t.Fatal("SetPanic(true) kept the deadline")
	}
	fc.Advance(time.Hour)
	if !e.Panic() {
		t.Fatal("indefinite panic turned off")
	}
	// SetPanic(false) clears it as well.
	e.SetPanicTTL(time.Minute)
	e.SetPanic(false)
	if _, ok := e.PanicExpiresAt(); ok || e.Panic() {
		t.Fatal("SetPanic(false) kept panic or deadline")
	}
	// Out-of-range ttls are clamped.
	e.SetPanicTTL(time.Nanosecond)
	if got, _ := e.PanicExpiresAt(); !got.Equal(fc.Now().Add(rules.MinPanicTTL)) {
		t.Fatalf("min clamp: %v", got)
	}
	e.SetPanicTTL(1000 * time.Hour)
	if got, _ := e.PanicExpiresAt(); !got.Equal(fc.Now().Add(rules.MaxPanicTTL)) {
		t.Fatalf("max clamp: %v", got)
	}
}

func TestWrittenDeadlineLimit(t *testing.T) {
	e, _ := ttlEngine(t, ttlBase, Options{})
	addRule(t, e, `{name: max, proxy: '*', ttl: 168h, actions: [refuse]}`)
	addRule(t, e, fmt.Sprintf(`{name: edge, proxy: '*', expires_at: %q, actions: [refuse]}`,
		rules.NewTimestamp(ttlT0.Add(168*time.Hour+time.Second)).String()))
	_, err := e.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules, rules.Rule{Name: "far", Proxy: "*", Enabled: true,
			ExpiresAt: ts(ttlT0.Add(169 * time.Hour)), Actions: []rules.Action{{Refuse: &rules.Empty{}}}})
		return nil
	})
	var ve rules.ValidationErrors
	if !errors.As(err, &ve) || len(ve) != 1 || ve[0].Field != "rules[2].expires_at" || ve[0].Message != "more than 168h ahead" {
		t.Fatalf("err = %v", err)
	}
	if len(ruleNames(e)) != 2 {
		t.Fatal("failed apply changed the config")
	}
}

func TestCarriedDeadlinesAfterBackwardClockStep(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("a", ", ttl: 1h"), Options{})
	fc.Set(ttlT0.Add(-240 * time.Hour))
	// "a" is now more than 10 days ahead, but it is carried, not written.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules, rules.Rule{Name: "b", Proxy: "*", Enabled: true,
			Actions: []rules.Action{{Refuse: &rules.Empty{}}}})
		return nil
	}); err != nil {
		t.Fatalf("apply after a backward step: %v", err)
	}
	if _, err := e.Reset(); err != nil {
		t.Fatalf("reset after a backward step: %v", err)
	}
	addRule(t, e, `{name: c, proxy: '*', ttl: 1s, actions: [refuse]}`)
	fc.Advance(time.Second)
	if strings.Join(ruleNames(e), ",") != "a,b" {
		t.Fatalf("rules %v, want a,b", ruleNames(e))
	}
}

func TestClusteredDeadlinesAreBatched(t *testing.T) {
	var doc strings.Builder
	doc.WriteString(ttlBase)
	for i := range 50 {
		doc.WriteString(ttlRuleYAML(fmt.Sprintf("r%02d", i), fmt.Sprintf(", ttl: %dms", 10+i)))
	}
	e, fc := ttlEngine(t, doc.String(), Options{})
	deadline := map[string]time.Time{}
	for _, r := range e.Config().Rules {
		deadline[r.Name] = r.ExpiresAt.Time()
	}
	before := len(configEvents(e))
	for range 300 {
		fc.Advance(time.Millisecond)
		now := fc.Now()
		present := map[string]bool{}
		for _, n := range ruleNames(e) {
			present[n] = true
		}
		for name, d := range deadline {
			if !present[name] && now.Before(d) {
				t.Fatalf("%s deleted at %v, before its deadline %v", name, now, d)
			}
		}
	}
	if n := len(ruleNames(e)); n != 0 {
		t.Fatalf("%d rules left", n)
	}
	commits := len(configEvents(e)) - before
	if limit := int(math.Ceil(50.0/100.0)) + 1; commits > limit {
		t.Fatalf("%d expiry commits, want at most %d", commits, limit)
	}
}

func TestCloseStopsExpiryTimer(t *testing.T) {
	checkGoroutines(t)
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("r", ", ttl: 1h"), Options{})
	e.SetPanicTTL(time.Minute)
	if fc.Pending() != 1 {
		t.Fatalf("pending %d, want one timer per engine", fc.Pending())
	}
	e.Close()
	if fc.Pending() != 0 {
		t.Fatalf("pending %d after Close", fc.Pending())
	}
	fc.Advance(2 * time.Hour) // nothing runs, nothing panics
}

func TestNewDropsExpiredRules(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewTextHandler(lockedWriter{&mu, &buf}, nil))
	doc := ttlBase +
		ttlRuleYAML("old1", `, expires_at: "2026-12-09T17:29:59Z"`) +
		ttlRuleYAML("keep", `, expires_at: "2026-12-09T18:00:00Z"`) +
		ttlRuleYAML("old2", `, expires_at: "2026-12-09T17:30:00Z"`)
	e, _ := ttlEngine(t, doc, Options{Logger: logger})
	if got := strings.Join(ruleNames(e), ","); got != "keep" {
		t.Fatalf("rules %v", got)
	}
	mu.Lock()
	logs := buf.String()
	mu.Unlock()
	for _, n := range []string{"old1", "old2"} {
		if !strings.Contains(logs, "rule expired before start; dropped") || !strings.Contains(logs, "rule="+n) {
			t.Fatalf("no warning for %s:\n%s", n, logs)
		}
	}
	ev := configEvents(e)
	if len(ev) != 1 || ev[0].Detail != "start: dropped expired rules old1,old2" {
		t.Fatalf("events %+v", ev)
	}
}

func TestNewRejectsWrittenDeadlineTooFar(t *testing.T) {
	cfg, err := rules.Parse([]byte(ttlBase + ttlRuleYAML("r", `, expires_at: "2026-12-20T00:00:00Z"`)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, Options{Clock: clock.NewFake(ttlT0)}); err == nil || !strings.Contains(err.Error(), "rules[0].expires_at: more than 168h ahead") {
		t.Fatalf("err = %v", err)
	}
}

func TestOnCommitHook(t *testing.T) {
	var mu sync.Mutex
	var seen []int
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("r", ", ttl: 1s"), Options{OnCommit: func(c *rules.Config) {
		mu.Lock()
		seen = append(seen, len(c.Rules))
		mu.Unlock()
		c.Rules = nil // a copy: must not affect the engine
	}})
	addRule(t, e, `{name: s, proxy: '*', actions: [refuse]}`)
	fc.Advance(time.Second)
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(seen) != "[1 2 1 1]" {
		t.Fatalf("OnCommit saw %v, want [1 2 1 1]", seen)
	}
	if len(ruleNames(e)) != 1 {
		t.Fatal("OnCommit mutated the engine's config")
	}
}

// The due check: a deadline this process resolved from a ttl follows the
// monotonic clock, so a backward wall-clock step (simulated by a wall
// deadline pushed into the future) cannot delay it.
func TestNormalizeMonotonicDue(t *testing.T) {
	start := time.Now() // carries a monotonic reading
	exp := rules.NewTimestamp(start.Add(time.Hour))
	cfg := &rules.Config{Rules: []rules.Rule{{Name: "r", ExpiresAt: &exp}}}
	mono := map[string]monoDeadline{"r": {at: start.Add(10 * time.Millisecond), exp: exp.Time()}}
	expired, nm, err := normalizeTTL(cfg.DeepCopy(), cfg, start, mono)
	if err != nil || len(expired) != 0 || len(nm) != 1 {
		t.Fatalf("before the monotonic deadline: %v %v %v", expired, nm, err)
	}
	later := start.Add(20 * time.Millisecond)
	next := cfg.DeepCopy()
	expired, nm, err = normalizeTTL(next, cfg, later, mono)
	if err != nil || len(expired) != 1 || expired[0] != "r" || len(next.Rules) != 0 || len(nm) != 0 {
		t.Fatalf("after the monotonic deadline: %v %v %v %v", expired, next.Rules, nm, err)
	}
	// A rule whose deadline changed loses its monotonic entry.
	moved := rules.NewTimestamp(start.Add(2 * time.Hour))
	next = cfg.DeepCopy()
	next.Rules[0].ExpiresAt = &moved
	expired, nm, err = normalizeTTL(next, cfg, later, mono)
	if err != nil || len(expired) != 0 || len(nm) != 0 {
		t.Fatalf("changed deadline: %v %v %v", expired, nm, err)
	}
	// A removed rule loses it too.
	expired, nm, err = normalizeTTL(&rules.Config{}, cfg, start, mono)
	if err != nil || len(expired) != 0 || len(nm) != 0 {
		t.Fatalf("removed rule: %v %v %v", expired, nm, err)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// expiryCommits counts the config events that deleted expired rules.
func expiryCommits(e *Engine) int {
	n := 0
	for _, ev := range configEvents(e) {
		if ev.Action == ActionExpire {
			n++
		}
	}
	return n
}

// TestExpiryPacingSurvivesOtherWakeups checks that the pause after a
// timer-made expiry commit holds when something else re-arms or wakes the
// timer within it: a panic change, a timed panic ending, or an unrelated
// apply. The rules due during the pause are deleted together at its end.
func TestExpiryPacingSurvivesOtherWakeups(t *testing.T) {
	for _, tc := range []struct {
		name string
		poke func(t *testing.T, e *Engine)
	}{
		{"SetPanic", func(_ *testing.T, e *Engine) { e.SetPanic(false) }},
		{"SetPanicTTL", func(_ *testing.T, e *Engine) { e.SetPanicTTL(time.Hour) }},
		{"Apply", func(t *testing.T, e *Engine) {
			if _, err := e.Apply(func(*rules.Config) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := ttlBase + ttlRuleYAML("a", ", ttl: 10ms") + ttlRuleYAML("b", ", ttl: 15ms") +
				ttlRuleYAML("c", ", ttl: 17ms") + ttlRuleYAML("keep", "")
			e, fc := ttlEngine(t, doc, Options{})
			fc.Advance(10 * time.Millisecond)
			if got := strings.Join(ruleNames(e), ","); got != "b,c,keep" {
				t.Fatalf("rules %s after the first deadline", got)
			}
			// The expiry commit at +10ms pauses rule expiry until +110ms.
			// The pokes end before b is due, so an Apply does not prune it
			// itself.
			for range 4 {
				tc.poke(t, e)
				fc.Advance(time.Millisecond)
			}
			fc.Advance(50 * time.Millisecond)
			if got := strings.Join(ruleNames(e), ","); got != "b,c,keep" {
				t.Fatalf("rules %s within the pause after an expiry commit", got)
			}
			fc.Advance(46 * time.Millisecond) // +110ms
			if got := strings.Join(ruleNames(e), ","); got != "keep" {
				t.Fatalf("rules %s after the pause", got)
			}
			if n := expiryCommits(e); n != 2 {
				t.Fatalf("%d expiry commits, want 2", n)
			}
		})
	}
}

// TestTimedPanicEndsOnTimeDuringExpiryPause checks that a timed panic ends
// at its deadline even within the pause after an expiry commit, and that
// waking up for it does not delete rules early.
func TestTimedPanicEndsOnTimeDuringExpiryPause(t *testing.T) {
	doc := ttlBase + ttlRuleYAML("a", ", ttl: 20ms") + ttlRuleYAML("b", ", ttl: 21ms") + ttlRuleYAML("keep", "")
	e, fc := ttlEngine(t, doc, Options{})
	fc.Advance(5 * time.Millisecond)
	e.SetPanicTTL(20 * time.Millisecond) // ends at +25ms
	fc.Advance(15 * time.Millisecond)    // +20ms: a expires
	if got := strings.Join(ruleNames(e), ","); got != "b,keep" {
		t.Fatalf("rules %s at +20ms", got)
	}
	fc.Advance(5 * time.Millisecond) // +25ms
	if e.Panic() {
		t.Fatal("timed panic still on at its deadline")
	}
	if got := strings.Join(ruleNames(e), ","); got != "b,keep" {
		t.Fatalf("rules %s at +25ms: deleted within the pause", got)
	}
	fc.Advance(95 * time.Millisecond) // +120ms
	if got := strings.Join(ruleNames(e), ","); got != "keep" {
		t.Fatalf("rules %s after the pause", got)
	}
	if n := expiryCommits(e); n != 2 {
		t.Fatalf("%d expiry commits, want 2", n)
	}
}

// TestExpiryPauseIgnoresBackwardClockStep checks that setting the clock
// back right after an expiry commit does not hold later expiries up.
func TestExpiryPauseIgnoresBackwardClockStep(t *testing.T) {
	e, fc := ttlEngine(t, ttlBase+ttlRuleYAML("a", ", ttl: 10ms")+ttlRuleYAML("keep", ""), Options{})
	fc.Advance(10 * time.Millisecond)
	if got := strings.Join(ruleNames(e), ","); got != "keep" {
		t.Fatalf("rules %s after the first deadline", got)
	}
	fc.Set(ttlT0.Add(-time.Hour))
	addRule(t, e, `{name: b, proxy: '*', ttl: 10ms, actions: [refuse]}`)
	fc.Advance(10 * time.Millisecond)
	if got := strings.Join(ruleNames(e), ","); got != "keep" {
		t.Fatalf("rules %s: expiry held up after the clock was set back", got)
	}
}
