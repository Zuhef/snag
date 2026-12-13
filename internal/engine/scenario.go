package engine

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// Scenario run limits and pacing.
const (
	// maxRuns bounds the scenarios running at once.
	maxRuns = 16
	// minScenarioCommit is how long scenario transitions pause after the
	// timer committed one, so they cost at most four commits a second. A
	// transition can be that much late, never early.
	minScenarioCommit = 250 * time.Millisecond
)

// Scenario errors.
var (
	ErrScenarioNotFound   = errors.New("engine: unknown scenario")
	ErrScenarioRunning    = errors.New("engine: scenario is running")
	ErrScenarioNotRunning = errors.New("engine: scenario is not running")
	ErrScenarioPanic      = errors.New("engine: panic mode is on")
	ErrScenarioLimit      = errors.New("engine: 16 scenarios are already running")
)

// ScenarioConflictError refuses a start: Rule is managed by both Scenario
// and the running scenario Other.
type ScenarioConflictError struct{ Scenario, Rule, Other string }

func (e *ScenarioConflictError) Error() string {
	return fmt.Sprintf("engine: scenario %q manages rule %q, which running scenario %q manages", e.Scenario, e.Rule, e.Other)
}

// StartScenarioOptions configures StartScenario.
type StartScenarioOptions struct {
	// TTL ends the run with result expired once it has run this long, if
	// that comes before its max_duration. 0 is none; otherwise it must be
	// rules.MinRuleTTL..rules.MaxRuleTTL.
	TTL time.Duration
}

// run is one run of a scenario. A published run is never modified: every
// change copies it.
type run struct {
	id      uint64
	tl      *scenario.Timeline
	start   time.Time     // keeps the monotonic reading of the real clock
	wall    time.Time     // start on the wall clock alone
	expires time.Duration // earlier of max_duration and the start ttl; 0: none
	seg     int           // current segment
	late    time.Duration // largest lateness of a transition
	phases  []scenario.PhaseStatus
	result  scenario.Result // "" while running
	ended   time.Time
}

// runTable maps scenario names to their running or last ended run.
type runTable map[string]*run

// elapsed is how long r has run at now, on whichever of the monotonic and
// the wall clock is ahead: a run deadline is due on either, so a backward
// wall-clock step cannot delay a phase and a sleep cannot stretch one.
func (r *run) elapsed(now time.Time) time.Duration {
	return max(now.Sub(r.start), now.Round(0).Sub(r.wall))
}

// next returns the offset of r's next transition or end; ok is false for
// a run in its unbounded last phase without a deadline.
func (r *run) next() (off time.Duration, ok bool) {
	off = r.tl.Segments[r.seg].End
	if r.expires != 0 && (off == 0 || r.expires < off) {
		off = r.expires
	}
	return off, off != 0
}

// stampAt returns the wall-clock time of offset off of r.
func (r *run) stampAt(off time.Duration) *rules.Timestamp {
	return stamp(r.wall.Add(off))
}

func stamp(t time.Time) *rules.Timestamp {
	v := rules.NewTimestamp(t)
	return &v
}

// at returns r as it is at now: ended with result when result is set or
// its end is due, else in the segment that contains now. It returns r
// itself when nothing changes.
func (r *run) at(now time.Time, result scenario.Result) *run {
	el := r.elapsed(now)
	end := r.tl.Segments[len(r.tl.Segments)-1].End
	switch {
	case result != "": // an explicit end wins over a due one; it ends at now, the commit time
	case end != 0 && el >= end && (r.expires == 0 || end <= r.expires):
		result = scenario.ResultCompleted
	case r.expires != 0 && el >= r.expires:
		result = scenario.ResultExpired
	}
	g := r.tl.At(el)
	if result == "" && g <= r.seg { // never back: the wall clock may have been set back
		return r
	}
	nr := *r
	nr.phases = slices.Clone(r.phases)
	nr.phases[len(nr.phases)-1].EndedAt = stamp(now)
	if result != "" {
		nr.result, nr.ended = result, now
		return &nr
	}
	s := r.tl.Segments[g]
	nr.seg, nr.late = g, max(r.late, el-s.Start)
	nr.phases = append(nr.phases, r.phaseStatus(g, now))
	return &nr
}

// phaseStatus is the status of segment g entered at now.
func (r *run) phaseStatus(g int, now time.Time) scenario.PhaseStatus {
	s := r.tl.Segments[g]
	ps := scenario.PhaseStatus{Name: r.tl.Scenario.Phases[s.Phase].Name, Index: s.Phase, StartedAt: rules.NewTimestamp(now)}
	if s.End != 0 {
		ps.EndsAt = r.stampAt(s.End)
	}
	return ps
}

// planRuns returns the run table at now and the runs that ended or changed
// phase, in start order. A running run ends with the result end gives it
// (end may be nil), or when it is due; the others move to the segment
// that contains now. tab is not modified.
func planRuns(tab runTable, now time.Time, end func(name string) scenario.Result) (runTable, []*run) {
	next := make(runTable, len(tab))
	var changed []*run
	for name, r := range tab {
		next[name] = r
		if r.result != "" {
			continue
		}
		var res scenario.Result
		if end != nil {
			res = end(name)
		}
		if nr := r.at(now, res); nr != r {
			next[name] = nr
			changed = append(changed, nr)
		}
	}
	slices.SortFunc(changed, func(a, b *run) int { return cmp.Compare(a.id, b.id) })
	return next, changed
}

// endAll is the end func of planRuns that ends every run with result.
func endAll(result scenario.Result) func(string) scenario.Result {
	return func(string) scenario.Result { return result }
}

// runTab returns the published run table.
func (e *Engine) runTab() runTable {
	if p := e.runs.Load(); p != nil {
		return *p
	}
	return nil
}

// running reports whether tab has a running run.
func running(tab runTable) bool {
	for _, r := range tab {
		if r.result == "" {
			return true
		}
	}
	return false
}

// compileLocked compiles next into the RuleSet to publish, with the
// overlay of the running runs of tab: every commit compiles here so that
// each one applies the running scenarios. validate is false only for a
// config that was already committed. The caller holds e.mu, or owns e
// alone (New).
func (e *Engine) compileLocked(next *rules.Config, tab runTable, version uint64, prev *rules.RuleSet, validate bool) (*rules.RuleSet, error) {
	if e.compileFault != nil {
		if err := e.compileFault(validate); err != nil {
			return nil, err
		}
	}
	var ov rules.Overlay // nil: no scenario is running
	for _, r := range tab {
		if r.result == "" {
			if ov == nil {
				ov = rules.Overlay{}
			}
			maps.Copy(ov, r.tl.Overlay(r.seg))
		}
	}
	compile := rules.RecompileOverlay
	if validate {
		compile = rules.CompileOverlay
	}
	rs, err := compile(next, ov, version, prev)
	if err != nil || prev == nil {
		return rs, err
	}
	// Carry the mock tables and their hit counts; New, Apply and Reset
	// attach freshly compiled ones.
	return rs.WithMocks(prev.Mocks()), nil
}

// commitRunsLocked publishes tab: it recompiles the committed config with
// tab's overlay, without validating it again, swaps the result in and
// records changed. On error nothing changes. The caller holds e.mu.
func (e *Engine) commitRunsLocked(tab runTable, changed []*run, now time.Time) error {
	prev := e.rs.Load()
	rs, err := e.compileLocked(e.cfg.Load(), tab, prev.Version()+1, prev, false)
	if err != nil {
		return err
	}
	e.rs.Store(rs)
	e.runs.Store(&tab)
	e.runEventsLocked(changed, rs.Version(), false, true, now)
	e.afterCommitLocked(now)
	return nil
}

// endRunsLocked ends every running run with result in one commit and
// returns them; a failed compile ends them through the fail-safe. The
// caller holds e.mu.
func (e *Engine) endRunsLocked(result scenario.Result, now time.Time) []*run {
	tab, changed := planRuns(e.runTab(), now, endAll(result))
	if len(changed) == 0 {
		return nil
	}
	if err := e.commitRunsLocked(tab, changed, now); err != nil {
		e.failSafeLocked(tab, now, err)
	}
	return changed
}

// transitionLocked moves every run to the segment that contains now and
// ends the due ones, in one commit; a failed compile ends every run
// through the fail-safe. The caller holds e.mu.
func (e *Engine) transitionLocked(now time.Time) {
	tab, changed := planRuns(e.runTab(), now, nil)
	if len(changed) == 0 {
		e.rearmLocked(now, 0)
		return
	}
	if err := e.commitRunsLocked(tab, changed, now); err != nil {
		e.failSafeLocked(tab, now, err)
	}
}

// failSafeLocked handles a recompile that failed with cause, of tab
// planned from the published runs: every run ends, with the result tab
// gives it or else with result error in the phase it was in, and the
// committed config is compiled without any overlay. If that fails as
// well, panic mode is turned on (keeping a panic deadline already set)
// and turning it off recompiles first. Either way no scenario fault stays
// in force. The caller holds e.mu.
func (e *Engine) failSafeLocked(tab runTable, now time.Time, cause error) {
	e.logger.Error("scenario recompile failed; every run is rolled back", "err", cause)
	e.bus.Publish(events.Event{Kind: events.KindError, Detail: "scenario recompile failed; every run rolled back: " + cause.Error()})
	old, next := e.runTab(), make(runTable, len(tab))
	var changed []*run
	for name, r := range tab {
		next[name] = r
		if o := old[name]; o != nil && o.result == "" {
			if r.result == "" {
				r = o.at(now, scenario.ResultError)
			}
			next[name] = r
			changed = append(changed, r)
		}
	}
	tab = next
	slices.SortFunc(changed, func(a, b *run) int { return cmp.Compare(a.id, b.id) })
	prev := e.rs.Load()
	rs, err := e.compileLocked(e.cfg.Load(), nil, prev.Version()+1, prev, true)
	if err != nil {
		e.logger.Error("scenario rollback failed; panic mode turned on", "err", err)
		e.bus.Publish(events.Event{Kind: events.KindError, Detail: "rollback failed; panic mode turned on: " + err.Error()})
		e.rollbackFailed = true
		rs = prev.WithPanic(true)
	}
	e.rs.Store(rs)
	e.runs.Store(&tab)
	e.runEventsLocked(changed, rs.Version(), false, err == nil, now)
	e.afterCommitLocked(now)
}

// planApplyLocked plans the runs of a commit of next at now: a run whose
// definition next deletes or changes ends removed or replaced, the others
// move on as at a transition. Ended runs of deleted definitions are
// dropped. The caller holds e.mu.
func (e *Engine) planApplyLocked(next *rules.Config, now time.Time) (runTable, []*run) {
	tab, changed := planRuns(e.runTab(), now, func(name string) scenario.Result {
		def := findScenario(next, name)
		switch {
		case def == nil:
			return scenario.ResultRemoved
		case !reflect.DeepEqual(*def, e.runTab()[name].tl.Scenario): // both canonical
			return scenario.ResultReplaced
		}
		return ""
	})
	for name, r := range tab {
		if r.result != "" && findScenario(next, name) == nil {
			delete(tab, name)
		}
	}
	return tab, changed
}

func findScenario(c *rules.Config, name string) *rules.Scenario {
	for i := range c.Scenarios {
		if c.Scenarios[i].Name == name {
			return &c.Scenarios[i]
		}
	}
	return nil
}

// runEventsLocked records the runs of a commit of version: one config
// event each, and a new ScenarioGen when any run or definition changed.
// restored is false when the commit is a rollback that failed. The caller
// holds e.mu.
func (e *Engine) runEventsLocked(changed []*run, version uint64, defsChanged, restored bool, now time.Time) {
	e.phaseStatsLocked()
	if len(changed) > 0 || defsChanged {
		e.scenarioGen.Add(1)
	}
	for _, r := range changed {
		e.bus.Publish(runEvent(r, version, now, restored))
	}
}

// runEvent is the config event of a run that started, changed phase or
// ended in the commit of version at now; restored is false when the
// rollback failed and panic mode holds the rules instead. It names rules
// and numbers only: a set may hold header values.
func runEvent(r *run, version uint64, now time.Time, restored bool) events.Event {
	s := &r.tl.Scenario
	p := &s.Phases[r.tl.Segments[r.seg].Phase]
	ev := events.Event{Kind: events.KindConfig, Scenario: s.Name, ScenarioPhase: p.Name}
	var b strings.Builder
	fmt.Fprintf(&b, "scenario %s v%d: ", s.Name, version)
	switch {
	case r.result != "":
		ev.Transition = "end"
		fmt.Fprintf(&b, "%s after %s; ", r.result, r.elapsed(r.ended).Round(time.Millisecond))
		if restored {
			fmt.Fprintf(&b, "%s restored", plural(len(r.tl.Managed), "rule"))
		} else {
			b.WriteString("rollback failed, panic mode on")
		}
	case len(r.phases) == 1:
		ev.Transition = "start"
		var total time.Duration
		for _, ph := range s.Phases {
			total += ph.Duration.D()
		}
		fmt.Fprintf(&b, "run %d started; %s (%s", r.id, plural(len(s.Phases), "phase"), total)
		if s.Phases[len(s.Phases)-1].Duration == 0 {
			b.WriteString(", then until stopped")
		}
		b.WriteString(")")
		if r.expires != 0 {
			fmt.Fprintf(&b, "; expires in %s", r.expires)
		}
	default:
		ev.Transition = "phase"
		fmt.Fprintf(&b, "phase %s (%d/%d)", p.Name, r.seg+1, len(s.Phases))
		if p.Duration != 0 {
			fmt.Fprintf(&b, " for %s", p.Duration)
		}
		if len(p.Enable) > 0 {
			b.WriteString(": enable " + strings.Join(p.Enable, ","))
		}
		if l := r.elapsed(now) - r.tl.Segments[r.seg].Start; l >= 100*time.Millisecond {
			fmt.Fprintf(&b, "; late %dms", l.Milliseconds())
		}
	}
	ev.Detail = b.String()
	return ev
}

// StartScenario starts a run of the named scenario: its first phase is in
// force when it returns. It fails with ErrScenarioNotFound,
// ErrScenarioRunning, ErrScenarioPanic, ErrScenarioLimit, a
// *ScenarioConflictError when another run manages one of its rules, or
// rules.ValidationErrors for a bad o.TTL.
func (e *Engine) StartScenario(name string, o StartScenarioOptions) (scenario.View, error) {
	if o.TTL != 0 && (o.TTL < rules.MinRuleTTL || o.TTL > rules.MaxRuleTTL) {
		return scenario.View{}, rules.ValidationErrors{{Field: "ttl", Message: "must be 10ms..168h"}}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return scenario.View{}, errors.New("engine: closed")
	}
	if e.rs.Load().Panic() {
		return scenario.View{}, ErrScenarioPanic
	}
	def := findScenario(e.cfg.Load(), name)
	if def == nil {
		return scenario.View{}, ErrScenarioNotFound
	}
	now := e.clock.Now()
	tab, changed := planRuns(e.runTab(), now, nil)
	if r := tab[name]; r != nil && r.result == "" {
		return scenario.View{}, ErrScenarioRunning
	}
	tl := scenario.Freeze(def)
	n := 0
	for other, r := range tab {
		if r.result != "" {
			continue
		}
		n++
		for _, m := range tl.Managed {
			if slices.Contains(r.tl.Managed, m) {
				return scenario.View{}, &ScenarioConflictError{Scenario: name, Rule: m, Other: other}
			}
		}
	}
	if n >= maxRuns {
		return scenario.View{}, ErrScenarioLimit
	}
	r := &run{id: e.runSeq + 1, tl: tl, start: now, wall: now.Round(0)}
	for _, d := range []time.Duration{def.MaxDuration.D(), o.TTL} {
		if d != 0 && (r.expires == 0 || d < r.expires) {
			r.expires = d
		}
	}
	r.phases = []scenario.PhaseStatus{r.phaseStatus(0, now)}
	tab[name] = r
	if err := e.commitRunsLocked(tab, append(changed, r), now); err != nil {
		return scenario.View{}, err
	}
	e.runSeq++
	return e.view(name), nil
}

// StopScenario ends the run of the named scenario with result stopped and
// returns once its rules are restored. It fails with ErrScenarioNotFound
// or ErrScenarioNotRunning.
func (e *Engine) StopScenario(name string) (scenario.View, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return scenario.View{}, errors.New("engine: closed")
	}
	if findScenario(e.cfg.Load(), name) == nil {
		return scenario.View{}, ErrScenarioNotFound
	}
	if r := e.runTab()[name]; r == nil || r.result != "" {
		return scenario.View{}, ErrScenarioNotRunning
	}
	now := e.clock.Now()
	tab, changed := planRuns(e.runTab(), now, func(n string) scenario.Result {
		if n == name {
			return scenario.ResultStopped
		}
		return ""
	})
	if err := e.commitRunsLocked(tab, changed, now); err != nil {
		e.failSafeLocked(tab, now, err)
	}
	return e.view(name), nil
}

// EndScenarios ends every running scenario with result in one commit and
// returns their views. Without a running scenario, or with an empty or
// unknown result, it does nothing.
func (e *Engine) EndScenarios(result scenario.Result) []scenario.View {
	switch result {
	case scenario.ResultCompleted, scenario.ResultStopped, scenario.ResultExpired, scenario.ResultPanic,
		scenario.ResultReset, scenario.ResultReplaced, scenario.ResultRemoved, scenario.ResultShutdown,
		scenario.ResultCommandExited, scenario.ResultError:
	default:
		e.logger.Error("scenarios not ended: unknown result", "result", result)
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	var out []scenario.View
	for _, r := range e.endRunsLocked(result, e.clock.Now()) {
		out = append(out, e.view(r.tl.Scenario.Name))
	}
	return out
}

// shutdownRunsLocked ends every run with result shutdown in memory only:
// no compile, no event, but a new ScenarioGen when a run ended. A run
// ended here gets no stats for its last phase. The caller holds e.mu.
func (e *Engine) shutdownRunsLocked() {
	tab, changed := planRuns(e.runTab(), e.clock.Now(), endAll(scenario.ResultShutdown))
	e.runs.Store(&tab)
	if len(changed) > 0 {
		e.scenarioGen.Add(1)
	}
}

// view returns the view of the named scenario, which must be defined.
func (e *Engine) view(name string) scenario.View {
	v, _ := e.Scenario(name)
	return v
}

// Scenarios returns the summary of every defined scenario, in config
// order. It does not wait for a commit.
func (e *Engine) Scenarios() []scenario.Summary {
	cfg, tab := e.cfg.Load(), e.runTab()
	out := make([]scenario.Summary, 0, len(cfg.Scenarios))
	for i := range cfg.Scenarios {
		s := &cfg.Scenarios[i]
		st := tab[s.Name].status()
		sum := scenario.Summary{Name: s.Name, State: st.State, Run: st.Run, Result: st.Result, Phases: len(s.Phases),
			EndsAt: st.EndsAt, ExpiresAt: st.ExpiresAt, NextAt: st.NextAt}
		if st.Phase != nil {
			sum.Phase, sum.PhaseIndex = st.Phase.Name, st.Phase.Index
		}
		out = append(out, sum)
	}
	return out
}

// Scenario returns the named scenario with the status of its current or
// last run and, while it runs, its managed rules as they are in force. It
// fails with ErrScenarioNotFound. It does not wait for a commit.
func (e *Engine) Scenario(name string) (scenario.View, error) {
	def := findScenario(e.cfg.Load(), name)
	if def == nil {
		return scenario.View{}, ErrScenarioNotFound
	}
	tl := scenario.Freeze(def)
	r := e.runTab()[name]
	v := scenario.View{Scenario: tl.Scenario, Managed: tl.Managed, Status: r.status()}
	e.addPhaseStats(name, r, &v.Status)
	if v.Status.State == scenario.StateRunning {
		rs := e.rs.Load()
		for _, m := range r.tl.Managed {
			if rule := rs.Rule(m); rule != nil {
				v.EffectiveRules = append(v.EffectiveRules, rule.DeepCopy())
			}
		}
	}
	return v, nil
}

// status returns the status of r; a nil r is idle.
func (r *run) status() scenario.Status {
	if r == nil {
		return scenario.Status{State: scenario.StateIdle}
	}
	st := scenario.Status{State: scenario.StateRunning, Run: r.id, StartedAt: stamp(r.start),
		LateMS: r.late.Milliseconds(), Phases: slices.Clone(r.phases)}
	if end := r.tl.Segments[len(r.tl.Segments)-1].End; end != 0 {
		st.EndsAt = r.stampAt(end)
	}
	if r.expires != 0 {
		st.ExpiresAt = r.stampAt(r.expires)
	}
	if r.result != "" {
		st.State, st.Result, st.EndedAt = scenario.StateEnded, r.result, stamp(r.ended)
		return st
	}
	if off, ok := r.next(); ok {
		st.NextAt = r.stampAt(off)
	}
	st.Phase = &st.Phases[len(st.Phases)-1]
	return st
}

// ScenarioRules returns how running scenarios hold their managed rules, by
// rule name. It does not wait for a commit.
func (e *Engine) ScenarioRules() map[string]scenario.RuleState {
	out := map[string]scenario.RuleState{}
	for _, r := range e.runTab() {
		if r.result != "" {
			continue
		}
		p := &r.tl.Scenario.Phases[r.tl.Segments[r.seg].Phase]
		for _, m := range r.tl.Managed {
			rs := scenario.RuleState{Scenario: r.tl.Scenario.Name, ScenarioPhase: p.Name, Enabled: slices.Contains(p.Enable, m)}
			if o, ok := p.Set[m]; ok {
				for _, f := range []struct {
					name string
					set  bool
				}{{"match", o.Match != nil}, {"trigger", o.Trigger != nil}, {"scope", o.Scope != nil}, {"actions", len(o.Actions) > 0}} {
					if f.set {
						rs.Overrides = append(rs.Overrides, f.name)
					}
				}
			}
			out[m] = rs
		}
	}
	return out
}

// ScenarioRunning reports whether the named scenario is running.
func (e *Engine) ScenarioRunning(name string) bool {
	r := e.runTab()[name]
	return r != nil && r.result == ""
}

// ScenarioGen returns a number that changes whenever a run starts,
// changes phase or ends, and when a commit changes the definitions.
func (e *Engine) ScenarioGen() uint64 { return e.scenarioGen.Load() }

// EffectiveEnabled returns the names of the rules enabled in the rule set
// in force (base and running scenarios), in rule order, as OnEffective
// gets them.
func (e *Engine) EffectiveEnabled() []string {
	var out []string
	for _, r := range e.rs.Load().Rules() {
		if r.Enabled {
			out = append(out, r.Name)
		}
	}
	return out
}

// scenarioPauseLocked returns how long scenario transitions still wait
// after the timer's last one, at most minScenarioCommit; like
// expiryPauseLocked, a longer pause (the clock was set back) is dropped.
// The caller holds e.mu.
func (e *Engine) scenarioPauseLocked(now time.Time) time.Duration {
	if e.scenarioPauseUntil.IsZero() {
		return 0
	}
	d := e.scenarioPauseUntil.Sub(now)
	if d <= 0 || d > minScenarioCommit {
		e.scenarioPauseUntil = time.Time{}
		return 0
	}
	return d
}

// runsUntilLocked returns how long until the earliest transition or end of
// a running run; ok is false when none is pending. The caller holds e.mu.
func (e *Engine) runsUntilLocked(now time.Time) (d time.Duration, ok bool) {
	for _, r := range e.runTab() {
		if r.result != "" {
			continue
		}
		if off, has := r.next(); has {
			if u := off - r.elapsed(now); !ok || u < d {
				d, ok = u, true
			}
		}
	}
	return d, ok
}

// plural is "1 rule" or "N rules".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
