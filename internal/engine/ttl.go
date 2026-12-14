package engine

import (
	"fmt"
	"reflect"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// ActionExpire is the action name of the Applied entries a config event
// carries for every rule deleted because its deadline passed.
const ActionExpire = "expire"

// Expiry timer pacing.
const (
	// minExpiryRearm is how long rule expiry pauses after the timer
	// committed an expiry, whatever else re-arms or wakes the timer in
	// between, so clustered deadlines cost at most ten commits a second.
	// An expiry can be that much late, never early. Panic deadlines are
	// not delayed by it.
	minExpiryRearm = 100 * time.Millisecond
	// expiryRetry is the delay before an expiry commit that failed is
	// tried again.
	expiryRetry = time.Second
	// maxDeadlineSlack is how far beyond rules.MaxRuleTTL a written
	// deadline may lie (an RFC 3339 deadline computed by a client from
	// its own clock).
	maxDeadlineSlack = time.Second
)

// monoDeadline is the deadline of a rule whose expires_at this process
// resolved from a ttl. at keeps the clock's monotonic reading (with the
// real clock), so a backward wall-clock step cannot delay the expiry; exp
// is the expires_at it belongs to: once the rule's expires_at changes, the
// entry no longer applies.
type monoDeadline struct {
	at  time.Time
	exp time.Time
}

// ceilMillis rounds t up to the next millisecond, in UTC and without a
// monotonic reading.
func ceilMillis(t time.Time) time.Time {
	tr := t.UTC().Truncate(time.Millisecond)
	if tr.Before(t) {
		tr = tr.Add(time.Millisecond)
	}
	return tr
}

// normalizeTTL resolves and checks the deadlines of next, a validated
// config about to replace committed (nil at start), at time now. It edits
// next in place and returns the names of the rules it deleted (in rule
// order) and the monotonic deadlines to keep; mono is not modified.
//
//  1. A rule with a ttl gets ExpiresAt = now+ttl rounded up to the
//     millisecond, and its ttl is dropped.
//  2. A deadline written by this mutation (resolved in step 1, or differing
//     from the committed rule of the same name, or on a rule that is new)
//     more than MaxRuleTTL+1s ahead is an error. Deadlines carried over are
//     never checked again, so a backward wall-clock step cannot wedge a
//     later commit.
//  3. A rule is due when its ExpiresAt is not after now, or when it has a
//     monotonic deadline for the same ExpiresAt that now has reached. Due
//     rules are deleted.
//  4. Monotonic deadlines of rules that are gone or whose ExpiresAt changed
//     are dropped.
func normalizeTTL(next, committed *rules.Config, now time.Time, mono map[string]monoDeadline) (expired []string, keep map[string]monoDeadline, err error) {
	keep = make(map[string]monoDeadline, len(mono))
	var old map[string]*rules.Timestamp
	if committed != nil {
		old = make(map[string]*rules.Timestamp, len(committed.Rules))
		for i := range committed.Rules {
			old[committed.Rules[i].Name] = committed.Rules[i].ExpiresAt
		}
	}
	var errs rules.ValidationErrors
	for i := range next.Rules {
		r := &next.Rules[i]
		written := false
		if r.TTL != nil {
			at := now.Add(r.TTL.D())
			exp := rules.Timestamp(ceilMillis(at))
			r.ExpiresAt, r.TTL = &exp, nil
			keep[r.Name] = monoDeadline{at: at, exp: exp.Time()}
			written = true
		} else if r.ExpiresAt != nil {
			prev, existed := old[r.Name]
			written = !existed || prev == nil || !prev.Time().Equal(r.ExpiresAt.Time())
			if m, ok := mono[r.Name]; ok && m.exp.Equal(r.ExpiresAt.Time()) {
				keep[r.Name] = m
			}
		}
		if written && r.ExpiresAt.Time().Sub(now) > rules.MaxRuleTTL+maxDeadlineSlack {
			errs = append(errs, rules.FieldError{Field: fmt.Sprintf("rules[%d].expires_at", i), Message: "more than 168h ahead"})
		}
	}
	if len(errs) > 0 {
		return nil, nil, errs
	}
	kept := next.Rules[:0]
	for _, r := range next.Rules {
		if ruleDue(r, now, keep) {
			expired = append(expired, r.Name)
			delete(keep, r.Name)
			continue
		}
		kept = append(kept, r)
	}
	// Clear the tail so deleted rules are not retained by the backing
	// array.
	for i := len(kept); i < len(next.Rules); i++ {
		next.Rules[i] = rules.Rule{}
	}
	next.Rules = kept
	return expired, keep, nil
}

// ruleDue reports whether r's deadline has passed at now.
func ruleDue(r rules.Rule, now time.Time, mono map[string]monoDeadline) bool {
	if r.ExpiresAt == nil {
		return false
	}
	if !r.ExpiresAt.Time().After(now) {
		return true
	}
	m, ok := mono[r.Name]
	return ok && m.exp.Equal(r.ExpiresAt.Time()) && !now.Before(m.at)
}

// untilDue returns how long until r is due at now; ok is false for a rule
// without a deadline.
func untilDue(r rules.Rule, now time.Time, mono map[string]monoDeadline) (d time.Duration, ok bool) {
	if r.ExpiresAt == nil {
		return 0, false
	}
	d = r.ExpiresAt.Time().Sub(now)
	if m, ok := mono[r.Name]; ok && m.exp.Equal(r.ExpiresAt.Time()) {
		d = min(d, m.at.Sub(now))
	}
	return d, true
}

// afterCommitLocked runs after every commit: it re-arms the expiry timer,
// hands the otel settings to the exporter and calls OnCommit with a copy
// of the committed config and OnEffective.
// The caller holds e.mu.
func (e *Engine) afterCommitLocked(now time.Time) {
	e.rearmLocked(now, 0)
	e.exp.Reconfigure(otel.SettingsFrom(e.cfg.Load()))
	if e.onCommit != nil {
		e.onCommit(e.cfg.Load().DeepCopy())
	}
	if e.onEffective != nil {
		e.onEffective(e.EffectiveEnabled())
	}
}

// expiryPauseLocked returns how long rule expiry still waits after the
// timer's last expiry commit, at most minExpiryRearm. A longer remaining
// pause can only come from the clock being set back; it is dropped, so a
// clock step cannot hold expiry up. The caller holds e.mu.
func (e *Engine) expiryPauseLocked(now time.Time) time.Duration {
	if e.expiryPauseUntil.IsZero() {
		return 0
	}
	d := e.expiryPauseUntil.Sub(now)
	if d <= 0 || d > minExpiryRearm {
		e.expiryPauseUntil = time.Time{}
		return 0
	}
	return d
}

// rearmLocked replaces the expiry timer with one for the earliest rule,
// panic or scenario deadline. Rule deadlines are not armed sooner than
// floor, nor within the pause after an expiry commit; scenario deadlines
// not within the pause after a scenario transition; panic deadlines are
// not delayed. The caller holds e.mu.
func (e *Engine) rearmLocked(now time.Time, floor time.Duration) {
	e.stopTimerLocked()
	if e.closed {
		return
	}
	floor = max(floor, e.expiryPauseLocked(now))
	var next time.Duration
	have := false
	for _, r := range e.cfg.Load().Rules {
		if d, ok := untilDue(r, now, e.mono); ok && (!have || d < next) {
			next, have = d, true
		}
	}
	if have {
		next = max(next, floor)
	}
	if pd := e.panicDeadline.Load(); pd != nil {
		if d := pd.Sub(now); !have || d < next {
			next, have = d, true
		}
	}
	if d, ok := e.runsUntilLocked(now); ok {
		if d = max(d, e.scenarioPauseLocked(now)); !have || d < next {
			next, have = d, true
		}
	}
	if !have {
		return
	}
	gen := e.timerGen
	e.timer = e.clock.AfterFunc(max(next, 0), func() { e.onTimer(gen) })
}

// stopTimerLocked stops the expiry timer and invalidates its callback.
func (e *Engine) stopTimerLocked() {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.timerGen++
}

// onTimer is the expiry timer's callback: it ends a timed panic whose
// deadline passed, deletes the rules due now through the same commit path
// as Apply and moves the running scenarios on, in one commit. A callback
// of a replaced timer does nothing, and so does one that finds a SetPanic
// waiting: SetPanic re-arms when it is done.
func (e *Engine) onTimer(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || gen != e.timerGen || e.panicPending.Load() > 0 {
		return
	}
	now := e.clock.Now()
	if pd := e.panicDeadline.Load(); pd != nil && !now.Before(*pd) {
		e.panicDeadline.Store(nil)
		// Fails closed: a failed recompile keeps panic on until panic is turned off again (SetPanic(false) or a later SetPanicTTL deadline).
		e.setPanicLocked(false, "panic off (ttl reached)")
	}
	// Rules are not deleted within the pause after the last expiry
	// commit, also when a panic deadline woke the timer.
	due := false
	if e.expiryPauseLocked(now) == 0 {
		for _, r := range e.cfg.Load().Rules {
			if ruleDue(r, now, e.mono) {
				due = true
				break
			}
		}
	}
	// Scenarios move on only after the pause too; an expiry commit moves
	// them on as well.
	sdue := false
	if d, ok := e.runsUntilLocked(now); ok && d <= 0 && e.scenarioPauseLocked(now) == 0 {
		sdue = true
		e.scenarioPauseUntil = now.Add(minScenarioCommit)
	}
	if !due {
		if sdue {
			e.transitionLocked(now)
		} else {
			e.rearmLocked(now, 0)
		}
		return
	}
	if _, err := e.applyLocked(func(*rules.Config) error { return nil }, commitExpire, now, nil); err != nil {
		e.logger.Error("rule expiry failed; retrying", "err", err, "retry_in", expiryRetry)
		// Retrying would hold the scenarios' faults: a timer recompile
		// that fails ends every run.
		if running(e.runTab()) {
			tab, _ := planRuns(e.runTab(), now, nil)
			e.failSafeLocked(tab, now, err)
		}
		e.rearmLocked(now, expiryRetry)
	}
}

// setPanicLocked swaps in the rule set with panic mode set to on and emits
// a config event with detail. Turning it on then ends every running
// scenario with result panic: the data path is bypassed before that
// commit's compile. Turning it off after a failed rollback first
// recompiles the committed config without any scenario; if that fails,
// panic mode stays on and an error event says so. The caller holds e.mu
// and manages the deadline.
func (e *Engine) setPanicLocked(on bool, detail string) {
	rs := e.rs.Load()
	// Stays set after an Apply or Reset made under panic: one extra recompile here.
	if !on && e.rollbackFailed {
		next, err := e.compileLocked(e.cfg.Load(), nil, rs.Version()+1, rs, true)
		if err != nil {
			e.logger.Error("scenario rollback failed again; panic mode stays on", "err", err)
			e.bus.Publish(events.Event{Kind: events.KindError, Detail: "scenario rollback failed again; panic mode stays on: " + err.Error()})
			return
		}
		e.rollbackFailed = false
		rs = next
		defer e.afterCommitLocked(e.clock.Now()) // after the event, like every commit
	}
	e.rs.Store(rs.WithPanic(on))
	e.emitConfig(detail, nil)
	if on {
		e.endRunsLocked(scenario.ResultPanic, e.clock.Now())
	}
}

// SetPanicTTL turns panic mode on until ttl from now; then it turns off by
// itself and every remaining rule applies again. ttl is clamped to
// rules.MinPanicTTL..rules.MaxPanicTTL. A later SetPanic clears the
// deadline. Timed panic mode is opt-in; SetPanic(true) is the indefinite
// emergency stop.
func (e *Engine) SetPanicTTL(ttl time.Duration) {
	ttl = min(max(ttl, rules.MinPanicTTL), rules.MaxPanicTTL)
	e.panicPending.Add(1)
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.panicPending.Add(-1) // before the unlock, as in SetPanic
	if e.closed {
		return
	}
	now := e.clock.Now()
	dl := now.Add(ttl)
	e.panicDeadline.Store(&dl)
	e.setPanicLocked(true, "panic on (ttl "+ttl.String()+")")
	e.rearmLocked(now, 0)
}

// CheckCommit reports what Apply would refuse in a validated cfg beyond
// Validate if cfg replaced the running config now: first captures that
// leave no room for the run recorder's max_bytes, then an otel block that
// differs from the running one and CheckOTel refuses, then deadlines
// written by that change (a ttl, or an expires_at that is new or differs
// from the running rule's) more than rules.MaxRuleTTL ahead. A deadline
// the running rule already has is carried over and not checked. Past
// deadlines are not errors (Apply deletes those rules). cfg must have
// defaults applied and is not modified.
func (e *Engine) CheckCommit(cfg *rules.Config) error {
	if err := e.checkRunReserve(cfg); err != nil {
		return err
	}
	cur := e.cfg.Load()
	if !reflect.DeepEqual(cfg.OTel, cur.OTel) {
		if err := e.CheckOTel(cfg.OTel); err != nil {
			return err
		}
	}
	_, _, err := normalizeTTL(cfg.DeepCopy(), cur, e.clock.Now(), nil)
	return err
}

// PanicExpiresAt returns when timed panic mode ends; ok is false when panic
// mode is off or indefinite.
func (e *Engine) PanicExpiresAt() (t time.Time, ok bool) {
	pd := e.panicDeadline.Load()
	if pd == nil {
		return time.Time{}, false
	}
	return *pd, true
}

// Now returns the engine's current time: the reference for rule deadlines
// and timed panic mode.
func (e *Engine) Now() time.Time { return e.clock.Now() }
