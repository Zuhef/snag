// Package clock abstracts the wall clock and timers so that time-driven
// behaviour (rule expiry, timed panic mode) can be tested deterministically.
//
// Real is the system clock. Fake is a manually advanced clock for tests;
// it lives in a non-test file so that tests of several packages can share
// it, but production code only ever uses Real.
package clock

import (
	"sort"
	"sync"
	"time"
)

// Clock tells the time and schedules functions.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// AfterFunc calls f in its own goroutine (Real) or from Advance/Set
	// (Fake) once d has elapsed. It never calls f synchronously.
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a pending AfterFunc call.
type Timer interface {
	// Stop prevents the call if it has not run yet and reports whether it
	// did so.
	Stop() bool
}

// Real is the system clock: time.Now and time.AfterFunc.
var Real Clock = realClock{}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Fake is a clock that only moves when told to. Times it returns carry no
// monotonic reading. It is safe for concurrent use.
//
// AfterFunc never runs f synchronously, also for d <= 0: such an entry is
// due at the next Advance or Set. Advance and Set move the time, then run
// every due entry in deadline order (ties in registration order) without
// holding the Fake's lock, so a func may call Now, AfterFunc or Stop on the
// same Fake. Entries a func adds that are already due run in the same call.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	seq     uint64
	pending map[*fakeTimer]struct{}
}

// NewFake returns a Fake set to t (without its monotonic reading).
func NewFake(t time.Time) *Fake {
	return &Fake{now: t.Round(0), pending: map[*fakeTimer]struct{}{}}
}

// Now returns the fake time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// AfterFunc schedules fn at Now()+d.
func (f *Fake) AfterFunc(d time.Duration, fn func()) Timer {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	t := &fakeTimer{f: f, at: f.now.Add(d), seq: f.seq, fn: fn}
	f.pending[t] = struct{}{}
	return t
}

// Advance moves the time forward by d (a negative d moves it back) and
// runs the entries that are due.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
	f.runDue()
}

// Set moves the time to t (forward or back) and runs the entries that are
// due.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	f.now = t.Round(0)
	f.mu.Unlock()
	f.runDue()
}

// Pending returns the number of scheduled entries that have neither run
// nor been stopped.
func (f *Fake) Pending() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pending)
}

// runDue runs due entries until none is left. Each round collects the due
// entries under the lock, releases it and runs them in order.
func (f *Fake) runDue() {
	for {
		f.mu.Lock()
		var due []*fakeTimer
		for t := range f.pending {
			if !t.at.After(f.now) {
				due = append(due, t)
			}
		}
		for _, t := range due {
			delete(f.pending, t)
		}
		f.mu.Unlock()
		if len(due) == 0 {
			return
		}
		sort.Slice(due, func(i, j int) bool {
			if !due[i].at.Equal(due[j].at) {
				return due[i].at.Before(due[j].at)
			}
			return due[i].seq < due[j].seq
		})
		for _, t := range due {
			t.fn()
		}
	}
}

type fakeTimer struct {
	f   *Fake
	at  time.Time
	seq uint64
	fn  func()
}

func (t *fakeTimer) Stop() bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	if _, ok := t.f.pending[t]; !ok {
		return false
	}
	delete(t.f.pending, t)
	return true
}
