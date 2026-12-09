package clock

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC)

func TestFakeNowAdvanceSet(t *testing.T) {
	f := NewFake(t0)
	if got := f.Now(); !got.Equal(t0) {
		t.Fatalf("Now = %v, want %v", got, t0)
	}
	f.Advance(1500 * time.Millisecond)
	if got := f.Now(); !got.Equal(t0.Add(1500 * time.Millisecond)) {
		t.Fatalf("after Advance: %v", got)
	}
	back := t0.Add(-240 * time.Hour)
	f.Set(back)
	if got := f.Now(); !got.Equal(back) {
		t.Fatalf("after Set: %v", got)
	}
}

func TestFakeTimesCarryNoMonotonicReading(t *testing.T) {
	f := NewFake(time.Now())
	now := f.Now()
	// A time with a monotonic reading prints it as "m=+...".
	if s := now.String(); containsMono(s) {
		t.Fatalf("Fake.Now carries a monotonic reading: %s", s)
	}
	f.Advance(time.Second)
	if s := f.Now().String(); containsMono(s) {
		t.Fatalf("after Advance: %s", s)
	}
}

func containsMono(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i:i+3] == "m=+" || s[i:i+3] == "m=-" {
			return true
		}
	}
	return false
}

func TestFakeRunsInDeadlineOrder(t *testing.T) {
	f := NewFake(t0)
	var mu sync.Mutex
	var order []string
	add := func(name string) func() {
		return func() {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
		}
	}
	f.AfterFunc(30*time.Millisecond, add("c"))
	f.AfterFunc(10*time.Millisecond, add("a1"))
	f.AfterFunc(20*time.Millisecond, add("b"))
	f.AfterFunc(10*time.Millisecond, add("a2"))
	f.AfterFunc(time.Hour, add("late"))
	f.Advance(30 * time.Millisecond)
	want := []string{"a1", "a2", "b", "c"}
	if len(order) != len(want) {
		t.Fatalf("ran %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("ran %v, want %v", order, want)
		}
	}
}

func TestFakeStop(t *testing.T) {
	f := NewFake(t0)
	var ran atomic.Int32
	tm := f.AfterFunc(time.Second, func() { ran.Add(1) })
	if !tm.Stop() {
		t.Fatal("Stop of a pending timer returned false")
	}
	if tm.Stop() {
		t.Fatal("second Stop returned true")
	}
	f.Advance(2 * time.Second)
	if ran.Load() != 0 {
		t.Fatal("stopped timer ran")
	}
	tm2 := f.AfterFunc(time.Second, func() { ran.Add(1) })
	f.Advance(time.Second)
	if ran.Load() != 1 {
		t.Fatalf("ran %d times, want 1", ran.Load())
	}
	if tm2.Stop() {
		t.Fatal("Stop after the timer ran returned true")
	}
}

func TestFakeNonPositiveDurationIsNotSynchronous(t *testing.T) {
	f := NewFake(t0)
	var ran atomic.Int32
	f.AfterFunc(0, func() { ran.Add(1) })
	f.AfterFunc(-time.Second, func() { ran.Add(1) })
	if ran.Load() != 0 {
		t.Fatal("AfterFunc with d <= 0 ran synchronously")
	}
	f.Advance(0)
	if ran.Load() != 2 {
		t.Fatalf("ran %d, want 2 after Advance(0)", ran.Load())
	}
}

func TestFakeSetRunsDueEntries(t *testing.T) {
	f := NewFake(t0)
	var ran atomic.Int32
	f.AfterFunc(time.Minute, func() { ran.Add(1) })
	f.Set(t0.Add(-time.Hour))
	if ran.Load() != 0 {
		t.Fatal("ran after a backward Set")
	}
	f.Set(t0.Add(2 * time.Minute))
	if ran.Load() != 1 {
		t.Fatal("did not run after Set past the deadline")
	}
}

// A func that uses the same Fake (Now, AfterFunc, Stop) from inside
// Advance must not deadlock, and entries it adds that are already due run
// in the same Advance.
func TestFakeReentrantFuncs(t *testing.T) {
	f := NewFake(t0)
	done := make(chan struct{})
	var inner atomic.Int32
	var other Timer
	other = f.AfterFunc(time.Hour, func() { t.Error("stopped timer ran") })
	f.AfterFunc(10*time.Millisecond, func() {
		_ = f.Now()
		other.Stop()
		f.AfterFunc(0, func() { inner.Add(1) })
		f.AfterFunc(5*time.Millisecond, func() { inner.Add(1) })
		f.AfterFunc(time.Minute, func() { inner.Add(100) })
	})
	go func() {
		f.Advance(20 * time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Advance deadlocked")
	}
	// Only the d <= 0 entry is due: the others are relative to the time
	// at which the func ran.
	if got := inner.Load(); got != 1 {
		t.Fatalf("inner funcs ran %d, want 1", got)
	}
	f.Advance(2 * time.Hour)
	if got := inner.Load(); got != 102 {
		t.Fatalf("inner funcs ran %d, want 102", got)
	}
}

func TestFakePending(t *testing.T) {
	f := NewFake(t0)
	tm := f.AfterFunc(time.Second, func() {})
	f.AfterFunc(2*time.Second, func() {})
	if n := f.Pending(); n != 2 {
		t.Fatalf("Pending = %d, want 2", n)
	}
	tm.Stop()
	if n := f.Pending(); n != 1 {
		t.Fatalf("Pending = %d, want 1", n)
	}
	f.Advance(3 * time.Second)
	if n := f.Pending(); n != 0 {
		t.Fatalf("Pending = %d, want 0", n)
	}
}

func TestRealClock(t *testing.T) {
	before := time.Now()
	if now := Real.Now(); now.Before(before) {
		t.Fatalf("Real.Now went backwards: %v < %v", now, before)
	}
	ch := make(chan struct{})
	tm := Real.AfterFunc(time.Millisecond, func() { close(ch) })
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("Real.AfterFunc did not run")
	}
	if tm.Stop() {
		t.Fatal("Stop after run returned true")
	}
	tm2 := Real.AfterFunc(time.Hour, func() { t.Error("ran") })
	if !tm2.Stop() {
		t.Fatal("Stop of pending Real timer returned false")
	}
}
