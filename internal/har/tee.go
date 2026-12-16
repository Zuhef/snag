package har

import (
	"sync"
	"sync/atomic"
)

// Budget is a shared reserve of bytes, safe for concurrent use. A process
// uses one, of MaxInflightCaptureBytes, for all body tees.
type Budget struct {
	limit int64
	used  atomic.Int64
}

// NewBudget returns a budget of limit bytes.
func NewBudget(limit int64) *Budget { return &Budget{limit: limit} }

// TryReserve takes n bytes from the budget and reports whether they were
// available; it never takes part of them.
func (b *Budget) TryReserve(n int64) bool {
	for {
		u := b.used.Load()
		if n < 0 || n > b.limit-u {
			return false
		}
		if b.used.CompareAndSwap(u, u+n) {
			return true
		}
	}
}

// Release returns n reserved bytes.
func (b *Budget) Release(n int64) { b.used.Add(-n) }

// Used returns the bytes currently reserved.
func (b *Budget) Used() int64 { return b.used.Load() }

// Known limit: the budget counts copied bytes, not the spare capacity append
// leaves (up to about 2x for small bodies); reserve by cap if that matters.

// Tee copies the first bytes of a body as it streams. It is safe for
// concurrent use: a request body is written on the transport's goroutine,
// which can outlive the handler that finishes the tee.
type Tee struct {
	mu        sync.Mutex
	buf       []byte
	max       int
	budget    *Budget
	reserved  int64
	truncated bool
	omitted   bool
	frozen    bool
}

// NewTee returns a tee that copies at most max bytes, reserving each from
// budget (which must not be nil).
func NewTee(max int, budget *Budget) *Tee { return &Tee{max: max, budget: budget} }

// Write copies what fits of p and always returns len(p), nil: a tee never
// fails or slows the stream it watches. Copying stops for good when the
// cap is reached (the body is truncated), when the budget has no room
// (the body is omitted), or once the tee is finished or released.
func (t *Tee) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.frozen || t.omitted || len(p) == 0 {
		return len(p), nil
	}
	n := min(len(p), t.max-len(t.buf))
	if n < len(p) {
		t.truncated = true
	}
	if !t.budget.TryReserve(int64(n)) {
		t.omitted = true
		return len(p), nil
	}
	t.reserved += int64(n)
	t.buf = append(t.buf, p[:n]...)
	return len(p), nil
}

// Finish freezes the tee, so later writes are ignored, and returns the
// copied bytes, whether bytes past the cap were dropped, whether copying
// stopped because the budget was exhausted, and the bytes still reserved.
// The returned bytes must not be modified; they stay valid after Release.
func (t *Tee) Finish() (body []byte, truncated, omitted bool, reserved int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.frozen = true
	return t.buf, t.truncated, t.omitted, t.reserved
}

// Release freezes the tee and returns its reservation to the budget, once
// the entry built from it has been recorded or dropped. It is idempotent.
func (t *Tee) Release() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.frozen = true
	t.budget.Release(t.reserved)
	t.reserved = 0
	t.buf = nil
}
