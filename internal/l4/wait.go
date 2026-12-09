package l4

import (
	"errors"
	"os"
	"sync"
	"time"
)

// Internal wait outcomes; callers map them to public errors.
var (
	errStopped     = errors.New("l4: connection ended")
	errLocalClosed = errors.New("l4: use of closed connection")
)

// stops groups the channels that abort a blocking wait.
type stops struct {
	done   <-chan struct{} // session ended
	closed <-chan struct{} // local Conn closed; nil for Pipe
	dl     <-chan struct{} // deadline expired; nil when no deadline
}

// check reports whether any stop condition already holds.
func (s stops) check() error {
	select {
	case <-s.done:
		return errStopped
	case <-s.closed:
		return errLocalClosed
	case <-s.dl:
		return deadlineErr()
	default:
		return nil
	}
}

// sleep waits for d using t, returning early with an error if a stop
// condition fires. t must be stopped and owned by the caller.
func (s stops) sleep(t *time.Timer, d time.Duration) error {
	if d <= 0 {
		return s.check()
	}
	t.Reset(d)
	select {
	case <-t.C:
		return nil
	case <-s.done:
		t.Stop()
		return errStopped
	case <-s.closed:
		t.Stop()
		return errLocalClosed
	case <-s.dl:
		t.Stop()
		return deadlineErr()
	}
}

// deadlineErr is the error returned when a Conn deadline expires. It
// satisfies net.Error with Timeout() == true.
func deadlineErr() error { return os.ErrDeadlineExceeded }

// newStoppedTimer returns a timer that is not running.
func newStoppedTimer() *time.Timer {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return t
}

// deadline is a resettable deadline whose expiry closes a channel. Waiters
// that obtained the channel before a reset observe the new deadline.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func newDeadline() *deadline {
	return &deadline{cancel: make(chan struct{})}
}

// set arms the deadline for t; the zero time disarms it.
func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired; wait for its close to land
	}
	d.timer = nil
	closed := isClosed(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		c := d.cancel
		d.timer = time.AfterFunc(dur, func() { close(c) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

// wait returns a channel that is closed when the deadline expires.
func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
