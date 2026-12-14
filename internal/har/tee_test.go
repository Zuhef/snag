package har

import (
	"bytes"
	"sync"
	"testing"
)

func TestBudget(t *testing.T) {
	b := NewBudget(10)
	if !b.TryReserve(6) || !b.TryReserve(4) || b.Used() != 10 {
		t.Fatalf("reserve to the limit failed, used %d", b.Used())
	}
	if b.TryReserve(1) || b.Used() != 10 {
		t.Error("reserved past the limit")
	}
	b.Release(5)
	if b.TryReserve(6) || !b.TryReserve(5) || !b.TryReserve(0) {
		t.Error("reservation is not all or nothing")
	}
	if b.TryReserve(-3) || b.Used() != 10 {
		t.Errorf("negative reservation accepted, used %d", b.Used())
	}

	// Many goroutines racing for the last bytes never overshoot the limit.
	for range 20 {
		c := NewBudget(1000)
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				for range 40 {
					c.TryReserve(1)
				}
			})
		}
		wg.Wait()
		if c.Used() != 1000 {
			t.Fatalf("concurrent reservations: used %d, want 1000", c.Used())
		}
	}
}

func TestTee(t *testing.T) {
	b := NewBudget(100)
	tee := NewTee(5, b)
	for _, p := range []string{"ab", "cdef", "gh"} {
		if n, err := tee.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	body, truncated, omitted, reserved := tee.Finish()
	if string(body) != "abcde" || !truncated || omitted || reserved != 5 || b.Used() != 5 {
		t.Errorf("Finish = %q %v %v %d, used %d", body, truncated, omitted, reserved, b.Used())
	}
	if n, _ := tee.Write([]byte("zz")); n != 2 {
		t.Error("write after Finish did not report len(p)")
	}
	tee.Release()
	tee.Release()
	if b.Used() != 0 || string(body) != "abcde" {
		t.Errorf("after Release: used %d, body %q", b.Used(), body)
	}

	exact := NewTee(4, b)
	exact.Write([]byte("abcd"))
	exact.Write(nil)
	if _, truncated, _, _ := exact.Finish(); truncated {
		t.Error("a body of exactly the cap is flagged truncated")
	}
	exact.Release()

	// Without room in the budget the tee stops copying for good.
	small := NewBudget(4)
	small.TryReserve(1) // held by someone else
	tee = NewTee(10, small)
	tee.Write([]byte("ab"))
	tee.Write([]byte("cd"))
	small.Release(1) // room again, but the tee stays stopped
	tee.Write([]byte("e"))
	body, truncated, omitted, reserved = tee.Finish()
	if string(body) != "ab" || truncated || !omitted || reserved != 2 || small.Used() != 2 {
		t.Errorf("budget stop: %q %v %v %d, used %d", body, truncated, omitted, reserved, small.Used())
	}
	tee.Release()

	// Release alone freezes the tee too.
	tee = NewTee(10, b)
	tee.Write([]byte("ab"))
	tee.Release()
	tee.Write([]byte("cd"))
	if body, _, _, reserved := tee.Finish(); len(body) != 0 || reserved != 0 || b.Used() != 0 {
		t.Errorf("write after Release kept %q, reserved %d, used %d", body, reserved, b.Used())
	}
}

// TestTeeConcurrentFinish writes from one goroutine while another
// finishes the tee: nothing lands after Finish, and the budget returns to
// zero.
func TestTeeConcurrentFinish(t *testing.T) {
	b := NewBudget(1 << 20)
	tee := NewTee(1<<16, b)
	chunk := bytes.Repeat([]byte("x"), 7)
	done, started := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tee.Write(chunk)
		close(started)
		for range 20000 {
			tee.Write(chunk)
		}
	}()
	<-started
	body, _, _, reserved := tee.Finish()
	n := len(body)
	<-done
	again, _, _, _ := tee.Finish()
	if n == 0 || len(again) != n || int64(n) != reserved || b.Used() != reserved {
		t.Errorf("finished at %d bytes (reserved %d), later %d, used %d", n, reserved, len(again), b.Used())
	}
	tee.Release()
	if b.Used() != 0 {
		t.Errorf("budget not returned: %d", b.Used())
	}
}
