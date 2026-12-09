package pg

import (
	"strings"
	"testing"
	"time"
)

// TestTakePendingCostIsLinear checks that matching an upstream error
// against the outstanding substitutions costs time linear in the message,
// not the message length times the number of substitutions: a client can
// keep maxPending substitutions outstanding and make the server echo
// errors of up to maxBackendInspect bytes.
func TestTakePendingCostIsLinear(t *testing.T) {
	s, _, _ := fuzzSession(nil, nil)
	for i := range maxPending {
		s.addPending(pendingFault{nonce: uint64(1 + i), seg: 1000})
	}
	msgs := []string{
		// Every byte matches the first byte of every nonce.
		strings.Repeat("s", maxBackendInspect),
		// The nonce prefix over and over, never naming a live nonce.
		strings.Repeat("snag_fuzz_0z", maxBackendInspect/12),
		strings.Repeat("snag_fuzz_99999z", maxBackendInspect/16),
	}
	start := time.Now()
	for range 10 {
		for _, m := range msgs {
			if _, ok := s.takePending(m); ok {
				t.Fatal("unexpected match")
			}
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("30 non-matching 1 MiB errors took %v", d)
	}
	if len(s.pending) != maxPending {
		t.Fatalf("%d entries left, want %d", len(s.pending), maxPending)
	}
}

// TestTakePendingMatching checks which substitution an error names: the
// oldest live one whose complete nonce (prefix, digits without a leading
// zero, "z") appears anywhere in the message, dropping older entries.
func TestTakePendingMatching(t *testing.T) {
	cases := []struct {
		msg      string
		want     uint64 // 0: no match
		leftOver int
	}{
		{`syntax error at or near "snag_fuzz_7z"`, 7, 3},
		{`x snag_fuzz_31z snag_fuzz_3z`, 3, 7},
		{`snag_fuzz_31z`, 0, 10},
		{`snag_fuzz_7 snag_fuzz_07z snag_fuzz_7Z snag_fuzz_z snag_fuzz_7`, 0, 10},
		{`snag_fuzz_snag_fuzz_9z`, 9, 1},
		{`snag_fuzz_9z then snag_fuzz_5z`, 5, 5},
		{`snag_fuzz_99999999999999999999999z snag_fuzz_18446744073709551617z`, 0, 10},
		{`snag_other_4z`, 0, 10},
		{`snag_fuzz_10z`, 10, 0},
	}
	for _, c := range cases {
		s, _, _ := fuzzSession(nil, nil)
		for i := range 10 {
			s.addPending(pendingFault{nonce: uint64(1 + i), seg: 1000})
		}
		p, ok := s.takePending(c.msg)
		switch {
		case c.want == 0 && ok:
			t.Errorf("%q matched nonce %d", c.msg, p.nonce)
		case c.want != 0 && (!ok || p.nonce != c.want):
			t.Errorf("%q: got %d %v, want %d", c.msg, p.nonce, ok, c.want)
		}
		if len(s.pending) != c.leftOver {
			t.Errorf("%q: %d entries left, want %d", c.msg, len(s.pending), c.leftOver)
		}
	}
}
