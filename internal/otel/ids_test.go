package otel

import "testing"

func TestIDs(t *testing.T) {
	traces := map[[16]byte]bool{}
	spans := map[[8]byte]bool{}
	for range 1000 {
		tid, sid := NewTraceID(), NewSpanID()
		if tid == ([16]byte{}) || sid == ([8]byte{}) {
			t.Fatal("all-zero ID")
		}
		traces[tid], spans[sid] = true, true
	}
	if len(traces) != 1000 || len(spans) != 1000 {
		t.Fatalf("%d trace IDs and %d span IDs distinct of 1000", len(traces), len(spans))
	}
}
