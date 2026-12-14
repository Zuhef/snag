package har

import (
	"bytes"
	"math"
	"runtime"
	"slices"
	"testing"
	"weak"

	"github.com/zuhef/snag/internal/har/harcheck"
)

var bodyPolicy = NewPolicy(true, 1<<20, nil, nil)

// bodyEntry returns an entry holding n response body bytes.
func bodyEntry(n int) *Entry {
	resp := plainResp()
	resp.Body = bytes.Repeat([]byte("b"), n)
	return Build(bodyPolicy, plainReq(), resp, plainMeta())
}

// seqs returns the ring's sequence numbers and checks its byte count.
func seqs(t *testing.T, r *ring) []uint64 {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []uint64
	var n int64
	for _, s := range r.slots {
		out = append(out, s.Seq)
		n += s.Entry.size
	}
	if n != r.bytes {
		t.Fatalf("ring bytes %d, slots hold %d", r.bytes, n)
	}
	return out
}

func TestRingEvictByCount(t *testing.T) {
	r := newRing(3, math.MaxInt64)
	for range 5 {
		r.record(bodyEntry(1), 1)
	}
	if got := seqs(t, r); !slices.Equal(got, []uint64{3, 4, 5}) || r.evicted != 2 {
		t.Errorf("slots %v, evicted %d", got, r.evicted)
	}
}

func TestRingEvictByBytes(t *testing.T) {
	size := bodyEntry(10).Size()
	for _, tc := range []struct {
		max  int64
		keep []uint64
	}{
		{3 * size, []uint64{2, 3, 4}}, // exactly full
		{3*size - 1, []uint64{3, 4}},
		{size, []uint64{4}},
	} {
		r := newRing(100, tc.max)
		for range 4 {
			r.record(bodyEntry(10), 1)
		}
		if got := seqs(t, r); !slices.Equal(got, tc.keep) || r.evicted != uint64(4-len(tc.keep)) {
			t.Errorf("max %d: slots %v, evicted %d, want %v", tc.max, got, r.evicted, tc.keep)
		}
	}
}

func TestRingOversized(t *testing.T) {
	req := plainReq()
	req.Method, req.Body = "POST", []byte("a=1&b=2")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp := plainResp()
	resp.Body, resp.BodySize = bytes.Repeat([]byte{0xff}, 5000), 5000
	resp.Header.Set("Content-Encoding", "gzip")
	big := Build(bodyPolicy, req, resp, plainMeta())
	bare := big.withoutBodies("ring")
	if bare.Size() >= big.Size() {
		t.Fatalf("without bodies %d >= %d", bare.Size(), big.Size())
	}

	r := newRing(10, bare.Size())
	r.record(big, 1)
	if len(r.slots) != 1 || r.bytes != bare.Size() || r.dropped != (Dropped{}) {
		t.Fatalf("slots %d, bytes %d, dropped %+v", len(r.slots), r.bytes, r.dropped)
	}
	stored := r.slots[0].Entry
	m := decoded(t, stored)
	if get(m, "_snag", "body_omitted") != "ring" || get(m, "request", "postData") != nil ||
		get(m, "response", "content", "text") != nil || get(m, "response", "content", "encoding") != nil ||
		get(m, "response", "content", "comment") != nil || get(m, "response", "content", "size") != float64(5000) {
		t.Errorf("stored entry: %v", m)
	}
	// The shared entry is not modified and still carries its bodies.
	m = decoded(t, big)
	if get(m, "_snag", "body_omitted") != nil || get(m, "request", "postData", "params") == nil || get(m, "response", "content", "encoding") != "base64" {
		t.Errorf("original entry changed: %v", m)
	}

	// A text request body goes with its postData.
	req = plainReq()
	req.Method, req.Body = "POST", []byte("text")
	bare = Build(bodyPolicy, req, resp, plainMeta()).withoutBodies("ring")
	if bare.reqBody != nil || bare.respBody != nil || bare.reqBase64 || bare.respBase64 {
		t.Errorf("bodies kept: %q %q", bare.reqBody, bare.respBody)
	}
	encode(t, bare)

	// Too large even without bodies: dropped, and no seq is used.
	r = newRing(10, bare.Size()-1)
	r.record(big, 1)
	r.record(big, 1)
	if len(r.slots) != 0 || r.dropped.TooLarge != 2 || r.seq != 0 {
		t.Errorf("slots %d, dropped %+v, seq %d", len(r.slots), r.dropped, r.seq)
	}
}

func TestRingClear(t *testing.T) {
	r := newRing(100, math.MaxInt64)
	for range 5 {
		r.record(bodyEntry(1), 1)
	}
	for _, tc := range []struct {
		through uint64
		n       int
		left    []uint64
	}{
		{2, 2, []uint64{3, 4, 5}},
		{2, 0, []uint64{3, 4, 5}},
		{4, 2, []uint64{5}},
		{math.MaxUint64, 1, nil},
	} {
		if n := r.clear(tc.through); n != tc.n || !slices.Equal(seqs(t, r), tc.left) {
			t.Errorf("clear(%d) = %d, left %v; want %d, %v", tc.through, n, seqs(t, r), tc.n, tc.left)
		}
	}
	r.record(bodyEntry(1), 1)
	r.record(bodyEntry(1), 1)
	if got := seqs(t, r); !slices.Equal(got, []uint64{6, 7}) {
		t.Errorf("seq reused: %v", got)
	}
	if n := r.clear(0); n != 2 || len(seqs(t, r)) != 0 || r.evicted != 0 {
		t.Errorf("clear(0) = %d, evicted %d", n, r.evicted)
	}
}

func TestRingSetLimits(t *testing.T) {
	size := bodyEntry(1).Size()
	r := newRing(100, math.MaxInt64)
	for range 5 {
		r.record(bodyEntry(1), 1)
	}
	r.setLimits(2, math.MaxInt64)
	if got := seqs(t, r); !slices.Equal(got, []uint64{4, 5}) || r.evicted != 3 {
		t.Errorf("count trim: %v, evicted %d", got, r.evicted)
	}
	r.setLimits(100, size)
	if got := seqs(t, r); !slices.Equal(got, []uint64{5}) || r.evicted != 4 {
		t.Errorf("byte trim: %v, evicted %d", got, r.evicted)
	}
	// Limits below the minimum are clamped, never looping or panicking.
	r.setLimits(0, -1)
	r.record(bodyEntry(1), 1)
	if len(seqs(t, r)) != 0 || r.maxEntries != 1 || r.dropped.TooLarge != 1 {
		t.Errorf("clamped limits: %d slots, max %d, dropped %+v", len(r.slots), r.maxEntries, r.dropped)
	}
	r = newRing(0, math.MaxInt64)
	r.record(bodyEntry(1), 1)
	r.record(bodyEntry(1), 1)
	if got := seqs(t, r); !slices.Equal(got, []uint64{2}) {
		t.Errorf("max_entries 0 holds %v", got)
	}
}

func TestRingStaleEpoch(t *testing.T) {
	r := newRing(10, math.MaxInt64)
	r.record(bodyEntry(1), 1)
	r.tighten()
	if r.epoch.Load() != 2 || len(seqs(t, r)) != 0 {
		t.Fatalf("tighten: epoch %d, %d slots", r.epoch.Load(), len(r.slots))
	}
	r.record(bodyEntry(1), 1)
	r.record(bodyEntry(1), 3)
	if len(r.slots) != 0 || r.dropped.PolicyChanged != 2 {
		t.Errorf("stale entries: %d slots, dropped %+v", len(r.slots), r.dropped)
	}
	r.record(bodyEntry(1), 2)
	if got := seqs(t, r); !slices.Equal(got, []uint64{2}) {
		t.Errorf("current entry: %v", got)
	}
}

func TestRingBudgetBodies(t *testing.T) {
	meta := plainMeta()
	meta.BodyOmitted = "budget"
	r := newRing(10, math.MaxInt64)
	r.record(Build(bodyPolicy, plainReq(), plainResp(), meta), 1)
	r.record(bodyEntry(1), 1)
	if len(r.slots) != 2 || r.dropped != (Dropped{BudgetBodies: 1}) {
		t.Errorf("%d slots, dropped %+v", len(r.slots), r.dropped)
	}
	// One not kept at all counts only as too large.
	r = newRing(10, 10)
	r.record(Build(bodyPolicy, plainReq(), plainResp(), meta), 1)
	if len(r.slots) != 0 || r.dropped != (Dropped{TooLarge: 1}) {
		t.Errorf("%d slots, dropped %+v", len(r.slots), r.dropped)
	}
}

func TestRingSnapshot(t *testing.T) {
	r := newRing(2, math.MaxInt64)
	r.record(bodyEntry(1), 1)
	r.record(bodyEntry(1), 1)
	snap := r.snapshot()
	r.record(bodyEntry(1), 1)
	r.clear(0)
	if len(snap.Slots) != 2 || snap.Slots[0].Seq != 1 || snap.Slots[1].Seq != 2 || snap.Epoch != 1 || snap.LastSeq != 2 || !snap.Valid() {
		t.Fatalf("snapshot changed by later records: %+v", snap)
	}
	var b bytes.Buffer
	if err := Encode(&b, "v", snap, snap.Valid); err != nil || harcheck.Check(b.Bytes()) != nil {
		t.Fatalf("encode: %v", err)
	}
	r.tighten()
	if snap.Valid() {
		t.Error("snapshot still valid after its ring tightened")
	}
	if (Snapshot{}).Valid() != true {
		t.Error("a snapshot without a ring is not valid")
	}
}

// TestRingReleasesEntries: entries a ring no longer holds can be freed.
func TestRingReleasesEntries(t *testing.T) {
	for name, drop := range map[string]func(r *ring){
		"evicted":     func(r *ring) { r.record(bodyEntry(1), 1) },
		"cleared":     func(r *ring) { r.clear(1) },
		"trimmed":     func(r *ring) { r.setLimits(1, math.MaxInt64) },
		"tightened":   func(r *ring) { r.tighten() },
		"cleared all": func(r *ring) { r.clear(0) },
	} {
		r := newRing(2, math.MaxInt64)
		w := weak.Make(bodyEntry(1))
		r.record(w.Value(), 1)
		r.record(bodyEntry(1), 1)
		drop(r)
		runtime.GC()
		if w.Value() != nil {
			t.Errorf("%s: the ring still pins its oldest entry", name)
		}
		runtime.KeepAlive(r)
	}
}
