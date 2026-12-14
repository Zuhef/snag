package har

import (
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/zuhef/snag/internal/events"
)

// Dropped counts a store's entries by why they were not stored whole.
type Dropped = events.CaptureDropped

// ring is a bounded store of entries, oldest first, safe for concurrent use.
type ring struct {
	mu         sync.Mutex
	slots      []Slot
	bytes      int64
	maxEntries int
	maxBytes   int64
	seq        uint64 // last sequence number handed out
	evicted    uint64
	dropped    Dropped
	epoch      atomic.Uint64 // written under mu
}

func newRing(maxEntries int, maxBytes int64) *ring {
	r := &ring{}
	r.epoch.Store(1)
	r.setLimits(maxEntries, maxBytes)
	return r
}

// record stores e unless it was built at an older epoch. An entry larger
// than the whole store is stored without its bodies, or dropped when that
// is still too large.
func (r *ring) record(e *Entry, epoch uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch != r.epoch.Load() {
		r.dropped.PolicyChanged++
		return
	}
	budget := e.har.Snag.BodyOmitted == "budget"
	if e.size > r.maxBytes {
		if e = e.withoutBodies("ring"); e.size > r.maxBytes {
			r.dropped.TooLarge++
			return
		}
	}
	if budget { // counted once kept, so no entry counts under two reasons
		r.dropped.BudgetBodies++
	}
	for len(r.slots) > 0 && (len(r.slots) >= r.maxEntries || r.bytes+e.size > r.maxBytes) {
		r.evictOldest()
	}
	r.seq++
	r.slots = append(r.slots, Slot{Seq: r.seq, Entry: e})
	r.bytes += e.size
}

// evictOldest drops the oldest slot; r.mu is held and the ring not empty.
func (r *ring) evictOldest() {
	r.bytes -= r.slots[0].Entry.size
	r.slots[0] = Slot{} // so the backing array does not pin the entry
	r.slots = r.slots[1:]
	r.evicted++
}

// clear removes the slots with seq <= through, or all of them when through
// is 0, and returns how many it removed. Removed slots are not evictions.
func (r *ring) clear(through uint64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clearLocked(through)
}

func (r *ring) clearLocked(through uint64) int {
	n := len(r.slots)
	if through != 0 {
		n = sort.Search(n, func(i int) bool { return r.slots[i].Seq > through })
	}
	for _, s := range r.slots[:n] {
		r.bytes -= s.Entry.size
	}
	clear(r.slots[:n])
	r.slots = r.slots[n:]
	return n
}

// tighten empties the ring and starts a new epoch, so entries built and
// snapshots taken under the old policy are refused.
func (r *ring) tighten() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearLocked(0)
	r.epoch.Add(1)
}

// setLimits sets the limits and evicts the oldest slots until they hold.
func (r *ring) setLimits(maxEntries int, maxBytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.maxEntries, r.maxBytes = max(maxEntries, 1), max(maxBytes, 0)
	for len(r.slots) > r.maxEntries || r.bytes > r.maxBytes {
		r.evictOldest()
	}
}

// last returns the last sequence number handed out and the epoch.
func (r *ring) last() (seq, epoch uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq, r.epoch.Load()
}

func (r *ring) snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Snapshot{Slots: slices.Clone(r.slots), Epoch: r.epoch.Load(), LastSeq: r.seq, src: r}
}

// withoutBodies returns a copy of e with its bodies and form parameters
// dropped and BodyOmitted set to why. e is not modified.
func (e *Entry) withoutBodies(why string) *Entry {
	c := *e
	c.reqBody, c.respBody, c.reqBase64, c.respBase64 = nil, nil, false, false
	c.har.Request.PostData = nil
	c.har.Response.Content.Encoding, c.har.Response.Content.Comment = "", ""
	c.har.Snag.BodyOmitted = why
	c.size = c.computeSize()
	return &c
}
