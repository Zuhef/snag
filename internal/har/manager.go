package har

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// RunRecorderName names the recorder SetRunRecorder installs.
const RunRecorderName = "_run"

// CaptureConfig is one validated capture. Proxy is a proxy name or "*"
// for every http proxy.
type CaptureConfig struct {
	Name, Proxy string
	Enabled     bool
	MaxEntries  int
	MaxBytes    int64
	Policy      *Policy // nil records nothing beyond the defaults
}

// Recorder records into one capture under the policy and epoch that were
// current when it was handed out; it never changes. Take the recorders at
// the start of a request and record into those same ones at its end. A
// request in flight when its capture is disabled still records.
type Recorder struct {
	name   string
	policy *Policy
	epoch  uint64
	ring   *ring
	budget *Budget
}

// Name returns the capture's name.
func (r *Recorder) Name() string { return r.name }

// Policy returns the policy entries for this recorder must be built under.
func (r *Recorder) Policy() *Policy { return r.policy }

// Epoch returns the capture's epoch when the recorder was handed out.
func (r *Recorder) Epoch() uint64 { return r.epoch }

// Budget returns the in-flight body budget of the recorder's Manager,
// which every body tee of its requests reserves from.
func (r *Recorder) Budget() *Budget { return r.budget }

// Record stores e, which must have been built under r.Policy(). It is
// dropped when the capture's policy was tightened since r was handed out.
func (r *Recorder) Record(e *Entry) { r.ring.record(e, r.epoch) }

// GroupByPolicy groups recorders whose policies are Equal, in order of
// first appearance, so one entry can be built per group.
func GroupByPolicy(recs []*Recorder) [][]*Recorder {
	var groups [][]*Recorder
next:
	for _, r := range recs {
		for i, g := range groups {
			// Key is only a fast reject: equal keys can hide different policies.
			if p := g[0].policy; p.key == r.policy.key && p.Equal(r.policy) {
				groups[i] = append(g, r)
				continue next
			}
		}
		groups = append(groups, []*Recorder{r})
	}
	return groups
}

// Status is a capture's state and counters.
type Status struct {
	Active    bool      `json:"active"`
	Entries   int       `json:"entries"`
	Bytes     int64     `json:"bytes"`
	Evicted   uint64    `json:"evicted"`
	Dropped   Dropped   `json:"dropped"`
	Epoch     uint64    `json:"epoch"`
	FirstSeq  uint64    `json:"first_seq"`
	LastSeq   uint64    `json:"last_seq"`
	StartedAt time.Time `json:"started_at,omitzero"`
	StoppedAt time.Time `json:"stopped_at,omitzero"`
}

type capture struct {
	cfg                  CaptureConfig
	ring                 *ring
	rec                  *Recorder
	startedAt, stoppedAt time.Time
}

// Manager owns the captures of a process. All methods are safe for
// concurrent use, never do I/O and stay usable for as long as the Manager
// is referenced.
type Manager struct {
	mu      sync.Mutex
	caps    []*capture // in config order
	byName  map[string]*capture
	run     *capture
	proxies []string

	// active maps a proxy name to its enabled recorders; nil when there
	// are none. Its maps and slices are never modified once stored.
	active atomic.Pointer[map[string][]*Recorder]
	// gone holds the highest last seq and epoch of any removed capture;
	// captures added later start above them, so a name removed and added
	// again never hands out a seq or epoch a second time.
	gone   [2]uint64
	budget *Budget
	holder chan struct{}
}

// NewManager returns a manager without captures.
func NewManager() *Manager {
	return &Manager{byName: map[string]*capture{}, budget: NewBudget(MaxInflightCaptureBytes), holder: make(chan struct{}, 1)}
}

// Budget returns the in-flight body budget all tees share.
func (m *Manager) Budget() *Budget { return m.budget }

// Reconcile makes the captures those of caps, each kept by name (the
// first of duplicates; RunRecorderName is reserved and skipped), and
// returns the names whose entries it cleared because their policy was
// tightened. A kept capture keeps its entries when its policy was only
// loosened, and evicts the oldest ones when its limits shrank. "*" and the
// run recorder cover every proxy in httpProxies. Reconcile never blocks
// on a snapshot holder; a download of a cleared or removed capture stops
// with ErrPolicyChanged.
func (m *Manager) Reconcile(caps []CaptureConfig, httpProxies []string) (cleared []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	next := make(map[string]*capture, len(caps))
	list := make([]*capture, 0, len(caps))
	for _, cfg := range caps {
		if _, dup := next[cfg.Name]; dup || cfg.Name == RunRecorderName {
			continue
		}
		c, tightened := update(m.byName[cfg.Name], cfg, now, m.gone, m.budget)
		if tightened {
			cleared = append(cleared, cfg.Name)
		}
		next[cfg.Name] = c
		list = append(list, c)
	}
	for name, c := range m.byName {
		if next[name] == nil {
			c.ring.tighten() // frees the entries and stops downloads of them
			seq, epoch := c.ring.last()
			m.gone = [2]uint64{max(m.gone[0], seq), max(m.gone[1], epoch)}
		}
	}
	m.caps, m.byName, m.proxies = list, next, append([]string(nil), httpProxies...)
	m.publish()
	return cleared
}

// SetRunRecorder installs or updates the run recorder, named
// RunRecorderName, which records every http proxy whatever caps later
// reconciles say and is never listed. cfg's Name and Proxy are ignored.
func (m *Manager) SetRunRecorder(cfg CaptureConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg.Name, cfg.Proxy = RunRecorderName, "*"
	m.run, _ = update(m.run, cfg, time.Now(), [2]uint64{}, m.budget)
	m.publish()
}

// update returns old updated to cfg, or a new capture when old is nil
// whose seq and epoch start above gone's, and whether its entries were
// cleared. Its recorder reserves body bytes from budget.
func update(old *capture, cfg CaptureConfig, now time.Time, gone [2]uint64, budget *Budget) (*capture, bool) {
	if cfg.Policy == nil {
		cfg.Policy = NewPolicy(false, 0, nil, nil)
	}
	c := old
	if c == nil {
		c = &capture{ring: newRing(cfg.MaxEntries, cfg.MaxBytes)}
		c.ring.seq = gone[0]
		c.ring.epoch.Add(gone[1]) // above every epoch a removed capture had
	}
	tightened := old != nil && Tightened(old.cfg.Policy, cfg.Policy)
	if tightened {
		c.ring.tighten()
	}
	c.ring.setLimits(cfg.MaxEntries, cfg.MaxBytes)
	switch {
	case cfg.Enabled && (old == nil || !old.cfg.Enabled):
		c.startedAt, c.stoppedAt = now, time.Time{}
	case !cfg.Enabled && old != nil && old.cfg.Enabled:
		c.stoppedAt = now
	}
	c.cfg = cfg
	c.rec = &Recorder{name: cfg.Name, policy: cfg.Policy, epoch: c.ring.epoch.Load(), ring: c.ring, budget: budget}
	return c, tightened
}

// publish rebuilds the active map; m.mu is held.
func (m *Manager) publish() {
	active := map[string][]*Recorder{}
	add := func(c *capture) {
		if c == nil || !c.cfg.Enabled {
			return
		}
		if c.cfg.Proxy != "*" {
			active[c.cfg.Proxy] = append(active[c.cfg.Proxy], c.rec)
			return
		}
		for _, p := range m.proxies {
			active[p] = append(active[p], c.rec)
		}
	}
	for _, c := range m.caps {
		add(c)
	}
	add(m.run)
	if len(active) == 0 {
		m.active.Store(nil)
		return
	}
	m.active.Store(&active)
}

// Recorders returns the enabled recorders of proxy, or nil. The slice is
// shared and must not be modified.
func (m *Manager) Recorders(proxy string) []*Recorder {
	a := m.active.Load()
	if a == nil {
		return nil
	}
	return (*a)[proxy]
}

// lookup returns the named capture, the run recorder included; m.mu is held.
func (m *Manager) lookup(name string) *capture {
	if name == RunRecorderName {
		return m.run
	}
	return m.byName[name]
}

// Status returns the named capture's status, the run recorder included.
func (m *Manager) Status(name string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.lookup(name)
	if c == nil {
		return Status{}, false
	}
	return c.status(), true
}

func (c *capture) status() Status {
	r := c.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Status{
		Active: c.cfg.Enabled, Entries: len(r.slots), Bytes: r.bytes, Evicted: r.evicted, Dropped: r.dropped,
		Epoch: r.epoch.Load(), LastSeq: r.seq, StartedAt: c.startedAt, StoppedAt: c.stoppedAt,
	}
	if len(r.slots) > 0 {
		s.FirstSeq = r.slots[0].Seq
	}
	return s
}

// List returns the status of every configured capture by name; the run
// recorder is not listed.
func (m *Manager) List() map[string]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]Status, len(m.caps))
	for _, c := range m.caps {
		out[c.cfg.Name] = c.status()
	}
	return out
}

// Clear removes the named capture's entries with seq <= through, or all of
// them when through is 0, and returns how many it removed.
func (m *Manager) Clear(name string, through uint64) (int, bool) {
	m.mu.Lock()
	c := m.lookup(name)
	m.mu.Unlock()
	if c == nil {
		return 0, false
	}
	return c.ring.clear(through), true
}

// Snapshot returns a copy of the named capture's slots. Hold the snapshot
// slot (Acquire) while it is encoded, and pass its Valid to Encode.
func (m *Manager) Snapshot(name string) (Snapshot, bool) {
	m.mu.Lock()
	c := m.lookup(name)
	m.mu.Unlock()
	if c == nil {
		return Snapshot{}, false
	}
	return c.ring.snapshot(), true
}

// Acquire waits until no one else holds the snapshot slot, or until ctx
// is done, and returns the function that releases the slot. One snapshot
// at a time bounds the memory pinned by slots being encoded.
func (m *Manager) Acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case m.holder <- struct{}{}:
		return sync.OnceFunc(func() { <-m.holder }), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
