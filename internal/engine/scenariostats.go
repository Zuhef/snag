package engine

import (
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/scenario"
)

// Per-phase stats of scenario runs. At every commit that moves a run to its
// next phase or ends it, the run reads Bus.Lifetime, which a stats reset
// never clears, and keeps the change since its previous reading.

// maxPhaseStatsBytes bounds the phase stats kept for all runs: past it the
// stats of the oldest ended runs are dropped. A var so tests can lower it.
var maxPhaseStatsBytes = 8 << 20

// proxyCounters is the number of proxy counters at the head of a reading:
// requests, passes, faults, conn_faults, requests_with_errors. One fired
// count per managed rule follows, in managed order.
const proxyCounters = 5

// runStats is the phase stats of one run. A published runStats is never
// modified: every change copies it.
type runStats struct {
	id uint64
	// proxies are those its managed rules name at start; nil: every proxy.
	// Known limit: a rule's proxy edited mid-run is not followed, follow it if
	// such edits become common.
	proxies   map[string]bool
	last      []uint64   // reading when its current phase began
	phases    [][]uint64 // change over each ended phase, by index in the run's phases
	truncated bool       // phases were dropped to bound memory
}

// statsTable maps scenario names to the stats of their run in the run table.
type statsTable map[string]*runStats

func (s *runStats) bytes() int {
	n := 0
	for _, p := range s.phases {
		n += 8 * len(p)
	}
	return n
}

// phaseStatsLocked brings the stats in line with the published run table:
// a new run takes its first reading, a run that ended a phase since stores
// that phase's change, stats of runs no longer in the table go, and past
// maxPhaseStatsBytes the oldest ended runs lose theirs. The caller holds
// e.mu.
func (e *Engine) phaseStatsLocked() {
	tab := e.runTab()
	var old statsTable
	if p := e.phaseStats.Load(); p != nil {
		old = *p
	}
	next := make(statsTable, len(tab))
	var life *events.Snapshot // read once, only when a run needs it
	size := 0
	for name, r := range tab {
		s := old[name]
		if s != nil && s.id != r.id {
			s = nil
		}
		ended := len(r.phases) - 1
		if r.result != "" {
			ended++
		}
		if s == nil || (!s.truncated && len(s.phases) < ended) {
			if life == nil {
				l := e.bus.Lifetime()
				life = &l
			}
			if s == nil {
				s = &runStats{id: r.id, proxies: e.proxiesOf(r.tl.Managed), phases: make([][]uint64, ended)}
			} else {
				c := *s
				c.phases = append(c.phases[:len(c.phases):len(c.phases)], nil)
				s = &c
			}
			cur := reading(life, s.proxies, r.tl.Managed)
			if s.last != nil && len(s.phases) > 0 { // a commit ends at most one phase of a run
				s.phases[len(s.phases)-1] = delta(s.last, cur)
			}
			s.last = cur
		}
		next[name] = s
		size += s.bytes()
	}
	for size > maxPhaseStatsBytes {
		var oldest string
		for name, s := range next {
			if tab[name].result != "" && !s.truncated && (oldest == "" || s.id < next[oldest].id) {
				oldest = name
			}
		}
		if oldest == "" {
			break // only running runs are left
		}
		c := *next[oldest]
		size -= c.bytes()
		c.phases, c.truncated = nil, true
		next[oldest] = &c
	}
	e.phaseStats.Store(&next)
}

// proxiesOf returns the proxies the rules named managed name in the
// committed config; nil when one of them is on every proxy.
func (e *Engine) proxiesOf(managed []string) map[string]bool {
	out := map[string]bool{}
	for _, r := range e.cfg.Load().Rules {
		for _, m := range managed {
			if r.Name != m {
				continue
			}
			if r.Proxy == "*" {
				return nil
			}
			out[r.Proxy] = true
		}
	}
	return out
}

// reading returns the counters of life for proxies (nil: every proxy) and
// the fired counts of managed.
func reading(life *events.Snapshot, proxies map[string]bool, managed []string) []uint64 {
	v := make([]uint64, proxyCounters+len(managed))
	for name, p := range life.Proxies {
		if proxies == nil || proxies[name] {
			v[0] += p.Requests
			v[1] += p.Passes
			v[2] += p.Faults
			v[3] += p.ConnFaults
			v[4] += p.RequestsWithErrors
		}
	}
	for i, m := range managed {
		v[proxyCounters+i] = life.Rules[m].Fired
	}
	return v
}

// delta returns cur - last per counter. Lifetime counters never decrease,
// except that a key can move into events.OtherKey once a map is full:
// such a counter reads 0 rather than wrapping.
func delta(last, cur []uint64) []uint64 {
	d := make([]uint64, len(cur))
	for i := range cur {
		if cur[i] > last[i] {
			d[i] = cur[i] - last[i]
		}
	}
	return d
}

// addPhaseStats sets the phase stats of r, the run of the named scenario,
// in st. The stats can lag the run table by one commit; a phase without
// them keeps nil.
func (e *Engine) addPhaseStats(name string, r *run, st *scenario.Status) {
	p := e.phaseStats.Load()
	if p == nil || r == nil {
		return
	}
	s := (*p)[name]
	if s == nil || s.id != r.id {
		return
	}
	st.StatsTruncated = s.truncated
	for i, d := range s.phases {
		if d == nil || i >= len(st.Phases) {
			continue
		}
		ps := &scenario.PhaseStats{Requests: d[0], Passes: d[1], Faults: d[2], ConnFaults: d[3], RequestsWithErrors: d[4],
			Rules: make(map[string]uint64, len(r.tl.Managed))}
		for j, m := range r.tl.Managed {
			ps.Rules[m] = d[proxyCounters+j]
		}
		st.Phases[i].Stats = ps
	}
}
