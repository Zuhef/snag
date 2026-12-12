package proxy

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/rules"
)

// decision records whether a conn-phase rule applies to a connection, for
// the decision key it was made with.
type decision struct {
	key     uint64
	applied bool
}

// connLevel is the attribution direction of faults that concern the whole
// connection (reset_peer, slow_close) rather than one direction.
const connLevel = 255

type attrKey struct {
	kind l4.FaultKind
	dir  uint8
}

// shapeSnap is the shaping state computed from one RuleSet.
type shapeSnap struct {
	rs     *rules.RuleSet
	params l4.Params
	ver    uint64
	// attr names the rules that set the parameter behind each fault kind
	// and direction, in rule order.
	attr map[attrKey][]string
}

// acceptPlan holds what the accept-time evaluation asks of the manager.
type acceptPlan struct {
	delay      time.Duration
	delayRules []events.Applied
	refuse     string // rule name, "" when no rule refuses
}

// shaper is the l4.ParamsSource of one connection. It implements the
// once-per-(connection, rule) decisions with live parameters described in
// the package documentation.
type shaper struct {
	proxy    string
	protocol rules.Protocol
	connID   uint64
	ruleSet  func() *rules.RuleSet
	emit     func(events.Event)

	mu      sync.Mutex // guards decided and serializes recomputation
	decided map[string]decision

	cur atomic.Pointer[shapeSnap]
}

// newShaper makes the accept-time decisions for every conn-phase rule of rs
// that can apply now and returns the shaper with the accept-only actions
// it found.
func newShaper(proxy string, protocol rules.Protocol, connID uint64, ruleSet func() *rules.RuleSet, emit func(events.Event), rs *rules.RuleSet) (*shaper, acceptPlan) {
	s := &shaper{
		proxy:    proxy,
		protocol: protocol,
		connID:   connID,
		ruleSet:  ruleSet,
		emit:     emit,
		decided:  map[string]decision{},
	}
	var plan acceptPlan
	s.mu.Lock()
	snap := s.compute(rs, &plan)
	s.cur.Store(snap)
	s.mu.Unlock()
	return s, plan
}

func (s *shaper) facts() *rules.Facts {
	return &rules.Facts{Proxy: s.proxy, Protocol: s.protocol, Phase: rules.PhaseConn, ConnID: s.connID}
}

// Params implements l4.ParamsSource. It is one atomic load and a pointer
// compare unless the RuleSet changed since the last call. The RuleSet
// source must only ever move forward (each value newer than the last),
// as the engine's atomic pointer does.
func (s *shaper) Params() (l4.Params, uint64) {
	rs := s.ruleSet()
	if snap := s.cur.Load(); snap.rs == rs {
		return snap.params, snap.ver
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Reload under the lock: rs may be older than the RuleSet another
	// caller switched to while this one waited, and recomputing from an
	// older RuleSet would drop (and later re-decide, recounting triggers)
	// rules added since.
	rs = s.ruleSet()
	snap := s.cur.Load()
	if snap.rs != rs {
		snap = s.compute(rs, nil)
		s.cur.Store(snap)
	}
	return snap.params, snap.ver
}

// compute derives the shaping state from rs, deciding rules that are not
// decided yet (counting their triggers). plan, when non-nil, collects the
// accept-only actions of rules that fire now. The caller holds s.mu.
func (s *shaper) compute(rs *rules.RuleSet, plan *acceptPlan) *shapeSnap {
	next := &shapeSnap{rs: rs, attr: map[attrKey][]string{}}
	panicked := rs.Panic()
	seen := make(map[string]struct{}, len(s.decided))
	for _, cr := range rs.ConnRules(s.proxy, s.protocol) {
		name := cr.Rule.Name
		seen[name] = struct{}{}
		d, ok := s.decided[name]
		if ok && d.key != cr.Key {
			delete(s.decided, name)
			ok = false
		}
		if !ok {
			if !cr.Enabled || panicked {
				continue // undecided until it can apply
			}
			fd, fired := rs.EvaluateRule(name, s.facts())
			d = decision{key: cr.Key, applied: fired}
			s.decided[name] = d
			if fired && plan != nil {
				plan.collect(fd)
			}
		}
		if !d.applied || !cr.Enabled || panicked {
			continue
		}
		next.apply(cr)
	}
	for name := range s.decided {
		if _, ok := seen[name]; !ok {
			delete(s.decided, name)
		}
	}
	if prev := s.cur.Load(); prev != nil {
		next.ver = prev.ver
		if prev.params != next.params {
			next.ver++
		}
	}
	return next
}

func (p *acceptPlan) collect(fd rules.Fired) {
	for _, a := range fd.Actions {
		switch {
		case a.AcceptDelay != nil:
			if a.AcceptDelay.MS > 0 {
				p.delay += time.Duration(a.AcceptDelay.MS) * time.Millisecond
				p.delayRules = append(p.delayRules, events.AppliedFrom(fd, rules.KindAcceptDelay))
			}
		case a.Refuse != nil:
			if p.refuse == "" {
				p.refuse = fd.Rule.Name
			}
		}
	}
}

// dirs returns the l4 directions a rules direction covers.
func dirs(d rules.Direction) []l4.Direction {
	switch d {
	case rules.DirectionUp:
		return []l4.Direction{l4.Up}
	case rules.DirectionDown:
		return []l4.Direction{l4.Down}
	}
	return []l4.Direction{l4.Up, l4.Down}
}

// toMS converts float milliseconds to whole milliseconds, never negative.
func toMS(v float64) int64 {
	if math.IsNaN(v) || v <= 0 {
		return 0
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int64(math.Round(v))
}

// toKbps converts a bandwidth to whole kbps. A positive cap never rounds to
// 0, which l4 reads as unlimited.
func toKbps(v float64) int64 {
	if math.IsNaN(v) || v <= 0 {
		return 0
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return max(1, int64(math.Round(v)))
}

func (n *shapeSnap) set(kind l4.FaultKind, dir uint8, rule string) {
	n.attr[attrKey{kind, dir}] = []string{rule}
}

func (n *shapeSnap) add(kind l4.FaultKind, dir uint8, rule string) {
	k := attrKey{kind, dir}
	for _, r := range n.attr[k] {
		if r == rule {
			return
		}
	}
	n.attr[k] = append(n.attr[k], rule)
}

// apply adds the shaping actions of one applied rule to n.
func (n *shapeSnap) apply(cr rules.ConnRule) {
	name := cr.Rule.Name
	p := &n.params
	for _, a := range cr.Actions {
		switch {
		case a.Latency != nil:
			for _, d := range dirs(a.Latency.Direction) {
				dp := p.Dir(d)
				dp.LatencyMS += toMS(a.Latency.MS)
				dp.JitterMS += toMS(a.Latency.JitterMS)
				dp.Dist = l4.DistUniform
				if a.Latency.Dist == rules.DistNormal {
					dp.Dist = l4.DistNormal
				}
				n.add(l4.FaultLatency, uint8(d), name)
			}
		case a.Bandwidth != nil:
			for _, d := range dirs(a.Bandwidth.Direction) {
				p.Dir(d).BandwidthKbps = toKbps(a.Bandwidth.Kbps)
				n.set(l4.FaultBandwidth, uint8(d), name)
			}
		case a.Slicer != nil:
			for _, d := range dirs(cr.Rule.Match.Direction) {
				p.Dir(d).Slicer = l4.SlicerParams{
					AvgBytes: max(0, a.Slicer.AvgBytes),
					VarBytes: max(0, a.Slicer.VarBytes),
					DelayUS:  int64(max(0, a.Slicer.DelayUS)),
				}
				n.set(l4.FaultSlicer, uint8(d), name)
			}
		case a.Stall != nil:
			for _, d := range dirs(cr.Rule.Match.Direction) {
				p.Dir(d).Stall = l4.StallParams{
					Enabled:      true,
					AfterMS:      int64(max(0, a.Stall.AfterMS)),
					CloseAfterMS: int64(max(0, a.Stall.CloseAfterMS)),
				}
				n.set(l4.FaultStall, uint8(d), name)
				n.set(l4.FaultStallTimeout, uint8(d), name)
			}
		case a.ResetPeer != nil:
			p.Reset = l4.ResetParams{Enabled: true, AfterMS: int64(max(0, a.ResetPeer.AfterMS))}
			n.set(l4.FaultReset, connLevel, name)
		case a.SlowClose != nil:
			p.SlowCloseMS = int64(max(0, a.SlowClose.MS))
			n.set(l4.FaultSlowClose, connLevel, name)
		case a.LimitData != nil:
			for _, d := range dirs(a.LimitData.Direction) {
				p.Dir(d).LimitBytes = max(0, a.LimitData.Bytes)
				n.set(l4.FaultLimit, uint8(d), name)
			}
		case a.CorruptBytes != nil:
			for _, d := range dirs(a.CorruptBytes.Direction) {
				p.Dir(d).CorruptPercent = min(max(0, a.CorruptBytes.Percent), 100)
				n.set(l4.FaultCorrupt, uint8(d), name)
			}
		}
	}
}

// faultAction maps an l4 fault kind to the rule action that causes it.
func faultAction(k l4.FaultKind) rules.ActionKind {
	switch k {
	case l4.FaultLatency:
		return rules.KindLatency
	case l4.FaultBandwidth:
		return rules.KindBandwidth
	case l4.FaultSlicer:
		return rules.KindSlicer
	case l4.FaultCorrupt:
		return rules.KindCorruptBytes
	case l4.FaultStall, l4.FaultStallTimeout:
		return rules.KindStall
	case l4.FaultReset:
		return rules.KindResetPeer
	case l4.FaultLimit:
		return rules.KindLimitData
	case l4.FaultSlowClose:
		return rules.KindSlowClose
	}
	return rules.ActionKind(k)
}

// onFault turns an l4 fault into a fault event attributed to the rule(s)
// that set the parameter. It never blocks.
func (s *shaper) onFault(ev l4.FaultEvent) {
	dir := uint8(ev.Direction)
	if ev.Kind == l4.FaultReset || ev.Kind == l4.FaultSlowClose {
		dir = connLevel
	}
	action := string(faultAction(ev.Kind))
	var applied []events.Applied
	if snap := s.cur.Load(); snap != nil {
		for _, r := range snap.attr[attrKey{ev.Kind, dir}] {
			// The owner at fault time: the parameters come from snap.rs.
			sc, ph := snap.rs.Owner(r)
			applied = append(applied, events.Applied{Rule: r, Action: action, Scenario: sc, ScenarioPhase: ph})
		}
	}
	e := events.Event{
		Time:    ev.Time,
		Kind:    events.KindFault,
		ConnID:  s.connID,
		Action:  action,
		Detail:  string(ev.Kind) + " " + ev.Direction.String(),
		Applied: applied,
	}
	if len(applied) > 0 {
		e.Rule = applied[0].Rule
		e.Scenario, e.ScenarioPhase = applied[0].Scenario, applied[0].ScenarioPhase
	}
	s.emit(e)
}

// connSeed is fnv64a(bigEndian(seed) || bigEndian(connID)), never 0 (which
// l4 reads as "pick a random seed").
func connSeed(seed, connID uint64) uint64 {
	h := fnv.New64a()
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], seed)
	binary.BigEndian.PutUint64(b[8:], connID)
	h.Write(b[:])
	if v := h.Sum64(); v != 0 {
		return v
	}
	return 1
}
