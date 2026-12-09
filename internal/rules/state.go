package rules

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Bounds on keyed state (route and connection scopes). Each rule holds at
// most MaxRouteStates route keys and MaxConnStates connection IDs, and all
// the rules of a config together hold at most MaxRouteStatesTotal and
// MaxConnStatesTotal (an entry costs about 250 bytes plus its route key,
// so about 4 MiB and 14 MiB). When a rule or the config is full the least
// recently used key is evicted (its counter and rate-limit bucket start
// over), so memory stays bounded even if adapters never call ForgetConn,
// routes are unbounded (paths with IDs) or a config holds MaxRules keyed
// rules.
const (
	MaxConnStates       = 16384
	MaxRouteStates      = 4096
	MaxConnStatesTotal  = 4 * MaxConnStates
	MaxRouteStatesTotal = 4 * MaxRouteStates
	maxRouteKeyLen      = 256
)

// ruleState is the mutable part of a rule. It is shared (by pointer)
// between RuleSets when a rule survives a recompile with the same name,
// trigger, scope and seed.
type ruleState struct {
	key     string
	created time.Time

	count atomic.Uint64 // ScopeRule counter

	mu     sync.Mutex
	rng    *rand.Rand
	bucket tokenBucket // ScopeRule rate-limit bucket

	// pool.mu guards routes and conns (never held together with mu).
	pool   *keyedPool
	routes *lru[string]
	conns  *lru[uint64]
}

func newRuleState(key string, seed uint64, name string, now time.Time, pool *keyedPool) *ruleState {
	s := ruleSeed(seed, name)
	return &ruleState{
		key:     key,
		created: now,
		rng:     rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15)),
		pool:    pool,
		routes:  newLRU(MaxRouteStates, &pool.routes),
		conns:   newLRU(MaxConnStates, &pool.conns),
	}
}

// keyedPool is the config-wide budget for keyed state. It is shared by
// every ruleState created for a RuleSet lineage (Compile passes it on to
// the RuleSet compiled with prev, like the states themselves), so states
// that carry over a recompile and states of new rules draw on the same
// budget. Entries of rules dropped by a recompile stay until evicted.
type keyedPool struct {
	mu     sync.Mutex
	routes budget[string]
	conns  budget[uint64]
}

func newKeyedPool() *keyedPool {
	return &keyedPool{
		routes: budget[string]{cap: MaxRouteStatesTotal, ll: list.New()},
		conns:  budget[uint64]{cap: MaxConnStatesTotal, ll: list.New()},
	}
}

// budget orders the entries of every lru sharing it, most recently used
// first, and bounds their total number.
type budget[K comparable] struct {
	cap int
	ll  *list.List // of *lruEntry[K]
}

// ruleSeed is fnv64a(bigEndian(seed) || name).
func ruleSeed(seed uint64, name string) uint64 {
	h := fnv.New64a()
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seed)
	h.Write(b[:])
	h.Write([]byte(name))
	return h.Sum64()
}

// stateKey identifies when counter state may carry over a recompile.
func stateKey(seed uint64, r *Rule) string {
	t, _ := json.Marshal(r.Trigger)
	b, _ := json.Marshal(struct {
		Seed    uint64          `json:"seed"`
		Scope   Scope           `json:"scope"`
		Trigger json.RawMessage `json:"trigger"`
	}{seed, effectiveScope(r.Scope), t})
	return string(b)
}

func (s *ruleState) float64() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rng.Float64()
}

// keyState is per-route or per-connection state.
type keyState struct {
	count  uint64
	bucket tokenBucket
}

// lru is a bounded map with least-recently-used eviction. Its entries also
// count against a budget shared with other lrus; when the budget is full,
// the least recently used entry of any of them is evicted. Not safe for
// concurrent use; keyedPool.mu guards it.
type lru[K comparable] struct {
	cap  int
	ll   *list.List
	m    map[K]*list.Element
	pool *budget[K]
}

type lruEntry[K comparable] struct {
	key   K
	st    keyState
	owner *lru[K]
	g     *list.Element // in owner.pool.ll
}

func newLRU[K comparable](capacity int, pool *budget[K]) *lru[K] {
	return &lru[K]{cap: capacity, ll: list.New(), m: map[K]*list.Element{}, pool: pool}
}

// get returns the state for k, creating it when missing. A new key evicts
// the oldest key of l when l is full, otherwise the oldest key of the
// budget when the budget is full.
func (l *lru[K]) get(k K) *keyState {
	if e, ok := l.m[k]; ok {
		l.ll.MoveToFront(e)
		ent := e.Value.(*lruEntry[K])
		l.pool.ll.MoveToFront(ent.g)
		return &ent.st
	}
	if l.ll.Len() >= l.cap {
		if old := l.ll.Back(); old != nil {
			l.remove(old)
		}
	} else if l.pool.ll.Len() >= l.pool.cap {
		if old := l.pool.ll.Back(); old != nil {
			ent := old.Value.(*lruEntry[K])
			ent.owner.remove(ent.owner.m[ent.key])
		}
	}
	ent := &lruEntry[K]{key: k, owner: l}
	l.m[k] = l.ll.PushFront(ent)
	ent.g = l.pool.ll.PushFront(ent)
	return &ent.st
}

// remove drops the entry at e from l and from the budget.
func (l *lru[K]) remove(e *list.Element) {
	ent := e.Value.(*lruEntry[K])
	delete(l.m, ent.key)
	l.ll.Remove(e)
	l.pool.ll.Remove(ent.g)
}

func (l *lru[K]) delete(k K) {
	if e, ok := l.m[k]; ok {
		l.remove(e)
	}
}

func (l *lru[K]) len() int { return l.ll.Len() }

// tokenBucket holds up to capacity tokens refilled at capacity/per.
type tokenBucket struct {
	tokens float64
	last   time.Time
	init   bool
}

// take consumes one token if available. Otherwise it returns the time
// until the next token. Capacity and period are passed on every call so
// that edits to a surviving rule take effect without resetting the bucket.
func (b *tokenBucket) take(now time.Time, capacity int, per time.Duration) (bool, time.Duration) {
	c := float64(capacity)
	rate := c / per.Seconds() // tokens per second
	if !b.init {
		b.tokens, b.last, b.init = c, now, true
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens += el.Seconds() * rate
		b.last = now
	}
	if b.tokens > c {
		b.tokens = c
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}
