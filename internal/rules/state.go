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

// Bounds on per-rule keyed state. When a map is full the least recently
// used key is evicted, so memory stays bounded even if adapters never call
// ForgetConn or routes are unbounded (paths with IDs).
const (
	MaxConnStates  = 16384
	MaxRouteStates = 4096
	maxRouteKeyLen = 256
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
	routes *lru[string]
	conns  *lru[uint64]
}

func newRuleState(key string, seed uint64, name string, now time.Time) *ruleState {
	s := ruleSeed(seed, name)
	return &ruleState{
		key:     key,
		created: now,
		rng:     rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15)),
		routes:  newLRU[string](MaxRouteStates),
		conns:   newLRU[uint64](MaxConnStates),
	}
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

// lru is a bounded map with least-recently-used eviction. Not safe for
// concurrent use; ruleState.mu guards it.
type lru[K comparable] struct {
	cap int
	ll  *list.List
	m   map[K]*list.Element
}

type lruEntry[K comparable] struct {
	key K
	st  keyState
}

func newLRU[K comparable](capacity int) *lru[K] {
	return &lru[K]{cap: capacity, ll: list.New(), m: map[K]*list.Element{}}
}

// get returns the state for k, creating it (and evicting the oldest key if
// full) when missing.
func (l *lru[K]) get(k K) *keyState {
	if e, ok := l.m[k]; ok {
		l.ll.MoveToFront(e)
		return &e.Value.(*lruEntry[K]).st
	}
	if l.ll.Len() >= l.cap {
		if old := l.ll.Back(); old != nil {
			delete(l.m, old.Value.(*lruEntry[K]).key)
			l.ll.Remove(old)
		}
	}
	ent := &lruEntry[K]{key: k}
	l.m[k] = l.ll.PushFront(ent)
	return &ent.st
}

func (l *lru[K]) delete(k K) {
	if e, ok := l.m[k]; ok {
		delete(l.m, k)
		l.ll.Remove(e)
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
