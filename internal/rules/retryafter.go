package rules

import (
	"encoding/binary"
	"hash/maphash"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Bounds and defaults of the retry_after block.
const (
	// DefaultRetryAfterMaxKeys is max_keys when the block leaves it out.
	DefaultRetryAfterMaxKeys = 4096
	// MaxRetryAfterMaxKeys is the largest max_keys.
	MaxRetryAfterMaxKeys = 16384
	// MaxRetryAfterStatuses bounds RetryAfterConfig.Statuses.
	MaxRetryAfterStatuses = 16
	// MaxRetryAfterKeyHeaders bounds RetryAfterConfig.KeyHeaders.
	MaxRetryAfterKeyHeaders = 4
	// MaxRetryAfterKeyHeaderBytes bounds the length of a key_headers name.
	MaxRetryAfterKeyHeaderBytes = 64
	// MaxRetryAfterToleranceMS is the largest tolerance_ms.
	MaxRetryAfterToleranceMS = 60_000
	// MaxRetryAfterDelay clamps how far ahead a Retry-After value can
	// put a deadline.
	MaxRetryAfterDelay = 24 * time.Hour
	// RetryRefaultWindow is how long after a fault an early retry can be
	// answered again (refault), independent of MaxRetryAfterDelay.
	RetryRefaultWindow = 300 * time.Second
	// retryAfterStale is how long past its deadline an entry is kept: a
	// lookup that finds an older entry deletes it.
	retryAfterStale = time.Hour
	// maxRetryAfterKeyPath bounds the bytes of the URL path that go into
	// a key.
	maxRetryAfterKeyPath = 2048
	// maxRetryAfterDigits is the longest delta-seconds value parsed as a
	// number; longer ones are clamped to MaxRetryAfterDelay.
	maxRetryAfterDigits = 10
	// maxRetryAfterDateBytes bounds the HTTP-date values tried.
	maxRetryAfterDateBytes = 64
)

// Retry-After sources (RetryAfterConfig.Source).
const (
	// RetryAfterSourceAny arms on every response the client receives,
	// from the upstream or from snag.
	RetryAfterSourceAny = "any"
	// RetryAfterSourceInjected arms only on responses snag generated (an
	// abort or rate_limit action).
	RetryAfterSourceInjected = "injected"
)

// Names snag uses for the Retry-After checker's own fault, in Applied
// entries and statistics. The rule name cannot clash with a configured
// rule (names never start with "_"), and the action is not an ActionKind:
// it cannot be configured.
const (
	RetryAfterRule          = "_retry_after"
	ActionRetryAfterRefault = "retry_after_refault"
)

// defaultRetryAfterStatuses are the statuses tracked when the block leaves
// statuses out.
var defaultRetryAfterStatuses = []int{429, 503}

// RetryAfterConfig is the top-level retry_after block. Its presence turns
// the Retry-After compliance checker on for http proxies: a response that
// tells the client to wait (Retry-After on one of Statuses) arms a
// deadline for the request's route, and the next request on that route
// is reported as honoured or early.
type RetryAfterConfig struct {
	// Proxies names the http proxies to check; empty means every http
	// proxy of the config.
	Proxies []string `yaml:"proxies,omitempty" json:"proxies,omitempty"`
	// Statuses are the response statuses that arm (default 429 and 503).
	Statuses []int `yaml:"statuses,omitempty" json:"statuses,omitempty"`
	// Source is RetryAfterSourceAny (default) or RetryAfterSourceInjected.
	Source string `yaml:"source,omitempty" json:"source,omitempty"`
	// KeyHeaders are request headers whose values are part of the key
	// (hashed, never stored).
	KeyHeaders []string `yaml:"key_headers,omitempty" json:"key_headers,omitempty"`
	// KeyClient makes the client IP part of the key.
	KeyClient bool `yaml:"key_client,omitempty" json:"key_client,omitempty"`
	// ToleranceMS: a retry before deadline minus the tolerance is early.
	ToleranceMS int `yaml:"tolerance_ms,omitempty" json:"tolerance_ms,omitempty"`
	// MaxKeys bounds the tracked keys (default DefaultRetryAfterMaxKeys);
	// the least recently used are dropped first.
	MaxKeys int `yaml:"max_keys,omitempty" json:"max_keys,omitempty"`
	// Refault answers an early retry with the same status again, while
	// the rule that answered first is unchanged and enabled and for at
	// most RetryRefaultWindow. It requires Source injected.
	Refault bool `yaml:"refault,omitempty" json:"refault,omitempty"`
}

// DeepCopy returns a copy of the block that shares no memory with r.
func (r *RetryAfterConfig) DeepCopy() *RetryAfterConfig {
	if r == nil {
		return nil
	}
	out := *r
	out.Proxies = slices.Clone(r.Proxies)
	out.Statuses = slices.Clone(r.Statuses)
	out.KeyHeaders = slices.Clone(r.KeyHeaders)
	return &out
}

// ApplyDefaults fills statuses, source and max_keys and turns empty lists
// into nil, so that a block reads back the same way it is written back.
func (r *RetryAfterConfig) ApplyDefaults() {
	if r == nil {
		return
	}
	if len(r.Statuses) == 0 {
		r.Statuses = slices.Clone(defaultRetryAfterStatuses)
	}
	if r.Source == "" {
		r.Source = RetryAfterSourceAny
	}
	if r.MaxKeys == 0 {
		r.MaxKeys = DefaultRetryAfterMaxKeys
	}
	if len(r.Proxies) == 0 {
		r.Proxies = nil
	}
	if len(r.KeyHeaders) == 0 {
		r.KeyHeaders = nil
	}
}

// Covers reports whether the block checks proxy name, an http proxy.
func (r *RetryAfterConfig) Covers(name string) bool {
	return r != nil && (len(r.Proxies) == 0 || slices.Contains(r.Proxies, name))
}

func (r *RetryAfterConfig) source() string {
	if r.Source == "" {
		return RetryAfterSourceAny
	}
	return r.Source
}

// validateRetryAfter checks the block. proxies maps the config's proxy
// names to their specs.
func validateRetryAfter(r *RetryAfterConfig, proxies map[string]*ProxySpec, errs *ValidationErrors) {
	if r == nil {
		return
	}
	seen := make(map[string]bool, len(r.Proxies))
	for i, name := range r.Proxies {
		path := joinIndex("retry_after.proxies", i)
		p, ok := proxies[name]
		switch {
		case !ok:
			errs.addf(path, "unknown proxy %q", truncateQuoted(name))
		case p.Protocol != ProtocolHTTP:
			errs.addf(path, "only http proxies have Retry-After (proxy %q is %s)", name, p.Protocol)
		case seen[name]:
			errs.addf(path, "duplicate proxy %q", name)
		}
		seen[name] = true
	}
	if len(r.Statuses) > MaxRetryAfterStatuses {
		errs.addf("retry_after.statuses", "at most %d entries are allowed", MaxRetryAfterStatuses)
	}
	seenStatus := make(map[int]bool, len(r.Statuses))
	for i, s := range r.Statuses {
		path := joinIndex("retry_after.statuses", i)
		switch {
		case s < 300 || s > 599:
			errs.add(path, "must be 300..599")
		case seenStatus[s]:
			errs.addf(path, "duplicate status %d", s)
		}
		seenStatus[s] = true
	}
	switch r.Source {
	case "", RetryAfterSourceAny, RetryAfterSourceInjected:
	default:
		errs.add("retry_after.source", "must be any or injected")
	}
	if len(r.KeyHeaders) > MaxRetryAfterKeyHeaders {
		errs.addf("retry_after.key_headers", "at most %d entries are allowed", MaxRetryAfterKeyHeaders)
	}
	seenHdr := make(map[string]bool, len(r.KeyHeaders))
	for i, h := range r.KeyHeaders {
		path := joinIndex("retry_after.key_headers", i)
		switch {
		case len(h) > MaxRetryAfterKeyHeaderBytes:
			errs.addf(path, "at most %d bytes are allowed", MaxRetryAfterKeyHeaderBytes)
		case !isToken(h):
			errs.add(path, "invalid header name")
		case seenHdr[strings.ToLower(h)]:
			errs.add(path, "duplicate header name")
		}
		seenHdr[strings.ToLower(h)] = true
	}
	if r.ToleranceMS < 0 || r.ToleranceMS > MaxRetryAfterToleranceMS {
		errs.addf("retry_after.tolerance_ms", "must be 0..%d", MaxRetryAfterToleranceMS)
	}
	// 0 is "unset": ApplyDefaults turns it into the default.
	if r.MaxKeys < 0 || r.MaxKeys > MaxRetryAfterMaxKeys {
		errs.addf("retry_after.max_keys", "must be 1..%d", MaxRetryAfterMaxKeys)
	}
	if r.Refault && r.source() != RetryAfterSourceInjected {
		// An upstream must never be able to arm a fault.
		errs.add("retry_after.refault", "requires source: injected")
	}
}

// ParseRetryAfter reads the Retry-After field values of a response
// received at now and returns the deadline they set. It arms (ok) only
// for exactly one value, after trimming spaces and tabs, that is either
// delta-seconds (digits; more than 10 digits or more than a day count as
// a day; 0 is now) or an HTTP-date after now (more than a day ahead counts
// as a day). The deadline is always now plus a duration, so it keeps now's
// monotonic clock reading.
func ParseRetryAfter(values []string, now time.Time) (deadline time.Time, ok bool) {
	d, res := parseRetryAfter(values, now)
	if res != raParsed {
		return time.Time{}, false
	}
	return now.Add(d), true
}

// RetryAfterUnparseable reports whether values hold a single Retry-After
// value that is neither delta-seconds nor an HTTP-date. Several values, or
// a date in the past, are ignored rather than unparseable.
func RetryAfterUnparseable(values []string) bool {
	_, res := parseRetryAfter(values, time.Time{})
	return res == raUnparseable
}

type raParse int

const (
	raIgnored raParse = iota
	raParsed
	raUnparseable
)

func parseRetryAfter(values []string, now time.Time) (time.Duration, raParse) {
	if len(values) != 1 {
		return 0, raIgnored
	}
	v := strings.Trim(values[0], " \t")
	if v != "" && allDigits(v) {
		if len(v) > maxRetryAfterDigits {
			return MaxRetryAfterDelay, raParsed
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(MaxRetryAfterDelay/time.Second) {
			return MaxRetryAfterDelay, raParsed
		}
		return time.Duration(n) * time.Second, raParsed
	}
	if v == "" || len(v) > maxRetryAfterDateBytes {
		return 0, raUnparseable
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, raUnparseable
	}
	if now.IsZero() {
		return 0, raParsed // classification only
	}
	d := t.Sub(now)
	if d <= 0 {
		return 0, raIgnored
	}
	return min(d, MaxRetryAfterDelay), raParsed
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ruleGens hands out rule generations. They are unique for the life of
// the process, so a rule deleted and added again under the same name
// never gets its old generation back.
var ruleGens atomic.Uint64

// RuleGen returns the generation of the rule called name, or 0 when there
// is none. A rule keeps its generation across compiles while it stays
// enabled and unchanged.
func (rs *RuleSet) RuleGen(name string) uint64 {
	if rs == nil {
		return 0
	}
	if cr, ok := rs.byName[name]; ok {
		return cr.gen
	}
	return 0
}

// RuleActive reports whether the rule called name exists, is enabled and
// still has generation gen: it was not changed, disabled or deleted (and
// added back) since gen was read.
func (rs *RuleSet) RuleActive(name string, gen uint64) bool {
	if rs == nil || gen == 0 {
		return false
	}
	cr, ok := rs.byName[name]
	return ok && cr.enabled && cr.gen == gen
}

// RetryAfter returns the Retry-After tracker of proxy, or nil when the
// retry_after block is absent or does not cover the proxy (only http
// proxies are covered). One tracker serves every covered proxy.
func (rs *RuleSet) RetryAfter(proxy string) *RetryTracker {
	if rs == nil || rs.retry == nil || !rs.retryProxies[proxy] {
		return nil
	}
	return rs.retry
}

// RetryRefault reports whether the early retry c, checked at now, is to be
// answered again with the status that armed it: refault is on, the rule
// set is not in panic mode, the entry was armed by a rule that is still
// active with the same generation, and the arming was less than
// RetryRefaultWindow ago.
func (rs *RuleSet) RetryRefault(tr *RetryTracker, c RetryCheck, now time.Time) bool {
	return tr != nil && tr.refault && c.Violation && c.Rule != "" && !rs.Panic() &&
		rs.RuleActive(c.Rule, c.RuleGen) && now.Before(c.ArmedAt.Add(RetryRefaultWindow))
}

// compileRetryAfter sets up the tracker of a compiled rule set. The table
// of prev is shared when the block stays present with the same key
// definition; nothing in prev changes (a smaller max_keys applies on the
// next Arm), so a compile that is then thrown away leaves no trace.
func (rs *RuleSet) compileRetryAfter(c *Config, prev *RuleSet) {
	r := c.RetryAfter
	if r == nil {
		return
	}
	hdrs := make([]string, len(r.KeyHeaders))
	for i, h := range r.KeyHeaders {
		hdrs[i] = strings.ToLower(h)
	}
	tr := &RetryTracker{
		injectedOnly: r.source() == RetryAfterSourceInjected,
		tolerance:    time.Duration(r.ToleranceMS) * time.Millisecond,
		maxKeys:      r.MaxKeys,
		refault:      r.Refault,
		keyHeaders:   hdrs,
		keyClient:    r.KeyClient,
	}
	if tr.maxKeys <= 0 {
		tr.maxKeys = DefaultRetryAfterMaxKeys
	}
	statuses := r.Statuses
	if len(statuses) == 0 {
		statuses = defaultRetryAfterStatuses
	}
	for _, s := range statuses {
		if s >= 300 && s <= 599 {
			tr.statuses[(s-300)/64] |= 1 << ((s - 300) % 64)
		}
	}
	if prev != nil && prev.retry != nil && slices.Equal(prev.retry.keyHeaders, hdrs) && prev.retry.keyClient == r.KeyClient {
		tr.tab = prev.retry.tab
	} else {
		tr.tab = &retryTable{seed: maphash.MakeSeed(), m: make(map[uint64]*raEntry)}
	}
	rs.retry = tr
	rs.retryProxies = make(map[string]bool)
	for _, p := range c.Proxies {
		if p.Protocol == ProtocolHTTP && r.Covers(p.Name) {
			rs.retryProxies[p.Name] = true
		}
	}
}

// RetryTracker is the Retry-After checker of a rule set: the settings of
// its retry_after block over a table of armed deadlines that carries over
// to later rule sets (see Compile). It is safe for concurrent use and
// takes the time as an argument.
type RetryTracker struct {
	tab          *retryTable
	statuses     [5]uint64 // bit (s-300) set for each tracked status
	injectedOnly bool
	tolerance    time.Duration
	maxKeys      int
	refault      bool
	keyHeaders   []string // lowercase
	keyClient    bool
}

// retryTable is the shared, bounded state: entries by key hash in a
// least-recently-used list (head is the most recent).
type retryTable struct {
	seed maphash.Seed // process-random; never exported

	mu         sync.Mutex
	m          map[uint64]*raEntry
	head, tail *raEntry
}

type raEntry struct {
	key               uint64
	deadline, armedAt time.Time
	status            int
	armedReqID        uint64
	rule              string
	ruleGen           uint64
	prev, next        *raEntry
}

// RetryArm describes a response that armed a deadline.
type RetryArm struct {
	// ArmedAt is when the response was sent and Deadline when the client
	// may retry.
	ArmedAt, Deadline time.Time
	// Status is the response status and ReqID the request's id.
	Status int
	ReqID  uint64
	// Rule and RuleGen name the rule that answered (empty for an upstream
	// response).
	Rule    string
	RuleGen uint64
}

// RetryCheck is the outcome of checking a request against the table.
// Without an armed entry for its key every field is zero.
type RetryCheck struct {
	// Violation: the request came before the deadline minus the
	// tolerance; EarlyMS says by how much. The entry stays.
	Violation bool
	EarlyMS   float64
	// Honored: the request came after it; WaitedMS is the time since the
	// arming response. The entry is deleted.
	Honored  bool
	WaitedMS float64
	// The armed entry.
	ArmedReqID        uint64
	Status            int
	Rule              string
	RuleGen           uint64
	ArmedAt, Deadline time.Time
}

// Key hashes the identity of a request: proxy, method, the first 2048
// bytes of the URL path, the values of each key header (header returns
// them; absent and empty are told apart) and, with key_client, the client
// IP. Only the hash is kept.
func (t *RetryTracker) Key(proxy, method, path string, header func(name string) []string, clientIP string) uint64 {
	var h maphash.Hash
	h.SetSeed(t.tab.seed)
	writeField(&h, proxy)
	writeField(&h, method)
	if len(path) > maxRetryAfterKeyPath {
		path = path[:maxRetryAfterKeyPath]
	}
	writeField(&h, path)
	for _, name := range t.keyHeaders {
		var vs []string
		if header != nil {
			vs = header(name)
		}
		if len(vs) == 0 {
			_ = h.WriteByte(0)
			continue
		}
		_ = h.WriteByte(1)
		writeLen(&h, len(vs))
		for _, v := range vs {
			writeField(&h, v)
		}
	}
	if t.keyClient {
		writeField(&h, clientIP)
	}
	return h.Sum64()
}

func writeLen(h *maphash.Hash, n int) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(n))
	_, _ = h.Write(b[:])
}

func writeField(h *maphash.Hash, s string) {
	writeLen(h, len(s))
	_, _ = h.WriteString(s)
}

// Eligible reports whether a response with status may arm: the status is
// tracked, and the response was generated by snag (injected) or the
// source is any.
func (t *RetryTracker) Eligible(status int, injected bool) bool {
	if t == nil || status < 300 || status > 599 || t.statuses[(status-300)/64]&(1<<((status-300)%64)) == 0 {
		return false
	}
	return injected || !t.injectedOnly
}

// Tolerance returns tolerance_ms as a duration.
func (t *RetryTracker) Tolerance() time.Duration { return t.tolerance }

// Check looks key up at now. An early request is a violation and keeps
// the entry; a request at or after the deadline minus the tolerance is
// honoured and deletes it. An entry found an hour or more past its
// deadline is deleted and reported as absent.
func (t *RetryTracker) Check(key uint64, now time.Time) RetryCheck {
	tab := t.tab
	tab.mu.Lock()
	defer tab.mu.Unlock()
	e := tab.m[key]
	if e == nil {
		return RetryCheck{}
	}
	if !now.Before(e.deadline.Add(retryAfterStale)) {
		tab.remove(e)
		return RetryCheck{}
	}
	c := RetryCheck{
		ArmedReqID: e.armedReqID,
		Status:     e.status,
		Rule:       e.rule,
		RuleGen:    e.ruleGen,
		ArmedAt:    e.armedAt,
		Deadline:   e.deadline,
	}
	if limit := e.deadline.Add(-t.tolerance); now.Before(limit) {
		c.Violation = true
		c.EarlyMS = durMS(limit.Sub(now))
		tab.touch(e)
		return c
	}
	c.Honored = true
	c.WaitedMS = max(durMS(now.Sub(e.armedAt)), 0)
	tab.remove(e)
	return c
}

// Arm records a response that told the client to wait, replacing any
// entry for key, as the most recently used. It then drops the least
// recently used entries over max_keys.
func (t *RetryTracker) Arm(key uint64, a RetryArm) {
	tab := t.tab
	tab.mu.Lock()
	defer tab.mu.Unlock()
	e := tab.m[key]
	if e == nil {
		e = &raEntry{key: key}
		tab.m[key] = e
		tab.pushFront(e)
	} else {
		tab.touch(e)
	}
	e.deadline, e.armedAt = a.Deadline, a.ArmedAt
	e.status, e.armedReqID = a.Status, a.ReqID
	e.rule, e.ruleGen = a.Rule, a.RuleGen
	for len(tab.m) > t.maxKeys && tab.tail != nil {
		tab.remove(tab.tail)
	}
}

// Len returns the number of tracked keys.
func (t *RetryTracker) Len() int {
	t.tab.mu.Lock()
	defer t.tab.mu.Unlock()
	return len(t.tab.m)
}

func (tab *retryTable) pushFront(e *raEntry) {
	e.prev, e.next = nil, tab.head
	if tab.head != nil {
		tab.head.prev = e
	}
	tab.head = e
	if tab.tail == nil {
		tab.tail = e
	}
}

func (tab *retryTable) unlink(e *raEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		tab.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		tab.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

func (tab *retryTable) touch(e *raEntry) {
	if tab.head == e {
		return
	}
	tab.unlink(e)
	tab.pushFront(e)
}

func (tab *retryTable) remove(e *raEntry) {
	tab.unlink(e)
	delete(tab.m, e.key)
}

// durMS converts d to milliseconds, rounded to a microsecond.
func durMS(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Microsecond)) / 1000
}
