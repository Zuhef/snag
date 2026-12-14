package rules

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/resp"
)

// DefaultRateLimitStatus is the status of a rate_limit rejection when the
// action does not set one.
const DefaultRateLimitStatus = 429

// RuleSet is an immutable, compiled form of a Config's rules. It is safe
// for concurrent use. The only mutable parts are per-rule trigger counters,
// PRNGs and rate-limit buckets; they carry over to a new RuleSet compiled
// with this one as prev for every rule whose name, trigger, scope and seed
// are unchanged.
//
// Panic mode: a RuleSet carries a panic flag. WithPanic returns a copy
// (sharing all compiled rules and state) with the flag changed; Evaluate on
// a RuleSet in panic mode returns nil. Compile inherits the flag from prev.
// The engine implements SetPanic by atomically swapping in
// current.WithPanic(on).
type RuleSet struct {
	version uint64
	seed    uint64
	panic   bool

	rules    []*compiledRule
	byName   map[string]*compiledRule
	headers  map[string][]string // proxy name -> trigger header names (lowercase)
	wildHdrs []string            // header names of "*" rules
	// connStates holds the state of connection-scoped rules, the only
	// ones with per-connection entries for ForgetConn to drop.
	connStates []*ruleState
	// passthrough holds pg and mysql proxies with client_tls passthrough; only
	// conn-phase rules apply to them.
	passthrough map[string]bool
	// nStmt is the number of distinct statement regexps (see stmtMemo).
	nStmt int
	// nGlob and nHdr are the numbers of distinct (field, glob) pairs and
	// of distinct match.headers names (see globMemo).
	nGlob, nHdr int
	// pool bounds the keyed state of all rules; it carries over with them.
	pool *keyedPool
	// retry is the Retry-After tracker (nil without a retry_after block)
	// and retryProxies the proxies it covers.
	retry        *RetryTracker
	retryProxies map[string]bool
	mocks        *MockTables // attached by WithMocks; Compile leaves it nil
	trace        *TraceSettings
}

type headerGlob struct {
	name string // as written in the config
	hidx int    // index of the lowercase name among the RuleSet's header names
	ref  globRef
}

type compiledRule struct {
	rule    *Rule
	enabled bool
	proxy   string
	phase   Phase
	protos  protoSet

	method     string
	path       globRef
	host       globRef
	grpcSvc    globRef
	grpcMethod globRef
	headers    []headerGlob
	stmt       *regexp.Regexp
	stmtIdx    int // index of stmt among the RuleSet's distinct statement regexps
	redisCmd   globRef
	redisLit   string // lower-cased redis_command when it is a literal, else ""
	redisKey   globRef
	redisCat   uint32 // resp category bit of redis_category, 0 if unset

	trig    TriggerKind
	percent float64
	n       uint64
	header  string
	on, off time.Duration

	scope       Scope
	actions     []Action
	rateLimit   int // index into actions, -1 if none
	overridable bool

	st *ruleState

	// dkey is the conn-phase decision key, see DecisionKey.
	dkey uint64
	// gen is the rule's generation, see RuleGen.
	gen uint64

	// owner is the scenario phase that set this rule's overlay, if any.
	owner owner
}

// Compile validates cfg exactly as given and compiles a private copy; cfg
// is not modified. It does not apply defaults, so a config built in Go must
// go through ApplyDefaults first (Load and Parse already do); in
// particular a bare ":port" listen address is rejected rather than
// silently rewritten. The seed is used literally: replace 0 with a random
// seed before the first compile if that is wanted. Errors are
// ValidationErrors.
//
// The optional prev is the RuleSet being replaced: state of surviving rules
// (same name, trigger, scope and seed) carries over, and so does the panic
// flag. A rule that is enabled and unchanged in both keeps its generation
// (see RuleGen), and the Retry-After table carries over while the
// retry_after block keeps its key_headers and key_client (prev itself is
// not modified). Only the first prev is used. Pass no prev (or nil) to start fresh,
// for example to reset all counters.
func Compile(cfg *Config, version uint64, prev ...*RuleSet) (*RuleSet, error) {
	if cfg == nil {
		return nil, fieldErr("", "config is nil")
	}
	var p *RuleSet
	if len(prev) > 0 {
		p = prev[0]
	}
	c := cfg.DeepCopy()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return compileValidated(c, nil, version, p), nil
}

// compileValidated compiles c, which passed Validate and is not shared,
// with ov applied to its rules (see CompileOverlay).
func compileValidated(c *Config, ov Overlay, version uint64, p *RuleSet) *RuleSet {
	rs := &RuleSet{
		version:     version,
		seed:        c.Seed,
		byName:      make(map[string]*compiledRule, len(c.Rules)),
		headers:     map[string][]string{},
		passthrough: map[string]bool{},
	}
	if p != nil {
		rs.panic = p.panic
		rs.pool = p.pool
	}
	if rs.pool == nil {
		rs.pool = newKeyedPool()
	}
	protoOf := make(map[string]Protocol, len(c.Proxies))
	for _, px := range c.Proxies {
		protoOf[px.Name] = px.Protocol
		if px.Protocol == ProtocolPG && px.PG != nil && px.PG.ClientTLS == ClientTLSPassthrough ||
			px.Protocol == ProtocolMySQL && px.MySQL != nil && px.MySQL.ClientTLS == ClientTLSPassthrough {
			rs.passthrough[px.Name] = true
		}
	}
	now := time.Now()
	stmts := prevStmts(p) // identical patterns share one program
	globs := newGlobTab()
	for i := range c.Rules {
		r := &c.Rules[i]
		ov.apply(r)
		cr := compileRule(r, protoOf, stmts, globs)
		if first := stmts[r.Match.Statement]; cr.stmt != nil && (first == cr || first.stmtIdx < 0) {
			cr.stmtIdx = rs.nStmt
			rs.nStmt++
			stmts[r.Match.Statement] = cr
		}
		cr.owner = ov.owner(r.Name)
		cr.dkey = decisionKey(r)
		key := stateKey(c.Seed, r)
		if p != nil {
			if old, ok := p.byName[r.Name]; ok && old.st.key == key {
				cr.st = old.st
			}
		}
		if cr.st == nil {
			cr.st = newRuleState(key, c.Seed, r.Name, now, rs.pool)
		}
		if p != nil {
			if old, ok := p.byName[r.Name]; ok && old.enabled && r.Enabled && reflect.DeepEqual(old.rule, r) {
				cr.gen = old.gen
			}
		}
		if cr.gen == 0 {
			cr.gen = ruleGens.Add(1)
		}
		rs.rules = append(rs.rules, cr)
		rs.byName[r.Name] = cr
		if cr.scope == ScopeConnection {
			rs.connStates = append(rs.connStates, cr.st)
		}
		if r.Trigger.Header != nil {
			h := strings.ToLower(*r.Trigger.Header)
			if r.Proxy == "*" {
				rs.wildHdrs = appendUnique(rs.wildHdrs, h)
			} else {
				rs.headers[r.Proxy] = appendUnique(rs.headers[r.Proxy], h)
			}
		}
	}
	for name, hs := range rs.headers {
		for _, h := range rs.wildHdrs {
			hs = appendUnique(hs, h)
		}
		sort.Strings(hs)
		rs.headers[name] = hs
	}
	sort.Strings(rs.wildHdrs)
	rs.nGlob, rs.nHdr = len(globs.pairs), len(globs.hdrs)
	rs.compileRetryAfter(c, p)
	rs.trace = compileTrace(c.OTel)
	return rs
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// compileRule compiles a validated rule. Validation guarantees globs and
// the statement regexp compile, within MaxStatementProgram. stmts maps a
// statement pattern to the first rule that compiled it; later rules with
// the same pattern share its regexp and index. globs assigns glob and
// header indices.
func compileRule(r *Rule, protoOf map[string]Protocol, stmts map[string]*compiledRule, globs *globTab) *compiledRule {
	cr := &compiledRule{
		rule:      r,
		enabled:   r.Enabled,
		proxy:     r.Proxy,
		scope:     effectiveScope(r.Scope),
		rateLimit: -1,
		method:    r.Match.Method,
	}
	m := &r.Match
	cr.path = globs.ref("p", m.Path, false)
	cr.host = globs.ref("h", m.Host, true)
	cr.grpcSvc = globs.ref("s", m.GRPCService, false)
	cr.grpcMethod = globs.ref("m", m.GRPCMethod, false)
	cr.redisCmd = globs.ref("rc", m.RedisCommand, true)
	cr.redisKey = globs.ref("rk", m.RedisKey, false)
	if m.RedisCommand != "" && globLiteral(m.RedisCommand) {
		cr.redisLit = asciiLower(m.RedisCommand)
	}
	if c, ok := resp.CategoryByName(m.RedisCategory); ok {
		cr.redisCat = uint32(c)
	}
	for _, name := range sortedKeys(m.Headers) {
		lname := strings.ToLower(name)
		cr.headers = append(cr.headers, headerGlob{
			name: name,
			hidx: globs.header(lname),
			ref:  globs.ref("H:"+lname, m.Headers[name], false),
		})
	}
	if m.Statement != "" {
		if first := stmts[m.Statement]; first != nil {
			cr.stmt, cr.stmtIdx = first.stmt, first.stmtIdx
		} else {
			cr.stmt = regexp.MustCompile("(?i)" + m.Statement)
			stmts[m.Statement] = cr
		}
	}

	t := r.Trigger
	cr.trig = t.Kind()
	switch cr.trig {
	case TriggerPercent:
		cr.percent = *t.Percent
	case TriggerEveryNth:
		cr.n = uint64(*t.EveryNth)
	case TriggerFirstN:
		cr.n = uint64(*t.FirstN)
	case TriggerAfterN:
		cr.n = uint64(*t.AfterN)
	case TriggerHeader:
		cr.header = *t.Header
	case TriggerWindow:
		cr.on, cr.off = t.Window.On.D(), t.Window.Off.D()
	}

	protos := allProtocols
	if p, ok := protoOf[r.Proxy]; ok {
		protos = protoBit(p)
	}
	if m.Method != "" || m.Path != "" || m.Host != "" {
		protos &= setOf(ProtocolHTTP)
	}
	if len(m.Headers) > 0 || cr.trig == TriggerHeader {
		protos &= setOf(ProtocolHTTP, ProtocolGRPC)
	}
	if m.GRPCService != "" || m.GRPCMethod != "" {
		protos &= setOf(ProtocolGRPC)
	}
	if m.Statement != "" {
		protos &= setOf(ProtocolPG, ProtocolMySQL)
	}
	if m.RedisCommand != "" || m.RedisKey != "" || m.RedisCategory != "" {
		protos &= setOf(ProtocolRedis)
	}
	for i := range r.Actions {
		a := &r.Actions[i]
		protos &= a.Kind().protoSet(a)
		if cr.phase == "" {
			cr.phase = a.Phase()
		}
	}
	cr.protos = protos

	for _, a := range r.Actions {
		cr.actions = append(cr.actions, expandAction(a, m.Direction)...)
	}
	for i, a := range cr.actions {
		if a.RateLimit != nil {
			cr.rateLimit = i
		}
		if a.Abort != nil || a.Delay != nil {
			cr.overridable = cr.trig == TriggerHeader
		}
	}
	return cr
}

// effectiveScope maps the empty scope to ScopeRule.
func effectiveScope(s Scope) Scope {
	if s == "" {
		return ScopeRule
	}
	return s
}

// expandAction returns the concrete actions for a: profiles become latency
// and bandwidth, and defaults are filled in.
func expandAction(a Action, defDir Direction) []Action {
	a = a.DeepCopy()
	dir := func(d Direction) Direction {
		if d != "" {
			return d
		}
		if defDir != "" {
			return defDir
		}
		return DirectionBoth
	}
	switch {
	case a.Profile != nil:
		np, _ := presets.Network(a.Profile.Name)
		return []Action{
			{Latency: &LatencyAction{MS: np.RTTMS / 2, Dist: DistUniform, Direction: DirectionBoth}},
			{Bandwidth: &BandwidthAction{Kbps: np.DownKbps, Direction: DirectionDown}},
			{Bandwidth: &BandwidthAction{Kbps: np.UpKbps, Direction: DirectionUp}},
		}
	case a.Latency != nil:
		if a.Latency.Dist == "" {
			a.Latency.Dist = DistUniform
		}
		a.Latency.Direction = dir(a.Latency.Direction)
	case a.Bandwidth != nil:
		a.Bandwidth.Direction = dir(a.Bandwidth.Direction)
	case a.LimitData != nil:
		a.LimitData.Direction = dir(a.LimitData.Direction)
	case a.CorruptBytes != nil:
		a.CorruptBytes.Direction = dir(a.CorruptBytes.Direction)
	case a.Delay != nil:
		if a.Delay.Dist == "" {
			a.Delay.Dist = DistUniform
		}
	case a.RateLimit != nil:
		if a.RateLimit.Status == 0 {
			a.RateLimit.Status = DefaultRateLimitStatus
		}
	case a.PGError != nil:
		p := a.PGError
		pre, _ := presets.PG(p.Preset)
		if p.SQLState == "" {
			p.SQLState = pre.SQLState
		}
		p.Phase = pgErrorPhase(p)
		if p.Severity == "" {
			p.Severity = pre.Severity
		}
		if p.Severity == "" {
			// Errors sent in place of AuthenticationOk end the startup,
			// which Postgres reports as FATAL.
			p.Severity = SeverityError
			if p.Phase == PhaseStartup {
				p.Severity = SeverityFatal
			}
		}
		if p.Message == "" {
			p.Message = pre.Message
		}
		if p.Message == "" {
			p.Message = "simulated error injected by snag"
		}
	case a.RedisError != nil:
		p := a.RedisError
		pre, _ := presets.Redis(p.Preset)
		if p.Code == "" {
			p.Code = pre.Code
		}
		if p.Code == "" {
			p.Code = "ERR"
		}
		if p.Message == "" {
			p.Message = pre.Message
		}
		if p.Message == "" {
			p.Message = "injected fault"
		}
		p.Phase = redisErrorPhase(p)
	case a.MySQLError != nil:
		p := a.MySQLError
		pre, _ := presets.MySQL(p.Preset)
		if p.Errno == 0 {
			p.Errno = pre.Errno
		}
		if p.Message == "" {
			p.Message = pre.Message
		}
		if p.Message == "" {
			p.Message = "simulated error injected by snag"
		}
		p.Phase = mysqlErrorPhase(p)
		rollback, closeConn := pre.Rollback, pre.Close
		if p.Rollback != nil {
			rollback = *p.Rollback
		}
		if p.Close != nil {
			closeConn = *p.Close
		}
		if p.Phase == PhaseStartup {
			// An error sent before the greeting has no SQLSTATE and no
			// transaction, and closes the connection anyway.
			p.SQLState, rollback, closeConn = "", false, false
		} else {
			if p.SQLState == "" {
				p.SQLState = pre.SQLState
			}
			if p.SQLState == "" {
				p.SQLState = "HY000"
			}
		}
		p.Rollback, p.Close = &rollback, &closeConn
	default:
		expandSSE(&a)
	}
	return []Action{a}
}

// Version returns the version passed to Compile.
func (rs *RuleSet) Version() uint64 {
	if rs == nil {
		return 0
	}
	return rs.version
}

// Seed returns the global seed the rules were compiled with.
func (rs *RuleSet) Seed() uint64 {
	if rs == nil {
		return 0
	}
	return rs.seed
}

// Panic reports whether panic mode is on (Evaluate returns nil).
func (rs *RuleSet) Panic() bool { return rs != nil && rs.panic }

// WithPanic returns a RuleSet identical to rs (sharing compiled rules and
// state) with panic mode set to on.
func (rs *RuleSet) WithPanic(on bool) *RuleSet {
	if rs == nil {
		return nil
	}
	cp := *rs
	cp.panic = on
	return &cp
}

// Rules returns the compiled rules in order, including disabled ones. The
// returned rules are shared and must not be modified.
func (rs *RuleSet) Rules() []*Rule {
	if rs == nil {
		return nil
	}
	out := make([]*Rule, len(rs.rules))
	for i, cr := range rs.rules {
		out[i] = cr.rule
	}
	return out
}

// Rule returns the compiled rule with the given name, or nil. The returned
// rule is shared and must not be modified.
func (rs *RuleSet) Rule(name string) *Rule {
	if rs == nil {
		return nil
	}
	if cr, ok := rs.byName[name]; ok {
		return cr.rule
	}
	return nil
}

// TriggerHeaders returns the (lowercase) header names used by header
// triggers of rules on proxy (including "*" rules, enabled or not).
// Adapters strip these headers from every request before forwarding it
// upstream, whether or not a rule fired. The slice must not be modified.
func (rs *RuleSet) TriggerHeaders(proxy string) []string {
	if rs == nil {
		return nil
	}
	if hs, ok := rs.headers[proxy]; ok {
		return hs
	}
	return rs.wildHdrs
}

// Wants reports whether any enabled rule could fire for the given proxy,
// protocol and phase. Adapters may use it to skip work (for example
// parsing) when nothing can fire. It is false in panic mode.
func (rs *RuleSet) Wants(proxy string, protocol Protocol, phase Phase) bool {
	if rs == nil || rs.panic {
		return false
	}
	for _, cr := range rs.rules {
		if cr.enabled && cr.phase == phase && (cr.proxy == "*" || cr.proxy == proxy) && cr.protos.has(protocol) &&
			!(phase != PhaseConn && rs.passthrough[proxy]) {
			return true
		}
	}
	return false
}

// ForgetConn drops per-connection state (connection-scope counters and
// rate-limit buckets) for connID. Adapters call it when a connection
// closes. State is shared across recompiles, so calling it on any RuleSet
// that shares the rules is enough; the per-rule maps are also bounded by
// MaxConnStates (MaxConnStatesTotal for the whole config), so a missed
// call cannot leak memory.
func (rs *RuleSet) ForgetConn(connID uint64) {
	if rs == nil || len(rs.connStates) == 0 {
		return
	}
	rs.pool.mu.Lock()
	for _, st := range rs.connStates {
		st.conns.delete(connID)
	}
	rs.pool.mu.Unlock()
}
