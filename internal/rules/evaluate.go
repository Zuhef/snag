package rules

import (
	"math"
	"strconv"
	"strings"
	"time"

	mysqllex "github.com/zuhef/snag/internal/sqllex/mysql"
)

// Facts describe one evaluation point (a connection, request, statement
// or Redis command). Header is a read-only, case-insensitive accessor (nil
// when not applicable). A zero Now means time.Now().
type Facts struct {
	Proxy                   string
	Protocol                Protocol
	Phase                   Phase
	ConnID                  uint64
	Method, Host, Path      string
	Header                  func(name string) (string, bool)
	GRPCService, GRPCMethod string
	Statement               string
	// RedisCommand is the command's table name ("get", "config|set"), the
	// lower-cased name of a command the table does not know, or "" for an
	// invalid name, which no redis_command glob matches.
	RedisCommand string
	// RedisKnown reports that the command table knows the command.
	RedisKnown bool
	// RedisProtected is the protected name of a command that sets up the
	// connection or opens a transaction ("auth", "multi",
	// "client|setinfo"), or "". Only a rule whose redis_command is that
	// literal name matches such a command.
	RedisProtected string
	// RedisKeys are the examined keys (at most 64); read-only, valid only
	// during Evaluate.
	RedisKeys []string
	// RedisCategories is the command's resp category bit set; 0 when the
	// command is unknown or protected.
	RedisCategories uint32
	Now             time.Time
}

// Fired is a rule that fired for a Facts value. Rule is the compiled rule
// (shared; do not modify). Actions are the concrete actions to apply in
// order: profiles expanded, defaults filled, header overrides applied. The
// slice is fresh per call; overridden params are copies, others are
// shared and must be treated as read-only.
type Fired struct {
	Rule    *Rule
	Actions []Action

	// Scenario and ScenarioPhase name the running scenario phase that
	// set the rule's state in the deciding RuleSet ("" if none).
	Scenario, ScenarioPhase string
}

// Evaluate returns the rules that fire for f, in rule order. It returns nil
// in panic mode, for a nil RuleSet or nil Facts. A rule is considered only
// if it is enabled, targets f.Proxy (or "*"), runs in f.Phase, supports
// f.Protocol and its match passes; only then does its trigger count the
// event. Rules on proxy "*" never fire outside PhaseConn on a pg proxy with
// client_tls passthrough. A rule whose only action is a rate_limit that is under its limit
// does not fire.
func (rs *RuleSet) Evaluate(f *Facts) []Fired {
	if rs == nil || f == nil || rs.panic {
		return nil
	}
	var out []Fired
	ec := evalCtx{stmt: stmtMemo{n: rs.nStmt}, glob: globMemo{nG: rs.nGlob, nH: rs.nHdr}}
	for _, cr := range rs.rules {
		if fd, ok := rs.evaluateRule(cr, f, &ec); ok {
			out = append(out, fd)
		}
	}
	return out
}

// evalCtx is the per-call state of one Evaluate: the time, resolved
// lazily (once per call, the first time a rule's match passes), the
// statement regexp and glob memos, which share results between the rules
// of one call (zero: no sharing), and the route key, computed at most
// once per call.
type evalCtx struct {
	now      time.Time
	stmt     stmtMemo
	glob     globMemo
	route    string
	routeSet bool
}

// routeKey returns the ScopeRoute key for f, computing it once.
func (ec *evalCtx) routeKey(f *Facts) string {
	if !ec.routeSet {
		ec.route, ec.routeSet = routeKey(f), true
	}
	return ec.route
}

// evaluateRule evaluates one compiled rule for f with exactly the
// semantics of Evaluate (the caller checked rs, f and panic mode).
func (rs *RuleSet) evaluateRule(cr *compiledRule, f *Facts, ec *evalCtx) (Fired, bool) {
	if !cr.enabled || cr.phase != f.Phase || (cr.proxy != "*" && cr.proxy != f.Proxy) || !cr.protos.has(f.Protocol) {
		return Fired{}, false
	}
	if cr.proxy == "*" && f.Phase != PhaseConn && rs.passthrough[f.Proxy] {
		return Fired{}, false // client TLS is relayed untouched: L4 actions only
	}
	if !cr.matches(f, ec) {
		return Fired{}, false
	}
	if ec.now.IsZero() {
		ec.now = f.Now
		if ec.now.IsZero() {
			ec.now = time.Now()
		}
	}
	if !cr.triggered(f, ec) {
		return Fired{}, false
	}
	acts := make([]Action, 0, len(cr.actions))
	var ov FaultOverrides
	if cr.overridable {
		if v, ok := f.Header(cr.header); ok {
			ov = ParseFaultHeader(v)
		}
	}
	for i, a := range cr.actions {
		if i == cr.rateLimit {
			ra, limited := cr.rateLimited(a.RateLimit, f, ec)
			if !limited {
				continue
			}
			acts = append(acts, Action{RateLimit: ra})
			continue
		}
		acts = append(acts, ov.apply(a, f.Protocol))
	}
	if len(acts) == 0 {
		return Fired{}, false
	}
	return Fired{Rule: cr.rule, Actions: acts, Scenario: cr.owner.scenario, ScenarioPhase: cr.owner.phase}, true
}

func (cr *compiledRule) matches(f *Facts, ec *evalCtx) bool {
	if cr.method != "" && !strings.EqualFold(cr.method, f.Method) {
		return false
	}
	gm := &ec.glob
	if cr.path.g != nil && !gm.match(cr.path, f.Path) {
		return false
	}
	if cr.host.g != nil && !gm.match(cr.host, f.Host) {
		return false
	}
	if cr.grpcSvc.g != nil && !gm.match(cr.grpcSvc, f.GRPCService) {
		return false
	}
	if cr.grpcMethod.g != nil && !gm.match(cr.grpcMethod, f.GRPCMethod) {
		return false
	}
	if len(cr.headers) > 0 {
		if f.Header == nil {
			return false
		}
		for i := range cr.headers {
			h := &cr.headers[i]
			v, ok := gm.header(f, h)
			if !ok || !gm.match(h.ref, v) {
				return false
			}
		}
	}
	if cr.stmt != nil && !ec.stmt.match(cr, f.Statement) {
		return false
	}
	if f.RedisProtected != "" {
		if cr.redisLit != f.RedisProtected {
			return false
		}
	} else if cr.redisCmd.g != nil && (f.RedisCommand == "" || !gm.match(cr.redisCmd, f.RedisCommand)) {
		return false
	}
	if cr.redisCat != 0 && f.RedisCategories&cr.redisCat == 0 {
		return false
	}
	if cr.redisKey.g != nil && !gm.matchAny(cr.redisKey, f.RedisKeys) {
		return false
	}
	return true
}

// routeKey is the ScopeRoute key for f: at most maxRouteKeyLen bytes,
// built without copying more of f than that.
func routeKey(f *Facts) string {
	switch f.Protocol {
	case ProtocolHTTP:
		return joinMax(maxRouteKeyLen, f.Method, " ", f.Path)
	case ProtocolGRPC:
		return joinMax(maxRouteKeyLen, "/", f.GRPCService, "/", f.GRPCMethod)
	case ProtocolPG:
		return StatementFingerprint(f.Statement)
	case ProtocolMySQL:
		return mysqllex.Fingerprint(f.Statement)
	case ProtocolRedis:
		// Unknown and invalid names share one route, so client words
		// never enter keyed state.
		if !f.RedisKnown {
			return "unknown"
		}
		return joinMax(maxRouteKeyLen, f.RedisCommand)
	}
	return ""
}

// joinMax returns the first n bytes of the concatenation of parts.
func joinMax(n int, parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		if b.Len()+len(p) >= n {
			b.WriteString(p[:n-b.Len()])
			break
		}
		b.WriteString(p)
	}
	return b.String()
}

// keyed returns the route/connection state for f (caller holds
// st.pool.mu); route is f's route key when cr is route-scoped.
func (cr *compiledRule) keyed(f *Facts, route string) *keyState {
	switch cr.scope {
	case ScopeRoute:
		return cr.st.routes.get(route)
	case ScopeConnection:
		return cr.st.conns.get(f.ConnID)
	}
	return nil
}

// routeOf returns f's route key when cr is route-scoped, computed before
// taking st.pool.mu so other connections are not held up by it.
func (cr *compiledRule) routeOf(f *Facts, ec *evalCtx) string {
	if cr.scope == ScopeRoute {
		return ec.routeKey(f)
	}
	return ""
}

func (cr *compiledRule) triggered(f *Facts, ec *evalCtx) bool {
	now := ec.now
	switch cr.trig {
	case TriggerAlways:
		return true
	case TriggerPercent:
		switch {
		case cr.percent <= 0:
			return false
		case cr.percent >= 100:
			return true
		}
		return cr.st.float64()*100 < cr.percent
	case TriggerHeader:
		if f.Header == nil {
			return false
		}
		_, ok := f.Header(cr.header)
		return ok
	case TriggerWindow:
		if cr.off <= 0 {
			return true
		}
		el := now.Sub(cr.st.created)
		if el < 0 {
			el = 0
		}
		return el%(cr.on+cr.off) < cr.on
	}
	// Counting triggers.
	var n uint64
	if cr.scope == ScopeRule {
		n = cr.st.count.Add(1)
	} else {
		route := cr.routeOf(f, ec)
		cr.st.pool.mu.Lock()
		k := cr.keyed(f, route)
		k.count++
		n = k.count
		cr.st.pool.mu.Unlock()
	}
	switch cr.trig {
	case TriggerEveryNth:
		return n%cr.n == 0
	case TriggerFirstN:
		return n <= cr.n
	case TriggerAfterN:
		return n > cr.n
	}
	return false
}

// rateLimited consumes a token from the bucket for f's scope. When over the
// limit it returns a copy of the action with Status and RetryAfterS set.
func (cr *compiledRule) rateLimited(a *RateLimitAction, f *Facts, ec *evalCtx) (*RateLimitAction, bool) {
	now := ec.now
	route := cr.routeOf(f, ec)
	var ok bool
	var wait time.Duration
	if cr.scope == ScopeRoute || cr.scope == ScopeConnection {
		cr.st.pool.mu.Lock()
		ok, wait = cr.keyed(f, route).bucket.take(now, a.Requests, a.Per.D())
		cr.st.pool.mu.Unlock()
	} else {
		cr.st.mu.Lock()
		ok, wait = cr.st.bucket.take(now, a.Requests, a.Per.D())
		cr.st.mu.Unlock()
	}
	if ok {
		return nil, false
	}
	out := *a
	if out.RetryAfterS == 0 {
		out.RetryAfterS = int(math.Ceil(wait.Seconds()))
		if out.RetryAfterS < 1 {
			out.RetryAfterS = 1
		}
	}
	return &out, true
}

// FaultOverrides are values parsed from a fault header (see
// ParseFaultHeader). Nil fields are absent.
type FaultOverrides struct {
	// Abort overrides abort.status (HTTP) or abort.code (gRPC).
	Abort *int
	// Delay overrides delay.ms.
	Delay *int
}

// ParseFaultHeader parses a fault header value such as "abort=503",
// "delay=2000" or "abort=503, delay=100". Keys are case-insensitive;
// unknown keys, malformed pairs and out-of-range numbers (abort outside
// 0..599, delay outside 0..3600000) are ignored. The last valid value of a
// key wins.
func ParseFaultHeader(v string) FaultOverrides {
	var o FaultOverrides
	if len(v) > 1024 {
		return o
	}
	for part := range strings.SplitSeq(v, ",") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "abort":
			if n >= 0 && n <= 599 {
				o.Abort = &n
			}
		case "delay":
			if n >= 0 && n <= maxMS {
				o.Delay = &n
			}
		}
	}
	return o
}

// apply returns a with the overrides applied to a copy of its params. An
// abort override is used as the HTTP status (100..599) or gRPC code
// (0..16) depending on protocol; values outside that range are ignored.
func (o FaultOverrides) apply(a Action, proto Protocol) Action {
	switch {
	case o.Abort != nil && a.Abort != nil:
		n := *o.Abort
		switch proto {
		case ProtocolHTTP:
			if n >= 100 && n <= 599 {
				ab := *a.Abort
				ab.Status = n
				a.Abort = &ab
			}
		case ProtocolGRPC:
			if n >= 0 && n <= 16 {
				ab := *a.Abort
				ab.Code = &n
				a.Abort = &ab
			}
		}
	case o.Delay != nil && a.Delay != nil:
		d := *a.Delay
		d.MS = *o.Delay
		a.Delay = &d
	}
	return a
}
