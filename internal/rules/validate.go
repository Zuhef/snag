package rules

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/resp"
)

// Validation limits.
const (
	MaxProxies        = 256
	MaxRules          = 1024
	MaxActionsPerRule = 8
	MaxStatementLen   = 4096
	maxMS             = 3_600_000 // one hour
	maxBodyLen        = 1 << 20
	maxMessageLen     = 4096
	maxRedisMessage   = 512
	maxHeaderValueLen = 8192
	maxRetryAfterS    = 86_400
	maxWindow         = 24 * time.Hour
	maxCount          = 1 << 53
	maxLogBodyBytes   = 64 << 20
	maxConns          = 1_000_000
	maxKbps           = 100_000_000 // 100 Gbps
	maxChunkBytes     = 1 << 20
)

// Rule TTL limits. A rule's ttl must be MinRuleTTL..MaxRuleTTL; a deadline
// the engine is asked to write may be at most MaxRuleTTL (plus one second
// of slack) ahead of its clock.
const (
	MinRuleTTL = 10 * time.Millisecond
	MaxRuleTTL = 168 * time.Hour
)

// Panic TTL limits (timed panic mode).
const (
	MinPanicTTL = 10 * time.Millisecond
	MaxPanicTTL = 24 * time.Hour
)

// expiresAtInRange reports whether a rule deadline lies in the years
// 2000..9999.
func expiresAtInRange(t time.Time) bool {
	y := t.UTC().Year()
	return y >= 2000 && y <= 9999
}

// FieldError is one validation problem. Field is a path such as
// "rules[2].actions[0].abort.status" ("" for document-level problems).
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"error"`
}

// Error implements error.
func (e FieldError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

// ValidationErrors collects every problem found in a document. Load,
// Parse, Validate and Compile return it (as error) on failure; use
// errors.As to get the list.
type ValidationErrors []FieldError

// Error joins all problems with "; ".
func (v ValidationErrors) Error() string {
	parts := make([]string, len(v))
	for i, e := range v {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

func (v *ValidationErrors) add(field, msg string) {
	*v = append(*v, FieldError{Field: field, Message: msg})
}

func (v *ValidationErrors) addf(field, format string, args ...any) {
	v.add(field, fmt.Sprintf(format, args...))
}

func fieldErr(field, msg string) error {
	return ValidationErrors{{Field: field, Message: msg}}
}

var (
	nameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	sqlstateRe  = regexp.MustCompile(`^[0-9A-Z]{5}$`)
	redisCodeRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
)

// ValidName reports whether s is a valid proxy or rule name:
// [a-z0-9][a-z0-9-]{0,62}.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Validate checks the whole config and returns ValidationErrors listing
// every problem, or nil. It does not modify the config; run ApplyDefaults
// first (Load and Parse do).
func (c *Config) Validate() error {
	if c == nil {
		return fieldErr("", "config is nil")
	}
	var errs ValidationErrors
	if c.Version != 1 {
		errs.add("version", "must be 1")
	}
	if c.API.Listen != "" {
		if _, _, msg := checkHostPort(c.API.Listen, true); msg != "" {
			errs.add("api.listen", msg)
		}
	}
	if c.Log.MaxBodyBytes < 0 || c.Log.MaxBodyBytes > maxLogBodyBytes {
		errs.addf("log.max_body_bytes", "must be 0..%d", maxLogBodyBytes)
	}
	if len(c.Proxies) > MaxProxies {
		errs.addf("proxies", "at most %d proxies are allowed", MaxProxies)
	}
	proxies := make(map[string]*ProxySpec, len(c.Proxies))
	for i := range c.Proxies {
		p := &c.Proxies[i]
		path := joinIndex("proxies", i)
		validateProxy(path, p, &errs)
		if p.Name != "" {
			if _, dup := proxies[p.Name]; dup {
				errs.addf(path+".name", "duplicate proxy name %q", p.Name)
			} else {
				proxies[p.Name] = p
			}
		}
	}
	if len(c.Rules) > MaxRules {
		errs.addf("rules", "at most %d rules are allowed", MaxRules)
	}
	seen := make(map[string]bool, len(c.Rules))
	for i := range c.Rules {
		r := &c.Rules[i]
		path := joinIndex("rules", i)
		validateRule(path, r, proxies, &errs)
		if r.Name != "" {
			if seen[r.Name] {
				errs.addf(path+".name", "duplicate rule name %q", r.Name)
			}
			seen[r.Name] = true
		}
	}
	validateBudgets(c, &errs)
	validateExpect(c.Expect, &errs)
	validateRetryAfter(c.RetryAfter, proxies, &errs)
	validateScenarios(c, proxies, &errs)
	validateMocks(c, &errs)
	validateCaptures(c, proxies, &errs)
	validateOTel(c, &errs)
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// checkHostPort parses host:port. It fails closed: an empty host is an
// error (callers normalize ":port" first). Port 0 is allowed for listen
// addresses only.
func checkHostPort(addr string, listen bool) (host string, port int, msg string) {
	if addr == "" {
		return "", 0, "required"
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, "must be host:port"
	}
	if h == "" {
		return "", 0, "host is required (a bare \":port\" is normalized to 127.0.0.1:port on load)"
	}
	if strings.ContainsAny(h, " \t\r\n/") {
		return "", 0, "invalid host"
	}
	n, err := strconv.Atoi(p)
	lo := 1
	if listen {
		lo = 0
	}
	if err != nil || n < lo || n > 65535 {
		return "", 0, fmt.Sprintf("port must be %d..65535", lo)
	}
	return h, n, ""
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateProxy(path string, p *ProxySpec, errs *ValidationErrors) {
	if !ValidName(p.Name) {
		errs.add(path+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
	}
	if protoBit(p.Protocol) == 0 {
		errs.addf(path+".protocol", "must be one of %s (got %q)", protocolNames(), p.Protocol)
	}
	if host, _, msg := checkHostPort(p.Listen, true); msg != "" {
		errs.add(path+".listen", msg)
	} else if !IsLoopbackHost(host) && !p.AllowRemote {
		errs.addf(path+".listen", "%q is not a loopback address; set allow_remote: true to listen on it", host)
	}
	if _, _, msg := checkHostPort(p.Upstream, false); msg != "" && !(p.Upstream == "" && p.Protocol == ProtocolHTTP && p.Mock != nil) {
		errs.add(path+".upstream", msg)
	}
	if p.MaxConns < 0 || p.MaxConns > maxConns {
		errs.addf(path+".max_conns", "must be 0..%d (0 = unlimited)", maxConns)
	}
	if t := p.TLS; t != nil {
		if !t.Upstream && (t.ServerName != "" || t.CAFile != "" || t.InsecureSkipVerify) {
			errs.add(path+".tls.upstream", "must be true when server_name, ca_file or insecure_skip_verify is set")
		}
		if strings.ContainsAny(t.ServerName, " \t\r\n/") {
			errs.add(path+".tls.server_name", "invalid server name")
		}
	}
	if p.PG != nil {
		if p.Protocol != ProtocolPG {
			errs.add(path+".pg", "only valid for protocol pg")
		}
		switch p.PG.ClientTLS {
		case "", ClientTLSDeny, ClientTLSPassthrough, ClientTLSTerminate:
		default:
			errs.addf(path+".pg.client_tls", "must be deny, passthrough or terminate (got %q)", p.PG.ClientTLS)
		}
		if p.PG.ClientTLS == ClientTLSPassthrough && p.TLS != nil && p.TLS.Upstream {
			errs.add(path+".tls.upstream", "cannot be combined with pg.client_tls: passthrough")
		}
	}
	if p.MySQL != nil {
		if p.Protocol != ProtocolMySQL {
			errs.add(path+".mysql", "only valid for protocol mysql")
		}
		switch p.MySQL.ClientTLS {
		case "", ClientTLSDeny, ClientTLSPassthrough:
		case ClientTLSTerminate:
			if p.TLS == nil || !p.TLS.Upstream {
				errs.add(path+".tls.upstream", "must be true with mysql.client_tls: terminate; a TLS client would send its password in cleartext over the plaintext upstream")
			}
		default:
			errs.addf(path+".mysql.client_tls", "must be deny, passthrough or terminate (got %q)", p.MySQL.ClientTLS)
		}
		if p.MySQL.ClientTLS == ClientTLSPassthrough && p.TLS != nil && p.TLS.Upstream {
			errs.add(path+".tls.upstream", "cannot be combined with mysql.client_tls: passthrough")
		}
	}
	validateClientTLS(path, p, errs)
}

// phaseNeed is a rule element's requirement: which protocols support it and
// which phase it needs ("" = any).
type phaseNeed struct {
	path   string
	protos protoSet
	phase  Phase
}

func validateRule(path string, r *Rule, proxies map[string]*ProxySpec, errs *ValidationErrors) {
	if !ValidName(r.Name) {
		errs.add(path+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
	}
	var target *ProxySpec
	switch {
	case r.Proxy == "":
		errs.add(path+".proxy", `required (a proxy name or "*")`)
	case r.Proxy == "*":
	default:
		if p, ok := proxies[r.Proxy]; ok {
			target = p
		} else {
			errs.addf(path+".proxy", "unknown proxy %q", r.Proxy)
		}
	}
	switch r.Scope {
	case "", ScopeRule, ScopeRoute, ScopeConnection:
	default:
		errs.addf(path+".scope", "must be rule, route or connection (got %q)", r.Scope)
	}
	if r.TTL != nil && (r.TTL.D() < MinRuleTTL || r.TTL.D() > MaxRuleTTL) {
		errs.add(path+".ttl", "must be 10ms..168h")
	}
	if r.ExpiresAt != nil && !expiresAtInRange(r.ExpiresAt.Time()) {
		errs.add(path+".expires_at", "out of range")
	}

	var needs []phaseNeed
	needs = append(needs, validateMatch(path+".match", &r.Match, errs)...)
	needs = append(needs, validateTrigger(path+".trigger", &r.Trigger, errs)...)

	if len(r.Actions) == 0 || len(r.Actions) > MaxActionsPerRule {
		errs.addf(path+".actions", "must have 1..%d actions", MaxActionsPerRule)
	}
	var targetProto Protocol
	if target != nil {
		targetProto = target.Protocol
	}
	rateLimits := 0
	var rulePhase Phase
	phaseFrom := ""
	for j := range r.Actions {
		a := &r.Actions[j]
		apath := joinIndex(path+".actions", j)
		if n := a.setCount(); n != 1 {
			errs.addf(apath, "must have exactly one action key (got %d)", n)
			continue
		}
		kind := a.Kind()
		kpath := apath + "." + string(kind)
		validateActionParams(kpath, a, targetProto, r.Proxy == "*", errs)
		if kind == KindRateLimit {
			rateLimits++
			if rateLimits > 1 {
				errs.add(kpath, "at most one rate_limit action per rule")
			}
		}
		ph := a.Phase()
		if ph == "" {
			continue // an error action with an invalid phase; already reported
		}
		if rulePhase == "" {
			rulePhase, phaseFrom = ph, apath
		} else if ph != rulePhase {
			errs.addf(kpath, "runs in phase %s but %s runs in phase %s; all actions of a rule must share one phase (split it into separate rules)",
				ph, phaseFrom, rulePhase)
		}
		needs = append(needs, phaseNeed{path: kpath, protos: kind.protoSet(a)})
	}

	if rulePhase != "" {
		for _, n := range needs {
			if n.phase != "" && n.phase != rulePhase {
				errs.addf(n.path, "needs phase %s, but the rule's actions run in phase %s", n.phase, rulePhase)
			}
		}
		if (r.Scope == ScopeRoute) && rulePhase != PhaseRequest && rulePhase != PhaseStatement && rulePhase != PhaseCommand {
			errs.addf(path+".scope", "route scope needs request, statement or command phase actions (rule runs in phase %s)", rulePhase)
		}
	}
	validateRedisCommandActions(path, r, errs)

	if target != nil && protoBit(target.Protocol) != 0 {
		for _, n := range needs {
			if n.protos != 0 && !n.protos.has(target.Protocol) {
				errs.addf(n.path, "not supported for protocol %s (proxy %q); supported: %s", target.Protocol, target.Name, n.protos)
			}
		}
		if target.Protocol == ProtocolPG && target.PG != nil && target.PG.ClientTLS == ClientTLSPassthrough &&
			rulePhase != "" && rulePhase != PhaseConn {
			errs.addf(path+".actions", "proxy %q uses pg.client_tls: passthrough; only connection-phase actions are allowed", target.Name)
		}
		if target.Protocol == ProtocolMySQL && target.MySQL != nil && target.MySQL.ClientTLS == ClientTLSPassthrough &&
			rulePhase != "" && rulePhase != PhaseConn {
			errs.addf(path+".actions", "proxy %q uses mysql.client_tls: passthrough; only connection-phase actions are allowed", target.Name)
		}
	} else if r.Proxy == "*" {
		set := allProtocols
		for _, n := range needs {
			if n.protos != 0 {
				set &= n.protos
			}
		}
		if set == 0 {
			errs.add(path, "no protocol supports this combination of match, trigger and actions")
		}
	}
}

func validateMatch(path string, m *Match, errs *ValidationErrors) []phaseNeed {
	var needs []phaseNeed
	http := setOf(ProtocolHTTP)
	if m.Method != "" {
		if !isToken(m.Method) {
			errs.add(path+".method", "must be an HTTP method token")
		}
		needs = append(needs, phaseNeed{path + ".method", http, PhaseRequest})
	}
	globField := func(name, v string, protos protoSet) {
		if v == "" {
			return
		}
		if _, err := CompileGlob(v, false); err != nil {
			errs.add(path+"."+name, err.Error())
		}
		needs = append(needs, phaseNeed{path + "." + name, protos, PhaseRequest})
	}
	globField("path", m.Path, http)
	globField("host", m.Host, http)
	globField("grpc_service", m.GRPCService, setOf(ProtocolGRPC))
	globField("grpc_method", m.GRPCMethod, setOf(ProtocolGRPC))
	if len(m.Headers) > 0 {
		if len(m.Headers) > MaxMatchHeaders {
			errs.addf(path+".headers", "at most %d headers per rule", MaxMatchHeaders)
		}
		for _, name := range sortedKeys(m.Headers) {
			hp := joinKey(path+".headers", name)
			if !isToken(name) {
				errs.add(hp, "invalid header name")
			}
			if _, err := CompileGlob(m.Headers[name], false); err != nil {
				errs.add(hp, err.Error())
			}
		}
		needs = append(needs, phaseNeed{path + ".headers", setOf(ProtocolHTTP, ProtocolGRPC), PhaseRequest})
	}
	if m.Statement != "" {
		// Syntax and cost are checked once per distinct pattern by
		// validateStatements.
		if len(m.Statement) > MaxStatementLen {
			errs.addf(path+".statement", "longer than %d bytes", MaxStatementLen)
		}
		needs = append(needs, phaseNeed{path + ".statement", setOf(ProtocolPG, ProtocolMySQL), PhaseStatement})
	}
	redis := func(name string) {
		needs = append(needs, phaseNeed{path + "." + name, setOf(ProtocolRedis), PhaseCommand})
	}
	if m.RedisCommand != "" {
		if _, err := CompileGlob(m.RedisCommand, true); err != nil {
			errs.add(path+".redis_command", err.Error())
		} else if !redisNameText(m.RedisCommand) {
			errs.add(path+".redis_command", "must be ASCII without spaces or control characters, as Redis command names are")
		}
		redis("redis_command")
	}
	if m.RedisKey != "" {
		if _, err := CompileGlob(m.RedisKey, false); err != nil {
			errs.add(path+".redis_key", err.Error())
		}
		redis("redis_key")
	}
	if m.RedisCategory != "" {
		if _, ok := resp.CategoryByName(m.RedisCategory); !ok {
			if c := strings.TrimPrefix(m.RedisCategory, "@"); c != m.RedisCategory {
				errs.add(path+".redis_category", `write the category without "@"`)
			} else {
				errs.addf(path+".redis_category", "unknown Redis ACL category %q (known: %s)", c, strings.Join(resp.Categories(), ", "))
			}
		}
		redis("redis_category")
	}
	if m.Direction != "" {
		if !validDirection(m.Direction) {
			errs.addf(path+".direction", "must be up, down or both (got %q)", m.Direction)
		}
		needs = append(needs, phaseNeed{path + ".direction", allProtocols, PhaseConn})
	}
	return needs
}

func validateTrigger(path string, t *Trigger, errs *ValidationErrors) []phaseNeed {
	if n := t.setCount(); n > 1 {
		errs.addf(path, "exactly one trigger kind may be set (got %d)", n)
		return nil
	}
	switch {
	case t.Always != nil:
		if !*t.Always {
			errs.add(path+".always", "must be true (omit the trigger to fire always)")
		}
	case t.Percent != nil:
		if p := *t.Percent; math.IsNaN(p) || p < 0 || p > 100 {
			errs.add(path+".percent", "must be 0..100")
		}
	case t.EveryNth != nil:
		if n := *t.EveryNth; n < 1 || n > maxCount {
			errs.add(path+".every_nth", "must be >= 1")
		}
	case t.FirstN != nil:
		if n := *t.FirstN; n < 1 || n > maxCount {
			errs.add(path+".first_n", "must be >= 1")
		}
	case t.AfterN != nil:
		if n := *t.AfterN; n < 0 || n > maxCount {
			errs.add(path+".after_n", "must be >= 0")
		}
	case t.Header != nil:
		if h := *t.Header; h == "" || len(h) > 256 || !isToken(h) {
			errs.add(path+".header", "must be a valid header name")
		} else if reservedTriggerHeader(h) {
			errs.addf(path+".header", "%q is a protocol header; trigger headers are stripped from every request, so use a custom name such as x-snag-fault", h)
		}
		return []phaseNeed{{path + ".header", setOf(ProtocolHTTP, ProtocolGRPC), PhaseRequest}}
	case t.Window != nil:
		w := t.Window
		if w.On.D() <= 0 || w.On.D() > maxWindow {
			errs.add(path+".window.on", "must be > 0 and <= 24h")
		}
		if w.Off.D() < 0 || w.Off.D() > maxWindow {
			errs.add(path+".window.off", "must be >= 0 and <= 24h")
		}
	}
	return nil
}

// reservedTriggerHeaders are headers that carry HTTP/1.1, HTTP/2 or gRPC
// framing and routing. Adapters strip trigger headers from every forwarded
// request, so using one of these as a trigger would break all traffic on
// the proxy.
var reservedTriggerHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"keep-alive": true, "proxy-connection": true, "te": true, "trailer": true, "upgrade": true,
	"content-type": true, "content-encoding": true, "expect": true,
}

func reservedTriggerHeader(h string) bool {
	h = strings.ToLower(h)
	return reservedTriggerHeaders[h] || strings.HasPrefix(h, "grpc-")
}

func validDirection(d Direction) bool {
	switch d {
	case DirectionUp, DirectionDown, DirectionBoth:
		return true
	}
	return false
}

func validDist(d Distribution) bool {
	switch d {
	case "", DistUniform, DistNormal:
		return true
	}
	return false
}

func checkRangeInt(errs *ValidationErrors, path string, v, lo, hi int64) {
	if v < lo || v > hi {
		errs.addf(path, "must be %d..%d", lo, hi)
	}
}

func checkRangeFloat(errs *ValidationErrors, path string, v, lo, hi float64) {
	if math.IsNaN(v) || v < lo || v > hi {
		errs.addf(path, "must be %g..%g", lo, hi)
	}
}

func checkDirection(errs *ValidationErrors, path string, d Direction) {
	if d != "" && !validDirection(d) {
		errs.addf(path, "must be up, down or both (got %q)", d)
	}
}

func checkDist(errs *ValidationErrors, path string, d Distribution) {
	if !validDist(d) {
		errs.addf(path, "must be uniform or normal (got %q)", d)
	}
}

func checkHeaderMap(errs *ValidationErrors, path string, m map[string]string) {
	for _, k := range sortedKeys(m) {
		hp := joinKey(path, k)
		if !isToken(k) {
			errs.add(hp, "invalid header name")
		}
		if v := m[k]; len(v) > maxHeaderValueLen || strings.ContainsAny(v, "\r\n\x00") {
			errs.add(hp, "invalid header value")
		}
	}
}

func checkHeaderList(errs *ValidationErrors, path string, l []string) {
	for i, k := range l {
		if !isToken(k) {
			errs.add(joinIndex(path, i), "invalid header name")
		}
	}
}

func validateActionParams(path string, a *Action, target Protocol, wildcard bool, errs *ValidationErrors) {
	if validateSSEAction(path, a, errs) {
		return
	}
	switch {
	case a.Latency != nil:
		p := a.Latency
		checkRangeFloat(errs, path+".ms", p.MS, 0, maxMS)
		checkRangeFloat(errs, path+".jitter_ms", p.JitterMS, 0, maxMS)
		checkDist(errs, path+".dist", p.Dist)
		checkDirection(errs, path+".direction", p.Direction)
	case a.Bandwidth != nil:
		p := a.Bandwidth
		if math.IsNaN(p.Kbps) || p.Kbps <= 0 || p.Kbps > maxKbps {
			errs.addf(path+".kbps", "must be > 0 and <= %d", maxKbps)
		}
		checkDirection(errs, path+".direction", p.Direction)
	case a.Slicer != nil:
		p := a.Slicer
		checkRangeInt(errs, path+".avg_bytes", int64(p.AvgBytes), 1, maxChunkBytes)
		if p.VarBytes < 0 || p.VarBytes > p.AvgBytes {
			errs.add(path+".var_bytes", "must be 0..avg_bytes")
		}
		checkRangeInt(errs, path+".delay_us", int64(p.DelayUS), 0, maxMS*1000)
	case a.Stall != nil:
		checkRangeInt(errs, path+".after_ms", int64(a.Stall.AfterMS), 0, maxMS)
		checkRangeInt(errs, path+".close_after_ms", int64(a.Stall.CloseAfterMS), 0, maxMS)
	case a.ResetPeer != nil:
		checkRangeInt(errs, path+".after_ms", int64(a.ResetPeer.AfterMS), 0, maxMS)
	case a.SlowClose != nil:
		checkRangeInt(errs, path+".ms", int64(a.SlowClose.MS), 0, maxMS)
	case a.LimitData != nil:
		checkRangeInt(errs, path+".bytes", a.LimitData.Bytes, 0, math.MaxInt64)
		checkDirection(errs, path+".direction", a.LimitData.Direction)
	case a.CorruptBytes != nil:
		checkRangeFloat(errs, path+".percent", a.CorruptBytes.Percent, 0, 100)
		checkDirection(errs, path+".direction", a.CorruptBytes.Direction)
	case a.AcceptDelay != nil:
		checkRangeInt(errs, path+".ms", int64(a.AcceptDelay.MS), 0, maxMS)
	case a.Profile != nil:
		if _, ok := presets.Network(a.Profile.Name); !ok {
			errs.addf(path+".name", "unknown network profile %q (known: %s)", a.Profile.Name, networkNames())
		}
	case a.Delay != nil:
		checkRangeInt(errs, path+".ms", int64(a.Delay.MS), 0, maxMS)
		checkRangeInt(errs, path+".jitter_ms", int64(a.Delay.JitterMS), 0, maxMS)
		checkDist(errs, path+".dist", a.Delay.Dist)
	case a.Abort != nil:
		p := a.Abort
		switch {
		case target == ProtocolHTTP && p.Status == 0:
			errs.add(path+".status", "required for http (100..599)")
		case target == ProtocolGRPC && p.Code == nil:
			errs.add(path+".code", "required for grpc (0..16)")
		case wildcard && p.Status == 0 && p.Code == nil:
			errs.add(path, "set status (http) and/or code (grpc)")
		}
		if p.Status != 0 {
			checkRangeInt(errs, path+".status", int64(p.Status), 100, 599)
		}
		if p.Code != nil {
			checkRangeInt(errs, path+".code", int64(*p.Code), 0, 16)
		}
		if len(p.Body) > maxBodyLen {
			errs.addf(path+".body", "longer than %d bytes", maxBodyLen)
		}
		if len(p.Message) > maxMessageLen || strings.ContainsAny(p.Message, "\r\n\x00") {
			errs.addf(path+".message", "must be at most %d bytes without line breaks", maxMessageLen)
		}
		if p.ContentType != "" && (len(p.ContentType) > 256 || strings.ContainsAny(p.ContentType, "\r\n\x00")) {
			errs.add(path+".content_type", "invalid content type")
		}
		checkHeaderMap(errs, path+".headers", p.Headers)
		checkRangeInt(errs, path+".retry_after_s", int64(p.RetryAfterS), 0, maxRetryAfterS)
	case a.RateLimit != nil:
		p := a.RateLimit
		checkRangeInt(errs, path+".requests", int64(p.Requests), 1, 1_000_000_000)
		if p.Per.D() <= 0 || p.Per.D() > maxWindow {
			errs.add(path+".per", "must be > 0 and <= 24h")
		}
		if p.Status != 0 {
			checkRangeInt(errs, path+".status", int64(p.Status), 100, 599)
		}
		checkRangeInt(errs, path+".retry_after_s", int64(p.RetryAfterS), 0, maxRetryAfterS)
	case a.DelayBody != nil:
		checkRangeInt(errs, path+".after_bytes", a.DelayBody.AfterBytes, 0, math.MaxInt64)
		checkRangeInt(errs, path+".ms", int64(a.DelayBody.MS), 0, maxMS)
	case a.Truncate != nil:
		p := a.Truncate
		switch {
		case (p.Fraction == nil) == (p.Bytes == nil):
			errs.add(path, "set exactly one of fraction and bytes")
		case p.Fraction != nil:
			if f := *p.Fraction; math.IsNaN(f) || f < 0 || f >= 1 {
				errs.add(path+".fraction", "must be >= 0 and < 1")
			}
		case p.Bytes != nil:
			checkRangeInt(errs, path+".bytes", *p.Bytes, 0, math.MaxInt64)
		}
	case a.CorruptBody != nil:
		checkRangeFloat(errs, path+".percent_bytes", a.CorruptBody.PercentBytes, 0, 100)
	case a.JSONMutate != nil:
		p := a.JSONMutate
		if len(p.Set) == 0 && len(p.Delete) == 0 {
			errs.add(path, "set or delete is required")
		}
		for _, k := range sortedKeys(p.Set) {
			if _, err := ParseJSONPath(k); err != nil {
				errs.add(joinKey(path+".set", k), "invalid path: "+err.Error())
			}
		}
		for i, k := range p.Delete {
			if _, err := ParseJSONPath(k); err != nil {
				errs.add(joinIndex(path+".delete", i), "invalid path: "+err.Error())
			}
		}
	case a.SetHeaders != nil:
		p := a.SetHeaders
		if len(p.Request) == 0 && len(p.Response) == 0 {
			errs.add(path, "request or response is required")
		}
		checkHeaderMap(errs, path+".request", p.Request)
		checkHeaderMap(errs, path+".response", p.Response)
	case a.RemoveHeaders != nil:
		p := a.RemoveHeaders
		if len(p.Request) == 0 && len(p.Response) == 0 {
			errs.add(path, "request or response is required")
		}
		checkHeaderList(errs, path+".request", p.Request)
		checkHeaderList(errs, path+".response", p.Response)
	case a.Deadline != nil:
		checkRangeInt(errs, path+".ms", int64(a.Deadline.MS), 0, maxMS)
	case a.PGError != nil:
		p := a.PGError
		var pre presets.PGPreset
		if p.Preset != "" {
			var ok bool
			if pre, ok = presets.PG(p.Preset); !ok {
				errs.addf(path+".preset", "unknown pg preset %q", p.Preset)
			}
		}
		code := p.SQLState
		if code == "" {
			code = pre.SQLState
		}
		switch {
		case code == "":
			errs.add(path+".sqlstate", "required (or set preset)")
		case !sqlstateRe.MatchString(code):
			errs.add(path+".sqlstate", "must be 5 characters [0-9A-Z]")
		}
		switch p.Severity {
		case "", SeverityError, SeverityFatal:
		default:
			errs.addf(path+".severity", "must be ERROR or FATAL (got %q)", p.Severity)
		}
		switch p.Phase {
		case "", PhaseStatement, PhaseStartup:
		default:
			errs.addf(path+".phase", "must be statement or startup (got %q)", p.Phase)
		}
		if len(p.Message) > maxMessageLen || strings.ContainsRune(p.Message, 0) {
			errs.addf(path+".message", "must be at most %d bytes without NUL", maxMessageLen)
		}
	case a.PGDelay != nil:
		checkRangeInt(errs, path+".ms", int64(a.PGDelay.MS), 0, maxMS)
		checkRangeInt(errs, path+".jitter_ms", int64(a.PGDelay.JitterMS), 0, maxMS)
	case a.RedisError != nil:
		p := a.RedisError
		switch {
		case p.Code == "":
		case !redisCodeRe.MatchString(p.Code):
			errs.add(path+".code", "must be an upper-case error prefix such as READONLY (A-Z, 0-9, _; at most 32)")
		case p.Code == "MOVED" || p.Code == "ASK":
			errs.add(path+".code", "MOVED and ASK are cluster redirections; snag proxies standalone Redis")
		}
		if !redisText(p.Message) {
			errs.addf(path+".message", "must be at most %d bytes of text without control characters", maxRedisMessage)
		}
		switch p.Phase {
		case "", PhaseCommand, PhaseStartup:
		default:
			errs.addf(path+".phase", "must be command or startup (got %q)", p.Phase)
		}
		if p.Preset != "" {
			if _, ok := presets.Redis(p.Preset); !ok {
				errs.addf(path+".preset", "unknown redis preset %q", p.Preset)
			}
		}
	case a.RedisDelay != nil:
		checkRangeInt(errs, path+".ms", int64(a.RedisDelay.MS), 0, maxMS)
		checkRangeInt(errs, path+".jitter_ms", int64(a.RedisDelay.JitterMS), 0, maxMS)
	case a.MySQLError != nil:
		// Only errors the relay can raise with SIGNAL: 65535 marks MariaDB
		// progress reports, and SQLSTATE classes 00 and 01 are not errors.
		p := a.MySQLError
		var pre presets.MySQLPreset
		if p.Preset != "" {
			var ok bool
			if pre, ok = presets.MySQL(p.Preset); !ok {
				errs.addf(path+".preset", "unknown mysql preset %q", p.Preset)
			}
		}
		switch {
		case p.Errno == 0 && pre.Errno == 0:
			errs.add(path+".errno", "required (or set preset)")
		case p.Errno == 0:
		case p.Errno < 1 || p.Errno > 65534:
			errs.add(path+".errno", "must be 1..65534")
		case p.Errno >= 2000 && p.Errno <= 2999:
			errs.add(path+".errno", "2000-2999 are client library errors that a server never sends; use mysql_terminate for a lost connection (2013)")
		}
		switch p.Phase {
		case "", PhaseStatement, PhaseStartup:
		default:
			errs.addf(path+".phase", "must be statement or startup (got %q)", p.Phase)
		}
		startup := mysqlErrorPhase(p) == PhaseStartup
		switch {
		case p.SQLState == "":
		case startup:
			errs.add(path+".sqlstate", "an ERR sent before the handshake carries no SQLSTATE")
		case !sqlstateRe.MatchString(p.SQLState):
			errs.add(path+".sqlstate", "must be 5 characters [0-9A-Z]")
		case p.SQLState[:2] == "00" || p.SQLState[:2] == "01":
			errs.add(path+".sqlstate", "class 00 is success and class 01 a warning; neither is an error")
		}
		if startup && p.Rollback != nil {
			errs.add(path+".rollback", "only valid with phase statement")
		}
		if startup && p.Close != nil {
			errs.add(path+".close", "only valid with phase statement")
		}
		if !redisText(p.Message) {
			errs.addf(path+".message", "must be at most %d bytes of text without control characters", maxRedisMessage)
		}
	case a.MySQLDelay != nil:
		checkRangeInt(errs, path+".ms", int64(a.MySQLDelay.MS), 0, maxMS)
		checkRangeInt(errs, path+".jitter_ms", int64(a.MySQLDelay.JitterMS), 0, maxMS)
	}
}

// redisText reports whether s fits in a Redis error line: at most
// maxRedisMessage bytes of UTF-8 without C0 control bytes or DEL, so it
// can never end the line early. mysql_error messages follow the same rule.
func redisText(s string) bool {
	if len(s) > maxRedisMessage || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// redisNameText keeps redis_command to bytes 0x21-0x7E, so the folding glob and the ASCII literal checks agree.
func redisNameText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validateRedisCommandActions checks actions that only some commands can
// carry against a literal match.redis_command: redis_miss needs a command
// on the miss list, redis_watch_abort needs exec. Globs and unknown
// commands are settled per command at run time.
func validateRedisCommandActions(path string, r *Rule, errs *ValidationErrors) {
	cmd := r.Match.RedisCommand
	if cmd == "" || !globLiteral(cmd) {
		return
	}
	lit := asciiLower(cmd)
	for j := range r.Actions {
		a := &r.Actions[j]
		apath := joinIndex(path+".actions", j)
		switch {
		case a.RedisMiss != nil:
			if c := redisCommandEntry(lit); c != nil && !resp.MissAllowed(c, nil) {
				errs.addf(apath+".redis_miss", "%s is not a read-only command", lit)
			}
		case a.RedisWatchAbort != nil:
			if lit != "exec" {
				errs.add(apath+".redis_watch_abort", "redis_watch_abort applies only to exec")
			}
		}
	}
}

// redisCommandEntry returns the table entry of a lower-case command name
// as match.redis_command spells it ("get", "config|set"), or nil.
func redisCommandEntry(name string) *resp.Command {
	cmd, sub, ok := strings.Cut(name, "|")
	c := resp.Lookup([]byte(cmd))
	if c == nil || !ok {
		return c
	}
	return c.Sub([]byte(sub))
}

// globLiteral reports whether a glob has no wildcard ('*' or '?'); snag
// globs have no classes or escapes.
func globLiteral(p string) bool { return !strings.ContainsAny(p, "*?") }

// asciiLower lower-cases ASCII letters only, as Redis compares command
// names.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// pgErrorPhase resolves the phase of a pg_error: explicit, else preset
// (session -> statement), else statement. Invalid phases return "".
func pgErrorPhase(p *PGErrorAction) Phase {
	switch p.Phase {
	case PhaseStatement, PhaseStartup:
		return p.Phase
	case "":
	default:
		return ""
	}
	if pre, ok := presets.PG(p.Preset); ok && pre.Phase == presets.PGPhaseStartup {
		return PhaseStartup
	}
	return PhaseStatement
}

// redisErrorPhase resolves the phase of a redis_error: explicit, else
// preset, else command. Invalid phases return "".
func redisErrorPhase(p *RedisErrorAction) Phase {
	switch p.Phase {
	case PhaseCommand, PhaseStartup:
		return p.Phase
	case "":
	default:
		return ""
	}
	if pre, ok := presets.Redis(p.Preset); ok && pre.Phase == presets.RedisPhaseStartup {
		return PhaseStartup
	}
	return PhaseCommand
}

// mysqlErrorPhase resolves the phase of a mysql_error: explicit, else
// preset, else statement. Invalid phases return "".
func mysqlErrorPhase(p *MySQLErrorAction) Phase {
	switch p.Phase {
	case PhaseStatement, PhaseStartup:
		return p.Phase
	case "":
	default:
		return ""
	}
	if pre, ok := presets.MySQL(p.Preset); ok && pre.Phase == presets.MySQLPhaseStartup {
		return PhaseStartup
	}
	return PhaseStatement
}

// protocolNames lists Protocols for error messages.
func protocolNames() string {
	names := make([]string, len(Protocols))
	for i, p := range Protocols {
		names[i] = string(p)
	}
	return strings.Join(names, ", ")
}

func networkNames() string {
	var names []string
	for _, p := range presets.NetworkProfiles() {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}

// isToken reports whether s is an RFC 9110 token (header names, methods).
func isToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}
