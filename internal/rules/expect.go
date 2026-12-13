package rules

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Bounds and defaults of the expect block.
const (
	// MaxExpectRules bounds Expect.Rules.
	MaxExpectRules = 256
	// MaxExpectProxies bounds Expect.Proxies.
	MaxExpectProxies = 64
	// MaxExpectLatency bounds ProxyExpect.MaxLatency.
	MaxExpectLatency = 4
	// MaxExpectCount is the largest min_fired, max_fired and
	// min_requests (2^53, so every value is exact in JSON).
	MaxExpectCount = 1 << 53
	// MaxExpectMinSamples is the largest min_samples.
	MaxExpectMinSamples = 1_000_000_000
	// DefaultExpectMinSamples is min_samples when the block and the proxy
	// entry leave it out: fewer requests cannot tell a 1% threshold from
	// noise.
	DefaultExpectMinSamples = 20
)

// Policies for an INCONCLUSIVE expectation verdict (Expect.Inconclusive).
const (
	// ExpectInconclusiveFail makes snag run fail (the default).
	ExpectInconclusiveFail = "fail"
	// ExpectInconclusivePass lets the run pass.
	ExpectInconclusivePass = "pass"
)

// The proxy protocols each kind of proxy check of the expect block can
// measure. Only http and grpc mark requests that failed because of the
// upstream: redis and mysql servers' error replies are ordinary results.
var (
	ExpectErrorRateProtocols = []Protocol{ProtocolHTTP, ProtocolGRPC}
	ExpectLatencyProtocols   = []Protocol{ProtocolHTTP, ProtocolGRPC, ProtocolRedis, ProtocolMySQL}
	// ExpectRequestProtocols count requests: min_requests and the fault
	// rates.
	ExpectRequestProtocols = []Protocol{ProtocolHTTP, ProtocolGRPC, ProtocolPG, ProtocolRedis, ProtocolMySQL}
)

// ProtocolList names protocols in prose, as in "http, grpc and redis".
func ProtocolList(ps []Protocol) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = string(p)
	}
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// latencyBoundsMS are the latency histogram bucket bounds of the event
// statistics; max_ms must be one of them.
var latencyBoundsMS = []int{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// LatencyBoundsMS returns the values max_ms accepts, in increasing order.
func LatencyBoundsMS() []int { return append([]int(nil), latencyBoundsMS...) }

// Expect is the top-level expect block: what "snag run" checks after the
// command exits. It is inert everywhere else. Optional numbers are
// pointers so that an explicit 0 is kept; no defaults are stored.
type Expect struct {
	// FailUnfired requires every rule that was enabled at any time
	// during the run to fire at least once.
	FailUnfired bool `yaml:"fail_unfired,omitempty" json:"fail_unfired,omitempty"`
	// Inconclusive is the policy for an INCONCLUSIVE verdict:
	// ExpectInconclusiveFail (default when empty) or ExpectInconclusivePass.
	Inconclusive string `yaml:"inconclusive,omitempty" json:"inconclusive,omitempty"`
	// MinSamples is the default number of requests (or latency
	// observations) a proxy rate or latency check needs before it can
	// pass or fail. Default DefaultExpectMinSamples.
	MinSamples *uint64 `yaml:"min_samples,omitempty" json:"min_samples,omitempty"`
	// Rules are per-rule fire count checks.
	Rules []RuleExpect `yaml:"rules,omitempty" json:"rules,omitempty"`
	// Proxies are per-proxy traffic checks.
	Proxies []ProxyExpect `yaml:"proxies,omitempty" json:"proxies,omitempty"`
}

// RuleExpect checks how often a rule fired during the whole run. Without
// MinFired and MaxFired the rule must fire at least once.
type RuleExpect struct {
	// Name is the rule; it need not exist when the run starts.
	Name string `yaml:"name" json:"name"`
	// Action, when set, counts only applications of this action.
	Action ActionKind `yaml:"action,omitempty" json:"action,omitempty"`
	// MinFired and MaxFired bound the count (inclusive).
	MinFired *uint64 `yaml:"min_fired,omitempty" json:"min_fired,omitempty"`
	MaxFired *uint64 `yaml:"max_fired,omitempty" json:"max_fired,omitempty"`
}

// ProxyExpect checks the traffic of one proxy during the whole run.
type ProxyExpect struct {
	// Name is the proxy; it need not exist when the run starts.
	Name string `yaml:"name" json:"name"`
	// MinRequests is the least number of requests the proxy must see
	// (http, grpc, pg, redis and mysql).
	MinRequests *uint64 `yaml:"min_requests,omitempty" json:"min_requests,omitempty"`
	// MinSamples overrides Expect.MinSamples for this proxy.
	MinSamples *uint64 `yaml:"min_samples,omitempty" json:"min_samples,omitempty"`
	// MaxErrorRate bounds the share of requests that failed because of
	// the upstream (http and grpc).
	MaxErrorRate *float64 `yaml:"max_error_rate,omitempty" json:"max_error_rate,omitempty"`
	// MinFaultRate and MaxFaultRate bound the share of requests that got
	// a fault (http, grpc, pg, redis and mysql).
	MinFaultRate *float64 `yaml:"min_fault_rate,omitempty" json:"min_fault_rate,omitempty"`
	MaxFaultRate *float64 `yaml:"max_fault_rate,omitempty" json:"max_fault_rate,omitempty"`
	// MaxLatency bounds latency quantiles (http, grpc, redis and mysql).
	MaxLatency []LatencyExpect `yaml:"max_latency,omitempty" json:"max_latency,omitempty"`
	// MaxRetryAfterViolations bounds the early retries the Retry-After
	// checker counted (http proxies covered by the retry_after block).
	MaxRetryAfterViolations *uint64 `yaml:"max_retry_after_violations,omitempty" json:"max_retry_after_violations,omitempty"`
	// MaxMockMisses bounds the requests no mock route answered (http
	// proxies with a mock block).
	MaxMockMisses *uint64 `yaml:"max_mock_misses,omitempty" json:"max_mock_misses,omitempty"`
}

// LatencyExpect requires the Quantile of request durations to be at most
// MaxMS milliseconds. Quantile is 0.5..0.999 with at most 3 decimals and
// MaxMS one of the latency histogram bounds (LatencyBoundsMS).
type LatencyExpect struct {
	Quantile float64 `yaml:"quantile" json:"quantile"`
	MaxMS    int     `yaml:"max_ms" json:"max_ms"`
}

// PerMille returns the quantile in thousandths (0.99 → 990) and whether
// the quantile has at most 3 decimals.
func (l LatencyExpect) PerMille() (int, bool) {
	q := l.Quantile * 1000
	if math.IsNaN(q) || math.IsInf(q, 0) || q < math.MinInt32 || q > math.MaxInt32 {
		return 0, false
	}
	r := math.Round(q)
	return int(r), math.Abs(q-r) < 1e-6
}

// InconclusivePolicy returns the effective inconclusive policy.
func (e *Expect) InconclusivePolicy() string {
	if e == nil || e.Inconclusive == "" {
		return ExpectInconclusiveFail
	}
	return e.Inconclusive
}

// MinSamplesFor returns the effective min_samples of proxy entry p (nil:
// the block default).
func (e *Expect) MinSamplesFor(p *ProxyExpect) uint64 {
	if p != nil && p.MinSamples != nil {
		return *p.MinSamples
	}
	if e != nil && e.MinSamples != nil {
		return *e.MinSamples
	}
	return DefaultExpectMinSamples
}

// DeepCopy returns a copy of the block that shares no memory with e.
func (e *Expect) DeepCopy() *Expect {
	if e == nil {
		return nil
	}
	out := *e
	out.MinSamples = clonePtr(e.MinSamples)
	if e.Rules != nil {
		out.Rules = make([]RuleExpect, len(e.Rules))
		for i, r := range e.Rules {
			r.MinFired = clonePtr(r.MinFired)
			r.MaxFired = clonePtr(r.MaxFired)
			out.Rules[i] = r
		}
	}
	if e.Proxies != nil {
		out.Proxies = make([]ProxyExpect, len(e.Proxies))
		for i, p := range e.Proxies {
			p.MinRequests = clonePtr(p.MinRequests)
			p.MinSamples = clonePtr(p.MinSamples)
			p.MaxErrorRate = clonePtr(p.MaxErrorRate)
			p.MinFaultRate = clonePtr(p.MinFaultRate)
			p.MaxFaultRate = clonePtr(p.MaxFaultRate)
			p.MaxRetryAfterViolations = clonePtr(p.MaxRetryAfterViolations)
			p.MaxMockMisses = clonePtr(p.MaxMockMisses)
			if p.MaxLatency != nil {
				p.MaxLatency = append([]LatencyExpect(nil), p.MaxLatency...)
			}
			out.Proxies[i] = p
		}
	}
	return &out
}

// validateExpect checks the syntax and ranges of the block. Names are not
// resolved: the command run under snag run may add rules and proxies.
func validateExpect(e *Expect, errs *ValidationErrors) {
	if e == nil {
		return
	}
	switch e.Inconclusive {
	case "", ExpectInconclusiveFail, ExpectInconclusivePass:
	default:
		errs.add("expect.inconclusive", "must be fail or pass")
	}
	checkMinSamples(errs, "expect.min_samples", e.MinSamples)
	if len(e.Rules) > MaxExpectRules {
		errs.addf("expect.rules", "at most %d entries are allowed", MaxExpectRules)
	}
	type ruleKey struct {
		name   string
		action ActionKind
	}
	seenRules := make(map[ruleKey]bool, len(e.Rules))
	for i := range e.Rules {
		r := &e.Rules[i]
		path := joinIndex("expect.rules", i)
		switch {
		case r.Name == "":
			errs.add(path+".name", "required")
		case !ValidName(r.Name):
			errs.add(path+".name", "invalid rule name (want [a-z0-9][a-z0-9-]{0,62})")
		}
		if r.Action != "" {
			if _, ok := actionByKind[r.Action]; !ok {
				errs.addf(path+".action", "unknown action %q (known: %s)", truncateQuoted(string(r.Action)), strings.Join(actionKindSet, ", "))
			} else if r.Action == KindProfile {
				// A profile never shows up as applied: it is expanded
				// into its latency and bandwidth actions.
				errs.add(path+".action", "a profile applies as latency and bandwidth actions and is never counted as profile; use action latency or bandwidth")
			}
		}
		checkCount(errs, path+".min_fired", r.MinFired)
		checkCount(errs, path+".max_fired", r.MaxFired)
		if r.MinFired != nil && r.MaxFired != nil && *r.MaxFired < *r.MinFired {
			errs.add(path+".max_fired", "must be >= min_fired")
		}
		k := ruleKey{r.Name, r.Action}
		if seenRules[k] {
			what := strconv.Quote(r.Name)
			if r.Action != "" {
				what += " with action " + strconv.Quote(string(r.Action))
			}
			errs.add(path, "duplicate entry for rule "+what)
		}
		seenRules[k] = true
	}
	if len(e.Proxies) > MaxExpectProxies {
		errs.addf("expect.proxies", "at most %d entries are allowed", MaxExpectProxies)
	}
	seenProxies := make(map[string]bool, len(e.Proxies))
	for i := range e.Proxies {
		p := &e.Proxies[i]
		path := joinIndex("expect.proxies", i)
		switch {
		case p.Name == "":
			errs.add(path+".name", "required")
		case !ValidName(p.Name):
			errs.add(path+".name", "invalid proxy name (want [a-z0-9][a-z0-9-]{0,62})")
		case seenProxies[p.Name]:
			errs.addf(path+".name", "duplicate proxy %q", p.Name)
		}
		seenProxies[p.Name] = true
		checkCount(errs, path+".min_requests", p.MinRequests)
		checkCount(errs, path+".max_retry_after_violations", p.MaxRetryAfterViolations)
		checkCount(errs, path+".max_mock_misses", p.MaxMockMisses)
		checkMinSamples(errs, path+".min_samples", p.MinSamples)
		checkRate(errs, path+".max_error_rate", p.MaxErrorRate)
		checkRate(errs, path+".min_fault_rate", p.MinFaultRate)
		checkRate(errs, path+".max_fault_rate", p.MaxFaultRate)
		if p.MinFaultRate != nil && p.MaxFaultRate != nil && *p.MaxFaultRate < *p.MinFaultRate {
			errs.add(path+".max_fault_rate", "must be >= min_fault_rate")
		}
		if len(p.MaxLatency) > MaxExpectLatency {
			errs.addf(path+".max_latency", "at most %d entries are allowed", MaxExpectLatency)
		}
		seenQ := make(map[int]bool, len(p.MaxLatency))
		for j, l := range p.MaxLatency {
			lp := joinIndex(path+".max_latency", j)
			pm, exact := l.PerMille()
			switch {
			case math.IsNaN(l.Quantile) || l.Quantile < 0.5 || l.Quantile > 0.999 || pm < 500 || pm > 999:
				errs.add(lp+".quantile", "must be 0.5..0.999")
			case !exact:
				errs.add(lp+".quantile", "at most 3 decimals are allowed")
			case seenQ[pm]:
				errs.add(lp+".quantile", "duplicate quantile")
			default:
				seenQ[pm] = true
			}
			if !isLatencyBound(l.MaxMS) {
				errs.add(lp+".max_ms", "must be one of "+latencyBoundsText())
			}
		}
	}
}

func checkMinSamples(errs *ValidationErrors, path string, v *uint64) {
	if v != nil && (*v < 1 || *v > MaxExpectMinSamples) {
		errs.addf(path, "must be 1..%d", MaxExpectMinSamples)
	}
}

func checkCount(errs *ValidationErrors, path string, v *uint64) {
	if v != nil && *v > MaxExpectCount {
		errs.addf(path, "must be 0..%d", uint64(MaxExpectCount))
	}
}

func checkRate(errs *ValidationErrors, path string, v *float64) {
	if v != nil && (math.IsNaN(*v) || *v < 0 || *v > 1) {
		errs.add(path, "must be 0..1")
	}
}

func isLatencyBound(ms int) bool {
	for _, b := range latencyBoundsMS {
		if b == ms {
			return true
		}
	}
	return false
}

func latencyBoundsText() string {
	parts := make([]string, len(latencyBoundsMS))
	for i, b := range latencyBoundsMS {
		parts[i] = strconv.Itoa(b)
	}
	return strings.Join(parts, ",")
}

// CheckExpectRefs checks the expect block against the proxies the config
// declares: a check that a proxy's protocol cannot measure is an error, and
// so is max_retry_after_violations on a proxy the retry_after block does
// not cover.
// Proxies that are not in the config are not checked (the command run
// under snag run may add them). It returns nil when there is nothing to
// report.
func CheckExpectRefs(c *Config) ValidationErrors {
	if c == nil || c.Expect == nil {
		return nil
	}
	protos := make(map[string]Protocol, len(c.Proxies))
	for _, p := range c.Proxies {
		protos[p.Name] = p.Protocol
	}
	var errs ValidationErrors
	for i := range c.Expect.Proxies {
		p := &c.Expect.Proxies[i]
		proto, ok := protos[p.Name]
		if !ok {
			continue
		}
		path := joinIndex("expect.proxies", i)
		if len(p.MaxLatency) > 0 && !slices.Contains(ExpectLatencyProtocols, proto) {
			errs.addf(path+".max_latency", "only %s proxies have this check (proxy %q is %s)", ProtocolList(ExpectLatencyProtocols), p.Name, proto)
		}
		if p.MaxErrorRate != nil && !slices.Contains(ExpectErrorRateProtocols, proto) {
			errs.addf(path+".max_error_rate", "only %s proxies report upstream errors (proxy %q is %s)", ProtocolList(ExpectErrorRateProtocols), p.Name, proto)
		}
		if !slices.Contains(ExpectRequestProtocols, proto) {
			msg := fmt.Sprintf("only %s proxies count requests (proxy %q is %s)", ProtocolList(ExpectRequestProtocols), p.Name, proto)
			if p.MinRequests != nil {
				errs.add(path+".min_requests", msg)
			}
			if p.MinFaultRate != nil {
				errs.add(path+".min_fault_rate", msg)
			}
			if p.MaxFaultRate != nil {
				errs.add(path+".max_fault_rate", msg)
			}
		}
		if p.MaxRetryAfterViolations != nil {
			switch {
			case proto != ProtocolHTTP:
				errs.addf(path+".max_retry_after_violations", "only http proxies have Retry-After (proxy %q is %s)", p.Name, proto)
			case !c.RetryAfter.Covers(p.Name):
				errs.addf(path+".max_retry_after_violations", "proxy %q is not covered by retry_after", p.Name)
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}
