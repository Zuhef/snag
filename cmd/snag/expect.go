package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Expectation verdicts.
const (
	verdictPass         = "PASS"
	verdictFail         = "FAIL"
	verdictInconclusive = "INCONCLUSIVE"
)

// Check kinds.
const (
	checkRuleFired   = "rule_fired"
	checkUnfired     = "unfired"
	checkMinRequests = "min_requests"
	checkErrorRate   = "error_rate"
	checkFaultRate   = "fault_rate"
	checkLatency     = "latency"
	checkRetryAfter  = "retry_after_violations"
)

// maxEverEnabled bounds the set of rule names snag run remembers as
// enabled at some point of the run.
const maxEverEnabled = 4096

// enabledSet records the name of every rule enabled in any committed
// config. The engine calls add with its lock held, so add only takes the
// set's own mutex and never blocks on anything else.
type enabledSet struct {
	mu       sync.Mutex
	names    map[string]struct{}
	overflow bool

	// armed gates addNames: snag run arms the set once the command can
	// send traffic and disarms it when the command has exited.
	armed bool
}

func newEnabledSet() *enabledSet { return &enabledSet{names: make(map[string]struct{})} }

// add records the enabled rules of cfg. Names starting with "_" are
// snag's own and never recorded.
func (s *enabledSet) add(cfg *rules.Config) {
	if cfg == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if !r.Enabled || strings.HasPrefix(r.Name, "_") {
			continue
		}
		if _, ok := s.names[r.Name]; ok {
			continue
		}
		if len(s.names) >= maxEverEnabled {
			s.overflow = true
			continue
		}
		s.names[r.Name] = struct{}{}
	}
}

// addNames records names, rules enabled in the rule set in force
// (engine.Options.OnEffective), while the set is armed. Names starting
// with "_" are snag's own and never recorded.
func (s *enabledSet) addNames(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.armed {
		return
	}
	for _, n := range names {
		if _, ok := s.names[n]; ok || strings.HasPrefix(n, "_") {
			continue
		}
		if len(s.names) >= maxEverEnabled {
			s.overflow = true
			continue
		}
		s.names[n] = struct{}{}
	}
}

// arm starts (on) or stops recording addNames calls.
func (s *enabledSet) arm(on bool) {
	s.mu.Lock()
	s.armed = on
	s.mu.Unlock()
}

// list returns the recorded names, sorted, and whether some were lost
// because the set was full.
func (s *enabledSet) list() ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.names)), s.overflow
}

// expectCheck is one evaluated expectation in the run report. Observed
// and Limit are JSON numbers (Observed is null when it is not known, or
// above the largest latency bucket).
type expectCheck struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	Action    string `json:"action,omitempty"`
	Verdict   string `json:"verdict"`
	Observed  any    `json:"observed"`
	Limit     any    `json:"limit"`
	Threshold string `json:"threshold"`
	Detail    string `json:"detail"`
}

// expectResult is the expectations section of the run report.
type expectResult struct {
	// Verdict is FAIL if any check failed, else INCONCLUSIVE if any
	// check was inconclusive, else PASS.
	Verdict string `json:"verdict"`
	// Inconclusive is the policy applied to an INCONCLUSIVE verdict.
	Inconclusive string        `json:"inconclusive"`
	Checks       []expectCheck `json:"checks"`
}

// expectInput is what evaluateExpect reads.
type expectInput struct {
	// expect is the block as it was when the run started (nil: none).
	expect *rules.Expect
	// lifetime holds the statistics of the whole run.
	lifetime events.Snapshot
	// enabled lists every rule enabled at some point; overflow reports
	// that the list is incomplete.
	enabled  []string
	overflow bool
	// protocols maps proxy names of the start and final configs to their
	// protocol.
	protocols map[string]rules.Protocol
}

// evaluateExpect evaluates the expect block against the run's lifetime
// statistics. It returns nil when there is nothing to check.
func evaluateExpect(in expectInput) *expectResult {
	e := in.expect
	if e == nil {
		return nil
	}
	res := &expectResult{Inconclusive: e.InconclusivePolicy(), Checks: []expectCheck{}}
	_, ruleOverflow := in.lifetime.Rules[events.OtherKey]
	for _, re := range e.Rules {
		res.Checks = append(res.Checks, ruleFiredCheck(re, in.lifetime.Rules, ruleOverflow))
	}
	if e.FailUnfired {
		for _, name := range slices.Sorted(slices.Values(in.enabled)) {
			if strings.HasPrefix(name, "_") {
				continue
			}
			res.Checks = append(res.Checks, unfiredCheck(name, in.lifetime.Rules, ruleOverflow))
		}
		if in.overflow {
			res.Checks = append(res.Checks, expectCheck{
				ID: "unfired:_overflow", Kind: checkUnfired, Target: "_overflow", Verdict: verdictInconclusive,
				Limit: maxEverEnabled, Threshold: "every enabled rule fired >= 1",
				Detail: fmt.Sprintf("more than %d rules were enabled during the run; the rest were not tracked", maxEverEnabled),
			})
		}
	}
	_, proxyOverflow := in.lifetime.Proxies[events.OtherKey]
	for i := range e.Proxies {
		pe := &e.Proxies[i]
		res.Checks = append(res.Checks, proxyChecks(e, pe, in, proxyOverflow)...)
	}
	if len(res.Checks) == 0 {
		return nil
	}
	res.Verdict = verdictPass
	for _, c := range res.Checks {
		switch c.Verdict {
		case verdictFail:
			res.Verdict = verdictFail
		case verdictInconclusive:
			if res.Verdict == verdictPass {
				res.Verdict = verdictInconclusive
			}
		}
	}
	return res
}

// ruleFiredCheck evaluates one rules entry. Without bounds the rule must
// fire at least once. Limit is the violated bound, else the minimum when
// there is one, else the maximum.
func ruleFiredCheck(re rules.RuleExpect, stats map[string]events.RuleStats, overflow bool) expectCheck {
	minF, maxF := re.MinFired, re.MaxFired
	if minF == nil && maxF == nil {
		one := uint64(1)
		minF = &one
	}
	c := expectCheck{ID: "rule:" + re.Name + ":fired", Kind: checkRuleFired, Target: re.Name, Action: string(re.Action)}
	if re.Action != "" {
		c.ID = "rule:" + re.Name + ":" + string(re.Action) + ":fired"
	}
	switch {
	case minF != nil && maxF != nil:
		c.Threshold = fmt.Sprintf("%d <= fired <= %d", *minF, *maxF)
	case minF != nil:
		c.Threshold = fmt.Sprintf("fired >= %d", *minF)
	default:
		c.Threshold = fmt.Sprintf("fired <= %d", *maxF)
	}
	if minF != nil {
		c.Limit = *minF
	} else {
		c.Limit = *maxF
	}
	st, ok := stats[re.Name]
	if !ok && overflow {
		c.Verdict = verdictInconclusive
		c.Detail = "rule statistics overflowed: the fires of this rule were counted under _other"
		return c
	}
	n := st.Fired
	if re.Action != "" {
		n = st.ByAction[string(re.Action)]
	}
	c.Observed = n
	c.Verdict = verdictPass
	switch {
	case minF != nil && n < *minF:
		c.Verdict = verdictFail
		c.Limit = *minF
		switch {
		case n > 0:
			c.Detail = fmt.Sprintf("fired %d times, fewer than %d", n, *minF)
		case re.Action != "":
			c.Detail = "rule never applied " + string(re.Action)
		default:
			c.Detail = "rule never fired"
		}
	case maxF != nil && n > *maxF:
		c.Verdict = verdictFail
		c.Limit = *maxF
		c.Detail = fmt.Sprintf("fired %d times, more than %d", n, *maxF)
	}
	return c
}

// unfiredCheck requires an ever-enabled rule to have fired.
func unfiredCheck(name string, stats map[string]events.RuleStats, overflow bool) expectCheck {
	c := expectCheck{ID: "unfired:" + name, Kind: checkUnfired, Target: name, Limit: uint64(1), Threshold: "fired >= 1"}
	st, ok := stats[name]
	if !ok && overflow {
		c.Verdict = verdictInconclusive
		c.Detail = "rule statistics overflowed: the fires of this rule were counted under _other"
		return c
	}
	c.Observed = st.Fired
	c.Verdict = verdictPass
	if st.Fired == 0 {
		c.Verdict = verdictFail
		c.Detail = "rule was enabled but never fired"
	}
	return c
}

// proxyChecks evaluates one proxies entry.
func proxyChecks(e *rules.Expect, pe *rules.ProxyExpect, in expectInput, overflow bool) []expectCheck {
	var out []expectCheck
	ps, present := in.lifetime.Proxies[pe.Name]
	unknownStats := !present && overflow
	proto, protoKnown := in.protocols[pe.Name]
	floor := e.MinSamplesFor(pe)
	id := func(s string) string { return "proxy:" + pe.Name + ":" + s }
	base := func(idSuffix, kind string) expectCheck {
		return expectCheck{ID: id(idSuffix), Kind: kind, Target: pe.Name}
	}
	const overflowDetail = "proxy statistics overflowed: the traffic of this proxy was counted under _other"
	tooFew := func(n uint64, what string) string {
		return fmt.Sprintf("only %d %s; at least %d needed (min_samples)", n, what, floor)
	}
	// noMeasure reports why the protocol cannot have this check, or "".
	noMeasure := func() string {
		if protoKnown && proto != rules.ProtocolHTTP && proto != rules.ProtocolGRPC {
			return fmt.Sprintf("not measured for %s proxies (only http and grpc)", proto)
		}
		return ""
	}
	// noRequests reports why the protocol counts no requests, or "".
	noRequests := func() string {
		if protoKnown && proto == rules.ProtocolTCP {
			return fmt.Sprintf("not measured for %s proxies (only http, grpc and pg count requests)", proto)
		}
		return ""
	}
	ratio := func(n uint64) any {
		if ps.Requests == 0 {
			return nil
		}
		return float64(n) / float64(ps.Requests)
	}

	if pe.MinRequests != nil {
		c := base("min_requests", checkMinRequests)
		c.Limit = *pe.MinRequests
		c.Threshold = fmt.Sprintf("requests >= %d", *pe.MinRequests)
		switch {
		case unknownStats:
			c.Verdict, c.Detail = verdictInconclusive, overflowDetail
		case noRequests() != "":
			c.Verdict, c.Detail = verdictInconclusive, noRequests()
		case ps.Requests >= *pe.MinRequests:
			c.Observed, c.Verdict = ps.Requests, verdictPass
		default:
			c.Observed, c.Verdict = ps.Requests, verdictFail
			c.Detail = fmt.Sprintf("%d requests, fewer than %d", ps.Requests, *pe.MinRequests)
		}
		out = append(out, c)
	}
	if pe.MaxErrorRate != nil {
		c := base("max_error_rate", checkErrorRate)
		limit := *pe.MaxErrorRate
		c.Limit = limit
		c.Threshold = "error rate <= " + fmtRate(limit)
		switch {
		case unknownStats:
			c.Verdict, c.Detail = verdictInconclusive, overflowDetail
		case noMeasure() != "":
			c.Verdict, c.Detail = verdictInconclusive, noMeasure()
		case ps.Requests < floor:
			c.Observed, c.Verdict, c.Detail = ratio(ps.RequestsWithErrors), verdictInconclusive, tooFew(ps.Requests, "requests")
		default:
			rate := float64(ps.RequestsWithErrors) / float64(ps.Requests)
			c.Observed, c.Verdict = rate, verdictPass
			if rate > limit {
				c.Verdict = verdictFail
				c.Detail = fmt.Sprintf("%d of %d requests failed because of the upstream", ps.RequestsWithErrors, ps.Requests)
			}
		}
		out = append(out, c)
	}
	faults := ps.Faults - min(ps.ConnFaults, ps.Faults)
	faultCheck := func(suffix string, limit float64, isMin bool) {
		c := base(suffix, checkFaultRate)
		c.Limit = limit
		if isMin {
			c.Threshold = "fault rate >= " + fmtRate(limit)
		} else {
			c.Threshold = "fault rate <= " + fmtRate(limit)
		}
		switch {
		case unknownStats:
			c.Verdict, c.Detail = verdictInconclusive, overflowDetail
		case noRequests() != "":
			c.Verdict, c.Detail = verdictInconclusive, noRequests()
		case ps.Requests < floor:
			c.Observed, c.Verdict, c.Detail = ratio(faults), verdictInconclusive, tooFew(ps.Requests, "requests")
		default:
			rate := float64(faults) / float64(ps.Requests)
			c.Observed, c.Verdict = rate, verdictPass
			if isMin && rate < limit || !isMin && rate > limit {
				c.Verdict = verdictFail
				c.Detail = fmt.Sprintf("%d of %d requests got a fault", faults, ps.Requests)
			}
		}
		out = append(out, c)
	}
	if pe.MinFaultRate != nil {
		faultCheck("min_fault_rate", *pe.MinFaultRate, true)
	}
	if pe.MaxFaultRate != nil {
		faultCheck("max_fault_rate", *pe.MaxFaultRate, false)
	}
	for _, le := range pe.MaxLatency {
		pm, _ := le.PerMille()
		q := quantileID(pm)
		c := base("max_latency:"+q, checkLatency)
		c.Limit = le.MaxMS
		c.Threshold = fmt.Sprintf("%s <= %dms", q, le.MaxMS)
		switch {
		case unknownStats:
			c.Verdict, c.Detail = verdictInconclusive, overflowDetail
		case !protoKnown:
			c.Verdict = verdictInconclusive
			c.Detail = "protocol unknown: the proxy is in neither the start nor the final config"
		case noMeasure() != "":
			c.Verdict, c.Detail = verdictInconclusive, noMeasure()
		case ps.Latency.Count < floor:
			c.Verdict, c.Detail = verdictInconclusive, tooFew(ps.Latency.Count, "requests")
		default:
			latencyVerdict(&c, ps.Latency, uint64(pm), le.MaxMS, q)
		}
		out = append(out, c)
	}
	if pe.MaxRetryAfterViolations != nil {
		out = append(out, retryAfterCheck(pe, ps, unknownStats, proto, protoKnown))
	}
	if pe.MaxMockMisses != nil {
		out = append(out, mockMissesCheck(pe, ps, unknownStats, proto, protoKnown))
	}
	return out
}

// retryAfterCheck bounds the early retries of a proxy. The count is exact,
// so a FAIL needs no sample floor; a PASS needs at least one checked retry
// (honoured or early), else the check is INCONCLUSIVE.
func retryAfterCheck(pe *rules.ProxyExpect, ps events.ProxyStats, unknownStats bool, proto rules.Protocol, protoKnown bool) expectCheck {
	limit := *pe.MaxRetryAfterViolations
	c := expectCheck{
		ID: "proxy:" + pe.Name + ":max_retry_after_violations", Kind: checkRetryAfter, Target: pe.Name,
		Limit: limit, Threshold: fmt.Sprintf("retry-after violations <= %d", limit),
	}
	ra := ps.RetryAfter
	switch {
	case unknownStats:
		c.Verdict = verdictInconclusive
		c.Detail = "proxy statistics overflowed: the traffic of this proxy was counted under _other"
	case protoKnown && proto != rules.ProtocolHTTP:
		c.Verdict = verdictInconclusive
		c.Detail = fmt.Sprintf("not measured for %s proxies (only http)", proto)
	case ra.Violations > limit:
		c.Observed, c.Verdict = ra.Violations, verdictFail
		word := "retries"
		if ra.Violations == 1 {
			word = "retry"
		}
		c.Detail = fmt.Sprintf("%d early %s, more than %d", ra.Violations, word, limit)
	case ra.Honored+ra.Violations == 0:
		c.Observed, c.Verdict = ra.Violations, verdictInconclusive
		c.Detail = "no retry was checked: nothing armed a deadline, or no request came back to the route"
	default:
		c.Observed, c.Verdict = ra.Violations, verdictPass
	}
	return c
}

// latencyVerdict decides a latency check from the cumulative histogram:
// with need = ceil(q × count) observations, it passes iff at least need
// observations are <= maxMS. Observed is the smallest bucket bound that
// holds need observations (nil when only the +Inf bucket does). The check
// never passes a run whose true quantile is above maxMS.
func latencyVerdict(c *expectCheck, h events.Histogram, perMille uint64, maxMS int, q string) {
	if len(h.Counts) != len(h.BoundsMS)+1 || h.Count == 0 {
		c.Verdict, c.Detail = verdictInconclusive, "no latency histogram"
		return
	}
	need := ceilPerMille(perMille, h.Count)
	var within uint64
	found := false
	for i, b := range h.BoundsMS {
		if b == float64(maxMS) {
			within = h.Counts[i]
			found = true
		}
		if c.Observed == nil && h.Counts[i] >= need {
			c.Observed = b
		}
	}
	if !found {
		c.Verdict, c.Detail = verdictInconclusive, "max_ms is not a histogram bound"
		return
	}
	if within >= need {
		c.Verdict = verdictPass
		return
	}
	c.Verdict = verdictFail
	if c.Observed == nil {
		c.Detail = fmt.Sprintf("%s is above %gms, the largest histogram bound", q, h.BoundsMS[len(h.BoundsMS)-1])
	} else {
		c.Detail = fmt.Sprintf("%s is above %dms (at most %gms)", q, maxMS, c.Observed)
	}
}

// ceilPerMille returns ceil(pm × n / 1000) without overflow for pm <= 1000.
func ceilPerMille(pm, n uint64) uint64 {
	return n/1000*pm + (n%1000*pm+999)/1000
}

// quantileID renders a quantile in thousandths as "p" plus its percentage
// without trailing zeros: 990 → p99, 999 → p99.9, 500 → p50.
func quantileID(perMille int) string {
	s := strconv.Itoa(perMille / 10)
	if d := perMille % 10; d != 0 {
		s += "." + strconv.Itoa(d)
	}
	return "p" + s
}

// fmtRate renders a rate for threshold text.
func fmtRate(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// runExitCode is snag run's exit status once snag itself succeeded: the
// child's non-zero status wins, then a FAIL (codeExpectFailed), then an
// INCONCLUSIVE verdict under the fail policy (codeExpectInconclusive).
func runExitCode(child int, res *expectResult) int {
	switch {
	case child != 0:
		return child
	case res == nil:
		return 0
	case res.Verdict == verdictFail:
		return codeExpectFailed
	case res.Verdict == verdictInconclusive && res.Inconclusive != rules.ExpectInconclusivePass:
		return codeExpectInconclusive
	}
	return 0
}

// writeExpectSummary prints a FAIL or INCONCLUSIVE verdict and one line
// per check that did not pass. A PASS prints nothing.
func writeExpectSummary(w io.Writer, res *expectResult) {
	if res == nil || res.Verdict == verdictPass {
		return
	}
	n := 0
	for _, c := range res.Checks {
		if c.Verdict == res.Verdict {
			n++
		}
	}
	word := "FAILED"
	if res.Verdict == verdictInconclusive {
		word = "INCONCLUSIVE"
	}
	fmt.Fprintf(w, "snag: expectations %s (%d of %d checks)\n", word, n, len(res.Checks))
	for _, c := range res.Checks {
		if c.Verdict == verdictPass {
			continue
		}
		line := c.Verdict + " " + c.ID + ": " + c.Threshold
		if c.Observed != nil {
			line += fmt.Sprintf(", observed %v", c.Observed)
		}
		if c.Detail != "" {
			line += "; " + c.Detail
		}
		fmt.Fprintf(w, "  %s\n", clean(line))
	}
}
