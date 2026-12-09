package httpx

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// noteUnparseableRetryAfter is the Detail note of a response whose
// Retry-After could not be read. The value itself is never echoed.
const noteUnparseableRetryAfter = "retry-after: unparseable value ignored"

// checkRetry checks the request against the Retry-After tracker before
// any rule is evaluated: an early retry is a violation, a later one is
// honoured. It reports true when it answered the request itself (a
// refault), in which case no rule is evaluated and the upstream is not
// contacted.
func (h *handler) checkRetry(st *reqState, tr *rules.RetryTracker, w http.ResponseWriter, r *http.Request) bool {
	st.ra = tr
	st.raKey = tr.Key(h.env.Spec.Name, r.Method, r.URL.Path, keyHeaderValues(r), clientIP(r))
	c := tr.Check(st.raKey, st.start)
	switch {
	case c.Violation:
		st.raInfo = &events.RetryAfterInfo{Violation: true, EarlyMS: c.EarlyMS, ArmedReqID: c.ArmedReqID}
		if st.rs.RetryRefault(tr, c, st.start) {
			h.refault(st, w, c)
			return true
		}
	case c.Honored:
		st.raInfo = &events.RetryAfterInfo{Honored: true, WaitedMS: c.WaitedMS, ArmedReqID: c.ArmedReqID}
	}
	return false
}

// refault answers an early retry again with the status that armed the
// deadline and a Retry-After of the time left (at least one second). It
// does not arm again.
func (h *handler) refault(st *reqState, w http.ResponseWriter, c rules.RetryCheck) {
	st.refaulting = true
	st.raInfo.Refaulted = true
	secs := max(int(math.Ceil(c.Deadline.Sub(st.start).Seconds())), 1)
	st.steps = append(st.steps, &step{
		rule:      rules.RetryAfterRule,
		kind:      rules.ActionKind(rules.ActionRetryAfterRefault),
		effective: true,
		note:      "retry_after refault " + strconv.Itoa(c.Status) + " (" + events.FormatEarlyMS(c.EarlyMS) + " early)",
	})
	body := http.StatusText(c.Status)
	if body != "" {
		body += "\n"
	}
	h.writeAbort(st, w, c.Status, body, "", map[string]string{"X-Snag-Simulated": "true"}, secs)
}

// noteRetryAfter looks at the response the client is about to get, just
// before its headers are written: when its status is tracked and it may
// arm (injected: snag generated it), a readable Retry-After arms the
// deadline at once, so a retry sent while the body is still streaming is
// already checked against it. rule is the rule that answered ("" for an
// upstream response).
func (st *reqState) noteRetryAfter(values []string, status int, injected bool, rule string) {
	tr := st.ra
	if tr == nil || !tr.Eligible(status, injected) {
		return
	}
	now := time.Now()
	deadline, ok := rules.ParseRetryAfter(values, now)
	if !ok {
		if rules.RetryAfterUnparseable(values) {
			st.raNote = noteUnparseableRetryAfter
		}
		return
	}
	arm := &rules.RetryArm{ArmedAt: now, Deadline: deadline, Status: status, ReqID: st.reqID}
	if rule != "" {
		arm.Rule, arm.RuleGen = rule, st.rs.RuleGen(rule)
	}
	tr.Arm(st.raKey, *arm)
	// Retry-After: 0 arms too: report at least 1ms so the arm shows.
	st.raArmedMS = max(deadline.Sub(now).Milliseconds(), 1)
}

// retryInfo returns the request's retry_after field, creating it.
func (st *reqState) retryInfo() *events.RetryAfterInfo {
	if st.raInfo == nil {
		st.raInfo = &events.RetryAfterInfo{}
	}
	return st.raInfo
}

// keyHeaderValues returns the values of a request header for the route
// key. net/http moves Host out of the header map into Request.Host, so
// Host is read from there (nil when the request has none).
func keyHeaderValues(r *http.Request) func(name string) []string {
	return func(name string) []string {
		if strings.EqualFold(name, "host") {
			if r.Host == "" {
				return nil
			}
			return []string{r.Host}
		}
		return r.Header.Values(name)
	}
}

// clientIP is the IP of the client connection, without the port. It never
// reads forwarding headers.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
