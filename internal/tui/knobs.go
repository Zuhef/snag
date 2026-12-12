package tui

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/zuhef/snag/pkg/client"
)

// Validation bounds mirrored from the server's rule validation, so a
// slider never proposes a value the server is certain to reject.
const (
	maxMS      = 3_600_000
	maxKbps    = 100_000_000
	maxChunk   = 1 << 20
	maxCountUI = 1 << 53
	maxInt64F  = 9.2e18
	maxReqs    = 1_000_000_000
	// sseMaxAfterEvents is the largest sse_truncate.after_events.
	sseMaxAfterEvents = 1_000_000
)

// knob is one adjustable numeric parameter of a rule: a field of one of
// its actions, or its trigger's number.
type knob struct {
	// label names the parameter, e.g. "latency.ms" or "trigger.percent".
	label string
	unit  string
	// min and max are the values the server accepts.
	min, max float64
	// uiMax is the right end of the slider track (values above it are
	// allowed and pin the handle to the end).
	uiMax float64
	// step is one -/+ press; ×10 with shift.
	step    float64
	integer bool
	// trigger is set for the trigger knob; otherwise action is the index
	// of the action the knob belongs to.
	trigger bool
	action  int
	get     func(r *client.Rule) float64
	set     func(r *client.Rule, v float64)
}

// value reads the knob from r. Out-of-range action indexes read as 0.
func (k knob) value(r *client.Rule) float64 {
	if !k.trigger && (k.action < 0 || k.action >= len(r.Actions)) {
		return 0
	}
	return k.get(r)
}

// adjust returns v moved by steps, clamped to the knob's range and rounded
// to its precision.
func (k knob) adjust(v float64, steps int) float64 {
	nv := v + float64(steps)*k.step
	if k.integer {
		nv = math.Round(nv)
	} else {
		nv = math.Round(nv*1e6) / 1e6
	}
	if nv < k.min {
		nv = k.min
	}
	if nv > k.max {
		nv = k.max
	}
	return nv
}

// format renders a knob value with its unit.
func (k knob) format(v float64) string {
	var s string
	if k.integer {
		s = strconv.FormatFloat(math.Round(v), 'f', 0, 64)
	} else {
		s = strconv.FormatFloat(v, 'f', -1, 64)
		if i := strings.IndexByte(s, '.'); i >= 0 && len(s)-i > 4 {
			s = strconv.FormatFloat(v, 'f', 3, 64)
		}
	}
	if k.unit != "" {
		s += " " + k.unit
	}
	return s
}

// fraction is the handle position in [0, 1].
func (k knob) fraction(v float64) float64 {
	span := k.uiMax - k.min
	if span <= 0 {
		return 0
	}
	f := (v - k.min) / span
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}

// knobsFor derives the adjustable knobs of r: the numeric parameters of
// its actions in action order, then its trigger's number. The first knob
// is the rule's primary knob.
func knobsFor(r *client.Rule) []knob {
	var ks []knob
	for i := range r.Actions {
		ks = append(ks, actionKnobs(i, r.Actions[i])...)
	}
	if k, ok := triggerKnob(r.Trigger); ok {
		ks = append(ks, k)
	}
	return ks
}

// msKnob builds an integer millisecond knob.
func msKnob(i int, label string, uiMax float64, get func(a *client.Action) int, set func(a *client.Action, v int)) knob {
	return knob{
		label: label, unit: "ms", min: 0, max: maxMS, uiMax: uiMax, step: 10, integer: true, action: i,
		get: func(r *client.Rule) float64 { return float64(get(&r.Actions[i])) },
		set: func(r *client.Rule, v float64) { set(&r.Actions[i], int(v)) },
	}
}

// actionKnobs lists the knobs of action a at index i.
func actionKnobs(i int, a client.Action) []knob {
	act := func(r *client.Rule) *client.Action { return &r.Actions[i] }
	switch {
	case a.Latency != nil:
		return []knob{
			{label: "latency.ms", unit: "ms", max: maxMS, uiMax: 5000, step: 10, action: i,
				get: func(r *client.Rule) float64 { return act(r).Latency.MS },
				set: func(r *client.Rule, v float64) { act(r).Latency.MS = v }},
			{label: "latency.jitter_ms", unit: "ms", max: maxMS, uiMax: 2000, step: 10, action: i,
				get: func(r *client.Rule) float64 { return act(r).Latency.JitterMS },
				set: func(r *client.Rule, v float64) { act(r).Latency.JitterMS = v }},
		}
	case a.Bandwidth != nil:
		return []knob{{label: "bandwidth.kbps", unit: "kbps", min: 1, max: maxKbps, uiMax: 10000, step: 50, action: i,
			get: func(r *client.Rule) float64 { return act(r).Bandwidth.Kbps },
			set: func(r *client.Rule, v float64) { act(r).Bandwidth.Kbps = v }}}
	case a.Slicer != nil:
		return []knob{
			{label: "slicer.avg_bytes", unit: "B", min: 1, max: maxChunk, uiMax: 4096, step: 16, integer: true, action: i,
				get: func(r *client.Rule) float64 { return float64(act(r).Slicer.AvgBytes) },
				set: func(r *client.Rule, v float64) {
					s := act(r).Slicer
					s.AvgBytes = int(v)
					if s.VarBytes > s.AvgBytes {
						s.VarBytes = s.AvgBytes
					}
				}},
			{label: "slicer.delay_us", unit: "µs", max: maxMS * 1000, uiMax: 100000, step: 100, integer: true, action: i,
				get: func(r *client.Rule) float64 { return float64(act(r).Slicer.DelayUS) },
				set: func(r *client.Rule, v float64) { act(r).Slicer.DelayUS = int(v) }},
		}
	case a.Stall != nil:
		return []knob{
			msKnob(i, "stall.after_ms", 30000, func(a *client.Action) int { return a.Stall.AfterMS },
				func(a *client.Action, v int) { a.Stall.AfterMS = v }),
			msKnob(i, "stall.close_after_ms", 60000, func(a *client.Action) int { return a.Stall.CloseAfterMS },
				func(a *client.Action, v int) { a.Stall.CloseAfterMS = v }),
		}
	case a.ResetPeer != nil:
		return []knob{msKnob(i, "reset_peer.after_ms", 30000, func(a *client.Action) int { return a.ResetPeer.AfterMS },
			func(a *client.Action, v int) { a.ResetPeer.AfterMS = v })}
	case a.SlowClose != nil:
		return []knob{msKnob(i, "slow_close.ms", 10000, func(a *client.Action) int { return a.SlowClose.MS },
			func(a *client.Action, v int) { a.SlowClose.MS = v })}
	case a.LimitData != nil:
		return []knob{{label: "limit_data.bytes", unit: "B", max: maxInt64F, uiMax: 1 << 20, step: 1024, integer: true, action: i,
			get: func(r *client.Rule) float64 { return float64(act(r).LimitData.Bytes) },
			set: func(r *client.Rule, v float64) { act(r).LimitData.Bytes = int64(v) }}}
	case a.CorruptBytes != nil:
		return []knob{{label: "corrupt_bytes.percent", unit: "%", max: 100, uiMax: 100, step: 1, action: i,
			get: func(r *client.Rule) float64 { return act(r).CorruptBytes.Percent },
			set: func(r *client.Rule, v float64) { act(r).CorruptBytes.Percent = v }}}
	case a.AcceptDelay != nil:
		return []knob{msKnob(i, "accept_delay.ms", 10000, func(a *client.Action) int { return a.AcceptDelay.MS },
			func(a *client.Action, v int) { a.AcceptDelay.MS = v })}
	case a.Delay != nil:
		return []knob{
			msKnob(i, "delay.ms", 10000, func(a *client.Action) int { return a.Delay.MS },
				func(a *client.Action, v int) { a.Delay.MS = v }),
			msKnob(i, "delay.jitter_ms", 5000, func(a *client.Action) int { return a.Delay.JitterMS },
				func(a *client.Action, v int) { a.Delay.JitterMS = v }),
		}
	case a.RateLimit != nil:
		return []knob{{label: "rate_limit.requests", unit: "req/" + a.RateLimit.Per.String(), min: 1, max: maxReqs, uiMax: 1000, step: 1, integer: true, action: i,
			get: func(r *client.Rule) float64 { return float64(act(r).RateLimit.Requests) },
			set: func(r *client.Rule, v float64) { act(r).RateLimit.Requests = int(v) }}}
	case a.DelayBody != nil:
		return []knob{
			msKnob(i, "delay_body.ms", 10000, func(a *client.Action) int { return a.DelayBody.MS },
				func(a *client.Action, v int) { a.DelayBody.MS = v }),
			{label: "delay_body.after_bytes", unit: "B", max: maxInt64F, uiMax: 1 << 20, step: 1024, integer: true, action: i,
				get: func(r *client.Rule) float64 { return float64(act(r).DelayBody.AfterBytes) },
				set: func(r *client.Rule, v float64) { act(r).DelayBody.AfterBytes = int64(v) }},
		}
	case a.Truncate != nil:
		if a.Truncate.Fraction != nil {
			return []knob{{label: "truncate.fraction", max: 0.99, uiMax: 0.99, step: 0.05, action: i,
				get: func(r *client.Rule) float64 {
					if f := act(r).Truncate.Fraction; f != nil {
						return *f
					}
					return 0
				},
				set: func(r *client.Rule, v float64) { act(r).Truncate.Fraction = &v }}}
		}
		if a.Truncate.Bytes != nil {
			return []knob{{label: "truncate.bytes", unit: "B", max: maxInt64F, uiMax: 1 << 16, step: 64, integer: true, action: i,
				get: func(r *client.Rule) float64 {
					if b := act(r).Truncate.Bytes; b != nil {
						return float64(*b)
					}
					return 0
				},
				set: func(r *client.Rule, v float64) { b := int64(v); act(r).Truncate.Bytes = &b }}}
		}
	case a.CorruptBody != nil:
		return []knob{{label: "corrupt_body.percent_bytes", unit: "%", max: 100, uiMax: 100, step: 1, action: i,
			get: func(r *client.Rule) float64 { return act(r).CorruptBody.PercentBytes },
			set: func(r *client.Rule, v float64) { act(r).CorruptBody.PercentBytes = v }}}
	case a.Deadline != nil:
		return []knob{msKnob(i, "deadline.ms", 30000, func(a *client.Action) int { return a.Deadline.MS },
			func(a *client.Action, v int) { a.Deadline.MS = v })}
	case a.PGDelay != nil:
		return []knob{
			msKnob(i, "pg_delay.ms", 10000, func(a *client.Action) int { return a.PGDelay.MS },
				func(a *client.Action, v int) { a.PGDelay.MS = v }),
			msKnob(i, "pg_delay.jitter_ms", 5000, func(a *client.Action) int { return a.PGDelay.JitterMS },
				func(a *client.Action, v int) { a.PGDelay.JitterMS = v }),
		}
	case a.RedisDelay != nil:
		return []knob{
			msKnob(i, "redis_delay.ms", 10000, func(a *client.Action) int { return a.RedisDelay.MS },
				func(a *client.Action, v int) { a.RedisDelay.MS = v }),
			msKnob(i, "redis_delay.jitter_ms", 5000, func(a *client.Action) int { return a.RedisDelay.JitterMS },
				func(a *client.Action, v int) { a.RedisDelay.JitterMS = v }),
		}
	case a.MySQLDelay != nil:
		return []knob{
			msKnob(i, "mysql_delay.ms", 10000, func(a *client.Action) int { return a.MySQLDelay.MS },
				func(a *client.Action, v int) { a.MySQLDelay.MS = v }),
			msKnob(i, "mysql_delay.jitter_ms", 5000, func(a *client.Action) int { return a.MySQLDelay.JitterMS },
				func(a *client.Action, v int) { a.MySQLDelay.JitterMS = v }),
		}
	case a.SSEDelay != nil:
		return []knob{
			msKnob(i, "sse_delay.first_ms", 10000, func(a *client.Action) int { return a.SSEDelay.FirstMS },
				func(a *client.Action, v int) { a.SSEDelay.FirstMS = v }),
			msKnob(i, "sse_delay.each_ms", 2000, func(a *client.Action) int { return a.SSEDelay.EachMS },
				func(a *client.Action, v int) { a.SSEDelay.EachMS = v }),
		}
	case a.SSETruncate != nil:
		return []knob{{label: "sse_truncate.after_events", max: sseMaxAfterEvents, uiMax: 100, step: 1, integer: true, action: i,
			get: func(r *client.Rule) float64 {
				if n := act(r).SSETruncate.AfterEvents; n != nil {
					return float64(*n)
				}
				return 0
			},
			set: func(r *client.Rule, v float64) { n := int(v); act(r).SSETruncate.AfterEvents = &n }}}
	case a.SSEDisconnect != nil:
		k := msKnob(i, "sse_disconnect.after_ms", 30000, func(a *client.Action) int { return a.SSEDisconnect.AfterMS },
			func(a *client.Action, v int) { a.SSEDisconnect.AfterMS = v })
		k.min = 1
		return []knob{k}
	}
	return nil
}

// triggerKnob returns the knob of a numeric trigger.
func triggerKnob(t client.Trigger) (knob, bool) {
	switch {
	case t.Percent != nil:
		return knob{label: "trigger.percent", unit: "%", max: 100, uiMax: 100, step: 1, trigger: true,
			get: func(r *client.Rule) float64 {
				if p := r.Trigger.Percent; p != nil {
					return *p
				}
				return 0
			},
			set: func(r *client.Rule, v float64) { r.Trigger.Percent = &v }}, true
	case t.EveryNth != nil:
		return countKnob("trigger.every_nth", 1, func(t *client.Trigger) **int64 { return &t.EveryNth }), true
	case t.FirstN != nil:
		return countKnob("trigger.first_n", 1, func(t *client.Trigger) **int64 { return &t.FirstN }), true
	case t.AfterN != nil:
		return countKnob("trigger.after_n", 0, func(t *client.Trigger) **int64 { return &t.AfterN }), true
	}
	return knob{}, false
}

// countKnob builds the knob of a counting trigger.
func countKnob(label string, lo float64, field func(t *client.Trigger) **int64) knob {
	return knob{label: label, min: lo, max: maxCountUI, uiMax: 100, step: 1, integer: true, trigger: true,
		get: func(r *client.Rule) float64 {
			if p := *field(&r.Trigger); p != nil {
				return float64(*p)
			}
			return 0
		},
		set: func(r *client.Rule, v float64) { n := int64(v); *field(&r.Trigger) = &n }}
}

// triggerPatch is the merge patch that sets r's trigger number, keyed by
// its kind so the other trigger members are left alone.
func triggerPatch(r *client.Rule) map[string]any {
	t := r.Trigger
	m := map[string]any{}
	switch {
	case t.Percent != nil:
		m["percent"] = *t.Percent
	case t.EveryNth != nil:
		m["every_nth"] = *t.EveryNth
	case t.FirstN != nil:
		m["first_n"] = *t.FirstN
	case t.AfterN != nil:
		m["after_n"] = *t.AfterN
	}
	return m
}

// triggerSummary describes a trigger in a few words.
func triggerSummary(t client.Trigger) string {
	switch {
	case t.Percent != nil:
		return strconv.FormatFloat(*t.Percent, 'f', -1, 64) + "%"
	case t.EveryNth != nil:
		return "every " + ordinal(*t.EveryNth)
	case t.FirstN != nil:
		return fmt.Sprintf("first %d", *t.FirstN)
	case t.AfterN != nil:
		return fmt.Sprintf("after %d", *t.AfterN)
	case t.Header != nil:
		return "header " + *t.Header
	case t.Window != nil:
		return fmt.Sprintf("on %s/off %s", t.Window.On, t.Window.Off)
	}
	return "always"
}

// ordinal formats 1 as "1st", 2 as "2nd", 4 as "4th" and so on.
func ordinal(n int64) string {
	suffix := "th"
	switch n % 100 {
	case 11, 12, 13:
	default:
		switch n % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	if n == 1 {
		return "time"
	}
	return strconv.FormatInt(n, 10) + suffix
}

// fmtNum formats a float without trailing zeros.
func fmtNum(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// actionSummary describes one action in a few words.
func actionSummary(a client.Action) string {
	switch {
	case a.Latency != nil:
		s := "latency " + fmtNum(a.Latency.MS) + "ms"
		if a.Latency.JitterMS > 0 {
			s += "±" + fmtNum(a.Latency.JitterMS)
		}
		return s
	case a.Bandwidth != nil:
		return "bandwidth " + fmtNum(a.Bandwidth.Kbps) + "kbps"
	case a.Slicer != nil:
		return fmt.Sprintf("slicer %dB", a.Slicer.AvgBytes)
	case a.Stall != nil:
		return fmt.Sprintf("stall after %dms", a.Stall.AfterMS)
	case a.ResetPeer != nil:
		return fmt.Sprintf("reset after %dms", a.ResetPeer.AfterMS)
	case a.SlowClose != nil:
		return fmt.Sprintf("slow_close %dms", a.SlowClose.MS)
	case a.LimitData != nil:
		return fmt.Sprintf("limit %dB", a.LimitData.Bytes)
	case a.CorruptBytes != nil:
		return "corrupt " + fmtNum(a.CorruptBytes.Percent) + "%"
	case a.AcceptDelay != nil:
		return fmt.Sprintf("accept_delay %dms", a.AcceptDelay.MS)
	case a.Profile != nil:
		return "profile " + a.Profile.Name
	case a.Delay != nil:
		s := fmt.Sprintf("delay %dms", a.Delay.MS)
		if a.Delay.JitterMS > 0 {
			s += fmt.Sprintf("±%d", a.Delay.JitterMS)
		}
		return s
	case a.Abort != nil:
		var parts []string
		if a.Abort.Status != 0 {
			parts = append(parts, strconv.Itoa(a.Abort.Status))
		}
		if a.Abort.Code != nil {
			parts = append(parts, "code "+strconv.Itoa(*a.Abort.Code))
		}
		return strings.TrimSpace("abort " + strings.Join(parts, "/"))
	case a.RateLimit != nil:
		return fmt.Sprintf("rate_limit %d/%s", a.RateLimit.Requests, a.RateLimit.Per)
	case a.DelayBody != nil:
		return fmt.Sprintf("delay_body %dms", a.DelayBody.MS)
	case a.Truncate != nil:
		if a.Truncate.Fraction != nil {
			return "truncate " + fmtNum(math.Round(*a.Truncate.Fraction*1000)/10) + "%"
		}
		if a.Truncate.Bytes != nil {
			return fmt.Sprintf("truncate %dB", *a.Truncate.Bytes)
		}
		return "truncate"
	case a.CorruptBody != nil:
		return "corrupt_body " + fmtNum(a.CorruptBody.PercentBytes) + "%"
	case a.Deadline != nil:
		if a.Deadline.MS > 0 {
			return fmt.Sprintf("deadline %dms", a.Deadline.MS)
		}
		return "deadline"
	case a.PGError != nil:
		switch {
		case a.PGError.Preset != "":
			return "pg_error " + a.PGError.Preset
		case a.PGError.SQLState != "":
			return "pg_error " + a.PGError.SQLState
		}
		return "pg_error"
	case a.PGDelay != nil:
		return fmt.Sprintf("pg_delay %dms", a.PGDelay.MS)
	case a.RedisError != nil:
		switch {
		case a.RedisError.Code != "":
			return "redis_error " + a.RedisError.Code
		case a.RedisError.Preset != "":
			return "redis_error " + a.RedisError.Preset
		}
		return "redis_error"
	case a.RedisDelay != nil:
		return fmt.Sprintf("redis_delay %dms", a.RedisDelay.MS)
	case a.MySQLError != nil:
		switch {
		case a.MySQLError.Preset != "":
			return "mysql_error " + a.MySQLError.Preset
		case a.MySQLError.Errno != 0:
			return fmt.Sprintf("mysql_error %d", a.MySQLError.Errno)
		}
		return "mysql_error"
	case a.MySQLDelay != nil:
		return fmt.Sprintf("mysql_delay %dms", a.MySQLDelay.MS)
	case a.SSETruncate != nil:
		if n := a.SSETruncate.AfterEvents; n != nil {
			return fmt.Sprintf("sse_truncate after %d events", *n)
		}
		return "sse_truncate"
	case a.SSEDisconnect != nil:
		return fmt.Sprintf("sse_disconnect after %dms", a.SSEDisconnect.AfterMS)
	case a.SSEDelay != nil:
		return fmt.Sprintf("sse_delay %dms first, %dms each", a.SSEDelay.FirstMS, a.SSEDelay.EachMS)
	case a.SSEDrop != nil:
		return "sse_drop " + sseSelect(a.SSEDrop.Percent, a.SSEDrop.EveryNth)
	case a.SSEDuplicate != nil:
		return "sse_duplicate " + sseSelect(a.SSEDuplicate.Percent, a.SSEDuplicate.EveryNth)
	case a.SSEStripDone != nil:
		if len(a.SSEStripDone.Markers) > 0 {
			return "sse_strip_done " + strings.Join(a.SSEStripDone.Markers, ",")
		}
		return "sse_strip_done"
	case a.SSEError != nil:
		return fmt.Sprintf("sse_error %s after %d events", a.SSEError.Provider, a.SSEError.AfterEvents)
	}
	return string(a.Kind())
}

// actionsSummary joins the summaries of every action.
func actionsSummary(as []client.Action) string {
	parts := make([]string, 0, len(as))
	for _, a := range as {
		parts = append(parts, actionSummary(a))
	}
	return strings.Join(parts, ", ")
}

// sseSelect describes the percent or every_nth choice of sse_drop and
// sse_duplicate.
func sseSelect(pct *float64, nth *int64) string {
	switch {
	case pct != nil:
		return fmtNum(*pct) + "%"
	case nth != nil:
		return fmt.Sprintf("every %d", *nth)
	}
	return ""
}
