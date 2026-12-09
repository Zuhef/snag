package tui

import (
	"math"
	"strconv"
	"strings"

	"github.com/zuhef/snag/pkg/client"
)

// eventRing keeps the newest events, oldest first, in fixed memory.
type eventRing struct {
	buf   []client.Event
	start int
	n     int
}

func newEventRing(capacity int) *eventRing {
	return &eventRing{buf: make([]client.Event, capacity)}
}

// push appends e, evicting the oldest event when full. Captured bodies
// are never drawn, so they are not kept.
func (r *eventRing) push(e client.Event) {
	if len(r.buf) == 0 {
		return
	}
	e.Body = nil
	if r.n < len(r.buf) {
		r.buf[(r.start+r.n)%len(r.buf)] = e
		r.n++
		return
	}
	r.buf[r.start] = e
	r.start = (r.start + 1) % len(r.buf)
}

// len returns the number of events held.
func (r *eventRing) len() int { return r.n }

// at returns the i-th oldest event.
func (r *eventRing) at(i int) *client.Event {
	return &r.buf[(r.start+i)%len(r.buf)]
}

// reset drops every event.
func (r *eventRing) reset() {
	clear(r.buf)
	r.start, r.n = 0, 0
}

// series is a fixed window of samples, one per stats frame.
type series struct {
	vals []float64
	next int
	n    int
}

func newSeries(capacity int) *series { return &series{vals: make([]float64, capacity)} }

func (s *series) push(v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		v = 0
	}
	s.vals[s.next] = v
	s.next = (s.next + 1) % len(s.vals)
	if s.n < len(s.vals) {
		s.n++
	}
}

// last returns up to k newest samples, oldest first.
func (s *series) last(k int) []float64 {
	if k > s.n {
		k = s.n
	}
	out := make([]float64, k)
	for i := range k {
		idx := (s.next - k + i + len(s.vals)) % len(s.vals)
		out[i] = s.vals[idx]
	}
	return out
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

// sparkline renders vals as block characters scaled to their maximum,
// padded on the left with spaces to w cells.
func sparkline(vals []float64, w int) string {
	if w <= 0 {
		return ""
	}
	if len(vals) > w {
		vals = vals[len(vals)-w:]
	}
	hi := 0.0
	for _, v := range vals {
		hi = math.Max(hi, v)
	}
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", w-len(vals)))
	for _, v := range vals {
		i := 0
		if hi > 0 {
			i = int(math.Round(v / hi * float64(len(sparkRunes)-1)))
		}
		i = min(max(i, 0), len(sparkRunes)-1)
		b.WriteRune(sparkRunes[i])
	}
	return b.String()
}

// hist is a cumulative latency histogram (counts[i] observations <=
// bounds[i]; the last count is +Inf and equals the total).
type hist struct {
	bounds []float64
	counts []uint64
}

// histFrom copies h, or returns false when it is malformed.
func histFrom(h client.Histogram) (hist, bool) {
	if len(h.Counts) != len(h.BoundsMS)+1 || len(h.BoundsMS) == 0 {
		return hist{}, false
	}
	return hist{bounds: append([]float64(nil), h.BoundsMS...), counts: append([]uint64(nil), h.Counts...)}, true
}

// total is the number of observations.
func (h hist) total() uint64 {
	if len(h.counts) == 0 {
		return 0
	}
	return h.counts[len(h.counts)-1]
}

// add sums o into h (same bounds); a mismatch leaves h unchanged and
// returns false.
func (h *hist) add(o hist) bool {
	if len(h.counts) == 0 {
		*h = hist{bounds: append([]float64(nil), o.bounds...), counts: append([]uint64(nil), o.counts...)}
		return true
	}
	if len(o.counts) != len(h.counts) {
		return false
	}
	for i := range h.counts {
		h.counts[i] += o.counts[i]
	}
	return true
}

// sub returns h minus an earlier histogram o, or false when o is not an
// earlier state of h (different shape, or counters reset in between).
func (h hist) sub(o hist) (hist, bool) {
	if len(o.counts) != len(h.counts) {
		return hist{}, false
	}
	out := hist{bounds: h.bounds, counts: make([]uint64, len(h.counts))}
	for i := range h.counts {
		if o.counts[i] > h.counts[i] {
			return hist{}, false
		}
		out.counts[i] = h.counts[i] - o.counts[i]
	}
	return out, true
}

// quantile estimates the q-quantile (0 < q <= 1) in milliseconds by
// linear interpolation inside the bucket that holds it. ok is false with
// no observations. inf reports that the quantile lies in the +Inf bucket,
// in which case the value is the last finite bound.
func (h hist) quantile(q float64) (v float64, inf bool, ok bool) {
	n := h.total()
	if n == 0 {
		return 0, false, false
	}
	rank := q * float64(n)
	prevCount, prevBound := uint64(0), 0.0
	for i, c := range h.counts {
		if float64(c) >= rank && c > prevCount {
			if i == len(h.bounds) {
				return h.bounds[len(h.bounds)-1], true, true
			}
			ub := h.bounds[i]
			frac := (rank - float64(prevCount)) / float64(c-prevCount)
			frac = math.Min(math.Max(frac, 0), 1)
			return prevBound + (ub-prevBound)*frac, false, true
		}
		prevCount = c
		if i < len(h.bounds) {
			prevBound = h.bounds[i]
		}
	}
	return h.bounds[len(h.bounds)-1], true, true
}

// fmtMS formats a duration in milliseconds compactly.
func fmtMS(ms float64) string {
	switch {
	case ms >= 10000:
		return fmtFixed(ms/1000, 0) + "s"
	case ms >= 1000:
		return fmtFixed(ms/1000, 1) + "s"
	case ms >= 10:
		return fmtFixed(ms, 0) + "ms"
	default:
		return fmtFixed(ms, 1) + "ms"
	}
}

// fmtFixed formats v with at most prec decimals, dropping trailing zeros.
func fmtFixed(v float64, prec int) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	s := strconv.FormatFloat(v, 'f', prec, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "-0" {
		s = "0"
	}
	return s
}
