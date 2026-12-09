// Package l4 shapes byte streams at the connection level.
//
// It implements the connection/L4 fault actions of the snag rule model:
// latency with jitter, bandwidth caps, slicing, stalls, peer resets, slow
// close, data limits and byte corruption. Faults are configured through a
// [ParamsSource] that is consulted for every chunk, so parameter changes
// (for example a slider move in the UI) apply to connections that are
// already open. Waits already under way follow changes too: when a
// direction's latency or jitter changes, a delayed chunk (or end of stream)
// is released at the earlier of its old release time and its read time plus
// a fresh draw under the new parameters, and a slicer pause or slow close in
// progress ends early when its value is lowered. Clearing the parameters
// (panic mode, a rule delete) thus releases delayed bytes within
// [Options.PollInterval]; raising a value never extends a wait.
//
// Two entry points share one shaping engine:
//
//   - [Pipe] relays bytes between a client and an upstream connection.
//   - [WrapConn] wraps a single connection so that an L7 adapter can parse a
//     protocol on top of a shaped stream.
package l4

import (
	"math"
	"sync/atomic"
	"time"
)

// Direction identifies one half of a connection.
type Direction uint8

const (
	// Up is the client -> upstream direction.
	Up Direction = iota
	// Down is the upstream -> client direction.
	Down
)

// String returns "up" or "down".
func (d Direction) String() string {
	if d == Down {
		return "down"
	}
	return "up"
}

// Dist is the distribution used to draw latency jitter.
type Dist uint8

const (
	// DistUniform draws jitter uniformly from [-JitterMS, +JitterMS].
	DistUniform Dist = iota
	// DistNormal draws jitter from a normal distribution with standard
	// deviation JitterMS.
	DistNormal
)

// String returns "uniform" or "normal".
func (d Dist) String() string {
	if d == DistNormal {
		return "normal"
	}
	return "uniform"
}

// SlicerParams splits forwarded data into small writes.
type SlicerParams struct {
	// AvgBytes is the mean slice size. 0 disables slicing.
	AvgBytes int
	// VarBytes is the maximum deviation from AvgBytes; slice sizes are drawn
	// uniformly from [AvgBytes-VarBytes, AvgBytes+VarBytes], minimum 1.
	VarBytes int
	// DelayUS is the pause between consecutive slices of one chunk.
	DelayUS int64
}

// StallParams stops forwarding in one direction while keeping the
// connection open.
type StallParams struct {
	// Enabled turns the stall on.
	Enabled bool
	// AfterMS is how long after the stall is armed forwarding stops. The
	// stall is armed when the connection starts, or when Enabled first
	// becomes true on an open connection.
	AfterMS int64
	// CloseAfterMS closes the connection this long after forwarding
	// stopped. 0 keeps the connection open indefinitely.
	CloseAfterMS int64
}

// DirParams holds the per-direction shaping parameters. The zero value
// forwards bytes unchanged.
type DirParams struct {
	// LatencyMS delays every chunk by this many milliseconds. Order is
	// preserved and throughput is not serialized.
	LatencyMS int64
	// JitterMS adds random variation to LatencyMS according to Dist. The
	// resulting delay is clamped at 0.
	JitterMS int64
	// Dist selects the jitter distribution.
	Dist Dist
	// BandwidthKbps caps throughput in kilobits (1000 bits) per second.
	// 0 means unlimited.
	BandwidthKbps int64
	// Slicer splits chunks into small writes.
	Slicer SlicerParams
	// LimitBytes closes the connection after this many bytes were forwarded
	// in this direction. 0 means unlimited.
	LimitBytes int64
	// CorruptPercent is the percentage (0..100) of chunks in which one
	// random byte is flipped.
	CorruptPercent float64
	// Stall stops forwarding in this direction.
	Stall StallParams
}

// ResetParams resets the client connection with a TCP RST.
type ResetParams struct {
	// Enabled turns the reset on.
	Enabled bool
	// AfterMS is the delay after the reset is armed. The reset is armed when
	// the connection starts, or when Enabled first becomes true on an open
	// connection.
	AfterMS int64
}

// Params is the complete shaping configuration of one connection. The zero
// value forwards bytes unchanged.
type Params struct {
	// Up applies to client -> upstream bytes.
	Up DirParams
	// Down applies to upstream -> client bytes.
	Down DirParams
	// Reset resets the client connection.
	Reset ResetParams
	// SlowCloseMS delays every close (or half-close) of the client
	// connection by this many milliseconds.
	SlowCloseMS int64
}

// Dir returns the parameters for direction d.
func (p *Params) Dir(d Direction) *DirParams {
	if d == Down {
		return &p.Down
	}
	return &p.Up
}

// IsZero reports whether p applies no shaping at all.
func (p Params) IsZero() bool {
	return p == Params{}
}

// ParamsSource supplies the current parameters of a connection.
//
// Params is called concurrently from several goroutines, at least once per
// forwarded chunk, so it must be cheap and safe for concurrent use. The
// returned version must change whenever the returned parameters change;
// timed faults (stall, reset) are re-armed only on version changes.
type ParamsSource interface {
	Params() (Params, uint64)
}

// Static is a ParamsSource that never changes.
type Static Params

// Params returns the fixed parameters with version 0.
func (s Static) Params() (Params, uint64) { return Params(s), 0 }

// Live is a ParamsSource whose parameters can be replaced at any time. The
// zero value is ready to use and returns zero Params.
type Live struct {
	v atomic.Pointer[liveValue]
}

type liveValue struct {
	p   Params
	ver uint64
}

// NewLive returns a Live initialised with p.
func NewLive(p Params) *Live {
	l := &Live{}
	l.v.Store(&liveValue{p: p, ver: 1})
	return l
}

// Set replaces the parameters. Open connections observe the change on their
// next chunk or timer evaluation, and waits already under way within the
// poll interval: a lowered or cleared latency, slicer pause or slow close
// also shortens the wait of bytes (and an end of stream) already delayed.
func (l *Live) Set(p Params) {
	for {
		old := l.v.Load()
		var ver uint64 = 1
		if old != nil {
			ver = old.ver + 1
		}
		if l.v.CompareAndSwap(old, &liveValue{p: p, ver: ver}) {
			return
		}
	}
}

// Params returns the current parameters and their version.
func (l *Live) Params() (Params, uint64) {
	v := l.v.Load()
	if v == nil {
		return Params{}, 0
	}
	return v.p, v.ver
}

// maxMS bounds millisecond parameters so conversions never overflow.
const maxMS = int64(7 * 24 * time.Hour / time.Millisecond)

// msDur converts a millisecond parameter to a duration, clamping negative
// values to 0 and huge values to one week.
func msDur(ms int64) time.Duration {
	if ms <= 0 {
		return 0
	}
	if ms > maxMS {
		ms = maxMS
	}
	return time.Duration(ms) * time.Millisecond
}

// usDur converts a microsecond parameter to a duration with the same
// clamping as msDur.
func usDur(us int64) time.Duration {
	if us <= 0 {
		return 0
	}
	if us > maxMS*1000 {
		us = maxMS * 1000
	}
	return time.Duration(us) * time.Microsecond
}

// corruptProb returns CorruptPercent as a probability in [0, 1].
func corruptProb(pct float64) float64 {
	if math.IsNaN(pct) || pct <= 0 {
		return 0
	}
	if pct >= 100 {
		return 1
	}
	return pct / 100
}

// bytesPerSec converts kbps to bytes per second; 0 means unlimited.
func bytesPerSec(kbps int64) float64 {
	if kbps <= 0 {
		return 0
	}
	return float64(kbps) * 1000 / 8
}
