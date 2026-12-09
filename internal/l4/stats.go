package l4

import (
	"errors"
	"sync/atomic"
	"time"
)

// Errors returned by a wrapped Conn after a fault ended the connection.
var (
	// ErrReset is returned after a reset_peer fault reset the connection.
	ErrReset = errors.New("l4: connection reset by fault injection")
	// ErrLimit is returned after a limit_data fault closed the connection.
	ErrLimit = errors.New("l4: connection closed by data limit")
	// ErrStallTimeout is returned after a stalled connection was closed by
	// its close_after_ms timer.
	ErrStallTimeout = errors.New("l4: stalled connection closed")
)

// EndReason says why a shaped connection ended.
type EndReason string

const (
	// EndEOF means both directions finished with a clean EOF.
	EndEOF EndReason = "eof"
	// EndClosed means the wrapped Conn was closed by its owner.
	EndClosed EndReason = "closed"
	// EndCanceled means the context was canceled.
	EndCanceled EndReason = "canceled"
	// EndError means an I/O error on either connection. Pipe then closes
	// both connections with a reset.
	EndError EndReason = "error"
	// EndReset means a reset_peer fault fired.
	EndReset EndReason = "reset"
	// EndLimit means a limit_data fault fired.
	EndLimit EndReason = "limit"
	// EndStallTimeout means a stall's close_after_ms timer fired.
	EndStallTimeout EndReason = "stall_timeout"
)

// FaultKind names a fault for reporting.
type FaultKind string

const (
	// FaultLatency is latency/jitter delaying a chunk.
	FaultLatency FaultKind = "latency"
	// FaultBandwidth is the bandwidth cap delaying data.
	FaultBandwidth FaultKind = "bandwidth"
	// FaultSlicer is the slicer splitting a chunk.
	FaultSlicer FaultKind = "slicer"
	// FaultCorrupt is a flipped byte.
	FaultCorrupt FaultKind = "corrupt_bytes"
	// FaultStall is forwarding being stopped.
	FaultStall FaultKind = "stall"
	// FaultStallTimeout is a stalled connection being closed.
	FaultStallTimeout FaultKind = "stall_timeout"
	// FaultReset is a TCP reset of the client connection.
	FaultReset FaultKind = "reset_peer"
	// FaultLimit is the data limit closing the connection.
	FaultLimit FaultKind = "limit_data"
	// FaultSlowClose is a delayed close.
	FaultSlowClose FaultKind = "slow_close"
)

// FaultEvent describes one applied fault, see Options.OnFault.
type FaultEvent struct {
	// Kind is the fault that took effect.
	Kind FaultKind
	// Direction is the affected direction; connection-level faults
	// (reset, slow close) report Down, the client-facing side.
	Direction Direction
	// Time is when the fault took effect.
	Time time.Time
}

// FaultCounts counts how often each fault took effect on one connection.
type FaultCounts struct {
	// Delayed counts chunks held back by latency.
	Delayed int64
	// Throttled counts writes held back by the bandwidth cap.
	Throttled int64
	// Sliced counts chunks split by the slicer.
	Sliced int64
	// Corrupted counts chunks with a flipped byte.
	Corrupted int64
	// Stalls counts stall episodes (per direction).
	Stalls int64
	// StallTimeouts counts connections closed by a stall timer (0 or 1).
	StallTimeouts int64
	// Resets counts peer resets (0 or 1).
	Resets int64
	// Limits counts data-limit closes (0 or 1).
	Limits int64
	// SlowCloses counts delayed closes (0 or 1).
	SlowCloses int64
}

// Stats summarises one shaped connection.
type Stats struct {
	// BytesUp is the number of client -> upstream bytes forwarded.
	BytesUp int64
	// BytesDown is the number of upstream -> client bytes forwarded.
	BytesDown int64
	// Faults counts applied faults.
	Faults FaultCounts
	// Duration is the connection lifetime (so far, for a live Conn).
	Duration time.Duration
	// End is why the connection ended; empty while it is still open.
	End EndReason
}

// Options tunes a shaped connection. The zero value is usable.
type Options struct {
	// Seed seeds the per-direction random generators used for jitter,
	// slicing and corruption. 0 picks a random seed. Callers wanting
	// reproducible runs should derive a distinct seed per connection.
	Seed uint64
	// PollInterval bounds how long an idle, stalled or delayed connection
	// takes to notice parameter changes. Default 100ms, minimum 1ms.
	PollInterval time.Duration
	// QueueBytes bounds the memory buffered per direction, counting buffer
	// capacity plus a small per-chunk overhead. Latency needs buffering to
	// keep throughput: at most QueueBytes can be in flight per latency
	// window, beyond which the sender is back-pressured. Default 1 MiB.
	QueueBytes int64
	// CloseTimeout bounds how long a wrapped Conn keeps flushing queued
	// writes after Close before the connection is closed forcibly.
	// Default 30s. Unused by Pipe.
	CloseTimeout time.Duration
	// OnFault, if set, is called when a fault takes effect: once per
	// connection and direction for latency, bandwidth and slicer, and on
	// every occurrence for the other kinds. It runs on the data path, may be
	// called concurrently from several goroutines of one connection, must
	// not block and must not call back into the connection it reports on.
	OnFault func(FaultEvent)
}

const (
	chunkSize           = 32 << 10
	defaultPollInterval = 100 * time.Millisecond
	minPollInterval     = time.Millisecond
	defaultQueueBytes   = 1 << 20
	defaultCloseTimeout = 30 * time.Second
)

func (o Options) withDefaults() Options {
	if o.PollInterval <= 0 {
		o.PollInterval = defaultPollInterval
	}
	// Tiny intervals would turn stall and idle polling into busy loops.
	o.PollInterval = max(o.PollInterval, minPollInterval)
	if o.QueueBytes <= 0 {
		o.QueueBytes = defaultQueueBytes
	}
	if o.CloseTimeout <= 0 {
		o.CloseTimeout = defaultCloseTimeout
	}
	return o
}

// counters is the atomic backing store of Stats.
type counters struct {
	bytes         [2]atomic.Int64
	delayed       atomic.Int64
	throttled     atomic.Int64
	sliced        atomic.Int64
	corrupted     atomic.Int64
	stalls        atomic.Int64
	stallTimeouts atomic.Int64
	resets        atomic.Int64
	limits        atomic.Int64
	slowCloses    atomic.Int64
}

func (c *counters) snapshot() Stats {
	return Stats{
		BytesUp:   c.bytes[Up].Load(),
		BytesDown: c.bytes[Down].Load(),
		Faults: FaultCounts{
			Delayed:       c.delayed.Load(),
			Throttled:     c.throttled.Load(),
			Sliced:        c.sliced.Load(),
			Corrupted:     c.corrupted.Load(),
			Stalls:        c.stalls.Load(),
			StallTimeouts: c.stallTimeouts.Load(),
			Resets:        c.resets.Load(),
			Limits:        c.limits.Load(),
			SlowCloses:    c.slowCloses.Load(),
		},
	}
}
