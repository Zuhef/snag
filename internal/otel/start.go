package otel

import (
	"encoding/hex"
	"net/http"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Decision is the span snag starts for a request: its IDs, the caller's
// span when there is one, and whether it is sampled (recorded and
// exported).
type Decision struct {
	TraceID [16]byte
	SpanID  [8]byte
	Parent  [8]byte // zero for a root
	Remote  bool    // Parent came from the caller's traceparent
	Sampled bool
}

// Start decides the span of a request from what ParseTraceparent (or
// TraceparentFromSQL) found. ts must not be nil.
//
// A valid parent is continued: its trace and span become snag's trace and
// parent. parent_based keeps the caller's sampled flag, always_on samples
// anyway, so an unsampled caller's trace leaves snag sampled. Anything
// else starts a sampled root. The span ID is new even when not sampled,
// so propagation looks the same either way.
func Start(ts *rules.TraceSettings, in SpanContext, res Result) Decision {
	d := Decision{SpanID: NewSpanID(), Sampled: true}
	if res != Valid || !in.Valid {
		d.TraceID = NewTraceID()
		return d
	}
	d.TraceID, d.Parent, d.Remote = in.TraceID, in.SpanID, true
	d.Sampled = ts.Sampler == rules.OTelSamplerAlwaysOn || in.Flags&0x01 != 0
	return d
}

// StartSQL decides the span of a pg or mysql statement: it continues the
// trace a trailing sqlcommenter comment names when ts.SQLCommenter is on,
// and starts a root otherwise. The statement is only read.
func StartSQL(ts *rules.TraceSettings, sql string) Decision {
	if ts.SQLCommenter {
		if sc, ok := TraceparentFromSQL(sql); ok {
			return Start(ts, sc, Valid)
		}
	}
	return Start(ts, SpanContext{}, Absent)
}

// SetIDs puts the span's IDs on e when it is sampled. An unsampled span,
// and the zero Decision of a request decided without tracing, leave e
// without IDs, so no span is exported for it.
func (d *Decision) SetIDs(e *events.Event) {
	if !d.Sampled {
		return
	}
	e.TraceID, e.SpanID = hex.EncodeToString(d.TraceID[:]), hex.EncodeToString(d.SpanID[:])
	if d.Remote {
		e.ParentSpanID = hex.EncodeToString(d.Parent[:])
	}
}

// Inject makes h, the header of a request snag forwards, name the span as
// its parent. Only the sampled flag is forwarded. in is what
// ParseTraceparent found in the client's header: tracestate goes on only with
// a valid parent. Without one (Absent, Invalid, Multiple) it is dropped, as
// W3C Trace Context discards a tracestate that arrives without a traceparent.
func (d *Decision) Inject(h http.Header, in Result) {
	var flags byte
	if d.Sampled {
		flags = 0x01
	}
	h["Traceparent"] = []string{Traceparent(d.TraceID, d.SpanID, flags)}
	if in != Valid {
		delete(h, "Tracestate")
	}
}
