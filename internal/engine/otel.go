package engine

import (
	"context"
	"net/netip"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// CheckOTel reports what refuses cfg, an otel block with defaults applied,
// in this process: an endpoint that is neither loopback nor one of the
// destinations allowed by Options.OTelRemote, or a bus whose tap belongs
// to another engine. Nil passes. The errors are rules.ValidationErrors.
func (e *Engine) CheckOTel(cfg *rules.OTelConfig) error {
	if cfg == nil {
		return nil
	}
	if e.otelFault != nil {
		return e.otelFault
	}
	if e.tapErr != nil {
		return rules.ValidationErrors{{Field: "otel", Message: "another engine already exports from this event bus"}}
	}
	if err := otel.CheckDestination(cfg.Endpoint, e.otelRemote); err != nil {
		return rules.ValidationErrors{{Field: "otel.endpoint", Message: err.Error()}}
	}
	return nil
}

// OTelStats returns the trace exporter's status and counters.
func (e *Engine) OTelStats() events.OTelStats { return e.exp.Stats() }

// TestOTel sends one synthetic span to the committed otel endpoint, as
// otel.Exporter.Test does. It takes no e.mu.
func (e *Engine) TestOTel(ctx context.Context) (otel.TestResult, error) { return e.exp.Test(ctx) }

// ownAddrs returns the addresses the proxies are bound to now, those of an
// apply not committed yet included. It never takes e.mu.
func (e *Engine) ownAddrs() []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range e.mgr.BoundAddrs() {
		if ap, err := netip.ParseAddrPort(a); err == nil {
			out = append(out, ap)
		}
	}
	return out
}
