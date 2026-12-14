package otel

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/zuhef/snag/internal/events"
)

// Errors of Exporter.Test.
var (
	// ErrNoBlock is returned when no otel block is configured.
	ErrNoBlock = errors.New("otel: no otel block is configured")
	// ErrTestBusy is returned while another test runs.
	ErrTestBusy = errors.New("otel: another export test is running")
)

// TestResult is the outcome of Exporter.Test (see events.OTelTestResult).
type TestResult = events.OTelTestResult

// Test sends one synthetic span, a new root named snag.test with the
// attribute snag.test=true, to the committed endpoint in one attempt,
// bounded by the export budget. It takes the destination, dial policy and
// transport of export, and nothing from its caller but ctx. It bypasses
// the queue and changes no counter, state or last error: it is a probe,
// not an export. One test runs at a time; the others get ErrTestBusy.
func (x *Exporter) Test(ctx context.Context) (TestResult, error) {
	if !x.testing.CompareAndSwap(false, true) {
		return TestResult{}, ErrTestBusy
	}
	defer x.testing.Store(false)
	x.mu.Lock()
	c := x.set
	if x.closing {
		c = nil
	}
	x.mu.Unlock()
	if c == nil {
		return TestResult{}, ErrNoBlock
	}
	tid, sid := NewTraceID(), NewSpanID()
	res := TestResult{TraceID: hex.EncodeToString(tid[:])}
	start := x.clk.Now()
	if c.err != nil {
		res.Error = classAddressClass // as export reports a refused destination
		return res, nil
	}
	t := unixNano(start)
	span := Span{TraceID: tid, SpanID: sid, Flags: 0x01 | FlagHasIsRemote, Name: "snag.test", Kind: KindServer,
		Start: t, End: t, Attributes: []KeyValue{Bool("snag.test", true)}}
	r := newRequest(&Resource{ServiceName: c.ServiceName, Version: x.version, InstanceID: instanceID, Seed: c.Seed}, []Span{span})
	body := AppendRequest(nil, &r)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	budget := x.clk.AfterFunc(exportBudget, func() { cancel(errBudget) })
	defer budget.Stop()
	defer context.AfterFunc(x.ctx, func() { cancel(errShutdown) })()
	// Its own client: the worker's is the worker's alone.
	cl := x.newClient(c.dest)
	defer cl.CloseIdleConnections()
	o := x.post(ctx, cl, c.dest.url, body)
	res.OK = o.ok && o.rejected <= 0
	res.StatusCode, res.Rejected = o.code, min(max(o.rejected, 0), 1) // one span sent
	if !o.ok {
		res.Error = o.class
	}
	res.DurationMS = float64(x.clk.Now().Sub(start).Microseconds()) / 1000
	return res, nil
}
