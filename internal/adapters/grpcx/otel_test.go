package grpcx

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// A client's trace context, as the tests send it.
const (
	clientTrace = "0af7651916cd43dd8448eb211c80319c"
	clientSpan  = "b7ad6b7169203331"
	clientTP    = "00-" + clientTrace + "-" + clientSpan + "-01"
)

// otelRS compiles proxy "rpc" with upstream, rules (YAML list items, ""
// for none) and the otel block otelYAML (a flow mapping, "" for none).
func otelRS(t testing.TB, upstream, otelYAML, rulesYAML string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: rpc\n    protocol: grpc\n    listen: 127.0.0.1:18081\n    upstream: %s\n", upstream)
	if rulesYAML == "" {
		doc += "rules: []\n"
	} else {
		doc += "rules:\n" + rulesYAML
	}
	if otelYAML != "" {
		doc += "otel: " + otelYAML + "\n"
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// call makes one unary call with metadata pairs and returns the call's
// terminal event and error.
func (hs *harness) call(t *testing.T, md ...string) (events.Event, error) {
	t.Helper()
	return hs.callCtx(t, testCtx(t), md...)
}

func (hs *harness) callCtx(t *testing.T, ctx context.Context, md ...string) (events.Event, error) {
	t.Helper()
	n := len(hs.rec.terminals())
	ctx = metadata.AppendToOutgoingContext(ctx, md...)
	_, err := unary(ctx, hs.dial(t), "x")
	return hs.rec.waitTerminals(t, n+1)[n], err
}

func TestOTelPropagation(t *testing.T) {
	for _, c := range []struct {
		name   string
		otel   string
		md     []string
		cont   bool
		flags  string
		ids    bool
		tstate []string
	}{
		{"absent", "{}", nil, false, "01", true, nil},
		{"tracestate only", "{}", []string{"tracestate", "vendor=stale"}, false, "01", true, nil},
		{"valid", "{}", []string{"traceparent", clientTP, "tracestate", "k=v"}, true, "01", true, []string{"k=v"}},
		{"invalid", "{}", []string{"traceparent", "00-" + clientTrace + "-0000000000000000-01", "tracestate", "k=v"}, false, "01", true, nil},
		{"multiple", "{}", []string{"traceparent", clientTP, "traceparent", clientTP, "tracestate", "k=v"}, false, "01", true, nil},
		{"always_on unsampled", "{sampler: always_on}", []string{"traceparent", clientTP[:53] + "00"}, true, "01", true, nil},
		{"parent_based unsampled", "{}", []string{"traceparent", clientTP[:53] + "00"}, true, "00", false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, nil)
			hs := newHarness(t, up.addr, "")
			hs.rs.Store(otelRS(t, up.addr, c.otel, ""))
			ev, err := hs.call(t, c.md...)
			if err != nil {
				t.Fatal(err)
			}
			md := up.md()
			tps := md.Get("traceparent")
			if len(tps) != 1 || len(tps[0]) != 55 {
				t.Fatalf("upstream traceparent %q", tps)
			}
			tp := tps[0]
			trace, span := tp[3:35], tp[36:52]
			if c.cont != (trace == clientTrace) || span == clientSpan || tp != "00-"+trace+"-"+span+"-"+c.flags {
				t.Fatalf("upstream traceparent %q for client %q", tp, c.md)
			}
			if got := md.Get("tracestate"); !slices.Equal(got, c.tstate) {
				t.Fatalf("upstream tracestate %q, want %q", got, c.tstate)
			}
			if !c.ids {
				if ev.TraceID != "" || ev.SpanID != "" || ev.ParentSpanID != "" {
					t.Fatalf("unsampled span has IDs: %+v", ev)
				}
				return
			}
			parent := ""
			if c.cont {
				parent = clientSpan
			}
			if ev.TraceID != trace || ev.SpanID != span || ev.ParentSpanID != parent {
				t.Fatalf("event IDs %s/%s/%s, upstream %s", ev.TraceID, ev.SpanID, ev.ParentSpanID, tp)
			}
		})
	}
}

// With propagate off, without an otel block and in panic mode, the
// upstream gets the client's trace metadata as it was.
func TestOTelHeadersUnchanged(t *testing.T) {
	for _, c := range []struct {
		name string
		rs   func(up string) *rules.RuleSet
		ids  bool
	}{
		{"propagate false", func(up string) *rules.RuleSet { return otelRS(t, up, "{propagate: false}", "") }, true},
		{"no block", func(up string) *rules.RuleSet { return otelRS(t, up, "", "") }, false},
		{"panic", func(up string) *rules.RuleSet { return otelRS(t, up, "{}", "").WithPanic(true) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, nil)
			hs := newHarness(t, up.addr, "")
			hs.rs.Store(c.rs(up.addr))
			for i, md := range [][]string{
				nil,
				{"traceparent", clientTP, "tracestate", "k=v"},
				{"traceparent", "bogus", "tracestate", "k=v"},
			} {
				ev, err := hs.call(t, md...)
				if err != nil {
					t.Fatal(err)
				}
				want := metadata.Pairs(md...)
				got := up.md()
				if !slices.Equal(got.Get("traceparent"), want.Get("traceparent")) || !slices.Equal(got.Get("tracestate"), want.Get("tracestate")) {
					t.Fatalf("call %d: upstream got %v, client sent %v", i, got, md)
				}
				if (ev.SpanID != "") != c.ids {
					t.Fatalf("call %d: event IDs %q/%q", i, ev.TraceID, ev.SpanID)
				}
			}
		})
	}
}

func TestOTelRulesWin(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	hs.rs.Store(otelRS(t, up.addr, "{}", `
  - {name: rm, proxy: rpc, match: {headers: {x-case: rm}}, actions: [{remove_headers: {request: [traceparent]}}]}
  - {name: seen, proxy: rpc, match: {headers: {traceparent: "`+clientTP+`"}}, actions: [{set_headers: {request: {x-seen: "1"}}}]}
`))
	ev, err := hs.call(t, "x-case", "rm", "traceparent", clientTP)
	if err != nil {
		t.Fatal(err)
	}
	if md := up.md(); len(md.Get("traceparent")) != 0 || len(md.Get("x-seen")) != 1 {
		t.Fatalf("upstream metadata %v", md)
	}
	if ev.TraceID != clientTrace {
		t.Fatalf("event %+v", ev)
	}
}

// Calls snag answers itself get a span and reach no upstream; the error
// event of a failed call carries its span's IDs.
func TestOTelAnsweredBySnag(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	hs.rs.Store(otelRS(t, up.addr, "{}", `
  - {name: ab, proxy: rpc, match: {headers: {x-case: abort}}, actions: [{abort: {code: 14}}]}
  - {name: dl, proxy: rpc, match: {headers: {x-case: deadline}}, actions: [{deadline: {ms: 1}}]}
`))
	for _, c := range []string{"abort", "deadline"} {
		// deadline waits out the client's grpc-timeout.
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		ev, err := hs.callCtx(t, ctx, "x-case", c, "traceparent", clientTP)
		cancel()
		if err == nil || ev.TraceID != clientTrace || ev.ParentSpanID != clientSpan || len(ev.SpanID) != 16 {
			t.Fatalf("%s: err %v, event %+v", c, err, ev)
		}
	}
	if n := up.calls.Load(); n != 0 {
		t.Fatalf("upstream got %d calls", n)
	}

	addr := deadUpstream(t)
	hs = newHarness(t, addr, "")
	hs.rs.Store(otelRS(t, addr, "{}", ""))
	ev, err := hs.call(t, "traceparent", clientTP)
	wantCode(t, err, codes.Unavailable)
	errs := hs.rec.errors()
	if len(errs) != 1 || ev.SpanID == "" || errs[0].TraceID != ev.TraceID || errs[0].SpanID != ev.SpanID || errs[0].ParentSpanID != clientSpan {
		t.Fatalf("terminal %+v, errors %+v", ev, errs)
	}
}

// The same seed and calls give the same decisions with tracing off and
// on: span IDs never draw from the seeded generators.
func TestOTelDeterminism(t *testing.T) {
	const rs = `
  - {name: slow, proxy: rpc, trigger: {percent: 60}, actions: [{delay: {ms: 1, jitter_ms: 1}}]}
  - {name: fail, proxy: rpc, trigger: {percent: 40}, actions: [{abort: {code: 14}}]}
`
	run := func(otelYAML string) []string {
		up := newUpstream(t, nil)
		hs := newHarness(t, up.addr, "")
		hs.rs.Store(otelRS(t, up.addr, otelYAML, rs))
		var out []string
		for range 40 {
			ev, _ := hs.call(t, "traceparent", clientTP)
			out = append(out, fmt.Sprintf("%s/%s/%d/%s", ev.Rule, ev.Action, ev.Status, ev.Detail))
		}
		return out
	}
	off, on := run(""), run("{sampler: always_on}")
	if !slices.Equal(off, on) {
		t.Fatalf("decisions differ with tracing on:\noff %q\non  %q", off, on)
	}
	if !slices.ContainsFunc(off, func(s string) bool { return strings.Contains(s, "delay ") }) || !slices.ContainsFunc(off, func(s string) bool { return strings.Contains(s, "/14/") }) {
		t.Fatalf("decisions %q", off)
	}
}

// deadUpstream returns an address whose listener closes every connection
// it accepts. It stays bound for the test, so no other listener (of this
// or a parallel test process) takes the port, as can happen to a closed one.
func deadUpstream(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}
