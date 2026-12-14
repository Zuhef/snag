package httpx

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// A client's trace context, as the tests send it.
const (
	clientTrace = "0af7651916cd43dd8448eb211c80319c"
	clientSpan  = "b7ad6b7169203331"
	clientTP    = "00-" + clientTrace + "-" + clientSpan + "-01"
)

// otelRS compiles proxy "web" with upstream, rules (YAML list items, ""
// for none) and the otel block otelYAML (a flow mapping, "" for none).
func otelRS(t testing.TB, upstream, otelYAML, rulesYAML string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: %s\n", upstream)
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

// traceUpstream records the trace headers of each request it gets.
type traceUpstream struct {
	addr string
	mu   sync.Mutex
	got  []http.Header
}

func newTraceUpstream(t testing.TB) *traceUpstream {
	u := &traceUpstream{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.got = append(u.got, http.Header{"Traceparent": r.Header.Values("Traceparent"), "Tracestate": r.Header.Values("Tracestate")})
		u.mu.Unlock()
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	u.addr = srv.Listener.Addr().String()
	return u
}

func (u *traceUpstream) requests() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.got)
}

// last returns the trace headers of the only request the upstream got.
func (u *traceUpstream) last(t testing.TB) http.Header {
	t.Helper()
	got := u.requests()
	if len(got) != 1 {
		t.Fatalf("upstream got %d requests, want 1", len(got))
	}
	return got[0]
}

// send sends a request with the given trace headers (several values per
// key are sent as separate lines) and returns the request's terminal event.
func (hs *harness) send(t testing.TB, hdr http.Header) events.Event {
	t.Helper()
	n := len(hs.rec.terminals())
	// POST: the client never retries it, so a drop is one request.
	req, err := http.NewRequest("POST", hs.url("/p"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vv := range hdr {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	if h := hdr.Get("Host"); h != "" {
		req.Host = h
	}
	if resp, err := hs.client.Do(req); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return hs.rec.waitTerminals(t, n+1)[n]
}

func wantTP(t testing.TB, got http.Header, trace, span, flags string) {
	t.Helper()
	if want := "00-" + trace + "-" + span + "-" + flags; !slices.Equal(got["Traceparent"], []string{want}) {
		t.Fatalf("upstream traceparent %q, want %q", got["Traceparent"], want)
	}
}

func TestOTelPropagation(t *testing.T) {
	for _, c := range []struct {
		name   string
		otel   string
		hdr    http.Header
		cont   bool   // the client's trace goes on
		flags  string // outgoing sampled flag
		ids    bool   // the event carries IDs
		tstate []string
	}{
		{"absent", "{}", http.Header{}, false, "01", true, nil},
		{"tracestate only", "{}", http.Header{"Tracestate": {"vendor=stale"}}, false, "01", true, nil},
		{"valid", "{}", http.Header{"Traceparent": {clientTP}, "Tracestate": {"k=v", "x=y"}}, true, "01", true, []string{"k=v", "x=y"}},
		{"invalid", "{}", http.Header{"Traceparent": {strings.ToUpper(clientTP)}, "Tracestate": {"k=v"}}, false, "01", true, nil},
		{"multiple", "{}", http.Header{"Traceparent": {clientTP, clientTP}, "Tracestate": {"k=v"}}, false, "01", true, nil},
		{"comma", "{}", http.Header{"Traceparent": {clientTP + "," + clientTP}, "Tracestate": {"k=v"}}, false, "01", true, nil},
		{"always_on unsampled", "{sampler: always_on}", http.Header{"Traceparent": {clientTP[:53] + "00"}}, true, "01", true, nil},
		{"parent_based unsampled", "{sampler: parent_based}", http.Header{"Traceparent": {clientTP[:53] + "00"}, "Tracestate": {"k=v"}}, true, "00", false, []string{"k=v"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := newTraceUpstream(t)
			hs := newHarness(t, up.addr, "", harnessOpts{rs: otelRS(t, up.addr, c.otel, "")})
			ev := hs.send(t, c.hdr)
			got := up.last(t)
			tp := got.Get("Traceparent")
			if len(tp) != 55 {
				t.Fatalf("upstream traceparent %q", got["Traceparent"])
			}
			trace, span := tp[3:35], tp[36:52]
			if c.cont != (trace == clientTrace) || span == clientSpan {
				t.Fatalf("upstream traceparent %q for client %q", tp, c.hdr["Traceparent"])
			}
			wantTP(t, got, trace, span, c.flags)
			if !slices.Equal(got["Tracestate"], c.tstate) {
				t.Fatalf("upstream tracestate %q, want %q", got["Tracestate"], c.tstate)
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
// upstream gets the client's trace headers as they were.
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
			up := newTraceUpstream(t)
			hs := newHarness(t, up.addr, "", harnessOpts{rs: c.rs(up.addr)})
			for i, hdr := range []http.Header{
				{},
				{"Traceparent": {clientTP}, "Tracestate": {"k=v"}},
				{"Traceparent": {"bogus"}, "Tracestate": {"k=v"}},
				{"Traceparent": {clientTP, "x"}, "Tracestate": {"a=b", "c=d"}},
			} {
				ev := hs.send(t, hdr)
				got := up.requests()[i]
				if !slices.Equal(got["Traceparent"], hdr["Traceparent"]) || !slices.Equal(got["Tracestate"], hdr["Tracestate"]) {
					t.Fatalf("request %d: upstream got %v, client sent %v", i, got, hdr)
				}
				if (ev.SpanID != "") != c.ids {
					t.Fatalf("request %d: event IDs %q/%q", i, ev.TraceID, ev.SpanID)
				}
				if c.ids && i == 1 && (ev.TraceID != clientTrace || ev.ParentSpanID != clientSpan) {
					t.Fatalf("the span does not continue the client's trace: %+v", ev)
				}
			}
		})
	}
}

// Rules edit traceparent after snag injects it, and match the client's.
func TestOTelRulesWin(t *testing.T) {
	up := newTraceUpstream(t)
	hs := newHarness(t, up.addr, "", harnessOpts{rs: otelRS(t, up.addr, "{}", `
  - {name: rm, proxy: web, match: {path: /p, headers: {X-Case: rm}}, actions: [{remove_headers: {request: [traceparent, tracestate]}}]}
  - {name: forge, proxy: web, match: {headers: {X-Case: forge}}, actions: [{set_headers: {request: {traceparent: forged}}}]}
  - {name: seen, proxy: web, match: {headers: {traceparent: "`+clientTP+`"}}, actions: [{set_headers: {response: {X-Seen: "1"}}}]}
`)})
	ev := hs.send(t, http.Header{"X-Case": {"rm"}, "Traceparent": {clientTP}, "Tracestate": {"k=v"}})
	if got := up.requests()[0]; len(got["Traceparent"]) != 0 || len(got["Tracestate"]) != 0 {
		t.Fatalf("remove_headers lost to the injection: %v", got)
	}
	if ev.TraceID != clientTrace || !slices.ContainsFunc(ev.Applied, func(a events.Applied) bool { return a.Rule == "seen" }) {
		t.Fatalf("match.headers did not see the client's traceparent: %+v", ev)
	}
	hs.send(t, http.Header{"X-Case": {"forge"}})
	if got := up.requests()[1]; !slices.Equal(got["Traceparent"], []string{"forged"}) {
		t.Fatalf("set_headers lost to the injection: %v", got)
	}
}

// Requests snag answers itself get a span and send nothing upstream; the
// error event of a request carries its span's IDs.
func TestOTelAnsweredBySnag(t *testing.T) {
	up := newTraceUpstream(t)
	rs := mockRS(t, up.addr, "{routes: [{name: m, match: {path: /p, headers: {X-Case: mock}}, responses: [{body: mocked}]}]}", `
  - {name: ab, proxy: web, match: {headers: {X-Case: abort}}, actions: [{abort: {status: 503}}]}
  - {name: dr, proxy: web, match: {headers: {X-Case: drop}}, actions: [drop]}
`, "otel: {}\n")
	hs := newMockHarness(t, up.addr, rs)
	for _, c := range []struct {
		hdr  http.Header
		errs int
	}{
		{http.Header{"X-Case": {"abort"}}, 0},
		{http.Header{"X-Case": {"drop"}}, 0},
		{http.Header{"X-Case": {"mock"}}, 0},
		{http.Header{"Host": {"evil.example"}}, 1},
	} {
		c.hdr.Set("Traceparent", clientTP)
		ev := hs.send(t, c.hdr)
		if ev.TraceID != clientTrace || ev.ParentSpanID != clientSpan || len(ev.SpanID) != 16 {
			t.Fatalf("%v: event IDs %q/%q/%q", c.hdr, ev.TraceID, ev.SpanID, ev.ParentSpanID)
		}
		if n := len(up.requests()); n != 0 {
			t.Fatalf("%v: upstream got %d requests", c.hdr, n)
		}
		var errs []events.Event
		for _, e := range hs.rec.errors() {
			if e.ReqID == ev.ReqID {
				errs = append(errs, e)
			}
		}
		if len(errs) != c.errs {
			t.Fatalf("%v: %d error events", c.hdr, len(errs))
		}
		for _, e := range errs {
			if e.TraceID != ev.TraceID || e.SpanID != ev.SpanID || e.ParentSpanID != ev.ParentSpanID {
				t.Fatalf("error event IDs %q/%q/%q, terminal %q/%q/%q", e.TraceID, e.SpanID, e.ParentSpanID, ev.TraceID, ev.SpanID, ev.ParentSpanID)
			}
		}
	}
}

func TestOTelUpstreamErrorIDs(t *testing.T) {
	addr := deadUpstream(t)
	hs := newHarness(t, addr, "", harnessOpts{rs: otelRS(t, addr, "{}", "")})
	ev := hs.send(t, http.Header{})
	errs := hs.rec.errors()
	if len(errs) != 1 || ev.SpanID == "" || errs[0].TraceID != ev.TraceID || errs[0].SpanID != ev.SpanID || errs[0].ParentSpanID != "" {
		t.Fatalf("terminal %+v, errors %+v", ev, errs)
	}
}

// The HAR entry records the client's traceparent and snag's span.
func TestOTelHAR(t *testing.T) {
	up := newTraceUpstream(t)
	m := har.NewManager()
	m.Reconcile([]har.CaptureConfig{{Name: "c", Proxy: "*", Enabled: true, MaxEntries: 10, MaxBytes: 1 << 20, Policy: har.NewPolicy(false, 0, nil, nil)}}, []string{"web"})
	hs := newHarness(t, up.addr, "", harnessOpts{rs: otelRS(t, up.addr, "{}", ""), captures: m})
	ev := hs.send(t, http.Header{"Traceparent": {clientTP}})
	e := harEntries(t, m, "c", 1)[0]
	if !slices.Contains(e.Request.Headers, struct{ Name, Value string }{"Traceparent", clientTP}) {
		t.Fatalf("HAR request headers %v", e.Request.Headers)
	}
	if e.Snag.TraceID != clientTrace || e.Snag.SpanID != ev.SpanID || ev.SpanID == "" {
		t.Fatalf("_snag %+v, event span %s", e.Snag, ev.SpanID)
	}
}

// The same seed and traffic give the same decisions with tracing off and
// on: span IDs never draw from the seeded generators.
func TestOTelDeterminism(t *testing.T) {
	const rs = `
  - {name: slow, proxy: web, trigger: {percent: 60}, actions: [{delay: {ms: 1, jitter_ms: 1}}]}
  - {name: fail, proxy: web, trigger: {percent: 40}, actions: [{abort: {status: 503}}]}
`
	run := func(otelYAML string) []string {
		up := newTraceUpstream(t)
		hs := newHarness(t, up.addr, "", harnessOpts{rs: otelRS(t, up.addr, otelYAML, rs)})
		var out []string
		for range 40 {
			ev := hs.send(t, http.Header{"Traceparent": {clientTP}})
			out = append(out, fmt.Sprintf("%s/%s/%d/%s", ev.Rule, ev.Action, ev.Status, ev.Detail))
		}
		return out
	}
	off, on := run(""), run("{sampler: always_on}")
	if !slices.Equal(off, on) {
		t.Fatalf("decisions differ with tracing on:\noff %q\non  %q", off, on)
	}
	if !slices.ContainsFunc(off, func(s string) bool { return strings.Contains(s, "delay ") }) || !slices.ContainsFunc(off, func(s string) bool { return strings.Contains(s, "/503/") }) {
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
