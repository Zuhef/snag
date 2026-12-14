package otel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
)

var xT0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// received is one request the test receiver got.
type received struct {
	method, path string
	header       http.Header
	req          *Request
	err          error
}

// xh drives an Exporter on a fake clock against an httptest receiver.
// The worker reports every wait it arms and every export it ends, so
// tests advance the clock only when the worker waits on it.
type xh struct {
	t     *testing.T
	fc    *clock.Fake
	x     *Exporter
	srv   *httptest.Server
	got   chan received
	waits chan time.Duration
	// pending holds waits cycle read but did not act on.
	pending []time.Duration
	done    chan struct{}
	reply   atomic.Pointer[http.HandlerFunc]
	logs    *logRecorder
	reqID   atomic.Uint64
}

func ok200(w http.ResponseWriter, _ *http.Request) {}

func newXH(t *testing.T, reply http.HandlerFunc) *xh {
	t.Helper()
	leakCheck(t)
	h := &xh{t: t, fc: clock.NewFake(xT0), got: make(chan received, 1024), waits: make(chan time.Duration, 4096),
		done: make(chan struct{}, 1024), logs: &logRecorder{}}
	h.setReply(reply)
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec := received{method: r.Method, path: r.URL.Path, header: r.Header.Clone()}
		rec.req, rec.err = decodeRequest(body)
		h.got <- rec
		(*h.reply.Load())(w, r)
	}))
	h.x = NewExporter(ExporterOptions{Clock: h.fc, Logger: slog.New(h.logs), Version: "1.2.3"})
	h.x.jitter = func(max time.Duration) time.Duration { return max }
	h.x.onWait = func(d time.Duration) { h.waits <- d }
	h.x.onDone = func() { h.done <- struct{}{} }
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		h.x.Shutdown(ctx)
		h.srv.CloseClientConnections()
		h.srv.Close()
	})
	return h
}

func (h *xh) setReply(f http.HandlerFunc) { h.reply.Store(&f) }

func (h *xh) settings() *Settings {
	return &Settings{Endpoint: h.srv.URL, ServiceName: "svc", BatchTimeout: time.Second, MaxQueueSpans: 2048, Seed: 7}
}

// start configures and starts the exporter.
func (h *xh) start(s *Settings) {
	h.x.Reconfigure(s)
	h.x.Start()
}

// event returns a span event with a new request ID.
func (h *xh) event() events.Event {
	id := h.reqID.Add(1)
	e := baseEvent("http", events.KindPass)
	e.Method, e.Path, e.ReqID = "GET", "/a", id
	e.Body = &events.BodyDiff{}
	return e
}

func (h *xh) offer(n int) {
	for range n {
		e := h.event()
		h.x.Offer(&e)
	}
}

// wait returns the next wait the worker arms.
func (h *xh) wait() time.Duration {
	h.t.Helper()
	if len(h.pending) > 0 {
		d := h.pending[0]
		h.pending = h.pending[1:]
		return d
	}
	select {
	case d := <-h.waits:
		return d
	case <-time.After(10 * time.Second):
		h.t.Fatal("the worker armed no wait")
		return 0
	}
}

// expect skips the worker's waits until it arms one of d. Repeated waits
// come from spurious wake-ups; they are harmless because deadlines are
// absolute.
func (h *xh) expect(d time.Duration) {
	h.t.Helper()
	for {
		got := h.wait()
		if got == d {
			return
		}
		if got != -1 && got != d {
			h.t.Fatalf("worker waits %v, want %v", got, d)
		}
	}
}

// cycle advances the clock through the worker's waits until the receiver
// gets a request.
func (h *xh) cycle() received {
	h.t.Helper()
	for _, d := range h.pending {
		if d > 0 {
			h.fc.Advance(d)
		}
	}
	h.pending = nil
	for {
		select {
		case r := <-h.got:
			if r.err != nil {
				h.t.Fatalf("bad request body: %v", r.err)
			}
			return r
		case d := <-h.waits:
			// The receiver gets a request before it answers, so a wait
			// armed after the answer finds it here: keep that wait for
			// the test instead of advancing through it.
			select {
			case r := <-h.got:
				h.pending = append(h.pending, d)
				if r.err != nil {
					h.t.Fatalf("bad request body: %v", r.err)
				}
				return r
			default:
			}
			if d > 0 {
				h.fc.Advance(d)
			}
		case <-time.After(10 * time.Second):
			h.t.Fatal("no request")
		}
	}
}

// recv returns the next request the receiver gets.
func (h *xh) recv() received {
	h.t.Helper()
	select {
	case r := <-h.got:
		return r
	case <-time.After(10 * time.Second):
		h.t.Fatal("no request")
		return received{}
	}
}

// signal waits for a value on c.
func signal[T any](t *testing.T, c <-chan T) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
	}
}

// exported waits for the worker to end an export.
func (h *xh) exported() {
	h.t.Helper()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		h.t.Fatal("no export ended")
	}
}

// noRequest reports a request the receiver got.
func (h *xh) noRequest() {
	h.t.Helper()
	select {
	case r := <-h.got:
		h.t.Fatalf("unexpected request %s %s", r.method, r.path)
	default:
	}
}

func (h *xh) stats() events.OTelStats { return h.x.Stats() }

// leakCheck fails the test if goroutines it started outlive it.
func leakCheck(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				t.Errorf("goroutine leak: %d before, %d after\n%s", before, runtime.NumGoroutine(), buf[:runtime.Stack(buf, true)])
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// logRecorder is a slog handler that keeps every record.
type logRecorder struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (l *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (l *logRecorder) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	l.recs = append(l.recs, r.Clone())
	l.mu.Unlock()
	return nil
}
func (l *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logRecorder) WithGroup(string) slog.Handler      { return l }

// lines returns "LEVEL message key=value..." per record.
func (l *logRecorder) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, r := range l.recs {
		s := r.Level.String() + " " + r.Message
		r.Attrs(func(a slog.Attr) bool {
			s += " " + a.String()
			return true
		})
		out = append(out, s)
	}
	return out
}

func resourceAttr(r *Request, key string) string {
	for _, kv := range r.Resource {
		if kv.Key == key {
			return kv.Value.Str
		}
	}
	return ""
}

func reqIDs(r *Request) []int64 {
	var out []int64
	for _, s := range r.Spans {
		for _, kv := range s.Attributes {
			if kv.Key == "snag.req_id" {
				out = append(out, kv.Value.Int)
			}
		}
	}
	return out
}

func TestExporterBatchTimeout(t *testing.T) {
	h := newXH(t, ok200)
	h.start(h.settings())
	h.expect(-1)
	h.offer(3)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	r := h.cycle()
	h.exported()
	if r.method != http.MethodPost || r.path != "/v1/traces" {
		t.Fatalf("request %s %s", r.method, r.path)
	}
	// Go's server moves Host out of the header map; nothing else may be
	// sent: no compression, no extra headers. Connection: close comes from
	// the transport, which keeps no connection between requests.
	want := http.Header{"Content-Type": {"application/x-protobuf"}, "User-Agent": {"snag/1.2.3"}, "Content-Length": r.header["Content-Length"],
		"Connection": {"close"}}
	if fmt.Sprint(r.header) != fmt.Sprint(want) || len(r.header["Content-Length"]) != 1 {
		t.Fatalf("headers %v", r.header)
	}
	if len(r.req.Spans) != 3 || !slices.Equal(reqIDs(r.req), []int64{1, 2, 3}) {
		t.Fatalf("spans %v", reqIDs(r.req))
	}
	if got := resourceAttr(r.req, "service.name"); got != "svc" {
		t.Fatalf("service.name %q", got)
	}
	if got := resourceAttr(r.req, "service.version"); got != "1.2.3" {
		t.Fatalf("service.version %q", got)
	}
	if got := resourceAttr(r.req, "snag.seed"); got != "7" {
		t.Fatalf("snag.seed %q", got)
	}
	if id := resourceAttr(r.req, "service.instance.id"); len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("service.instance.id %q", id)
	}
	if r.req.ScopeName != "github.com/zuhef/snag" || r.req.ScopeVersion != "1.2.3" ||
		r.req.ScopeSchemaURL != "https://opentelemetry.io/schemas/1.45.0" || r.req.ResourceSchemaURL != r.req.ScopeSchemaURL {
		t.Fatalf("scope %+v", r.req)
	}
	st := h.stats()
	if st.State != "ok" || st.Exported != 3 || st.Queued != 3 || st.Exports != 1 || st.QueueSpans != 0 ||
		!st.LastExport.Equal(xT0.Add(time.Second)) || st.Endpoint != h.srv.URL+"/v1/traces" || st.QueueCap != 2048 {
		t.Fatalf("stats %+v", st)
	}
	if len(st.Dropped) != 5 {
		t.Fatalf("dropped %v", st.Dropped)
	}
	for k, v := range st.Dropped {
		if v != 0 {
			t.Fatalf("dropped %s = %d", k, v)
		}
	}
}

// 512 queued spans wake the worker without the timer; the rest wait for
// batch_timeout.
func TestExporterBatchByCount(t *testing.T) {
	h := newXH(t, ok200)
	h.start(h.settings())
	h.expect(-1)
	h.offer(600)
	r := h.recv()
	h.exported()
	if len(r.req.Spans) != 512 {
		t.Fatalf("first batch %d spans", len(r.req.Spans))
	}
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	r = h.cycle()
	h.exported()
	if ids := reqIDs(r.req); len(ids) != 88 || ids[0] != 513 {
		t.Fatalf("second batch %d spans from %v", len(ids), ids[:1])
	}
}

// A batch never mixes seeds: each request carries its spans' seed.
func TestExporterSeedSplit(t *testing.T) {
	h := newXH(t, ok200)
	s := h.settings()
	h.start(s)
	h.offer(2)
	s2 := *s
	s2.Seed = 99
	h.x.Reconfigure(&s2)
	h.offer(3)
	r1 := h.cycle()
	h.exported()
	r2 := h.cycle()
	h.exported()
	if resourceAttr(r1.req, "snag.seed") != "7" || len(r1.req.Spans) != 2 ||
		resourceAttr(r2.req, "snag.seed") != "99" || len(r2.req.Spans) != 3 {
		t.Fatalf("batches: seed %s with %d spans, seed %s with %d spans", resourceAttr(r1.req, "snag.seed"), len(r1.req.Spans),
			resourceAttr(r2.req, "snag.seed"), len(r2.req.Spans))
	}
}

// The batch bytes bound splits a queue whose encodings exceed 4 MiB.
func TestExporterByteSplit(t *testing.T) {
	h := newXH(t, ok200)
	s := h.settings()
	h.start(s)
	h.expect(-1)
	big := h.event()
	big.Path = "/" + strings.Repeat("p", events.MaxPathBytes-1)
	per := encBound(&big)
	fit := (maxBatchBytes - batchReserve) / per
	for range fit + 3 {
		e := big
		e.ReqID = h.reqID.Add(1)
		h.x.Offer(&e)
	}
	r := h.cycle()
	h.exported()
	if len(r.req.Spans) != fit {
		t.Fatalf("first batch %d spans, want %d", len(r.req.Spans), fit)
	}
	r = h.cycle()
	h.exported()
	if len(r.req.Spans) != 3 {
		t.Fatalf("second batch %d spans", len(r.req.Spans))
	}
}

func TestExporterQueueCountCap(t *testing.T) {
	h := newXH(t, ok200)
	s := h.settings()
	s.MaxQueueSpans = 64
	h.start(s)
	h.offer(70)
	st := h.stats()
	if st.QueueSpans != 64 || st.Queued != 64 || st.Dropped["queue_full"] != 6 || st.QueueCap != 64 {
		t.Fatalf("stats %+v", st)
	}
	// The oldest are kept.
	r := h.cycle()
	h.exported()
	if ids := reqIDs(r.req); len(ids) != 64 || ids[0] != 1 || ids[63] != 64 {
		t.Fatalf("exported %v", ids)
	}
}

// The batch in flight stays accounted until its export ends, so the queue
// cannot refill behind it: queue plus batch never exceed 16 MiB.
func TestExporterQueueMemCapWithBatchInFlight(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
	})
	t.Cleanup(func() { close(release) })
	s := h.settings()
	s.MaxQueueSpans = 16384
	h.start(s)
	big := h.event()
	big.Path = "/" + strings.Repeat("p", events.MaxPathBytes-1)
	m := mem(&big)
	fit := maxQueueMem / m
	offer := func(n int) {
		for range n {
			e := big
			e.ReqID = h.reqID.Add(1)
			h.x.Offer(&e)
		}
	}
	offer(600) // 512 wakes the worker
	h.recv()
	signal(t, entered)
	inFlight := h.stats().QueueSpans
	offer(fit + 100)
	st := h.stats()
	if st.QueueSpans != fit || st.Dropped["queue_full"] != uint64(600+fit+100-fit) {
		t.Fatalf("with %d in flight: queue %d, dropped %d; want %d and %d", inFlight, st.QueueSpans,
			st.Dropped["queue_full"], fit, 600+100)
	}
	h.x.mu.Lock()
	acc := h.x.mem
	h.x.mu.Unlock()
	if acc > maxQueueMem || acc != fit*m {
		t.Fatalf("accounted %d bytes, want %d (cap %d)", acc, fit*m, maxQueueMem)
	}
}

// A smaller max_queue_spans drops the newest spans beyond it.
func TestExporterReconfigureSmallerCap(t *testing.T) {
	h := newXH(t, ok200)
	s := h.settings()
	h.start(s)
	h.offer(100)
	s2 := *s
	s2.MaxQueueSpans = 64
	h.x.Reconfigure(&s2)
	if st := h.stats(); st.QueueSpans != 64 || st.Dropped["queue_full"] != 36 {
		t.Fatalf("stats %+v", st)
	}
	r := h.cycle()
	h.exported()
	if ids := reqIDs(r.req); len(ids) != 64 || ids[63] != 64 {
		t.Fatalf("kept %v", ids)
	}
	h.x.mu.Lock()
	acc := h.x.mem
	h.x.mu.Unlock()
	if acc != 0 {
		t.Fatalf("accounted %d bytes after the export", acc)
	}
}

// Without a block nothing is queued or counted.
func TestExporterOfferWithoutBlock(t *testing.T) {
	h := newXH(t, ok200)
	h.x.Start()
	h.offer(3)
	h.x.Reconfigure(h.settings())
	h.x.Reconfigure(nil)
	h.offer(2)
	st := h.stats()
	h.x.mu.Lock()
	n := len(h.x.q)
	h.x.mu.Unlock()
	if st.Queued != 0 || st.QueueSpans != 0 || n != 0 || st.State != "off" || st.Dropped["queue_full"] != 0 {
		t.Fatalf("stats %+v, %d records", st, n)
	}

	// An Offer that read qcap just before the block was removed must still
	// drop the span: the lock-held recheck of x.set is what stops it.
	h.x.qcap.Store(5)
	h.offer(2)
	h.x.qcap.Store(0)
	h.x.mu.Lock()
	n = len(h.x.q)
	h.x.mu.Unlock()
	if n != 0 || h.x.queued.Load() != 0 {
		t.Fatalf("offer racing block removal queued %d records", n)
	}
}

func TestExporterRetry(t *testing.T) {
	for _, code := range []int{408, 429, 502, 503, 504} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var calls atomic.Int32
			h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) <= 2 {
					w.WriteHeader(code)
				}
			})
			h.start(h.settings())
			h.offer(2)
			h.cycle()
			h.expect(250 * time.Millisecond)
			h.fc.Advance(250 * time.Millisecond)
			h.recv()
			h.expect(500 * time.Millisecond)
			h.fc.Advance(500 * time.Millisecond)
			h.recv()
			h.exported()
			st := h.stats()
			if st.State != "ok" || st.Retries != 2 || st.Exports != 1 || st.Exported != 2 || st.ExportErrors != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// Every attempt of a batch shares one 10 s budget from the first: with
// backoff 0.25, 0.5, 1, 2 and 4 s the sixth attempt is at 7.75 s and the
// next (5 s later) would be past the budget.
func TestExporterRetryBudget(t *testing.T) {
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	start := h.fc.Now()
	for i, d := range []time.Duration{250, 500, 1000, 2000, 4000} {
		h.expect(d * time.Millisecond)
		h.fc.Advance(d * time.Millisecond)
		select {
		case <-h.got:
		case <-time.After(10 * time.Second):
			t.Fatalf("attempt %d missing", i+2)
		}
	}
	h.exported()
	h.noRequest()
	st := h.stats()
	if st.State != "failing" || st.Retries != 5 || st.ExportErrors != 1 || st.Dropped["export_failed"] != 1 ||
		st.LastError != "http 503" || h.fc.Now().Sub(start) != 7750*time.Millisecond {
		t.Fatalf("stats %+v after %v", st, h.fc.Now().Sub(start))
	}
}

// A Retry-After within the budget is waited for exactly.
func TestExporterRetryAfterWithinBudget(t *testing.T) {
	var calls atomic.Int32
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(429)
		}
	})
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.expect(2 * time.Second)
	h.fc.Advance(2 * time.Second)
	h.recv()
	h.exported()
	if st := h.stats(); st.State != "ok" || st.Retries != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Retry-After: 0 still waits the first backoff step.
func TestExporterRetryAfterZero(t *testing.T) {
	var calls atomic.Int32
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(503)
		}
	})
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.expect(backoffInitial)
	h.noRequest()
	h.fc.Advance(backoffInitial)
	h.recv()
	h.exported()
}

// A Retry-After past the budget fails the batch at once, and the next
// batch waits for it (at most 60 s).
func TestExporterRetryAfterBeyondBudget(t *testing.T) {
	for _, ra := range []struct {
		header string
		cool   time.Duration
	}{{"60", 60 * time.Second}, {"3600", 60 * time.Second}, {"15", 15 * time.Second}} {
		t.Run(ra.header, func(t *testing.T) {
			var calls atomic.Int32
			h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", ra.header)
					w.WriteHeader(503)
				}
			})
			h.start(h.settings())
			h.offer(1)
			h.cycle()
			h.exported()
			h.noRequest()
			if st := h.stats(); st.State != "failing" || st.Retries != 0 || st.Dropped["export_failed"] != 1 {
				t.Fatalf("stats %+v", st)
			}
			h.offer(1)
			h.expect(ra.cool)
			h.fc.Advance(ra.cool - time.Millisecond)
			h.noRequest()
			h.fc.Advance(time.Millisecond)
			h.recv()
			h.exported()
		})
	}
}

// Other statuses, including redirects, are not retried; the batch is
// dropped.
func TestExporterNotRetried(t *testing.T) {
	for _, c := range []struct {
		code  int
		class string
	}{{400, "http 400"}, {413, "http 413"}, {500, "http 500"}, {501, "http 501"}, {302, "redirect"}, {307, "redirect"}} {
		t.Run(fmt.Sprint(c.code), func(t *testing.T) {
			h := newXH(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(c.code) })
			h.start(h.settings())
			h.offer(2)
			h.cycle()
			h.exported()
			h.noRequest()
			st := h.stats()
			if st.State != "failing" || st.Retries != 0 || st.Dropped["export_failed"] != 2 || st.LastError != c.class || st.ExportErrors != 1 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// A real redirect is not followed: the target never sees a request.
func TestExporterRedirectNotFollowed(t *testing.T) {
	var target atomic.Int32
	h := newXH(t, nil)
	h.setReply(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			target.Add(1)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.exported()
	h.noRequest()
	if target.Load() != 0 || h.stats().LastError != "redirect" {
		t.Fatalf("redirect followed (%d) or class %q", target.Load(), h.stats().LastError)
	}
}

func TestTransportPolicy(t *testing.T) {
	x := NewExporter(ExporterOptions{})
	tr := x.newTransport(&dest{})
	if tr.Proxy != nil {
		t.Fatal("Transport.Proxy is set")
	}
	if tr.ForceAttemptHTTP2 || !tr.DisableCompression || !tr.DisableKeepAlives || tr.MaxResponseHeaderBytes != MaxResponseBytes {
		t.Fatalf("transport %+v", tr)
	}
	if err := noRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect = %v", err)
	}
}

// A response is read up to 64 KiB, however much the collector sends.
func TestExporterResponseCap(t *testing.T) {
	var wrote atomic.Int64
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-protobuf")
		chunk := make([]byte, 32<<10)
		for wrote.Load() < 1<<30 {
			n, err := w.Write(chunk)
			wrote.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.exported()
	if st := h.stats(); st.State != "ok" || st.Exported != 1 {
		t.Fatalf("stats %+v", st)
	}
	h.srv.CloseClientConnections()
	if wrote.Load() >= 1<<30 {
		t.Fatal("the whole response was read")
	}
}

// partial_success counts rejected spans; its message goes nowhere.
func TestExporterPartialSuccess(t *testing.T) {
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Write(response(2, "bad spans \x1b[31m"))
	})
	h.start(h.settings())
	h.offer(5)
	h.cycle()
	h.exported()
	st := h.stats()
	if st.State != "ok" || st.Exported != 3 || st.Rejected != 2 || st.LastError != "" {
		t.Fatalf("stats %+v", st)
	}
	if strings.Contains(fmt.Sprint(st, h.logs.lines()), "bad spans") {
		t.Fatal("collector message leaked")
	}
}

// An encoding past the request limit is dropped, not sent.
func TestExporterTooLarge(t *testing.T) {
	h := newXH(t, ok200)
	h.x.limit = 100
	h.start(h.settings())
	h.offer(3)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	h.exported()
	h.noRequest()
	if st := h.stats(); st.Dropped["too_large"] != 3 || st.Exports != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Removing the block exports what is queued once, at once, with the old
// settings; a collector that does not answer within 2 s costs the batch.
func TestExporterBlockRemoved(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	var hang atomic.Bool
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			entered <- struct{}{}
			<-block
		}
	})
	t.Cleanup(func() { close(block) })
	h.start(h.settings())
	h.offer(3)
	h.expect(time.Second)
	h.x.Reconfigure(nil)
	r := h.recv()
	h.exported()
	if len(r.req.Spans) != 3 || h.stats().State != "off" || h.stats().Exported != 3 {
		t.Fatalf("final export: %d spans, %+v", len(r.req.Spans), h.stats())
	}

	hang.Store(true)
	h.x.Reconfigure(h.settings())
	h.offer(4)
	h.x.Reconfigure(nil)
	h.recv()
	signal(t, entered)
	h.fc.Advance(removeFlush)
	h.exported()
	if st := h.stats(); st.Dropped["shutdown"] != 4 || st.State != "off" || st.ExportErrors != 0 {
		t.Fatalf("stats %+v", st)
	}
	// The final export is one attempt: a 503 is not retried.
	hang.Store(false)
	h.setReply(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	h.x.Reconfigure(h.settings())
	h.offer(2)
	h.x.Reconfigure(nil)
	h.recv()
	h.exported()
	h.noRequest()
	if st := h.stats(); st.Dropped["export_failed"] != 2 || st.Retries != 0 || st.State != "off" {
		t.Fatalf("stats %+v", st)
	}
	// Export works again with a new block.
	h.setReply(ok200)
	h.x.Reconfigure(h.settings())
	h.offer(1)
	h.cycle()
	h.exported()
	if st := h.stats(); st.State != "ok" || st.Exported != 4 {
		t.Fatalf("stats %+v", st)
	}
}

// Shutdown flushes what is queued, gives a collector that never answers
// 5 s, and leaves no goroutine.
func TestExporterShutdown(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	defer close(block)
	h.start(h.settings())
	h.offer(3)
	h.expect(time.Second)
	shut := make(chan struct{})
	go func() {
		h.x.Shutdown(context.Background())
		close(shut)
	}()
	h.recv()
	signal(t, entered)
	h.fc.Advance(shutdownFlush - time.Millisecond)
	select {
	case <-shut:
		t.Fatal("Shutdown returned before its cap")
	default:
	}
	h.fc.Advance(time.Millisecond)
	select {
	case <-shut:
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown not bounded")
	}
	if st := h.stats(); st.Dropped["shutdown"] != 3 {
		t.Fatalf("stats %+v", st)
	}
	h.offer(1) // after Shutdown: queued nowhere
	if st := h.stats(); st.Queued != 3 || st.QueueSpans != 0 {
		t.Fatalf("after Shutdown: %+v", st)
	}
	h.x.Shutdown(context.Background())
}

// Shutdown with an empty queue returns at once, without the clock.
func TestExporterShutdownIdle(t *testing.T) {
	h := newXH(t, ok200)
	h.start(h.settings())
	h.expect(-1)
	h.x.Shutdown(context.Background())
	unstarted := NewExporter(ExporterOptions{})
	unstarted.Shutdown(context.Background())
}

// The state machine and the slog lines: one warning on entering failing,
// at most one a minute while it lasts, one info line on recovery. The
// cool-down doubles from batch_timeout up to 5 s.
func TestExporterStateAndLog(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(400)
		}
	})
	if st := h.stats(); st.State != "off" {
		t.Fatalf("initial state %q", st.State)
	}
	h.start(h.settings())
	if st := h.stats(); st.State != "idle" {
		t.Fatalf("state %q", st.State)
	}
	var cools []time.Duration
	warns := func() int {
		n := 0
		for _, l := range h.logs.lines() {
			if strings.HasPrefix(l, "WARN otel export failing") {
				n++
			}
		}
		return n
	}
	h.offer(1)
	h.cycle()
	h.exported()
	if warns() != 1 || h.stats().State != "failing" {
		t.Fatalf("after the first failure: %v, %+v", h.logs.lines(), h.stats())
	}
	if l := h.logs.lines()[0]; l != "WARN otel export failing class=http 400 dropped=1" {
		t.Fatalf("warning %q", l)
	}
	// Every commit reconfigures; the same settings change nothing.
	h.x.mu.Lock()
	cool := h.x.coolUntil
	h.x.mu.Unlock()
	h.x.Reconfigure(h.settings())
	h.x.mu.Lock()
	same := h.x.coolUntil.Equal(cool)
	h.x.mu.Unlock()
	if st := h.stats(); st.State != "failing" || !same || cool.IsZero() {
		t.Fatalf("after the same settings: %+v, cool-down %v", st, same)
	}
	for h.fc.Now().Sub(xT0) < 64*time.Second {
		before := h.fc.Now()
		h.offer(1)
		h.cycle()
		h.exported()
		cools = append(cools, h.fc.Now().Sub(before))
		if h.fc.Now().Sub(xT0) < 61*time.Second && warns() != 1 {
			t.Fatalf("warned again at %v", h.fc.Now().Sub(xT0))
		}
	}
	if warns() != 2 {
		t.Fatalf("%d warnings after a minute", warns())
	}
	if want := []time.Duration{2, 4, 5, 5}; !slices.Equal(cools[:4], []time.Duration{want[0] * time.Second,
		want[1] * time.Second, want[2] * time.Second, want[3] * time.Second}) {
		t.Fatalf("cool-downs %v", cools)
	}
	fail.Store(false)
	h.offer(1)
	h.cycle()
	h.exported()
	lines := h.logs.lines()
	if h.stats().State != "ok" || lines[len(lines)-1] != "INFO otel export recovered" {
		t.Fatalf("after recovery: %+v, %v", h.stats(), lines)
	}
	// No cool-down after a success.
	h.offer(1)
	h.expect(time.Second)
}

// The policy refuses snag's own listener at dial time, wildcard binds
// included; no request reaches it.
func TestExporterOwnListener(t *testing.T) {
	for _, wildcard := range []bool{false, true} {
		t.Run(fmt.Sprint("wildcard=", wildcard), func(t *testing.T) {
			h := newXH(t, ok200)
			ap := netip.MustParseAddrPort(h.srv.Listener.Addr().String())
			if wildcard {
				ap = netip.AddrPortFrom(netip.IPv4Unspecified(), ap.Port())
			}
			h.x.ownAddrs = func() []netip.AddrPort { return []netip.AddrPort{ap} }
			h.start(h.settings())
			h.offer(2)
			h.expect(time.Second)
			h.fc.Advance(time.Second)
			h.exported()
			h.noRequest()
			st := h.stats()
			if st.State != "refused" || st.LastError != "own listener" || st.Dropped["refused"] != 2 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// A request that cannot connect is retried within the budget.
func TestExporterConnectionRefused(t *testing.T) {
	h := newXH(t, ok200)
	var dials atomic.Int32
	h.x.dialer = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	h.start(h.settings())
	h.offer(1)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	h.expect(250 * time.Millisecond)
	if st := h.stats(); st.Retries != 1 || dials.Load() != 1 {
		t.Fatalf("stats %+v, %d dials", st, dials.Load())
	}
	h.fc.Advance(250 * time.Millisecond)
	h.expect(500 * time.Millisecond)
	// Shutdown makes one last attempt, without waiting on the clock.
	h.x.Shutdown(context.Background())
	if st := h.stats(); st.LastError != "connection refused" || st.Dropped["export_failed"] != 1 || dials.Load() != 3 {
		t.Fatalf("stats %+v, %d dials", st, dials.Load())
	}
}

// The exporter never publishes on the bus it taps, also while failing.
func TestExporterPublishesNoEvents(t *testing.T) {
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	b, err := events.NewBus(events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sub := b.Subscribe(events.Filter{})
	defer sub.Close()
	if err := b.SetTap(h.x); err != nil {
		t.Fatal(err)
	}
	h.start(h.settings())
	b.Publish(h.event())
	h.cycle()
	h.exported()
	if h.stats().State != "failing" {
		t.Fatalf("stats %+v", h.stats())
	}
	if n := len(sub.C()); n != 1 {
		t.Fatalf("subscriber got %d events", n)
	}
}

// With the real exporter as the tap and a block set, Publish allocates
// nothing: the record is a shallow copy into a pre-grown queue.
func TestPublishExporterAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	h := newXH(t, ok200)
	b, err := events.NewBus(events.Options{RingSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.SetTap(h.x); err != nil {
		t.Fatal(err)
	}
	h.start(h.settings())
	h.x.mu.Lock()
	h.x.q = make([]record, 0, 1024)
	h.x.mu.Unlock()
	e := h.event()
	e.Body = nil
	b.Publish(e)
	h.expect(time.Second) // parked on its timer: nothing else runs
	if n := testing.AllocsPerRun(200, func() { b.Publish(e) }); n != 0 {
		t.Fatalf("Publish allocates %v times", n)
	}
	if st := h.stats(); st.Queued != 202 {
		t.Fatalf("queued %d", st.Queued)
	}
}

// An encode buffer a batch grew past 1 MiB is released after a minute
// without batches.
func TestExporterBufferRelease(t *testing.T) {
	h := newXH(t, ok200)
	h.start(h.settings())
	for range 12 {
		e := h.event()
		e.Detail = strings.Repeat("d", 100<<10)
		h.x.Offer(&e)
	}
	h.cycle()
	h.exported()
	h.expect(bufIdle)
	h.fc.Advance(bufIdle)
	h.expect(-1)
	if h.x.buf != nil {
		t.Fatalf("buffer of %d bytes kept", cap(h.x.buf))
	}
	h.offer(1)
	h.cycle()
	h.exported()
	h.expect(-1)
	if cap(h.x.buf) == 0 || cap(h.x.buf) > bufKeep {
		t.Fatalf("small buffer: cap %d", cap(h.x.buf))
	}
}

// batch_timeout counts from when a span was queued: spans left behind by a
// batch, or queued while one was exported, go out at queued+batch_timeout
// or at once when that has passed.
func TestExporterBatchTimeoutFromQueueTime(t *testing.T) {
	t.Run("left behind and due", func(t *testing.T) {
		h := newXH(t, ok200)
		s := h.settings()
		h.start(s)
		h.expect(-1)
		h.offer(2)
		s2 := *s
		s2.Seed = 99
		h.x.Reconfigure(&s2)
		h.offer(3)
		h.expect(time.Second)
		h.fc.Advance(time.Second)
		h.recv()
		h.exported()
		if r := h.recv(); len(r.req.Spans) != 3 { // no clock advance
			t.Fatalf("second batch %d spans", len(r.req.Spans))
		}
		h.exported()
	})
	t.Run("left behind and not due", func(t *testing.T) {
		h := newXH(t, ok200)
		s := h.settings()
		h.start(s)
		h.expect(-1)
		h.offer(1)
		h.expect(time.Second)
		h.fc.Advance(400 * time.Millisecond)
		s2 := *s
		s2.Seed = 99
		h.x.Reconfigure(&s2)
		h.offer(1) // queued at 400 ms: due at 1.4 s
		h.fc.Advance(600 * time.Millisecond)
		h.recv()
		h.exported()
		h.expect(400 * time.Millisecond)
		h.fc.Advance(400*time.Millisecond - time.Millisecond)
		h.noRequest()
		h.fc.Advance(time.Millisecond)
		h.recv()
		h.exported()
	})
	t.Run("queued during an export", func(t *testing.T) {
		var calls atomic.Int32
		h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "4")
				w.WriteHeader(503)
			}
		})
		h.start(h.settings())
		h.expect(-1)
		h.offer(1)
		h.expect(time.Second)
		h.fc.Advance(time.Second)
		h.recv()
		h.expect(4 * time.Second)
		h.offer(1) // queued at 1 s: due at 2 s, while the first batch waits
		h.fc.Advance(4 * time.Second)
		h.recv()
		h.exported()
		h.recv() // at 5 s, without another batch_timeout
		h.exported()
	})
}

// hang returns a receiver that never answers until the request ends, and
// a channel told when a request arrived.
func hang(t *testing.T) (http.HandlerFunc, chan struct{}) {
	block := make(chan struct{})
	entered := make(chan struct{}, 16)
	t.Cleanup(func() { close(block) })
	return func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}, entered
}

// advanceNoneDue advances the clock by d and fails if a timer fired: the
// fake clock runs due timers inside Advance, so while the worker is
// blocked in a request the pending count is exact.
func (h *xh) advanceNoneDue(d time.Duration) {
	h.t.Helper()
	n := h.fc.Pending()
	h.fc.Advance(d)
	if got := h.fc.Pending(); got != n {
		h.t.Fatalf("a timer fired within %v (%d pending, was %d)", d, got, n)
	}
}

// The budget ends an attempt the collector never answers, at exactly 10 s,
// as a timeout that cools down like any failure.
func TestExporterBudgetEndsHungAttempt(t *testing.T) {
	reply, entered := hang(t)
	h := newXH(t, reply)
	h.start(h.settings())
	h.expect(-1)
	h.offer(1)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	h.recv()
	signal(t, entered)
	h.advanceNoneDue(exportBudget - time.Millisecond)
	h.fc.Advance(time.Millisecond)
	h.exported()
	if st := h.stats(); st.LastError != "timeout" || st.Dropped["export_failed"] != 1 || st.State != "failing" ||
		st.ExportErrors != 1 || st.Retries != 0 {
		t.Fatalf("stats %+v", st)
	}
	h.offer(1)
	h.expect(2 * time.Second) // the cool-down, longer than batch_timeout
}

// Removing the block cuts a normal export in flight at removeFlush.
func TestExporterRemovalCutsExportInFlight(t *testing.T) {
	reply, entered := hang(t)
	h := newXH(t, reply)
	h.start(h.settings())
	h.expect(-1)
	h.offer(1)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	h.recv()
	signal(t, entered)
	h.x.Reconfigure(nil)
	h.advanceNoneDue(removeFlush - time.Millisecond)
	h.fc.Advance(time.Millisecond)
	h.exported()
	if st := h.stats(); st.Dropped["shutdown"] != 1 || st.ExportErrors != 0 || st.State != "off" {
		t.Fatalf("stats %+v", st)
	}
}

// A final export does not wait out a cool-down: it makes its one attempt
// at once.
func TestExporterFinalExportIgnoresCoolDown(t *testing.T) {
	for _, final := range []string{"shutdown", "block removed"} {
		t.Run(final, func(t *testing.T) {
			var calls atomic.Int32
			h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(503)
				}
			})
			h.start(h.settings())
			h.offer(1)
			h.cycle()
			h.exported()
			h.offer(1)
			h.expect(60 * time.Second)
			shut := make(chan struct{})
			if final == "shutdown" {
				go func() {
					h.x.Shutdown(context.Background())
					close(shut)
				}()
			} else {
				h.x.Reconfigure(nil)
				close(shut)
			}
			h.recv()
			h.exported()
			signal(t, shut)
			if st := h.stats(); st.Exported != 1 || st.Dropped["shutdown"] != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// The production jitter is full jitter: within [0, max] and spread out.
func TestExporterJitter(t *testing.T) {
	x := NewExporter(ExporterOptions{})
	seen := map[time.Duration]bool{}
	for range 2000 {
		j := x.jitter(time.Second)
		if j < 0 || j > time.Second {
			t.Fatalf("jitter %v outside [0, 1s]", j)
		}
		seen[j] = true
	}
	if len(seen) < 100 {
		t.Fatalf("%d distinct values", len(seen))
	}
}

// net/http lets a dial outlive its request; the dial still ends with the
// attempt's budget.
func TestExporterDialEndsWithBudget(t *testing.T) {
	h := newXH(t, ok200)
	dials := make(chan context.Context, 4)
	h.x.dialer = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}
	h.start(h.settings())
	h.offer(1)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	var dctx context.Context
	select {
	case dctx = <-dials:
	case <-time.After(10 * time.Second):
		t.Fatal("no dial")
	}
	h.fc.Advance(exportBudget)
	h.exported()
	if st := h.stats(); st.LastError != "timeout" {
		t.Fatalf("stats %+v", st)
	}
	signal(t, dctx.Done())
}

// A new endpoint starts without the old one's cool-down, also when the
// old one fails after the change.
func TestExporterNewEndpointDropsCoolDown(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		t.Run(fmt.Sprint("in flight=", inFlight), func(t *testing.T) {
			release := make(chan struct{})
			entered := make(chan struct{}, 1)
			h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
				if inFlight {
					entered <- struct{}{}
					<-release
				}
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(503)
			})
			got := make(chan struct{}, 4)
			b := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got <- struct{}{} }))
			t.Cleanup(b.Close)
			h.start(h.settings())
			h.offer(1)
			h.cycle()
			sb := h.settings()
			sb.Endpoint = b.URL
			if inFlight {
				signal(t, entered)
				h.x.Reconfigure(sb)
				close(release)
				h.exported()
			} else {
				h.exported()
				h.x.Reconfigure(sb)
			}
			if st := h.stats(); st.Dropped["export_failed"] != 1 {
				t.Fatalf("stats %+v", st)
			}
			h.offer(1)
			h.expect(time.Second)
			h.fc.Advance(time.Second)
			signal(t, got)
			h.exported()
		})
	}
}

// A collector's response headers are capped like its body: past 64 KiB
// the attempt fails as a transport error.
func TestExporterResponseHeaderCap(t *testing.T) {
	h := newXH(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("b", 2*MaxResponseBytes))
	})
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.expect(250 * time.Millisecond)
	h.x.Shutdown(context.Background())
	if st := h.stats(); st.LastError != "connection failed" || st.Exported != 0 || st.Dropped["export_failed"] != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Every request dials and checks its peer: a listener that becomes snag's
// own after a successful batch is refused for the next one.
func TestExporterRechecksEveryConnection(t *testing.T) {
	h := newXH(t, ok200)
	var own atomic.Bool
	ap := netip.MustParseAddrPort(h.srv.Listener.Addr().String())
	h.x.ownAddrs = func() []netip.AddrPort {
		if own.Load() {
			return []netip.AddrPort{ap}
		}
		return nil
	}
	h.start(h.settings())
	h.offer(1)
	h.cycle()
	h.exported()
	own.Store(true)
	h.offer(1)
	h.expect(time.Second)
	h.fc.Advance(time.Second)
	h.exported()
	h.noRequest()
	if st := h.stats(); st.State != "refused" || st.LastError != "own listener" || st.Exported != 1 {
		t.Fatalf("stats %+v", st)
	}
}
