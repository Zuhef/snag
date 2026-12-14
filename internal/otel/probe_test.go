package otel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testOnce runs Exporter.Test on its own goroutine and returns its result.
func testOnce(x *Exporter) chan TestResult {
	out := make(chan TestResult, 1)
	go func() {
		res, err := x.Test(context.Background())
		if err != nil {
			res.Error = "err: " + err.Error()
		}
		out <- res
	}()
	return out
}

// The test span is a new sampled root named snag.test with snag.test=true,
// sent at once to the configured endpoint; queue, counters and state are
// untouched.
func TestExporterTestSendsSyntheticSpan(t *testing.T) {
	h := newXH(t, ok200)
	h.start(h.settings())
	h.expect(-1)
	h.offer(2) // queued spans stay queued
	before := h.stats()
	res, err := h.x.Test(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := h.recv()
	if !res.OK || res.StatusCode != 200 || res.Error != "" || len(res.TraceID) != 32 {
		t.Fatalf("result %+v", res)
	}
	if r.method != http.MethodPost || r.path != "/v1/traces" || r.err != nil || len(r.req.Spans) != 1 {
		t.Fatalf("request %s %s %v %+v", r.method, r.path, r.err, r.req)
	}
	s := r.req.Spans[0]
	if s.Name != "snag.test" || hex.EncodeToString(s.TraceID[:]) != res.TraceID || s.ParentSpanID != [8]byte{} ||
		s.Flags&1 != 1 || !reflect.DeepEqual(s.Attributes, []KeyValue{Bool("snag.test", true)}) {
		t.Fatalf("span %+v", s)
	}
	if got := resourceAttr(r.req, "service.name"); got != "svc" {
		t.Fatalf("service.name %q", got)
	}
	if after := h.stats(); !reflect.DeepEqual(before, after) {
		t.Fatalf("stats changed:\n%+v\n%+v", before, after)
	}
	h.noRequest()
}

func TestExporterTestWithoutBlock(t *testing.T) {
	h := newXH(t, ok200)
	if _, err := h.x.Test(context.Background()); !errors.Is(err, ErrNoBlock) {
		t.Fatalf("no block: %v", err)
	}
	h.start(h.settings())
	h.x.Reconfigure(nil)
	if _, err := h.x.Test(context.Background()); !errors.Is(err, ErrNoBlock) {
		t.Fatalf("block removed: %v", err)
	}
	h.noRequest()
}

// One test at a time; the export budget ends one the collector never
// answers, as a timeout.
func TestExporterTestBusyAndBudget(t *testing.T) {
	reply, entered := hang(t)
	h := newXH(t, reply)
	h.x.Reconfigure(h.settings())
	first := testOnce(h.x)
	signal(t, entered)
	// Bounded on the real clock, so a missing guard fails instead of
	// hanging on the receiver.
	busyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := h.x.Test(busyCtx); !errors.Is(err, ErrTestBusy) {
		t.Fatalf("second test: %v", err)
	}
	h.advanceNoneDue(exportBudget - time.Millisecond)
	h.fc.Advance(time.Millisecond)
	res := <-first
	if res.OK || res.Error != "timeout" || res.StatusCode != 0 {
		t.Fatalf("result %+v", res)
	}
	if st := h.stats(); st.LastError != "" || st.ExportErrors != 0 || st.State != "idle" {
		t.Fatalf("stats %+v", st)
	}
	// The slot is free again.
	h.setReply(ok200)
	if res, err := h.x.Test(context.Background()); err != nil || !res.OK {
		t.Fatalf("after: %+v %v", res, err)
	}
}

// result waits, on the real clock, for the result of a test.
func result(t *testing.T, c <-chan TestResult) TestResult {
	t.Helper()
	select {
	case res := <-c:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("the test did not end")
		return TestResult{}
	}
}

// A caller that goes away ends its test at once, and the next test may
// run: the slot is not held for the export budget.
func TestExporterTestCallerGone(t *testing.T) {
	reply, entered := hang(t)
	h := newXH(t, reply)
	h.x.Reconfigure(h.settings())
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan TestResult, 1)
	go func() {
		res, _ := h.x.Test(ctx)
		out <- res
	}()
	signal(t, entered)
	cancel()
	if res := result(t, out); res.OK || res.Error != "timeout" {
		t.Fatalf("result %+v", res)
	}
	h.setReply(ok200)
	if res, err := h.x.Test(context.Background()); err != nil || !res.OK {
		t.Fatalf("next test: %+v %v", res, err)
	}
}

// Shutdown ends a test in flight by the time it returns, whether the
// worker ran or not, without waiting for the export budget.
func TestExporterTestEndsAtShutdown(t *testing.T) {
	for _, started := range []bool{true, false} {
		t.Run(fmt.Sprintf("started=%v", started), func(t *testing.T) {
			reply, entered := hang(t)
			h := newXH(t, reply)
			h.x.Reconfigure(h.settings())
			if started {
				h.x.Start()
			}
			out := testOnce(h.x)
			signal(t, entered)
			h.x.Shutdown(context.Background())
			if res := result(t, out); res.OK || res.Error != "timeout" {
				t.Fatalf("result %+v", res)
			}
			// After Shutdown the block is gone for Test, even though the
			// settings are still set.
			if _, err := h.x.Test(context.Background()); !errors.Is(err, ErrNoBlock) {
				t.Fatalf("Test after Shutdown: %v, want ErrNoBlock", err)
			}
		})
	}
}

// The result names the failure class only, never what the collector
// wrote; nothing is retried and no redirect is followed.
func TestExporterTestClassOnly(t *testing.T) {
	const marker = "COLLECTOR-SECRET-TEXT"
	for _, c := range []struct {
		name  string
		reply http.HandlerFunc
		want  TestResult
	}{
		{"503", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(503)
			w.Write([]byte(strings.Repeat(marker, 1000)))
		}, TestResult{StatusCode: 503, Error: "http 503"}},
		{"400", func(w http.ResponseWriter, r *http.Request) { http.Error(w, marker, 400) },
			TestResult{StatusCode: 400, Error: "http 400"}},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) },
			TestResult{StatusCode: 302, Error: "redirect"}},
		{"partial", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.Write(response(1, marker))
		}, TestResult{StatusCode: 200, Rejected: 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXH(t, c.reply)
			h.x.Reconfigure(h.settings())
			res, err := h.x.Test(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			h.recv()
			h.noRequest()
			res.TraceID, res.DurationMS = "", 0
			if res != c.want {
				t.Fatalf("result %+v, want %+v", res, c.want)
			}
			if st := h.stats(); st.LastError != "" || st.ExportErrors != 0 || st.Rejected != 0 || st.Exports != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// The destination policy of export applies: a refused endpoint and snag's
// own listener are never contacted.
func TestExporterTestPolicy(t *testing.T) {
	h := newXH(t, ok200)
	h.x.Reconfigure(&Settings{Endpoint: "http://10.1.2.3:4318", ServiceName: "svc", BatchTimeout: time.Second, MaxQueueSpans: 64})
	dialed := false
	h.x.dialer = func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("dialed")
	}
	if res, err := h.x.Test(context.Background()); err != nil || res.OK || res.Error != "address class" || dialed {
		t.Fatalf("refused endpoint: %+v %v dialed=%v", res, err, dialed)
	}

	h2 := newXH(t, ok200)
	h2.x.ownAddrs = func() []netip.AddrPort {
		return []netip.AddrPort{netip.MustParseAddrPort(h2.srv.Listener.Addr().String())}
	}
	h2.x.Reconfigure(h2.settings())
	if res, err := h2.x.Test(context.Background()); err != nil || res.OK || res.Error != "own listener" {
		t.Fatalf("own listener: %+v %v", res, err)
	}
	h2.noRequest()
}
