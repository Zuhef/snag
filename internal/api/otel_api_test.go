package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

const testTraceID = "0af7651916cd43dd8448eb211c80319c"

// receiver is a fake OTLP/HTTP collector.
type receiver struct {
	srv   *httptest.Server
	hits  atomic.Int32
	mu    sync.Mutex
	last  []byte
	reply atomic.Pointer[http.HandlerFunc]
}

func newReceiver(t *testing.T, reply http.HandlerFunc) *receiver {
	t.Helper()
	rc := &receiver{}
	if reply == nil {
		reply = func(http.ResponseWriter, *http.Request) {}
	}
	rc.reply.Store(&reply)
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.last = body
		rc.mu.Unlock()
		rc.hits.Add(1)
		(*rc.reply.Load())(w, r)
	}))
	t.Cleanup(func() {
		rc.srv.CloseClientConnections()
		rc.srv.Close()
	})
	return rc
}

func (rc *receiver) body() []byte {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.last
}

// setOTel commits an otel block exporting to endpoint.
func setOTel(t *testing.T, h *harness, endpoint string) {
	t.Helper()
	if _, err := h.eng.Apply(func(c *rules.Config) error {
		c.OTel = &rules.OTelConfig{Endpoint: endpoint}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

const otelZeroMetrics = `snag_otel_spans_queued_total 0
snag_otel_spans_exported_total 0
snag_otel_spans_rejected_total 0
snag_otel_spans_dropped_total{reason="queue_full"} 0
snag_otel_spans_dropped_total{reason="export_failed"} 0
snag_otel_spans_dropped_total{reason="too_large"} 0
snag_otel_spans_dropped_total{reason="refused"} 0
snag_otel_spans_dropped_total{reason="shutdown"} 0
snag_otel_exports_total{result="ok"} 0
snag_otel_exports_total{result="error"} 0
snag_otel_queue_spans 0
`

// samples drops the # lines of a metrics exposition.
func samples(text []byte) string {
	var b strings.Builder
	for _, l := range strings.Split(string(text), "\n") {
		if strings.HasPrefix(l, "snag_otel_") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// Without a block: GET /v1/otel says off, the test is a 409, stats and
// state carry no otel member and the metrics are present with zeros.
func TestOTelWithoutBlock(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/v1/otel", nil)
	expect(t, r, http.StatusOK)
	if !strings.HasPrefix(string(r.body), `{"config":null,"status":{"state":"off",`) {
		t.Fatalf("GET /v1/otel %s", r.body)
	}
	r = h.do(http.MethodPost, "/v1/otel/test", nil)
	expect(t, r, http.StatusConflict)
	if e := r.errBody(t); e.Field != "otel" || e.Error != "no otel block is configured" {
		t.Fatalf("409 body %s", r.body)
	}
	for _, p := range []string{"/v1/stats", "/v1/state"} {
		if body := h.do(http.MethodGet, p, nil).body; bytes.Contains(body, []byte(`"otel"`)) {
			t.Fatalf("%s has otel: %s", p, body)
		}
	}
	if got := samples(h.do(http.MethodGet, "/metrics", nil).body); got != otelZeroMetrics {
		t.Fatalf("metrics:\n%s", got)
	}
	expect(t, h.do(http.MethodPost, "/v1/otel", nil), http.StatusMethodNotAllowed)
	expect(t, h.do(http.MethodGet, "/v1/otel/test", nil), http.StatusMethodNotAllowed)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if f := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "stats" }); bytes.Contains(f.Stats, []byte(`"otel"`)) {
		t.Fatalf("stats frame %s", f.Stats)
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// With a block: GET /v1/otel shows it, the test sends one snag.test span
// to the committed endpoint whatever the request carries, and stats, state
// and metrics report the exporter. The test publishes no event.
func TestOTelWithBlock(t *testing.T) {
	h := newHarness(t)
	rc, other := newReceiver(t, nil), newReceiver(t, nil)
	setOTel(t, h, rc.srv.URL)
	var v OTelView
	h.do(http.MethodGet, "/v1/otel", nil).json(t, &v)
	if v.Config == nil || v.Config.Endpoint != rc.srv.URL || v.Config.MaxQueueSpans != 2048 || v.Status.State != "idle" ||
		v.Status.Endpoint != rc.srv.URL+"/v1/traces" || len(v.Status.Dropped) != 5 {
		t.Fatalf("view %+v %+v", v.Config, v.Status)
	}
	seq := h.eng.Bus().Stats().Seq
	// Neither a body nor a query names the destination.
	r := h.do(http.MethodPost, "/v1/otel/test?endpoint="+other.srv.URL, `{"endpoint":"`+other.srv.URL+`"}`)
	expect(t, r, http.StatusOK)
	var res map[string]any
	r.json(t, &res)
	if res["ok"] != true || res["status_code"] != float64(200) || res["error"] != nil || !events.ValidTraceID(res["trace_id"].(string)) {
		t.Fatalf("result %s", r.body)
	}
	if rc.hits.Load() != 1 || other.hits.Load() != 0 || !bytes.Contains(rc.body(), []byte("snag.test")) {
		t.Fatalf("hits %d/%d", rc.hits.Load(), other.hits.Load())
	}
	if got := h.eng.Bus().Stats().Seq; got != seq {
		t.Fatalf("the test published %d event(s)", got-seq)
	}
	var st struct {
		OTel *events.OTelStats `json:"otel"`
	}
	h.do(http.MethodGet, "/v1/stats", nil).json(t, &st)
	if st.OTel == nil || st.OTel.State != "idle" || st.OTel.Exports != 0 || len(st.OTel.Dropped) != 5 {
		t.Fatalf("stats otel %+v", st.OTel)
	}
	if body := h.do(http.MethodGet, "/v1/state", nil).body; !bytes.Contains(body, []byte(`"otel":{"state":"idle"}`)) {
		t.Fatalf("state %s", body)
	}
	if got := samples(h.do(http.MethodGet, "/metrics", nil).body); got != otelZeroMetrics {
		t.Fatalf("metrics:\n%s", got)
	}
	// WebSocket stats frames carry it too.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	f := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "stats" })
	if !bytes.Contains(f.Stats, []byte(`"otel":{"state":"idle"`)) {
		t.Fatalf("stats frame %s", f.Stats)
	}
	c.Close(websocket.StatusNormalClosure, "")

	// A span exported shows in the series.
	h.eng.Bus().Publish(events.Event{Kind: events.KindPass, Proxy: "db", Protocol: "http", ReqID: 1, TraceID: testTraceID, SpanID: "b7ad6b7169203331"})
	want := strings.NewReplacer("queued_total 0", "queued_total 1", "exported_total 0", "exported_total 1",
		`result="ok"} 0`, `result="ok"} 1`).Replace(otelZeroMetrics)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		got := samples(h.do(http.MethodGet, "/metrics", nil).body)
		if got == want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics:\n%s", got)
		}
	}
}

// The test endpoint obeys the API's mutation rules: token or cookie with
// the CSRF header, a same-origin Origin and an allowed Host. A refused
// request reaches no collector.
func TestOTelTestAuth(t *testing.T) {
	h := newHarness(t)
	rc := newReceiver(t, nil)
	setOTel(t, h, rc.srv.URL)
	cookie := h.cookieLogin()
	for _, c := range []struct {
		name string
		opts []reqOpt
		want int
	}{
		{"no auth", []reqOpt{noAuth()}, http.StatusUnauthorized},
		{"bad token", []reqOpt{withHeader("Authorization", "Bearer "+strings.Repeat("x", 43))}, http.StatusUnauthorized},
		{"cookie without CSRF", []reqOpt{withCookie(cookie)}, http.StatusForbidden},
		{"cookie, CSRF, foreign Origin", []reqOpt{withCookie(cookie), withHeader("X-Snag-CSRF", "1"), withHeader("Origin", "http://evil.example")}, http.StatusForbidden},
		{"token, foreign Origin", []reqOpt{withHeader("Origin", "http://evil.example")}, http.StatusForbidden},
		{"bad Host", []reqOpt{withHost("evil.example:" + h.addr[strings.LastIndexByte(h.addr, ':')+1:])}, http.StatusMisdirectedRequest},
	} {
		expect(t, h.do(http.MethodPost, "/v1/otel/test", nil, c.opts...), c.want)
		if n := rc.hits.Load(); n != 0 {
			t.Fatalf("%s: the collector got %d request(s)", c.name, n)
		}
	}
	expect(t, h.do(http.MethodPost, "/v1/otel/test", nil, withCookie(cookie), withHeader("X-Snag-CSRF", "1"), withHeader("Origin", "http://"+h.addr)), http.StatusOK)
	if rc.hits.Load() != 1 {
		t.Fatal("the allowed test sent nothing")
	}
}

// One test at a time: a second one while the first waits on the
// collector is a 429 and sends nothing.
func TestOTelTestOneAtATime(t *testing.T) {
	h := newHarness(t)
	entered, release := make(chan struct{}, 4), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	rc := newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
	})
	t.Cleanup(free) // runs before the receiver closes
	setOTel(t, h, rc.srv.URL)
	first := make(chan resp, 1)
	go func() { first <- h.do(http.MethodPost, "/v1/otel/test", nil) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first test never reached the collector")
	}
	r := h.do(http.MethodPost, "/v1/otel/test", nil)
	expect(t, r, http.StatusTooManyRequests)
	free()
	expect(t, <-first, http.StatusOK)
	if rc.hits.Load() != 1 {
		t.Fatalf("collector got %d requests", rc.hits.Load())
	}
	expect(t, h.do(http.MethodPost, "/v1/otel/test", nil), http.StatusOK)
}

// The answer names the failure class, never what the collector wrote.
func TestOTelTestClassOnly(t *testing.T) {
	const marker = "COLLECTOR-TEXT-MARKER"
	// ExportTraceServiceResponse{partial_success{rejected_spans: 1, error_message: marker}}.
	partial := append([]byte{0x0a, byte(4 + len(marker)), 0x08, 0x01, 0x12, byte(len(marker))}, marker...)
	for _, c := range []struct {
		name  string
		reply http.HandlerFunc
		want  string
	}{
		{"503", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(503)
			w.Write([]byte(strings.Repeat(marker+" ", 4000)))
		}, `"ok":false,"status_code":503,"error":"http 503","trace_id":`},
		{"partial", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.Write(partial)
		}, `"ok":false,"status_code":200,"trace_id":`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			rc := newReceiver(t, c.reply)
			setOTel(t, h, rc.srv.URL)
			r := h.do(http.MethodPost, "/v1/otel/test", nil)
			expect(t, r, http.StatusOK)
			if bytes.Contains(r.body, []byte(marker)) || !bytes.Contains(r.body, []byte(c.want)) {
				t.Fatalf("body %s", r.body)
			}
			if c.name == "partial" && !bytes.Contains(r.body, []byte(`"rejected":1`)) {
				t.Fatalf("body %s", r.body)
			}
			if st := h.eng.OTelStats(); st.LastError != "" || st.Rejected != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// trace_id filters /v1/log and the event stream; anything but 32
// lowercase hex characters is refused.
func TestTraceIDFilter(t *testing.T) {
	h := newHarness(t)
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", TraceID: testTraceID, SpanID: "b7ad6b7169203331", Detail: "traced"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", Detail: "untraced"})
	var lv LogView
	h.do(http.MethodGet, "/v1/log?trace_id="+testTraceID, nil).json(t, &lv)
	if len(lv.Events) != 1 || lv.Events[0].Detail != "traced" {
		t.Fatalf("log %+v", lv.Events)
	}
	bad := []string{strings.ToUpper(testTraceID), testTraceID[:31], testTraceID + "0", strings.Repeat("0", 32), "g" + testTraceID[1:]}
	for _, v := range bad {
		r := h.do(http.MethodGet, "/v1/log?trace_id="+v, nil)
		expect(t, r, http.StatusBadRequest)
		if string(r.body) != `{"error":"must be 32 lowercase hex characters","field":"trace_id"}`+"\n" {
			t.Fatalf("%s: %s", v, r.body)
		}
		if _, field, err := ParseFilterQuery("trace_id=" + v); err == nil || field != "trace_id" {
			t.Fatalf("query %s: %q %v", v, field, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, res, err := h.dialWSQuery(ctx, "trace_id="+bad[0]); err == nil || res == nil || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("upgrade with a bad trace_id: %v %v", res, err)
	}
	c, _, err := h.dialWSQuery(ctx, "trace_id="+testTraceID)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", Detail: "untraced"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", TraceID: testTraceID, SpanID: "b7ad6b7169203331", Detail: "end"})
	if got := readEventsUntil(t, ctx, c, "end"); len(got) != 1 {
		t.Fatalf("stream %+v", got)
	}
	// A filter frame with a bad trace_id closes the stream as policy
	// violation, like any invalid filter.
	msg, _ := json.Marshal(FilterMessage{Type: "filter", TraceID: bad[0]})
	if err := c.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("close: %v", err)
			}
			break
		}
	}
}

// An allowed remote destination passes /v1/validate.
func TestValidateOTelRemoteAllowed(t *testing.T) {
	h := newHarnessEngine(t, engine.Options{OTelRemote: []rules.HostPort{{Host: "192.0.2.10", Port: 4318}}})
	var vv ValidateView
	h.do(http.MethodPost, "/v1/validate", `{"version": 1, "otel": {"endpoint": "http://192.0.2.10:4318"}}`).json(t, &vv)
	if !vv.OK {
		t.Fatalf("validate %+v", vv)
	}
	h.do(http.MethodPost, "/v1/validate", `{"version": 1, "otel": {"endpoint": "http://192.0.2.10:4319"}}`).json(t, &vv)
	if vv.OK {
		t.Fatal("another port passed")
	}
}

// Each status field feeds its own series: every value differs.
func TestOTelMetricsExposition(t *testing.T) {
	var b bytes.Buffer
	writeOTelMetrics(&b, events.OTelStats{Queued: 11, Exported: 7, Rejected: 2, Exports: 9, ExportErrors: 10, Retries: 13,
		QueueSpans: 12, QueueCap: 14, Dropped: map[string]uint64{"queue_full": 3, "export_failed": 4, "too_large": 5,
			"refused": 6, "shutdown": 8}})
	const want = `# HELP snag_otel_spans_queued_total Spans queued for trace export.
# TYPE snag_otel_spans_queued_total counter
snag_otel_spans_queued_total 11
# HELP snag_otel_spans_exported_total Spans the trace collector accepted.
# TYPE snag_otel_spans_exported_total counter
snag_otel_spans_exported_total 7
# HELP snag_otel_spans_rejected_total Spans the trace collector rejected in a partial success.
# TYPE snag_otel_spans_rejected_total counter
snag_otel_spans_rejected_total 2
# HELP snag_otel_spans_dropped_total Spans lost before export, by reason.
# TYPE snag_otel_spans_dropped_total counter
snag_otel_spans_dropped_total{reason="queue_full"} 3
snag_otel_spans_dropped_total{reason="export_failed"} 4
snag_otel_spans_dropped_total{reason="too_large"} 5
snag_otel_spans_dropped_total{reason="refused"} 6
snag_otel_spans_dropped_total{reason="shutdown"} 8
# HELP snag_otel_exports_total Export requests, by result.
# TYPE snag_otel_exports_total counter
snag_otel_exports_total{result="ok"} 9
snag_otel_exports_total{result="error"} 10
# HELP snag_otel_queue_spans Spans waiting for export, the batch in flight included.
# TYPE snag_otel_queue_spans gauge
snag_otel_queue_spans 12
`
	if got := b.String(); got != want {
		t.Fatalf("exposition:\n%s\nwant:\n%s", got, want)
	}
}
