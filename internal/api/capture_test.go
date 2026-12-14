package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/internal/rules"
)

const webProxy = `{"name":"web","protocol":"http","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false}`

// newCaptureHarness is newHarnessEngine with an http proxy "web" (not
// started) and a capture "api" of it with bodies.
func newCaptureHarness(t *testing.T, eo engine.Options, opts ...harnessOpt) *harness {
	t.Helper()
	h := newHarnessEngine(t, eo, opts...)
	expect(t, h.do(http.MethodPost, "/v1/proxies", webProxy), http.StatusCreated)
	expect(t, h.do(http.MethodPost, "/v1/captures", `{"name":"api","proxy":"web","bodies":true}`), http.StatusCreated)
	return h
}

// runRecorder installs the run recorder.
var runRecorder = engine.Options{RunRecorder: &har.CaptureConfig{Enabled: true, MaxEntries: 100, MaxBytes: 1 << 20}}

// record stores n exchanges of proxy, with secrets in the request and a
// response body of size bytes, in every capture recording it.
func record(t *testing.T, h *harness, proxy string, n, size int) {
	t.Helper()
	recs := h.eng.Captures().Recorders(proxy)
	if len(recs) == 0 {
		t.Fatalf("no capture records %s", proxy)
	}
	for _, rec := range recs {
		for i := range n {
			rec.Record(har.Build(rec.Policy(),
				har.Request{Method: "GET", URL: fmt.Sprintf("http://web.test/r%d?token=s3cret", i), Proto: "HTTP/1.1",
					Header: http.Header{"Authorization": {"Bearer s3cret"}}},
				har.Response{Status: 200, Proto: "HTTP/1.1", Header: http.Header{"Content-Type": {"text/plain"}},
					Body: bytes.Repeat([]byte("a"), size), BodySize: int64(size)},
				har.Meta{Proxy: proxy, Start: time.Now()}))
		}
	}
}

func captureStatus(t *testing.T, h *harness, name string) har.Status {
	t.Helper()
	st, ok := h.eng.Captures().Status(name)
	if !ok {
		t.Fatalf("no capture %s", name)
	}
	return st
}

// TestCaptureEndpoints walks every capture endpoint: answers, 400s, 404s,
// 405s, 409, 415, 422 field paths relative to the capture, YAML bodies,
// merge patches, and one version and one config event per commit (clear:
// an event, no version).
func TestCaptureEndpoints(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	const js, yml = "application/json", "application/yaml"
	steps := []struct {
		method, path, ct, body string
		code                   int
		want                   string
		dv, dn                 int // version and config event deltas
	}{
		{"GET", "/v1/captures", "", "", 200, `[{"name":"api","proxy":"web","enabled":true,"max_entries":1000,"max_bytes":16777216,"bodies":true,` +
			`"max_body_bytes":65536,"status":{"active":true,"entries":0,"bytes":0,"evicted":0,` +
			`"dropped":{"too_large":0,"budget_bodies":0,"policy_changed":0},"epoch":1,"first_seq":0,"last_seq":0,"started_at":`, 0, 0},
		{"POST", "/v1/captures", js, `{"name":"api","proxy":"web"}`, 409, `"field":"name"`, 0, 0},
		{"POST", "/v1/captures", yml, "name: b\nproxy: '*'\nredact: {headers: [X-Tenant]}\n", 201,
			`{"name":"b","proxy":"*","enabled":true,"max_entries":1000,"max_bytes":16777216,"max_body_bytes":65536,"redact":{"headers":["x-tenant"]},"status":{"active":true,`, 1, 1},
		{"POST", "/v1/captures", js, `{"name":"c","proxy":"db"}`, 422, `"errors":[{"field":"proxy","error":"only http proxies can be captured (proxy \"db\" is tcp)"}]`, 0, 0},
		{"POST", "/v1/captures", js, `{"name":"c","proxy":"web","max_bytes":5}`, 422, `"field":"max_bytes"`, 0, 0},
		{"POST", "/v1/captures", js, `{"name":"_run","proxy":"web"}`, 422, `"field":"name"`, 0, 0},
		{"POST", "/v1/captures", js, `null`, 400, `"document must be a JSON object"`, 0, 0},
		{"POST", "/v1/captures", yml, "~\n", 400, `"document must be a YAML mapping"`, 0, 0},
		{"POST", "/v1/captures", js, `[]`, 400, ``, 0, 0},
		{"POST", "/v1/captures", js, `{"name":"c","proxy":"web","bogus":1}`, 400, `"field":"bogus"`, 0, 0},
		{"POST", "/v1/captures", js, `{"name":"c","proxy":"web","status":{}}`, 400, `"field":"status"`, 0, 0},
		{"POST", "/v1/captures", "text/plain", `{"name":"c","proxy":"web"}`, 415, ``, 0, 0},
		{"GET", "/v1/captures/b", "", "", 200, `{"name":"b","proxy":"*",`, 0, 0},
		{"GET", "/v1/captures/nope", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures/Bad", "", "", 404, `"capture not found"`, 0, 0},
		{"PUT", "/v1/captures/b", js, `{"proxy":"web"}`, 200, `{"name":"b","proxy":"web","enabled":true,`, 1, 1},
		{"PUT", "/v1/captures/b", yml, "proxy: web\nmax_entries: 5\n", 200, `"max_entries":5,`, 1, 1},
		{"PUT", "/v1/captures/b", js, `{"name":"x","proxy":"web"}`, 422, `"field":"name"`, 0, 0},
		{"PUT", "/v1/captures/zz", js, `{"proxy":"web"}`, 404, `"capture not found"`, 0, 0},
		{"PUT", "/v1/captures/b", js, `null`, 400, `"document must be a JSON object"`, 0, 0},
		{"PUT", "/v1/captures/b", js, `{"proxy":"nope"}`, 422, `"errors":[{"field":"proxy","error":"unknown proxy \"nope\""}]`, 0, 0},
		{"PATCH", "/v1/captures/b", js, `{"enabled":false}`, 200, `"enabled":false,`, 1, 1},
		{"GET", "/v1/captures/b", "", "", 200, `"status":{"active":false,`, 0, 0},
		{"PATCH", "/v1/captures/b", js, `{"name":"z"}`, 422, `"cannot be changed"`, 0, 0},
		{"PATCH", "/v1/captures/b", js, `{"max_entries":100001}`, 422, `"field":"max_entries"`, 0, 0},
		{"PATCH", "/v1/captures/b", js, `not json`, 400, `"invalid merge patch`, 0, 0},
		{"PATCH", "/v1/captures/b", yml, "enabled: true\n", 415, ``, 0, 0},
		{"PATCH", "/v1/captures/zz", js, `{}`, 404, `"capture not found"`, 0, 0},
		{"POST", "/v1/captures/b/enable", "", "", 200, `"name":"b","proxy":"web","enabled":true`, 1, 1},
		{"POST", "/v1/captures/b/disable", "", "", 200, `"enabled":false`, 1, 1},
		{"POST", "/v1/captures/b/disable", "", "", 200, `"enabled":false`, 1, 1},
		{"POST", "/v1/captures/zz/enable", "", "", 404, `"capture not found"`, 0, 0},
		{"POST", "/v1/captures/Bad/disable", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures/b/enable", "", "", 405, ``, 0, 0},
		{"POST", "/v1/captures/b/clear", "", "", 200, `{"name":"b",`, 0, 1},
		{"POST", "/v1/captures/zz/clear", "", "", 404, `"capture not found"`, 0, 0},
		{"POST", "/v1/captures/Bad/clear", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures/b/clear", "", "", 405, ``, 0, 0},
		{"POST", "/v1/captures/b/har", "", "", 405, ``, 0, 0},
		{"GET", "/v1/captures/zz/har", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures/a%22b/har", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures/b/bogus", "", "", 404, `"not found"`, 0, 0},
		{"DELETE", "/v1/captures", "", "", 405, ``, 0, 0},
		{"POST", "/v1/captures/b", js, `{}`, 405, ``, 0, 0},
		// A proxy a capture names cannot be removed or stop being http.
		{"DELETE", "/v1/proxies/web", "", "", 422, `"errors":[{"field":"captures[0].proxy","error":"unknown proxy \"web\""}`, 0, 0},
		{"PUT", "/v1/proxies/web", js, `{"protocol":"tcp","listen":"127.0.0.1:0","upstream":"127.0.0.1:1","enabled":false}`, 422,
			`"field":"captures[0].proxy","error":"only http proxies can be captured (proxy \"web\" is tcp)"`, 0, 0},
		{"DELETE", "/v1/captures/b", "", "", 204, ``, 1, 1},
		{"DELETE", "/v1/captures/b", "", "", 404, `"capture not found"`, 0, 0},
		{"GET", "/v1/captures", "", "", 200, `[{"name":"api",`, 0, 0},
	}
	for _, s := range steps {
		v, n := h.eng.Version(), len(configEvents(h))
		var body any
		if s.body != "" {
			body = s.body
		}
		opts := []reqOpt{}
		if s.ct != "" {
			opts = append(opts, withHeader("Content-Type", s.ct))
		}
		r := h.do(s.method, s.path, body, opts...)
		if r.status != s.code || !strings.Contains(string(r.body), s.want) {
			t.Fatalf("%s %s %s: %d %s; want %d with %s", s.method, s.path, s.body, r.status, r.body, s.code, s.want)
		}
		if dv, dn := h.eng.Version()-v, len(configEvents(h))-n; dv != uint64(s.dv) || dn != s.dn {
			t.Fatalf("%s %s: version +%d, %d config events; want +%d, %d", s.method, s.path, dv, dn, s.dv, s.dn)
		}
	}
	if loc := h.do(http.MethodPost, "/v1/captures", `{"name":"d","proxy":"web"}`).header.Get("Location"); loc != "/v1/captures/d" {
		t.Fatalf("Location %q", loc)
	}
}

// TestCaptureClear: clear removes entries up to ?through= (all without
// it), answers the capture after the clear, keeps the version and
// publishes one config event; a malformed through is a 400 that clears
// nothing; a closed engine is a 503. A statistics reset keeps the entries.
func TestCaptureClear(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 5, 10)
	expect(t, h.do(http.MethodPost, "/v1/reset", nil), http.StatusOK)
	if st := captureStatus(t, h, "api"); st.Entries != 5 {
		t.Fatalf("reset touched the capture: %+v", st)
	}
	for _, q := range []string{"through=0", "through=", "through", "through=abc", "through=-1", "through=%2B1", "through=1.5",
		"through=18446744073709551616", "through=1&through=2",
		// Malformed or misspelled: never read as "no through", which clears all.
		"through=2%", "through=%zz", "through=2;x=1", "thru=2", "Through=2", "through=2&x=1", "x"} {
		n := len(configEvents(h))
		r := h.do(http.MethodPost, "/v1/captures/api/clear?"+q, nil)
		expect(t, r, http.StatusBadRequest)
		if r.errBody(t).Field != "through" || captureStatus(t, h, "api").Entries != 5 || len(configEvents(h)) != n {
			t.Fatalf("%s: %s; %d entries", q, r.body, captureStatus(t, h, "api").Entries)
		}
	}
	v := h.eng.Version()
	r := h.do(http.MethodPost, "/v1/captures/api/clear?through=2", nil)
	expect(t, r, http.StatusOK)
	var view struct {
		Name   string     `json:"name"`
		Status har.Status `json:"status"`
	}
	r.json(t, &view)
	if view.Name != "api" || view.Status.Entries != 3 || view.Status.FirstSeq != 3 || view.Status.LastSeq != 5 {
		t.Fatalf("after clear through 2: %s", r.body)
	}
	last := func() string { ev := configEvents(h); return ev[len(ev)-1].Detail }
	if d := last(); d != "capture api cleared through 2 (2 entries)" {
		t.Fatalf("detail %q", d)
	}
	record(t, h, "web", 1, 10)
	expect(t, h.do(http.MethodPost, "/v1/captures/api/clear", nil), http.StatusOK)
	if st := captureStatus(t, h, "api"); st.Entries != 0 || st.LastSeq != 6 || last() != "capture api cleared (4 entries)" {
		t.Fatalf("after clear: %+v, %q", st, last())
	}
	if h.eng.Version() != v {
		t.Fatalf("clear changed the version: %d, was %d", h.eng.Version(), v)
	}
	h.eng.Close()
	if r := h.do(http.MethodPost, "/v1/captures/api/clear", nil); r.status != http.StatusServiceUnavailable || !strings.Contains(string(r.body), "shutting down") {
		t.Fatalf("closed engine: %d %s", r.status, r.body)
	}
}

// TestCaptureTightening: a change that hides more (here a lower
// max_body_bytes while bodies are on) empties the capture; raising it, or
// lowering max_entries, keeps the entries that fit.
func TestCaptureTightening(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 5, 10)
	for _, c := range []struct {
		patch   string
		entries int
	}{
		{`{"max_body_bytes":131072}`, 5},
		{`{"max_entries":3}`, 3},
		{`{"max_body_bytes":1024}`, 0},
	} {
		expect(t, h.do(http.MethodPatch, "/v1/captures/api", c.patch), http.StatusOK)
		if st := captureStatus(t, h, "api"); st.Entries != c.entries {
			t.Fatalf("%s: %d entries, want %d", c.patch, st.Entries, c.entries)
		}
	}
}

// TestCaptureClearForeignOrigin: clear is a mutation, so a foreign Origin
// is refused even with the token, and nothing is cleared.
func TestCaptureClearForeignOrigin(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 2, 10)
	expect(t, h.do(http.MethodPost, "/v1/captures/api/clear", nil, withHeader("Origin", "http://evil.example")), http.StatusForbidden)
	if st := captureStatus(t, h, "api"); st.Entries != 2 {
		t.Fatalf("cleared: %+v", st)
	}
}

// TestCaptureRunRecorderUnreachable: the recorder snag run installs is
// no config capture: every capture endpoint answers 404 for it and leaves
// its entries alone, and it is listed nowhere but in the metrics.
func TestCaptureRunRecorderUnreachable(t *testing.T) {
	h := newCaptureHarness(t, runRecorder)
	record(t, h, "web", 2, 10)
	if st := captureStatus(t, h, har.RunRecorderName); st.Entries != 2 {
		t.Fatalf("run recorder: %+v", st)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "", ""},
		{http.MethodHead, "", ""},
		{http.MethodPut, "", `{"proxy":"web"}`},
		{http.MethodPatch, "", `{"enabled":false}`},
		{http.MethodDelete, "", ""},
		{http.MethodPost, "/enable", ""},
		{http.MethodPost, "/disable", ""},
		{http.MethodPost, "/clear", ""},
		{http.MethodPost, "/clear?through=1", ""},
		{http.MethodGet, "/har", ""},
		{http.MethodHead, "/har", ""},
	} {
		var body any
		if c.body != "" {
			body = c.body
		}
		if r := h.do(c.method, "/v1/captures/_run"+c.path, body); r.status != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	if st := captureStatus(t, h, har.RunRecorderName); st.Entries != 2 || !st.Active {
		t.Fatalf("run recorder after: %+v", st)
	}
	for _, p := range []string{"/v1/captures", "/v1/state", "/v1/stats", "/v1/config"} {
		if r := h.do(http.MethodGet, p, nil); strings.Contains(string(r.body), "_run") {
			t.Errorf("%s lists the run recorder: %s", p, r.body)
		}
	}
}

// TestCaptureHAR: the download is the encoder's document of a snapshot,
// byte for byte, with its headers and the snapshot's last seq; it has no
// side effect. HEAD answers the headers without waiting for the slot.
func TestCaptureHAR(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{}, func(o *Options) { o.Version = "1.2.3-test" })
	record(t, h, "web", 3, 10)
	get := func() resp {
		r := h.do(http.MethodGet, "/v1/captures/api/har", nil)
		expect(t, r, http.StatusOK)
		return r
	}
	r := get()
	for k, want := range map[string]string{
		"Content-Type": "application/json", "Content-Disposition": `attachment; filename="api.har"`,
		"Cache-Control": "no-store", "X-Snag-Capture-Seq": "3", "X-Content-Type-Options": "nosniff",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	snap, _ := h.eng.Captures().Snapshot("api")
	var want bytes.Buffer
	if err := har.Encode(&want, "1.2.3-test", snap, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.body, want.Bytes()) {
		t.Fatalf("download\n%s\nencoder\n%s", r.body, want.Bytes())
	}
	if err := harcheck.Check(r.body); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(r.body, []byte("s3cret")) {
		t.Fatal("a secret reached the document")
	}
	if again := get(); !bytes.Equal(again.body, r.body) || captureStatus(t, h, "api").Entries != 3 {
		t.Fatal("a download changed the capture")
	}
	expect(t, h.do(http.MethodPost, "/v1/captures/api/clear", nil), http.StatusOK)
	if r := get(); r.header.Get("X-Snag-Capture-Seq") != "3" || !bytes.Contains(r.body, []byte(`"entries":[]}}`)) {
		t.Fatalf("emptied: %s %s", r.header.Get("X-Snag-Capture-Seq"), r.body)
	}

	release, err := h.eng.Captures().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	head := h.do(http.MethodHead, "/v1/captures/api/har", nil)
	expect(t, head, http.StatusOK)
	if head.header.Get("Content-Disposition") != `attachment; filename="api.har"` || head.header.Get("X-Snag-Capture-Seq") != "" || len(head.body) != 0 {
		t.Fatalf("HEAD: %v %q", head.header, head.body)
	}
	expect(t, h.do(http.MethodHead, "/v1/captures/nope/har", nil), http.StatusNotFound)
}

// TestCaptureHARSeqMatchesDocument: the seq header is the snapshot's, so
// with traffic recorded during downloads it still names the last entry of
// each document, never one recorded after it.
func TestCaptureHARSeqMatchesDocument(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	rec := h.eng.Captures().Recorders("web")[0]
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 900 { // below max_entries: nothing is evicted
			rec.Record(har.Build(rec.Policy(), har.Request{Method: "GET", URL: "http://web.test/", Proto: "HTTP/1.1"},
				har.Response{Status: 204, Proto: "HTTP/1.1"}, har.Meta{Proxy: "web", Start: time.Now()}))
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		r := h.do(http.MethodGet, "/v1/captures/api/har", nil)
		expect(t, r, http.StatusOK)
		var doc struct {
			Log struct{ Entries []json.RawMessage }
		}
		if err := json.Unmarshal(r.body, &doc); err != nil {
			t.Fatal(err)
		}
		if seq := r.header.Get("X-Snag-Capture-Seq"); seq != strconv.Itoa(len(doc.Log.Entries)) {
			t.Fatalf("seq %s for %d entries", seq, len(doc.Log.Entries))
		}
	}
}

// TestCaptureHARBusy: while another download holds the snapshot slot, a
// download waits a bounded time and then answers 503 with Retry-After.
func TestCaptureHARBusy(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	h.srv.harWait = 50 * time.Millisecond
	release, err := h.eng.Captures().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := h.do(http.MethodGet, "/v1/captures/api/har", nil)
	expect(t, r, http.StatusServiceUnavailable)
	if r.header.Get("Retry-After") != "5" || r.header.Get("X-Snag-Capture-Seq") != "" || !strings.Contains(string(r.body), "in progress") {
		t.Fatalf("busy: %v %s", r.header, r.body)
	}
	release()
	expect(t, h.do(http.MethodGet, "/v1/captures/api/har", nil), http.StatusOK)
}

// getHAR downloads the capture's document from base and returns the
// status and the error of the request or of reading the body, if any.
func getHAR(t *testing.T, client *http.Client, base, name string) (int, []byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/v1/captures/"+name+"/har", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res.StatusCode, body, err
}

// TestCaptureHARAborts: a download whose capture is tightened or removed
// while it is written breaks off (the client sees an error, not a
// document), and the next download can run.
func TestCaptureHARAborts(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*rules.Config)
		after  int
	}{
		{"tightened", func(c *rules.Config) { c.Captures[0].Redact.Headers = []string{"x-tenant"} }, http.StatusOK},
		{"bodies off", func(c *rules.Config) { c.Captures[0].Bodies = false }, http.StatusOK},
		{"removed", func(c *rules.Config) { c.Captures = nil }, http.StatusNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newCaptureHarness(t, engine.Options{})
			record(t, h, "web", 3, 10)
			var once sync.Once
			h.srv.encodeHook = func(context.Context) {
				once.Do(func() {
					if _, err := h.eng.Apply(func(cfg *rules.Config) error { c.change(cfg); return nil }); err != nil {
						t.Error(err)
					}
				})
			}
			code, body, err := getHAR(t, h.client, h.base, "api")
			if code != http.StatusOK || err == nil {
				t.Fatalf("aborted download: %d, %v, %s", code, err, body)
			}
			if code, body, err := getHAR(t, h.client, h.base, "api"); code != c.after || err != nil {
				t.Fatalf("next download: %d, %v, %s", code, err, body)
			}
		})
	}
}

// startServer starts a second API server for h's engine with set applied
// before Start.
func startServer(t *testing.T, h *harness, set func(*Server)) (*Server, string) {
	t.Helper()
	srv, err := New(h.eng, Options{Listen: "127.0.0.1:0", Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	set(srv)
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, "http://" + addr
}

// TestCaptureHARDeadlines: a download outlives the server's read and
// write timeouts.
func TestCaptureHARDeadlines(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 3, 10)
	var once sync.Once
	_, base := startServer(t, h, func(s *Server) {
		s.readTimeout, s.writeTimeout = 100*time.Millisecond, 100*time.Millisecond
		s.encodeHook = func(context.Context) { once.Do(func() { time.Sleep(400 * time.Millisecond) }) }
	})
	code, body, err := getHAR(t, &http.Client{}, base, "api")
	if code != http.StatusOK || err != nil {
		t.Fatalf("slow download: %d, %v", code, err)
	}
	if err := harcheck.Check(body); err != nil {
		t.Fatal(err)
	}
}

// TestCaptureHARShutdown: shutting the server down cuts a download in
// progress.
func TestCaptureHARShutdown(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	record(t, h, "web", 3, 10)
	started := make(chan struct{})
	var once sync.Once
	srv, base := startServer(t, h, func(s *Server) {
		// Waits on the request's own context, the one the handler checks:
		// the server's base context is done a moment before its children.
		s.encodeHook = func(ctx context.Context) {
			once.Do(func() {
				close(started)
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
					t.Error("shutdown did not cancel the download's context")
				}
			})
		}
	})
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, _, err := getHAR(t, &http.Client{}, base, "api")
		done <- result{code, err}
	}()
	<-started
	shut := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shut <- srv.Shutdown(ctx)
	}()
	if r := <-done; r.code != http.StatusOK || r.err == nil {
		t.Fatalf("download at shutdown: %d, %v", r.code, r.err)
	}
	if err := <-shut; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// TestCaptureHARCookieNeedsSessionKey: a dashboard download needs the
// session key header; the cookie alone, or with the key in the URL, is
// refused. The key in the URL counts only on a request asking for an
// upgrade, as for any /v1 path.
func TestCaptureHARCookieNeedsSessionKey(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{})
	cookie := h.cookieLogin()
	key, _ := loginKeys.Load(cookie.Value)
	cookieOnly := func(r *http.Request) { r.Header.Del("Authorization"); r.AddCookie(cookie) }
	expect(t, h.do(http.MethodGet, "/v1/captures/api/har", nil, cookieOnly), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/captures/api/har?"+SessionKeyParam+"="+key.(string), nil, cookieOnly), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/captures/api/har?"+SessionKeyParam+"="+key.(string), nil, cookieOnly, withHeader("Upgrade", "websocket")), http.StatusOK)
	expect(t, h.do(http.MethodGet, "/v1/captures/api/har", nil, withCookie(cookie)), http.StatusOK)
	if strings.Contains(h.logs.String(), key.(string)) || bytes.Contains(must(json.Marshal(h.eng.Bus().Recent(events.Query{Limit: 10000}))), []byte(key.(string))) {
		t.Fatal("the session key reached the logs or events")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestCaptureStateStatsMetrics: state lists the config's captures with
// their status, stats and the stats frame carry their counters, and the
// metrics have a series per capture, the run recorder's included; without
// captures, stats and metrics have none.
func TestCaptureStateStatsMetrics(t *testing.T) {
	plain := newHarness(t)
	if b := plain.do(http.MethodGet, "/v1/state", nil).body; !bytes.Contains(b, []byte(`"captures":[]`)) {
		t.Fatalf("state without captures: %s", b)
	}
	if b := plain.do(http.MethodGet, "/v1/stats", nil).body; bytes.Contains(b, []byte(`"captures"`)) {
		t.Fatalf("stats without captures: %s", b)
	}
	if b := plain.do(http.MethodGet, "/metrics", nil).body; bytes.Contains(b, []byte("snag_capture_")) {
		t.Fatalf("metrics without captures: %s", b)
	}

	h := newCaptureHarness(t, runRecorder)
	record(t, h, "web", 2, 10)
	if b := h.do(http.MethodGet, "/v1/state", nil).body; !bytes.Contains(b, []byte(`"captures":[{"name":"api","proxy":"web","enabled":true,`)) ||
		!bytes.Contains(b, []byte(`"status":{"active":true,"entries":2,`)) {
		t.Fatalf("state: %s", b)
	}
	if b := h.do(http.MethodGet, "/v1/stats", nil).body; !bytes.Contains(b, []byte(`"captures":{"api":{"entries":2,"bytes":`)) ||
		!bytes.Contains(b, []byte(`"evicted":0,"dropped":{"too_large":0,"budget_bodies":0,"policy_changed":0}}}`)) {
		t.Fatalf("stats: %s", b)
	}
	m := string(h.do(http.MethodGet, "/metrics", nil).body)
	for _, want := range []string{
		"# TYPE snag_capture_entries gauge\nsnag_capture_entries{capture=\"_run\"} 2\nsnag_capture_entries{capture=\"api\"} 2\n",
		"# TYPE snag_capture_bytes gauge\n",
		"# TYPE snag_capture_evicted_total counter\nsnag_capture_evicted_total{capture=\"_run\"} 0\n",
		"snag_capture_dropped_total{capture=\"api\",reason=\"too_large\"} 0\nsnag_capture_dropped_total{capture=\"api\",reason=\"policy_changed\"} 0\n",
		"# TYPE snag_capture_bodies_omitted_total counter\nsnag_capture_bodies_omitted_total{capture=\"_run\"} 0\n",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	has := func(n int) func(wsFrame) bool {
		return func(f wsFrame) bool {
			return f.Type == "stats" && bytes.Contains(f.Stats, fmt.Appendf(nil, `"captures":{"api":{"entries":%d,`, n))
		}
	}
	nextFrame(t, ctx, c, has(2))
	record(t, h, "web", 1, 10)
	nextFrame(t, ctx, c, has(3))
}

// TestCaptureValidate: kind capture checks one capture as it would be
// committed, with paths relative to it, including the room the run
// recorder reserves.
func TestCaptureValidate(t *testing.T) {
	h := newCaptureHarness(t, engine.Options{RunRecorder: &har.CaptureConfig{Enabled: true, MaxEntries: 100, MaxBytes: rules.MaxCaptureMaxBytes}})
	for _, c := range []struct{ doc, want string }{
		{`{"name":"b","proxy":"web"}`, `{"ok":true,"kind":"capture","errors":[]}`},
		{`{"name":"api","proxy":"*","max_bytes":104857600}`, `{"ok":true,"kind":"capture","errors":[]}`},
		{`{"name":"b","proxy":"db"}`, `"field":"proxy"`},
		{`{"name":"b","proxy":"web","max_entries":-1}`, `"field":"max_entries"`},
		{`{"name":"b","proxy":"web","bogus":1}`, `"field":"bogus"`},
		{`{"name":"b","proxy":"web","max_bytes":134217728}`, `{"ok":false,"kind":"capture","errors":[{"field":"captures","error":"total max_bytes exceeds 268435456 bytes (134217728 reserved by snag run --har)"}]}`},
	} {
		r := h.do(http.MethodPost, "/v1/validate?kind=capture", c.doc)
		expect(t, r, http.StatusOK)
		if !strings.Contains(string(r.body), c.want) {
			t.Fatalf("%s: %s; want %s", c.doc, r.body, c.want)
		}
	}
	// Without the kind, a capture document is taken for a config.
	if r := h.do(http.MethodPost, "/v1/validate", `{"name":"b","proxy":"web"}`); !strings.Contains(string(r.body), `"kind":"config"`) {
		t.Fatalf("guessed: %s", r.body)
	}
	if r := h.do(http.MethodPost, "/v1/captures", `{"name":"b","proxy":"web","max_bytes":134217728}`); r.status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(r.body), `"field":"captures"`) {
		t.Fatalf("commit: %d %s", r.status, r.body)
	}
}
