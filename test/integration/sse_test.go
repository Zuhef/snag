//go:build integration

package integration

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// sseUpstream serves /stream: n data events of the form data: {"i":k},
// then data: [DONE], flushed one by one, waiting gap between them. It
// records the Accept-Encoding header of the last request.
type sseUpstream struct {
	srv *httptest.Server
	mu  sync.Mutex
	ae  []string
}

func startSSEUpstream(t testing.TB, n int, gap time.Duration) *sseUpstream {
	t.Helper()
	u := &sseUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.ae = r.Header.Values("Accept-Encoding")
		u.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		for k := range n {
			fmt.Fprintf(w, "data: {\"i\":%d}\n\n", k)
			_ = rc.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(gap):
			}
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *sseUpstream) Addr() string { return strings.TrimPrefix(u.srv.URL, "http://") }

func (u *sseUpstream) acceptEncoding() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.ae
}

// streamEvents fetches path and returns the response, the body read and
// the read error.
func streamEvents(t testing.TB, hc *http.Client, url string) (*http.Response, string, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

func events(from, to int) string {
	var b strings.Builder
	for k := from; k < to; k++ {
		fmt.Fprintf(&b, "data: {\"i\":%d}\n\n", k)
	}
	return b.String()
}

// nthTerminal waits for the nth (from 1) pass or fault event of proxy
// web and returns it.
func nthTerminal(t testing.TB, snag *snagProc, n int) client.Event {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Limit: 100, Proxy: "web"})
		if err != nil {
			t.Fatal(err)
		}
		var terms []client.Event
		for _, e := range evs {
			if e.Kind == "pass" || e.Kind == "fault" {
				terms = append(terms, e)
			}
		}
		if len(terms) >= n {
			return terms[n-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d terminal events, want %d: %+v", len(terms), n, evs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSSEPresetsAndLog runs the real binary with the stream presets: the
// Anthropic error event lands after 3 events with a clean end, the cut
// preset closes the connection after 5 events, the upstream is asked for
// an uncompressed stream, and the event, snag log and statistics record
// what happened.
func TestSSEPresetsAndLog(t *testing.T) {
	up := startSSEUpstream(t, 8, 0)
	snag := startSnag(t, httpProxyConfig(3, up.Addr(), " []\n"))
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	snag.CLI("preset", "apply", "anthropic-stream-overloaded", "--proxy", "web")
	resp, body, err := streamEvents(t, hc, base+"/stream")
	want := events(0, 3) + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
	if err != nil || body != want {
		t.Fatalf("error preset: %v\n%q\nwant %q", err, body, want)
	}
	if resp.Header.Get("X-Snag-Simulated") != "true" || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("headers %v", resp.Header)
	}
	if ae := up.acceptEncoding(); len(ae) != 0 {
		t.Fatalf("Accept-Encoding forwarded: %q", ae)
	}
	ev := nthTerminal(t, snag, 1)
	if ev.Kind != "fault" || ev.SSE == nil || *ev.SSE != (client.SSEInfo{EventsIn: 3, EventsOut: 4, ErrorInjected: "anthropic/overloaded_error", Cut: "error", End: "clean"}) {
		t.Fatalf("error event %+v sse %+v", ev, ev.SSE)
	}
	snag.CLI("rule", "rm", "anthropic-stream-overloaded")

	snag.CLI("preset", "apply", "anthropic-stream-cut", "--proxy", "web")
	_, body, err = streamEvents(t, hc, base+"/stream")
	if !errors.Is(err, io.ErrUnexpectedEOF) || body != events(0, 5) {
		t.Fatalf("cut preset: %v\n%q", err, body)
	}
	ev = nthTerminal(t, snag, 2)
	if ev.SSE == nil || ev.SSE.Cut != "events" || ev.SSE.End != "abort" || ev.SSE.EventsOut != 5 {
		t.Fatalf("cut event %+v", ev.SSE)
	}
	out := snag.CLI("log", "--proxy", "web", "--kind", "fault", "--limit", "5")
	if !strings.Contains(out, "sse=in:5,out:5,cut:events,end:abort") || !strings.Contains(out, "sse=in:3,out:4,error:anthropic/overloaded_error,cut:error,end:clean") {
		t.Fatalf("snag log:\n%s", out)
	}
	stats, err := snag.Client.Stats(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ps := stats.Proxies["web"]
	if ps.FaultsByAction["sse_truncate"] != 1 || ps.FaultsByAction["sse_error"] != 1 {
		t.Fatalf("faults by action %v", ps.FaultsByAction)
	}
}

// TestSSEPanicMidStream: panic mode turned on while events are held back
// passes the rest of the stream through, the held event first, within a
// delay slice.
func TestSSEPanicMidStream(t *testing.T) {
	up := startSSEUpstream(t, 6, 0)
	snag := startSnag(t, httpProxyConfig(3, up.Addr(), `
  - name: slow
    proxy: web
    actions:
      - sse_delay: { first_ms: 0, each_ms: 60000 }
`))
	hc := httpClient(t)
	done := make(chan struct{})
	var body string
	var err error
	start := time.Now()
	go func() {
		defer close(done)
		_, body, err = streamEvents(t, hc, "http://"+snag.Addr("web")+"/stream")
	}()
	time.Sleep(500 * time.Millisecond)
	if _, perr := snag.Client.SetPanic(ctxFor(t, 10*time.Second), true); perr != nil {
		t.Fatal(perr)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("stream still held back after panic mode")
	}
	if err != nil || body != events(0, 6)+"data: [DONE]\n\n" || time.Since(start) > 20*time.Second {
		t.Fatalf("after panic: %v %q", err, body)
	}
	if ev := nthTerminal(t, snag, 1); ev.SSE == nil || ev.SSE.Passthrough != "panic" {
		t.Fatalf("event %+v", ev.SSE)
	}
}

// TestSSEConfigRoundTripAndDeterminism: a config with every sse_* action
// reads back from GET /v1/config and is accepted again unchanged (an
// after_events of 0 included), and two processes with the same seed drop
// and duplicate the same events.
func TestSSEConfigRoundTripAndDeterminism(t *testing.T) {
	up := startSSEUpstream(t, 40, 0)
	rules := `
  - name: all
    proxy: web
    actions:
      - sse_drop: { percent: 30 }
      - sse_duplicate: { percent: 20 }
      - sse_strip_done: { markers: [done] }
      - sse_delay: { each_ms: 1, jitter_ms: 1, dist: normal }
      - sse_truncate: { after_events: 0, end: clean }
      - sse_disconnect: { after_ms: 3600000 }
      - sse_error: { provider: openai-responses, after_events: 1000000, code: rate_limit_exceeded }
`
	var bodies []string
	for range 2 {
		snag := startSnag(t, httpProxyConfig(5, up.Addr(), rules))
		ctx := ctxFor(t, 30*time.Second)
		cfg, err := snag.Client.Config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snag.Client.PutConfig(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		again, err := snag.Client.Config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(again.Rules, cfg.Rules) {
			t.Fatalf("round trip changed the rules:\n%+v\n%+v", again.Rules, cfg.Rules)
		}
		if a := again.Rules[0].Actions[4].SSETruncate; a == nil || a.AfterEvents == nil || *a.AfterEvents != 0 {
			t.Fatalf("after_events 0 lost: %+v", a)
		}
		// after_events 0 ends every stream at once: switch it off for the
		// determinism check.
		snag.CLI("rule", "set", "all", "actions[4].sse_truncate.after_events=1000000")
		_, body, err := streamEvents(t, httpClient(t), "http://"+snag.Addr("web")+"/stream")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body, "[DONE]") || !strings.HasPrefix(body, "data: ") {
			t.Fatalf("body %q", body)
		}
		bodies = append(bodies, body)
		snag.Stop()
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("same seed, different streams:\n%q\n%q", bodies[0], bodies[1])
	}
	if bodies[0] == events(0, 40) {
		t.Fatal("no event was dropped or duplicated")
	}
}
