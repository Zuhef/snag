package httpx

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/sse"
)

// sseUpstream serves event streams. The handler gets the request and a
// write function that writes and flushes.
func sseUpstream(t testing.TB, h func(w http.ResponseWriter, r *http.Request, send func(string))) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		rc := http.NewResponseController(w)
		send := func(s string) {
			io.WriteString(w, s)
			rc.Flush()
		}
		h(w, r, send)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func addrOf(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "http://") }

// numbered returns n events "data: 1\n\n" ... "data: n\n\n".
func numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "data: " + strconv.Itoa(i+1) + "\n\n"
	}
	return out
}

// staticStream sends events one write each and ends.
func staticStream(evs ...string) func(http.ResponseWriter, *http.Request, func(string)) {
	return func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		for _, e := range evs {
			send(e)
		}
	}
}

func sseRule(actions string) string {
	return "  - name: s\n    proxy: web\n    actions:\n" + actions
}

// getBody fetches path and returns the body and the body read error.
func getBody(t testing.TB, hs *harness, path string, hdr ...string) (*http.Response, string, error) {
	t.Helper()
	req, _ := http.NewRequest("GET", hs.url(path), nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// sseRawGet sends a GET on a fresh connection and returns everything the
// proxy wrote until it closed the connection (Connection: close).
func sseRawGet(t testing.TB, hs *harness, path string) string {
	t.Helper()
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(waitLimit))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", path)
	b, _ := io.ReadAll(c)
	return string(b)
}

func oneTerminal(t testing.TB, hs *harness) events.Event {
	t.Helper()
	ts := hs.rec.waitTerminals(t, 1)
	if len(ts) != 1 {
		t.Fatalf("terminal events: %d", len(ts))
	}
	return ts[0]
}

func applied(e events.Event, action string) bool {
	for _, a := range e.Applied {
		if a.Action == action {
			return true
		}
	}
	return false
}

func TestSSETruncateCleanAndAbort(t *testing.T) {
	evs := append(numbered(10), "data: [DONE]\n\n")
	up := sseUpstream(t, staticStream(evs...))

	hs := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 3, end: clean}\n"))
	_, body, err := getBody(t, hs, "/v1/chat")
	if err != nil {
		t.Fatalf("clean end: body error %v", err)
	}
	if body != strings.Join(evs[:3], "") {
		t.Fatalf("body = %q", body)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE == nil || ev.SSE.EventsIn != 3 || ev.SSE.EventsOut != 3 || ev.SSE.Cut != "events" || ev.SSE.End != "clean" {
		t.Fatalf("sse = %+v", ev.SSE)
	}
	if !applied(ev, "sse_truncate") || !strings.Contains(ev.Detail, "sse_truncate after 3 events (clean)") || ev.UpstreamError {
		t.Fatalf("event = %+v", ev)
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events: %+v", errs)
	}
	raw := sseRawGet(t, hs, "/v1/chat")
	if !strings.HasSuffix(raw, "0\r\n\r\n") {
		t.Fatalf("clean end has no terminating chunk: %q", raw)
	}

	hs2 := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 3}\n"))
	_, body, err = getBody(t, hs2, "/v1/chat")
	if err == nil || body != strings.Join(evs[:3], "") {
		t.Fatalf("abort end: err %v body %q", err, body)
	}
	ev = oneTerminal(t, hs2)
	if ev.SSE.End != "abort" || ev.SSE.Cut != "events" || ev.UpstreamError || len(hs2.rec.errors()) != 0 {
		t.Fatalf("abort event = %+v / %+v", ev, ev.SSE)
	}
	raw = sseRawGet(t, hs2, "/v1/chat")
	if strings.HasSuffix(raw, "0\r\n\r\n") || !strings.Contains(raw, "data: 3\n\n") || strings.Contains(raw, "data: 4") {
		t.Fatalf("abort end: %q", raw)
	}

	// after_events 0 ends before the first event.
	hs3 := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 0, end: clean}\n"))
	if _, body, err = getBody(t, hs3, "/"); err != nil || body != "" {
		t.Fatalf("after 0: %v %q", err, body)
	}
}

func TestSSETruncateAfterUpstreamEndIsNotEffective(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(2)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 5}\n"))
	if _, body, err := getBody(t, hs, "/"); err != nil || body != strings.Join(numbered(2), "") {
		t.Fatalf("err %v body %q", err, body)
	}
	ev := oneTerminal(t, hs)
	if ev.Kind != events.KindPass || ev.SSE == nil || ev.SSE.Cut != "" || ev.SSE.EventsIn != 2 {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
}

// idleUpstream sends evs, then waits until the request ends or release
// is closed.
func idleUpstream(t testing.TB, release chan struct{}, evs ...string) *httptest.Server {
	return sseUpstream(t, func(_ http.ResponseWriter, r *http.Request, send func(string)) {
		for _, e := range evs {
			send(e)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
}

func TestSSEDisconnectIdleUpstream(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	up := idleUpstream(t, release, numbered(2)...)
	hs := newHarness(t, addrOf(up), sseRule("      - sse_disconnect: {after_ms: 200}\n"))
	start := time.Now()
	_, body, err := getBody(t, hs, "/")
	if err == nil || body != strings.Join(numbered(2), "") {
		t.Fatalf("err %v body %q", err, body)
	}
	if d := time.Since(start); d < 180*time.Millisecond || d > 3*time.Second {
		t.Fatalf("cut after %v", d)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Cut != "time" || ev.SSE.End != "abort" || ev.UpstreamError || !applied(ev, "sse_disconnect") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events: %+v", errs)
	}

	hs2 := newHarness(t, addrOf(up), sseRule("      - sse_disconnect: {after_ms: 100, end: clean}\n"))
	if _, _, err := getBody(t, hs2, "/"); err != nil {
		t.Fatalf("clean disconnect: %v", err)
	}
	if ev := oneTerminal(t, hs2); ev.SSE.End != "clean" || !strings.Contains(ev.Detail, "sse_disconnect after 100ms (clean)") {
		t.Fatalf("event %+v", ev)
	}
}

func TestSSEDisconnectGatedByPanic(t *testing.T) {
	release := make(chan struct{})
	up := idleUpstream(t, release, numbered(1)...)
	hs := newHarness(t, addrOf(up), sseRule("      - sse_disconnect: {after_ms: 300}\n"))
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "data: 1\n" {
		t.Fatalf("first event: %q %v", line, err)
	}
	time.Sleep(100 * time.Millisecond)
	hs.rs.Store(hs.rs.Load().WithPanic(true))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(br)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("stream ended while in panic mode: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("after release: %v", err)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Passthrough != "panic" || ev.SSE.Cut != "" || ev.Kind != events.KindPass {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
}

// A disconnect timer that fires after its rule was deleted, disabled or
// deleted and re-created does not cut the stream, even while the reader
// is blocked on an idle upstream.
func TestSSEDisconnectGatedByRuleChange(t *testing.T) {
	const rule = "      - sse_disconnect: {after_ms: 300}\n"
	for name, change := range ruleChanges(t, rule) {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			up := idleUpstream(t, release, numbered(1)...)
			hs := newHarness(t, addrOf(up), sseRule(rule))
			resp, err := hs.client.Get(hs.url("/"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			if line, err := br.ReadString('\n'); err != nil || line != "data: 1\n" {
				t.Fatalf("first event: %q %v", line, err)
			}
			time.Sleep(100 * time.Millisecond)
			change(hs, addrOf(up))
			done := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(br)
				done <- err
			}()
			select {
			case err := <-done:
				t.Fatalf("stream ended after the rule changed: %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatalf("after release: %v", err)
			}
			ev := oneTerminal(t, hs)
			if ev.SSE.Passthrough != "rule_inactive" || ev.SSE.Cut != "" || ev.Kind != events.KindPass || applied(ev, "sse_disconnect") {
				t.Fatalf("event %+v sse %+v", ev, ev.SSE)
			}
		})
	}
}

func TestSSEDelay(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(3)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_delay: {first_ms: 300, each_ms: 100}\n"))
	start := time.Now()
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	var at []time.Duration
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(line, "data:") {
			at = append(at, time.Since(start))
		}
	}
	resp.Body.Close()
	if len(at) != 3 || at[0] < 280*time.Millisecond || at[1]-at[0] < 80*time.Millisecond || at[2]-at[1] < 80*time.Millisecond {
		t.Fatalf("arrivals %v", at)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.DelayedMS < 480 || !strings.Contains(ev.Detail, "sse_delay first 300ms each 100ms") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
}

// chunkedStream writes the concatenated events in pieces of n bytes.
func chunkedStream(body string, n int) func(http.ResponseWriter, *http.Request, func(string)) {
	return func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		for len(body) > 0 {
			k := min(n, len(body))
			send(body[:k])
			body = body[k:]
		}
	}
}

func TestSSEDropDuplicateDeterministic(t *testing.T) {
	body := strings.Join(numbered(60), "")
	actions := "      - sse_drop: {percent: 30}\n      - sse_duplicate: {percent: 30}\n      - sse_delay: {each_ms: 1, jitter_ms: 1}\n"
	var ref string
	var refInfo events.SSEInfo
	for _, n := range []int{len(body), 1, 7, 13} {
		up := sseUpstream(t, chunkedStream(body, n))
		hs := newHarness(t, addrOf(up), sseRule(actions))
		_, got, err := getBody(t, hs, "/")
		if err != nil {
			t.Fatal(err)
		}
		ev := oneTerminal(t, hs)
		info := *ev.SSE
		info.DelayedMS = 0
		if ref == "" {
			ref, refInfo = got, info
			if info.Dropped == 0 || info.Duplicated == 0 || info.EventsIn != 60 || info.EventsOut != 60-info.Dropped+info.Duplicated {
				t.Fatalf("counts %+v", info)
			}
			continue
		}
		if got != ref || info != refInfo {
			t.Fatalf("chunk %d: output differs\n%q\n%q\n%+v %+v", n, got, ref, info, refInfo)
		}
	}
}

func TestSSEEveryNth(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(6)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 3}\n      - sse_duplicate: {every_nth: 2}\n"))
	_, body, err := getBody(t, hs, "/")
	if err != nil {
		t.Fatal(err)
	}
	// Drop 3 and 6; of the kept 1, 2, 4, 5 duplicate every second: 2 and 5.
	want := "data: 1\n\ndata: 2\n\ndata: 2\n\ndata: 4\n\ndata: 5\n\ndata: 5\n\n"
	if body != want {
		t.Fatalf("body %q", body)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Dropped != 2 || ev.SSE.Duplicated != 2 || !strings.Contains(ev.Detail, "sse_drop 2 events") ||
		!strings.Contains(ev.Detail, "sse_duplicate 2 events") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
}

// A leading byte order mark is skipped for parsing and passed on once, at
// the start of the body. A duplicate of the first event repeats the event
// without the mark: a client ignores the mark only at the start of the
// stream, so a copy with it would read as a field named "\ufeffdata".
func TestSSEDuplicateAfterByteOrderMark(t *testing.T) {
	const bom = "\ufeff"
	for _, tc := range []struct {
		name               string
		n, nth             int
		want               string
		in, out, dup, seen int64 // seen: data events a client parses
	}{
		{"later event", 3, 3, bom + "data: 1\n\ndata: 2\n\ndata: 3\n\ndata: 3\n\n", 3, 4, 1, 4},
		{"first event", 1, 1, bom + "data: 1\n\ndata: 1\n\n", 1, 2, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evs := numbered(tc.n)
			evs[0] = bom + evs[0]
			up := sseUpstream(t, staticStream(evs...))
			hs := newHarness(t, addrOf(up), sseRule(fmt.Sprintf("      - sse_duplicate: {every_nth: %d}\n", tc.nth)))
			_, body, err := getBody(t, hs, "/")
			if err != nil || body != tc.want {
				t.Fatalf("body %q %v, want %q", body, err, tc.want)
			}
			ev := oneTerminal(t, hs)
			if ev.SSE.EventsIn != tc.in || ev.SSE.EventsOut != tc.out || ev.SSE.Duplicated != tc.dup || ev.SSE.Passthrough != "" ||
				!strings.Contains(ev.Detail, "sse_duplicate 1 event") {
				t.Fatalf("event %+v sse %+v", ev, ev.SSE)
			}
			if n := dataBlocks([]byte(body)); n != tc.seen {
				t.Fatalf("a client parses %d data events, want %d", n, tc.seen)
			}
		})
	}
}

// A byte order mark is written only at the start of the body, once, even
// when the event it came with is dropped or stripped. A later block that
// starts with a mark and becomes the start of the body (the blocks before
// it were left out) is read the way a client reads it there: without the
// mark, which is written first on its own.
func TestSSEByteOrderMarkLeadsOnce(t *testing.T) {
	const bom = "\ufeff"
	for _, tc := range []struct {
		name, actions, in, want   string
		evIn, out, dropped, strip int64
	}{
		{"first dropped", "      - sse_drop: {every_nth: 1}\n", bom + "data: a\n\n: c\n\n", bom + ": c\n\n", 1, 0, 1, 0},
		{"first stripped", "      - sse_strip_done\n", bom + "data: [DONE]\n\ndata: b\n\n", bom + "data: b\n\n", 2, 1, 0, 1},
		{"later mark leads", "      - sse_strip_done\n", "data: [DONE]\n\n" + bom + "data: b\n\n", bom + "data: b\n\n", 2, 1, 0, 1},
		{"later mark leads, duplicated", "      - sse_strip_done\n      - sse_duplicate: {every_nth: 1}\n",
			"data: [DONE]\n\n" + bom + "data: b\n\n", bom + "data: b\n\ndata: b\n\n", 2, 2, 0, 1},
		{"later mark leads, dropped", "      - sse_drop: {every_nth: 1}\n", "data: a\n\n" + bom + "data: b\n\n", bom, 2, 0, 2, 0},
		{"later mark after the first", "      - sse_drop: {every_nth: 1}\n", bom + "data: a\n\n" + bom + "data: b\n\n", bom + bom + "data: b\n\n", 1, 0, 1, 0},
		// A mark alone on the first line of a block in the middle of the
		// stream is an ignored field; leading the body, it is a blank line
		// on its own, and the rest of the block is still the same event.
		{"later mark line leads", "      - sse_strip_done\n", "data: [DONE]\n\n" + bom + "\ndata: [DONE]\n\n", bom + "\n", 2, 0, 0, 2},
		{"later mark line leads, CR LF", "      - sse_strip_done\n", "data: [DONE]\n\n" + bom + "\r\ndata: b\n\n", bom + "\r\ndata: b\n\n", 2, 1, 0, 1},
		{"later mark line leads, CR", "      - sse_strip_done\n", "data: [DONE]\r\r" + bom + "\rdata: [DONE]\r\r", bom + "\r", 2, 0, 0, 2},
		{"later mark line leads, dropped", "      - sse_drop: {every_nth: 1}\n", "data: a\n\n" + bom + "\rdata: b\n\n", bom + "\r", 2, 0, 2, 0},
		{"later mark line leads, duplicated", "      - sse_strip_done\n      - sse_duplicate: {every_nth: 1}\n",
			"data: [DONE]\n\n" + bom + "\ndata: b\n\n", bom + "\ndata: b\n\ndata: b\n\n", 2, 2, 0, 1},
		{"later mark line leads, duplicated, CR LF", "      - sse_strip_done\n      - sse_duplicate: {every_nth: 1}\n",
			"data: [DONE]\n\n" + bom + "\r\ndata: b\r\n\r\n", bom + "\r\ndata: b\r\n\r\ndata: b\r\n\r\n", 2, 2, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := sseUpstream(t, staticStream(tc.in))
			hs := newHarness(t, addrOf(up), sseRule(tc.actions))
			_, body, err := getBody(t, hs, "/")
			if err != nil || body != tc.want {
				t.Fatalf("body %q %v, want %q", body, err, tc.want)
			}
			ev := oneTerminal(t, hs)
			if ev.SSE.EventsIn != tc.evIn || ev.SSE.EventsOut != tc.out || ev.SSE.Dropped != tc.dropped || ev.SSE.Stripped != tc.strip || ev.SSE.Passthrough != "" {
				t.Fatalf("sse %+v", ev.SSE)
			}
			if n := dataBlocks([]byte(body)); n != ev.SSE.EventsOut {
				t.Fatalf("a client parses %d data events, events_out %d", n, ev.SSE.EventsOut)
			}
		})
	}
}

// A stream that starts with a byte order mark and passes through, or is
// left unchanged, reaches the client byte for byte.
func TestSSEByteOrderMarkPassThrough(t *testing.T) {
	const bom = "\ufeff"
	const keep = "      - sse_duplicate: {every_nth: 1000}\n"
	big := bom + "data: " + strings.Repeat("x", 1536<<10) + "\n\ndata: 2\n\n"
	evs := bom + "data: 1\n\n: c\n\ndata: 2\n\n"
	for _, tc := range []struct {
		name, actions, in, pass string
		up                      func(http.ResponseWriter, *http.Request, func(string))
	}{
		{"oversize first event", "      - sse_duplicate: {every_nth: 1}\n", big, "oversize", staticStream(big)},
		{"mark split across reads", keep, evs, "", chunkedStream(evs, 1)},
		{"mark only", "      - sse_duplicate: {every_nth: 1}\n", bom, "", staticStream(bom)},
		{"mark only, split", "      - sse_duplicate: {every_nth: 1}\n", bom, "", chunkedStream(bom, 1)},
		{"partial event", "      - sse_drop: {every_nth: 1}\n", bom + "data: 1", "", chunkedStream(bom+"data: 1", 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := sseUpstream(t, tc.up)
			hs := newHarness(t, addrOf(up), sseRule(tc.actions))
			_, body, err := getBody(t, hs, "/")
			if err != nil || body != tc.in {
				t.Fatalf("body of %d bytes %v, want the %d bytes sent (%q...)", len(body), err, len(tc.in), body[:min(len(body), 32)])
			}
			if ev := oneTerminal(t, hs); ev.SSE.Passthrough != tc.pass || ev.SSE.EventsOut != dataBlocks([]byte(body)) && tc.pass == "" {
				t.Fatalf("sse %+v", ev.SSE)
			}
		})
	}
	t.Run("panic before the first event", func(t *testing.T) {
		gate := make(chan struct{})
		up := sseUpstream(t, func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
			send("")
			<-gate
			for i := 0; i < len(evs); i++ {
				send(evs[i : i+1])
			}
		})
		t.Cleanup(func() {
			select {
			case <-gate:
			default:
				close(gate)
			}
		})
		hs := newHarness(t, addrOf(up), sseRule("      - sse_delay: {first_ms: 0, each_ms: 10000}\n      - sse_duplicate: {every_nth: 1}\n"))
		resp, err := hs.client.Get(hs.url("/"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		hs.rs.Store(hs.rs.Load().WithPanic(true))
		close(gate)
		b, err := io.ReadAll(resp.Body)
		if err != nil || string(b) != evs {
			t.Fatalf("body %q %v, want %q", b, err, evs)
		}
		if ev := oneTerminal(t, hs); ev.SSE.Passthrough != "panic" {
			t.Fatalf("sse %+v", ev.SSE)
		}
	})
}

func TestSSEStripDone(t *testing.T) {
	openai := "data: {\"a\":1}\n\ndata: [DONE]\n\n"
	anth := "event: content_block_delta\ndata: {}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	resp := "event: response.output_text.delta\ndata: {}\n\nevent: response.completed\ndata: {}\n\n"
	all := openai + anth + resp
	cases := []struct {
		markers, want string
		stripped      int64
	}{
		{"", "data: {\"a\":1}\n\n" + "event: content_block_delta\ndata: {}\n\n" + resp, 2},
		{"{markers: [done]}", "data: {\"a\":1}\n\n" + anth + resp, 1},
		{"{markers: [message_stop]}", openai + "event: content_block_delta\ndata: {}\n\n" + resp, 1},
		{"{markers: [response.completed]}", openai + anth + "event: response.output_text.delta\ndata: {}\n\n", 1},
	}
	up := sseUpstream(t, staticStream(all))
	for _, c := range cases {
		act := "      - sse_strip_done\n"
		if c.markers != "" {
			act = "      - sse_strip_done: " + c.markers + "\n"
		}
		hs := newHarness(t, addrOf(up), sseRule(act))
		_, body, err := getBody(t, hs, "/")
		if err != nil || body != c.want {
			t.Fatalf("%s: err %v\n%q\nwant\n%q", c.markers, err, body, c.want)
		}
		if ev := oneTerminal(t, hs); ev.SSE.Stripped != c.stripped {
			t.Fatalf("%s: sse %+v", c.markers, ev.SSE)
		}
	}
}

func TestSSEErrorProviders(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(5)...))
	two := "data: 1\n\ndata: 2\n\n"
	cases := []struct {
		action, want, injected string
	}{
		{"{provider: anthropic, after_events: 2}",
			two + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
			"anthropic/overloaded_error"},
		{"{provider: anthropic, type: rate_limit_error, message: \"<slow> & down\"}",
			"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"<slow> & down\"}}\n\n",
			"anthropic/rate_limit_error"},
		{"{provider: openai-responses, after_events: 2}",
			two + "event: error\ndata: {\"type\":\"error\",\"code\":\"server_error\",\"message\":\"The server had an error while processing your request (simulated by snag).\",\"param\":null,\"sequence_number\":2}\n\n",
			"openai-responses/server_error"},
		{"{provider: openai, after_events: 2}",
			two + "data: {\"error\":{\"message\":\"The server had an error while processing your request (simulated by snag).\",\"type\":\"server_error\",\"param\":null,\"code\":null}}\n\n",
			"openai/server_error"},
		{"{provider: openai, after_events: 2, type: requests, code: rate_limit_exceeded, message: \"Rate \\\"limit\\\"\"}",
			two + "data: {\"error\":{\"message\":\"Rate \\\"limit\\\"\",\"type\":\"requests\",\"param\":null,\"code\":\"rate_limit_exceeded\"}}\n\n",
			"openai/requests"},
	}
	for _, c := range cases {
		hs := newHarness(t, addrOf(up), sseRule("      - sse_error: "+c.action+"\n"))
		_, body, err := getBody(t, hs, "/")
		if err != nil || body != c.want {
			t.Fatalf("%s: err %v\n%q\nwant\n%q", c.action, err, body, c.want)
		}
		ev := oneTerminal(t, hs)
		if ev.SSE.ErrorInjected != c.injected || ev.SSE.Cut != "error" || ev.SSE.End != "clean" || !applied(ev, "sse_error") {
			t.Fatalf("%s: sse %+v", c.action, ev.SSE)
		}
	}
}

func TestSSEErrorAndTruncateSameCount(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(5)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 1, end: abort}\n      - sse_error: {provider: openai, after_events: 1}\n"))
	_, body, err := getBody(t, hs, "/")
	if err != nil || !strings.HasPrefix(body, "data: 1\n\ndata: {\"error\"") {
		t.Fatalf("err %v body %q", err, body)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.End != "clean" || ev.SSE.Cut != "error" || applied(ev, "sse_truncate") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
	// The earliest cut wins.
	hs2 := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 1, end: clean}\n      - sse_error: {provider: openai, after_events: 3}\n"))
	if _, body, _ := getBody(t, hs2, "/"); body != "data: 1\n\n" {
		t.Fatalf("body %q", body)
	}
	// Per kind the first action wins.
	hs3 := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 2, end: clean}\n      - sse_truncate: {after_events: 1, end: clean}\n"))
	if _, body, _ := getBody(t, hs3, "/"); body != "data: 1\n\ndata: 2\n\n" {
		t.Fatalf("first-wins body %q", body)
	}
}

func TestSSEAcceptEncodingRemoved(t *testing.T) {
	var gotAE atomic.Value
	up := sseUpstream(t, func(w http.ResponseWriter, r *http.Request, send func(string)) {
		gotAE.Store(r.Header.Get("Accept-Encoding"))
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			// A compressing upstream: the events would be unreadable.
			w.Header().Set("Content-Encoding", "gzip")
			send("\x1f\x8b garbage")
			return
		}
		for _, e := range numbered(4) {
			send(e)
		}
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 2}\n"))
	_, body, err := getBody(t, hs, "/", "Accept-Encoding", "gzip")
	if err != nil || body != "data: 1\n\ndata: 3\n\n" {
		t.Fatalf("err %v body %q", err, body)
	}
	if ae := gotAE.Load().(string); ae != "" {
		t.Fatalf("upstream saw Accept-Encoding %q", ae)
	}
	// Without an sse_* rule the header is forwarded.
	hs2 := newHarness(t, addrOf(up), "")
	getBody(t, hs2, "/", "Accept-Encoding", "gzip")
	if ae := gotAE.Load().(string); ae != "gzip" {
		t.Fatalf("Accept-Encoding not forwarded without sse rules: %q", ae)
	}
}

func TestSSEEncodedPassthrough(t *testing.T) {
	up := sseUpstream(t, func(w http.ResponseWriter, _ *http.Request, send func(string)) {
		w.Header()["Content-Encoding"] = []string{"identity", "gzip"}
		send("data: 1\n\ndata: 2\n\n")
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 1}\n"))
	_, body, err := getBody(t, hs, "/")
	if err != nil || body != "data: 1\n\ndata: 2\n\n" {
		t.Fatalf("err %v body %q", err, body)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE == nil || ev.SSE.Passthrough != "encoded" || ev.Kind != events.KindPass || len(hs.rec.errors()) != 0 {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
	// identity alone (also as a list) engages.
	up2 := sseUpstream(t, func(w http.ResponseWriter, _ *http.Request, send func(string)) {
		w.Header()["Content-Encoding"] = []string{"identity", " Identity , identity"}
		send("data: 1\n\ndata: 2\n\n")
	})
	hs2 := newHarness(t, addrOf(up2), sseRule("      - sse_drop: {every_nth: 1}\n"))
	if _, body, _ := getBody(t, hs2, "/"); body != "" {
		t.Fatalf("identity stream not engaged: %q", body)
	}
}

func TestSSEOnlyEventStreams(t *testing.T) {
	up := sseUpstream(t, func(w http.ResponseWriter, r *http.Request, send func(string)) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
		case "/500":
			w.WriteHeader(500)
		case "/param":
			w.Header().Set("Content-Type", "Text/Event-Stream; charset=utf-8")
		}
		send("data: 1\n\ndata: 2\n\n")
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 1}\n"))
	for _, p := range []string{"/json", "/500"} {
		_, body, err := getBody(t, hs, p)
		if err != nil || body != "data: 1\n\ndata: 2\n\n" {
			t.Fatalf("%s: err %v body %q", p, err, body)
		}
	}
	if _, body, _ := getBody(t, hs, "/param"); body != "" {
		t.Fatalf("media type with parameters not engaged: %q", body)
	}
	ts := hs.rec.waitTerminals(t, 3)
	for _, ev := range ts[:2] {
		if ev.SSE != nil || ev.Kind != events.KindPass {
			t.Fatalf("event %+v", ev)
		}
	}
}

func TestSSEContentLengthRemoved(t *testing.T) {
	const body = "data: 1\n\ndata: 2\n\n"
	up := sseUpstream(t, func(w http.ResponseWriter, _ *http.Request, send func(string)) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		send(body)
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_duplicate: {every_nth: 2}\n"))
	resp, got, err := getBody(t, hs, "/")
	if err != nil || got != "data: 1\n\ndata: 2\n\ndata: 2\n\n" {
		t.Fatalf("err %v body %q", err, got)
	}
	if resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("Content-Length kept: %d", resp.ContentLength)
	}
}

func TestSSETruncateFractionSkipped(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(4)...))
	hs := newHarness(t, addrOf(up), sseRule("      - truncate: {fraction: 0.5}\n      - sse_drop: {every_nth: 2}\n"))
	_, body, err := getBody(t, hs, "/")
	if err != nil || body != "data: 1\n\ndata: 3\n\n" {
		t.Fatalf("err %v body %q", err, body)
	}
	ev := oneTerminal(t, hs)
	if applied(ev, "truncate") || !strings.Contains(ev.Detail, "truncate: fraction needs a known length on an event stream; not applied") {
		t.Fatalf("event %+v", ev)
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events: %+v", errs)
	}
}

func TestSSEBodyActionsAfterEvents(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(4)...))
	// corrupt_body flips every byte the client gets; the event stage below
	// it still sees the upstream's events.
	hs := newHarness(t, addrOf(up), sseRule("      - corrupt_body: {percent_bytes: 100}\n      - sse_drop: {every_nth: 2}\n"))
	_, body, err := getBody(t, hs, "/")
	if err != nil || len(body) != len("data: 1\n\ndata: 3\n\n") || strings.Contains(body, "data") {
		t.Fatalf("err %v body %q", err, body)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.EventsIn != 4 || ev.SSE.Dropped != 2 || !applied(ev, "corrupt_body") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
	// truncate{bytes} cuts what the client gets.
	hs2 := newHarness(t, addrOf(up), sseRule("      - truncate: {bytes: 12}\n      - sse_drop: {every_nth: 2}\n"))
	_, body, _ = getBody(t, hs2, "/")
	if body != "data: 1\n\ndat" {
		t.Fatalf("truncated body %q", body)
	}
}

// truncate{bytes} that ends on an event boundary learns whether the
// stream goes on without deciding the next event: no delay is waited, and
// an event, duplicate or error the client never got is not counted.
func TestSSETruncateBytesOnEventBoundary(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(5)...))
	for _, tc := range []struct {
		name, actions string
		check         func(ev events.Event) bool
	}{
		{"delay", "      - sse_delay: {each_ms: 3000}\n", func(ev events.Event) bool {
			return ev.SSE.DelayedMS == 0 && !applied(ev, "sse_delay")
		}},
		{"error", "      - sse_error: {provider: anthropic, after_events: 1}\n", func(ev events.Event) bool {
			return ev.SSE.ErrorInjected == "" && ev.SSE.Cut == "" && !applied(ev, "sse_error")
		}},
		{"duplicate", "      - sse_duplicate: {every_nth: 1}\n", func(ev events.Event) bool {
			return ev.SSE.Duplicated == 0 && !applied(ev, "sse_duplicate")
		}},
		// The probe goes through a longer truncate and corrupt_body.
		{"nested", "      - sse_delay: {each_ms: 3000}\n      - truncate: {bytes: 100}\n      - corrupt_body: {percent_bytes: 0.0001}\n", func(ev events.Event) bool {
			return ev.SSE.DelayedMS == 0 && !applied(ev, "sse_delay")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hs := newHarness(t, addrOf(up), sseRule(tc.actions+"      - truncate: {bytes: 9}\n"))
			start := time.Now()
			_, body, err := getBody(t, hs, "/")
			if err == nil || body != "data: 1\n\n" {
				t.Fatalf("err %v body %q", err, body)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("took %v", d)
			}
			ev := oneTerminal(t, hs)
			if ev.SSE.EventsOut != 1 || !applied(ev, "truncate") || !tc.check(ev) {
				t.Fatalf("event %+v sse %+v", ev, ev.SSE)
			}
		})
	}

	// A stream that ends exactly at the cut is not truncated.
	up1 := sseUpstream(t, staticStream(numbered(1)...))
	hs := newHarness(t, addrOf(up1), sseRule("      - sse_drop: {every_nth: 1000}\n      - truncate: {bytes: 9}\n"))
	if _, body, err := getBody(t, hs, "/"); err != nil || body != "data: 1\n\n" {
		t.Fatalf("exact fit: err %v body %q", err, body)
	}
	if ev := oneTerminal(t, hs); applied(ev, "truncate") || ev.Kind != events.KindPass {
		t.Fatalf("exact fit: event %+v", ev)
	}

	// An event-count cut on the same boundary still ends the stream its
	// own way.
	hs = newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 1, end: clean}\n      - truncate: {bytes: 9}\n"))
	if _, body, err := getBody(t, hs, "/"); err != nil || body != "data: 1\n\n" {
		t.Fatalf("same boundary: err %v body %q", err, body)
	}
	if ev := oneTerminal(t, hs); ev.SSE.Cut != "events" || ev.SSE.End != "clean" || !applied(ev, "sse_truncate") || applied(ev, "truncate") {
		t.Fatalf("same boundary: event %+v sse %+v", ev, ev.SSE)
	}
}

func TestSSECapture(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(4)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 2}\n"), harnessOpts{log: rulesLog(true, 1024)})
	if _, body, _ := getBody(t, hs, "/"); body != "data: 1\n\ndata: 3\n\n" {
		t.Fatalf("body %q", body)
	}
	ev := oneTerminal(t, hs)
	if ev.Body == nil || ev.Body.Before != strings.Join(numbered(4), "") || ev.Body.After != "data: 1\n\ndata: 3\n\n" || ev.Body.Truncated {
		t.Fatalf("body diff %+v", ev.Body)
	}
}

func TestSSEPanicMidStreamCutsDelay(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(3)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_delay: {first_ms: 0, each_ms: 10000}\n"))
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, _ := br.ReadString('\n'); line != "data: 1\n" {
		t.Fatalf("first: %q", line)
	}
	start := time.Now()
	hs.rs.Store(hs.rs.Load().WithPanic(true))
	rest, err := io.ReadAll(br)
	if err != nil || string(rest) != "\ndata: 2\n\ndata: 3\n\n" {
		t.Fatalf("rest %q %v", rest, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("pass-through took %v", d)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Passthrough != "panic" {
		t.Fatalf("sse %+v", ev.SSE)
	}
}

// A client that goes away while the rest of the stream passes through is
// recorded as gone, as it is while the stage still works on the stream.
func TestSSEPassThroughClientGone(t *testing.T) {
	const rule = "      - sse_drop: {every_nth: 1000}\n"
	for name, stop := range map[string]func(hs *harness, upstream string){
		"panic":   func(hs *harness, _ string) { hs.rs.Store(hs.rs.Load().WithPanic(true)) },
		"deleted": func(hs *harness, upstream string) { recompileRules(t, hs, upstream, "") },
	} {
		t.Run(name, func(t *testing.T) {
			next := make(chan struct{})
			up := sseUpstream(t, func(_ http.ResponseWriter, r *http.Request, send func(string)) {
				send("data: 1\n\n")
				select {
				case <-next:
				case <-r.Context().Done():
					return
				}
				send("data: 2\n\n")
				<-r.Context().Done()
			})
			hs := newHarness(t, addrOf(up), sseRule(rule))
			resp, err := hs.client.Get(hs.url("/"))
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(resp.Body)
			if line, _ := br.ReadString('\n'); line != "data: 1\n" {
				t.Fatalf("first: %q", line)
			}
			stop(hs, addrOf(up))
			close(next)
			if b, _ := br.Peek(len("\ndata: 2\n\n")); string(b) != "\ndata: 2\n\n" {
				t.Fatalf("second: %q", b)
			}
			resp.Body.Close()
			ev := oneTerminal(t, hs)
			if ev.SSE.Passthrough != map[string]string{"panic": "panic", "deleted": "rule_inactive"}[name] || !strings.Contains(ev.Detail, "client gone") {
				t.Fatalf("detail %q sse %+v", ev.Detail, ev.SSE)
			}
		})
	}
}

// recompileRules swaps the harness's rule set for one compiled from
// rulesYAML with the current set as the previous one, the way a config
// change does.
func recompileRules(t testing.TB, hs *harness, upstream, rulesYAML string) {
	t.Helper()
	doc := "version: 1\nseed: 7\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:18080, upstream: " + upstream + "}\n"
	if strings.TrimSpace(rulesYAML) == "" {
		doc += "rules: []\n"
	} else {
		doc += "rules:\n" + rulesYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 2, hs.rs.Load())
	if err != nil {
		t.Fatal(err)
	}
	hs.rs.Store(rs)
}

// ruleChanges returns the changes that end the rule of sseRule(actions)
// for streams already in flight: deleting it, disabling it, and deleting
// and re-creating it unchanged.
// The upstream is the harness's.
func ruleChanges(t testing.TB, actions string) map[string]func(hs *harness, upstream string) {
	ruleYAML := sseRule(actions)
	return map[string]func(*harness, string){
		"deleted": func(hs *harness, upstream string) { recompileRules(t, hs, upstream, "") },
		"disabled": func(hs *harness, upstream string) {
			recompileRules(t, hs, upstream, strings.Replace(ruleYAML, "proxy: web", "proxy: web\n    enabled: false", 1))
		},
		"recreated": func(hs *harness, upstream string) {
			recompileRules(t, hs, upstream, "")
			recompileRules(t, hs, upstream, ruleYAML)
		},
	}
}

func TestSSERuleChangesMidStream(t *testing.T) {
	const rule = "      - sse_delay: {first_ms: 0, each_ms: 400}\n"
	up := sseUpstream(t, staticStream(numbered(3)...))
	run := func(change func(hs *harness)) (string, events.Event) {
		hs := newHarness(t, addrOf(up), sseRule(rule))
		resp, err := hs.client.Get(hs.url("/"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		if line, _ := br.ReadString('\n'); line != "data: 1\n" {
			t.Fatalf("first: %q", line)
		}
		change(hs)
		start := time.Now()
		rest, _ := io.ReadAll(br)
		ev := oneTerminal(t, hs)
		if time.Since(start) > 3*time.Second {
			t.Fatal("too slow")
		}
		return string(rest), ev
	}
	for name, change := range ruleChanges(t, rule) {
		rest, ev := run(func(hs *harness) { change(hs, addrOf(up)) })
		if rest != "\ndata: 2\n\ndata: 3\n\n" || ev.SSE.Passthrough != "rule_inactive" {
			t.Fatalf("%s: rest %q sse %+v", name, rest, ev.SSE)
		}
	}
	// An unchanged rule (recompiled with the old set) keeps applying.
	rest, ev := run(func(hs *harness) { recompileRules(t, hs, addrOf(up), sseRule(rule)) })
	if rest != "\ndata: 2\n\ndata: 3\n\n" || ev.SSE.Passthrough != "" || ev.SSE.DelayedMS < 700 {
		t.Fatalf("unchanged: rest %q sse %+v", rest, ev.SSE)
	}
}

// expiryEngine returns an engine (not started) on a fake clock whose config
// has proxy web on upstream and rulesYAML.
func expiryEngine(t *testing.T, upstream, rulesYAML string) (*engine.Engine, *clock.Fake) {
	t.Helper()
	doc := "version: 1\nseed: 7\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:18080, upstream: " + upstream + "}\nrules:\n" + rulesYAML
	cfg, err := rules.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	fc := clock.NewFake(time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC))
	e, err := engine.New(cfg, engine.Options{Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e, fc
}

// expiringRule is sseRule(actions) with a ttl.
func expiringRule(ttl, actions string) string {
	return strings.Replace(sseRule(actions), "proxy: web", "proxy: web\n    ttl: "+ttl, 1)
}

// The engine deletes a rule whose ttl ran out, which ends its
// sse_disconnect for streams in flight like any other rule change. Without
// the expiry the timer cuts the stream.
func TestSSEDisconnectGatedByRuleExpiry(t *testing.T) {
	const rule = "      - sse_disconnect: {after_ms: 600}\n"
	for _, expire := range []bool{true, false} {
		t.Run(fmt.Sprintf("expire=%v", expire), func(t *testing.T) {
			release := make(chan struct{})
			releaseUp := sync.OnceFunc(func() { close(release) })
			defer releaseUp()
			up := idleUpstream(t, release, numbered(1)...)
			e, fc := expiryEngine(t, addrOf(up), expiringRule("200ms", rule))
			hs := newHarness(t, addrOf(up), "", harnessOpts{ruleSet: e.RuleSet})
			resp, err := hs.client.Get(hs.url("/"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			if line, err := br.ReadString('\n'); err != nil || line != "data: 1\n" {
				t.Fatalf("first event: %q %v", line, err)
			}
			if expire {
				fc.Advance(200 * time.Millisecond)
				if e.RuleSet().Rule("s") != nil {
					t.Fatal("rule not expired")
				}
			}
			done := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(br)
				done <- err
			}()
			ended := false
			select {
			case err = <-done:
				ended = true
			case <-time.After(1200 * time.Millisecond):
			}
			releaseUp()
			if !ended {
				err = <-done
			}
			if ended == expire {
				t.Fatalf("expired %v, stream ended before the upstream did %v: %v", expire, ended, err)
			}
			ev := oneTerminal(t, hs)
			if !expire {
				if err == nil || ev.SSE.Cut != "time" || !applied(ev, "sse_disconnect") {
					t.Fatalf("err %v event %+v sse %+v", err, ev, ev.SSE)
				}
				return
			}
			if err != nil {
				t.Fatalf("after release: %v", err)
			}
			if ev.SSE.Passthrough != "rule_inactive" || ev.SSE.Cut != "" || ev.Kind != events.KindPass || applied(ev, "sse_disconnect") {
				t.Fatalf("event %+v sse %+v", ev, ev.SSE)
			}
		})
	}
}

// A delay that is sleeping stops when its rule expires: the rest of the
// stream passes through, the held event first, within a delay slice.
func TestSSEDelayStopsAtRuleExpiry(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(3)...))
	e, fc := expiryEngine(t, addrOf(up), expiringRule("200ms", "      - sse_delay: {first_ms: 0, each_ms: 10000}\n"))
	hs := newHarness(t, addrOf(up), "", harnessOpts{ruleSet: e.RuleSet})
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, _ := br.ReadString('\n'); line != "data: 1\n" {
		t.Fatalf("first: %q", line)
	}
	// Let the reader start holding event 2 back before the rule expires.
	time.Sleep(150 * time.Millisecond)
	start := time.Now()
	fc.Advance(200 * time.Millisecond)
	if e.RuleSet().Rule("s") != nil {
		t.Fatal("rule not expired")
	}
	rest, err := io.ReadAll(br)
	if err != nil || string(rest) != "\ndata: 2\n\ndata: 3\n\n" {
		t.Fatalf("rest %q %v", rest, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("pass-through took %v", d)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Passthrough != "rule_inactive" || ev.SSE.EventsIn != 2 || ev.SSE.EventsOut != 2 || ev.SSE.DelayedMS > 2000 {
		t.Fatalf("sse %+v", ev.SSE)
	}
}

func TestSSEFlushPerEvent(t *testing.T) {
	got1 := make(chan struct{})
	up := sseUpstream(t, func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		send("data: 1\n\n")
		select {
		case <-got1:
		case <-time.After(waitLimit):
		}
		send("data: 2\n\n")
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 1000}\n"))
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	done := make(chan string, 1)
	go func() {
		l, _ := br.ReadString('\n')
		done <- l
	}()
	select {
	case l := <-done:
		if l != "data: 1\n" {
			t.Fatalf("first %q", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event 1 not flushed before the upstream sent event 2")
	}
	close(got1)
	if rest, _ := io.ReadAll(br); string(rest) != "\ndata: 2\n\n" {
		t.Fatalf("rest %q", rest)
	}
}

// chunkCount counts the chunks of a raw chunked HTTP/1.1 response.
func chunkCount(t testing.TB, raw string) (int, string) {
	t.Helper()
	i := strings.Index(raw, "\r\n\r\n")
	if i < 0 {
		t.Fatalf("no header end: %q", raw)
	}
	br := bufio.NewReader(strings.NewReader(raw[i+4:]))
	var body bytes.Buffer
	n := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return n, body.String()
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || size == 0 {
			return n, body.String()
		}
		n++
		io.CopyN(&body, br, size)
		br.ReadString('\n')
	}
}

func TestSSECoalescesSmallBlocks(t *testing.T) {
	in := strings.Repeat(":\n\n", 10000) + "data: x\n\n"
	up := sseUpstream(t, staticStream(in))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_duplicate: {every_nth: 1}\n"))
	raw := sseRawGet(t, hs, "/")
	n, body := chunkCount(t, raw)
	if body != strings.Repeat(":\n\n", 10000)+"data: x\n\ndata: x\n\n" {
		t.Fatalf("body of %d bytes differs", len(body))
	}
	if n > 100 {
		t.Fatalf("%d chunks for 10001 blocks", n)
	}
}

// A 1.5 MiB event passes through as it arrives: the client gets its
// bytes while the upstream has not finished it, and the stage holds at
// most one bounded buffer meanwhile.
func TestSSEOversizeEventPassesThrough(t *testing.T) {
	head := "data: " + strings.Repeat("x", 1536<<10)
	first := "data: 1\n\n"
	start := first + head
	gate := make(chan struct{})
	var gateOnce sync.Once
	openGate := func() { gateOnce.Do(func() { close(gate) }) }
	up := sseUpstream(t, func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		send(start)
		<-gate
		send("\n\ndata: 2\n\n")
	})
	// Registered after the upstream so it runs first: the upstream's
	// Close waits for a handler parked on the gate.
	t.Cleanup(openGate)
	hs := newHarness(t, addrOf(up), sseRule("      - sse_duplicate: {every_nth: 1}\n"))
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got atomic.Int64
	tail := &tailWriter{}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			tail.Write(buf[:n])
			got.Add(int64(n))
			if err != nil {
				if err == io.EOF {
					err = nil
				}
				done <- err
				return
			}
		}
	}()
	want := int64(2*len(first) + len(head))
	deadline := time.Now().Add(waitLimit)
	for got.Load() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := got.Load(); n != want {
		t.Fatalf("client got %d of the %d bytes sent before the event ended", n, want)
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if u := sseBudget.Used(); u > sse.MaxEventBytes+sseReadSize {
		t.Fatalf("budget holds %d bytes for one stream", u)
	}
	if d := int64(m1.HeapAlloc) - int64(m0.HeapAlloc); !raceEnabled && d > sse.MaxEventBytes+sseReadSize+1<<20 {
		t.Fatalf("heap grew by %d KiB while a large event was in flight", d>>10)
	}
	openGate()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := got.Load(); n != want+int64(len("\n\ndata: 2\n\n")) || !strings.HasSuffix(string(tail.b), "xx\n\ndata: 2\n\n") {
		t.Fatalf("body of %d bytes ends %q", n, tail.b)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Passthrough != "oversize" || ev.SSE.Duplicated != 1 || len(hs.rec.errors()) != 0 {
		t.Fatalf("sse %+v", ev.SSE)
	}
	if u := sseBudget.Used(); u != 0 {
		t.Fatalf("budget still holds %d bytes", u)
	}
}

func TestSSEBudgetConcurrentOversize(t *testing.T) {
	if testing.Short() {
		t.Skip("memory test")
	}
	const streams = 200
	head := "data: " + strings.Repeat("y", 900<<10)
	var arrived sync.WaitGroup
	arrived.Add(streams)
	gate := make(chan struct{})
	var gateOnce sync.Once
	openGate := func() { gateOnce.Do(func() { close(gate) }) }
	up := sseUpstream(t, func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		send(head)
		arrived.Done()
		<-gate
		send(strings.Repeat("y", 300<<10) + "\n\ndata: end\n\n")
	})
	// Registered after the upstream so it runs first: the upstream's
	// Close waits for handlers parked on the gate.
	t.Cleanup(openGate)
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 1000}\n"))
	hs.client.Transport.(*http.Transport).MaxConnsPerHost = 0
	hs.client.Transport.(*http.Transport).MaxIdleConnsPerHost = streams
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := hs.client.Get(hs.url("/"))
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			// Count and discard, so the client side does not hold the
			// streams in memory while the proxy's usage is measured.
			tail := &tailWriter{}
			n, err := io.Copy(tail, resp.Body)
			if err != nil || !strings.HasSuffix(string(tail.b), "data: end\n\n") || n != int64(len(head)+300<<10+len("\n\ndata: end\n\n")) {
				errs <- fmt.Errorf("stream: %v, %d bytes", err, n)
			}
		}()
	}
	arrived.Wait()
	time.Sleep(200 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if u := sseBudget.Used(); u > sseBudgetBytes {
		t.Fatalf("budget over its limit: %d", u)
	}
	// Live bytes after a collection: the budget plus per-connection
	// buffers, not one large event per stream.
	delta := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	if !raceEnabled && delta > sseBudgetBytes+48<<20 {
		t.Fatalf("heap grew by %d MiB with %d streams holding large events", delta>>20, streams)
	}
	openGate()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	ts := hs.rec.waitTerminals(t, streams)
	n := map[string]int{}
	for _, ev := range ts {
		n[ev.SSE.Passthrough]++
	}
	if n["budget"] == 0 || n["budget"]+n["oversize"] != streams {
		t.Fatalf("pass-through reasons %v", n)
	}
	if u := sseBudget.Used(); u != 0 {
		t.Fatalf("budget still holds %d bytes", u)
	}
}

func TestSSEAbortedStreamsReleaseEverything(t *testing.T) {
	release := make(chan struct{})
	up := idleUpstream(t, release, "data: 1\n\n")
	hs := newHarness(t, addrOf(up), sseRule("      - sse_disconnect: {after_ms: 3600000}\n      - sse_delay: {each_ms: 1}\n"))
	// Warm up connection pools, then take the baseline.
	runtime.GC()
	base := runtime.NumGoroutine()
	timers0 := sseTimers.Load()
	var m0 runtime.MemStats
	runtime.ReadMemStats(&m0)
	const streams = 1000
	sem := make(chan struct{}, 50)
	var wg sync.WaitGroup
	for range streams {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.Dial("tcp", hs.addr)
			if err != nil {
				t.Error(err)
				return
			}
			c.SetDeadline(time.Now().Add(waitLimit))
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
			br := bufio.NewReader(c)
			var buf bytes.Buffer
			for !strings.Contains(buf.String(), "data: 1\n\n") {
				b, err := br.ReadByte()
				if err != nil {
					t.Error(err)
					break
				}
				buf.WriteByte(b)
			}
			c.Close()
		}()
	}
	wg.Wait()
	hs.rec.waitTerminals(t, streams)
	waitGoroutines(t, base+5)
	deadline := time.Now().Add(waitLimit)
	for sseBudget.Used() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if u := sseBudget.Used(); u != 0 {
		t.Fatalf("budget still holds %d bytes", u)
	}
	// Every one-hour disconnect timer was stopped with its stream.
	for sseTimers.Load() != timers0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := sseTimers.Load(); n != timers0 {
		t.Fatalf("%d disconnect timers still armed", n-timers0)
	}
	runtime.GC()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	if d := int64(m1.HeapAlloc) - int64(m0.HeapAlloc); d > 32<<20 {
		t.Fatalf("heap grew by %d MiB", d>>20)
	}
	for _, ev := range hs.rec.terminals() {
		if ev.SSE == nil || ev.SSE.Cut != "" {
			t.Fatalf("event %+v", ev)
		}
	}
	close(release)
}

func TestSSEReaderNoErrorEventsOnCut(t *testing.T) {
	// A cut while the upstream is still sending is not an upstream
	// failure.
	up := sseUpstream(t, func(_ http.ResponseWriter, r *http.Request, send func(string)) {
		for i := 0; r.Context().Err() == nil && i < 2000; i++ {
			send("data: " + strconv.Itoa(i) + "\n\n")
			time.Sleep(time.Millisecond)
		}
	})
	hs := newHarness(t, addrOf(up), sseRule("      - sse_truncate: {after_events: 50, end: clean}\n"))
	if _, _, err := getBody(t, hs, "/"); err != nil {
		t.Fatal(err)
	}
	ev := oneTerminal(t, hs)
	time.Sleep(50 * time.Millisecond)
	if ev.UpstreamError || len(hs.rec.errors()) != 0 || ev.SSE.EventsIn != 50 {
		t.Fatalf("event %+v errors %+v", ev, hs.rec.errors())
	}
}

// tailWriter keeps only the last 64 bytes written to it.
type tailWriter struct{ b []byte }

func (w *tailWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	if len(w.b) > 64 {
		w.b = append(w.b[:0], w.b[len(w.b)-64:]...)
	}
	return len(p), nil
}

// gatedSource is an upstream body whose first read waits until release is
// closed; waiting is closed when that read starts, so the stage is then
// inside Next, waiting for the upstream.
type gatedSource struct {
	r                io.Reader
	waiting, release chan struct{}
	once             sync.Once
}

func newGatedSource(body string) *gatedSource {
	return &gatedSource{r: strings.NewReader(body), waiting: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedSource) Read(p []byte) (int, error) {
	g.once.Do(func() {
		close(g.waiting)
		<-g.release
	})
	return g.r.Read(p)
}

// sseStage builds the event-stream stage of a GET / over src from the
// rule set hs.rs holds, which stays the stage's live rule set (the
// harness serves no request here).
func sseStage(t *testing.T, hs *harness, src io.Reader) (*reqState, *sseReader, *sse.Budget) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	t.Cleanup(cancel)
	rs := hs.rs.Load()
	st := &reqState{ctx: ctx, rs: rs, reqID: 1}
	for _, fd := range rs.Evaluate(&rules.Facts{Proxy: "web", Protocol: rules.ProtocolHTTP, Phase: rules.PhaseRequest, Method: "GET", Path: "/"}) {
		for _, a := range fd.Actions {
			st.addSSEStep(&step{rule: fd.Rule.Name, kind: a.Kind(), act: a})
		}
	}
	if !st.hasSSE() {
		t.Fatal("no sse step fired")
	}
	budget := sse.NewBudget(1 << 20)
	r := newSSEReader(st, src, hs.rs.Load, budget)
	st.sse.r = r
	return st, r, budget
}

// readStage reads r to its end in reads of n bytes, then finishes the
// stage as the handler does. It reports a read error or a buffer left
// reserved: on a pass-through path, one the stage did not release itself
// once its rest was read (before the handler's cleanup), and on every
// path one left after the cleanup.
func readStage(st *reqState, r *sseReader, budget *sse.Budget, n int) (string, events.SSEInfo, error) {
	var out bytes.Buffer
	buf := make([]byte, n)
	var err error
	for {
		var k int
		k, err = r.Read(buf)
		out.Write(buf[:k])
		if err != nil {
			break
		}
	}
	info, _ := st.finishSSE()
	var held int64
	if r.pass != nil && !r.finished {
		held = budget.Used()
	}
	st.sseCleanup()
	if err == io.EOF {
		err = nil
	}
	if held != 0 && err == nil {
		err = fmt.Errorf("pass-through left %d bytes reserved before cleanup", held)
	}
	if u := budget.Used(); u != 0 && err == nil {
		err = fmt.Errorf("budget holds %d bytes", u)
	}
	return out.String(), *info, err
}

// effective reports whether the request's step of kind k took effect.
func effective(st *reqState, k rules.ActionKind) bool {
	for _, s := range st.sse.steps {
		if s.kind == k && s.effective {
			return true
		}
	}
	return false
}

// A change that comes while the stage waits for the upstream's next
// event applies to that event: it goes out as it came, and the rest of
// the stream passes through.
func waitingForUpstream(t *testing.T, rule, body string, change func(hs *harness), passthrough string) {
	t.Helper()
	const upstream = "127.0.0.1:9"
	hs := newHarness(t, upstream, sseRule(rule))
	src := newGatedSource(body)
	st, r, budget := sseStage(t, hs, src)
	type result struct {
		out  string
		info events.SSEInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		out, info, err := readStage(st, r, budget, 32<<10)
		done <- result{out, info, err}
	}()
	select {
	case <-src.waiting:
	case <-time.After(waitLimit):
		t.Fatal("the stage never read the upstream")
	}
	change(hs)
	close(src.release)
	res := <-done
	if res.err != nil || res.out != body {
		t.Fatalf("body %q (want %q) err %v", res.out, body, res.err)
	}
	if res.info.Passthrough != passthrough || res.info.EventsIn != 0 || res.info.EventsOut != 0 ||
		res.info.Dropped != 0 || res.info.Stripped != 0 || res.info.Duplicated != 0 {
		t.Fatalf("sse %+v", res.info)
	}
	for _, s := range st.sse.steps {
		if s.effective {
			t.Fatalf("%s took effect", s.kind)
		}
	}
}

func TestSSEPanicWhileWaitingForUpstream(t *testing.T) {
	for name, c := range map[string]struct{ rule, body string }{
		"drop":            {"      - sse_drop: {every_nth: 1}\n", "data: 1\n\ndata: 2\n\n"},
		"drop after mark": {"      - sse_drop: {every_nth: 1}\n", "\ufeffdata: 1\n\ndata: 2\n\n"},
		"strip":           {"      - sse_strip_done: {markers: [done]}\n", "data: [DONE]\n\n"},
		"duplicate":       {"      - sse_duplicate: {every_nth: 1}\n", "data: 1\n\ndata: 2\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			waitingForUpstream(t, c.rule, c.body, func(hs *harness) { hs.rs.Store(hs.rs.Load().WithPanic(true)) }, "panic")
		})
	}
}

func TestSSERuleRemovedWhileWaitingForUpstream(t *testing.T) {
	const rule = "      - sse_drop: {every_nth: 1}\n"
	for name, change := range ruleChanges(t, rule) {
		t.Run(name, func(t *testing.T) {
			waitingForUpstream(t, rule, "data: 1\n\ndata: 2\n\n", func(hs *harness) { change(hs, "127.0.0.1:9") }, "rule_inactive")
		})
	}
}

// Panic mode during the only slice of a short delay: the held event goes
// out once, and nothing after it is duplicated, injected or cut.
func TestSSEPanicDuringShortDelay(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(4)...))
	hs := newHarness(t, addrOf(up), sseRule("      - sse_delay: {first_ms: 0, each_ms: 100}\n      - sse_duplicate: {every_nth: 1}\n      - sse_error: {provider: anthropic, after_events: 2, end: abort}\n"))
	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, _ := br.ReadString('\n'); line != "data: 1\n" {
		t.Fatalf("first: %q", line)
	}
	// Event 2 is held back for 100ms from about now.
	time.Sleep(10 * time.Millisecond)
	hs.rs.Store(hs.rs.Load().WithPanic(true))
	rest, err := io.ReadAll(br)
	if err != nil || string(rest) != "\ndata: 1\n\ndata: 2\n\ndata: 3\n\ndata: 4\n\n" {
		t.Fatalf("rest %q %v", rest, err)
	}
	ev := oneTerminal(t, hs)
	if ev.SSE.Passthrough != "panic" || ev.SSE.Duplicated != 1 || ev.SSE.ErrorInjected != "" || ev.SSE.Cut != "" || applied(ev, "sse_error") {
		t.Fatalf("event %+v sse %+v", ev, ev.SSE)
	}
}

// Panic mode between two reads of the stage (while the handler writes to
// the client): an end or an injected error that has not gone out yet is
// not taken, and the rest of the stream passes through.
func TestSSEPanicBetweenReads(t *testing.T) {
	body := strings.Join(numbered(3), "")
	for name, c := range map[string]struct {
		rule string
		kind rules.ActionKind
	}{
		"truncate end": {"      - sse_truncate: {after_events: 1, end: abort}\n", rules.KindSSETruncate},
		"queued error": {"      - sse_error: {provider: anthropic, after_events: 1, end: abort}\n", rules.KindSSEError},
	} {
		t.Run(name, func(t *testing.T) {
			hs := newHarness(t, "127.0.0.1:9", sseRule(c.rule))
			st, r, budget := sseStage(t, hs, strings.NewReader(body))
			first := len(numbered(1)[0])
			buf := make([]byte, first)
			if n, err := r.Read(buf); err != nil || string(buf[:n]) != numbered(1)[0] {
				t.Fatalf("first read %q %v", buf[:n], err)
			}
			hs.rs.Store(hs.rs.Load().WithPanic(true))
			rest, info, err := readStage(st, r, budget, first)
			if err != nil || numbered(1)[0]+rest != body {
				t.Fatalf("rest %q %v", rest, err)
			}
			if info.Passthrough != "panic" || info.Cut != "" || info.End != "" || info.ErrorInjected != "" || st.abortAfter || st.sseCut.Load() || effective(st, c.kind) {
				t.Fatalf("sse %+v abort %v cut %v", info, st.abortAfter, st.sseCut.Load())
			}
		})
	}
}

// The duplicate's rule is removed while an event is held back by the
// delay of another rule that stays: the held event goes out once, later
// ones are delayed and not duplicated.
func TestSSEDuplicateRuleRemovedDuringDelay(t *testing.T) {
	const upstream = "127.0.0.1:9"
	delayRule := "  - name: d\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 50}\n"
	dupRule := "  - name: s\n    proxy: web\n    actions:\n      - sse_duplicate: {every_nth: 1}\n"
	hs := newHarness(t, upstream, delayRule+dupRule)
	st, r, budget := sseStage(t, hs, strings.NewReader(strings.Join(numbered(3), "")))
	buf := make([]byte, 32<<10)
	// The first read sends event 1 and its copy, and holds event 2 back.
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "data: 1\n\ndata: 1\n\n" || r.pending == nil || !r.pending.dup {
		t.Fatalf("first read %q %v", buf[:n], err)
	}
	recompileRules(t, hs, upstream, delayRule)
	rest, info, err := readStage(st, r, budget, len(buf))
	if err != nil || rest != "data: 2\n\ndata: 3\n\n" {
		t.Fatalf("rest %q %v", rest, err)
	}
	if info.Passthrough != "" || info.Duplicated != 1 || info.EventsOut != 4 || info.DelayedMS < 90 || !effective(st, rules.KindSSEDelay) {
		t.Fatalf("sse %+v", info)
	}
}

// The delay's rule is removed while an event is held back and another
// rule's step stays: the held event goes out without waiting, and the
// delay took no effect.
func TestSSEDelayRuleRemovedWhileHeld(t *testing.T) {
	const upstream = "127.0.0.1:9"
	delayRule := "  - name: d\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 100}\n"
	dupRule := "  - name: s\n    proxy: web\n    actions:\n      - sse_duplicate: {every_nth: 1}\n"
	hs := newHarness(t, upstream, delayRule+dupRule)
	st, r, budget := sseStage(t, hs, strings.NewReader(strings.Join(numbered(3), "")))
	buf := make([]byte, 32<<10)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "data: 1\n\ndata: 1\n\n" || r.pending == nil || r.pending.delay == 0 {
		t.Fatalf("first read %q %v", buf[:n], err)
	}
	recompileRules(t, hs, upstream, dupRule)
	rest, info, err := readStage(st, r, budget, len(buf))
	if err != nil || rest != "data: 2\n\ndata: 2\n\ndata: 3\n\ndata: 3\n\n" {
		t.Fatalf("rest %q %v", rest, err)
	}
	if info.Passthrough != "" || info.DelayedMS != 0 || info.Duplicated != 3 || effective(st, rules.KindSSEDelay) {
		t.Fatalf("sse %+v", info)
	}
}

// A step's rule is removed while its copy or error event waits in the
// queue between two reads, and another rule's step stays: what has not
// begun going out is not sent; a truncate due at the same count takes
// the error's place.
func TestSSEStepRemovedBetweenReads(t *testing.T) {
	const upstream = "127.0.0.1:9"
	body := strings.Join(numbered(3), "")
	first := numbered(1)[0]
	for name, c := range map[string]struct {
		removed, kept, rest string
		check               func(st *reqState, info events.SSEInfo) bool
	}{
		"queued duplicate": {
			removed: "  - name: s\n    proxy: web\n    actions:\n      - sse_duplicate: {every_nth: 1}\n",
			kept:    "  - name: k\n    proxy: web\n    actions:\n      - sse_drop: {every_nth: 1000}\n",
			rest:    "data: 2\n\ndata: 3\n\n",
			check: func(st *reqState, info events.SSEInfo) bool {
				return info.Duplicated == 0 && info.EventsOut == 3 && info.Passthrough == "" && !effective(st, rules.KindSSEDuplicate)
			},
		},
		"error before truncate": {
			removed: "  - name: e\n    proxy: web\n    actions:\n      - sse_error: {provider: anthropic, after_events: 1, end: abort}\n",
			kept:    "  - name: k\n    proxy: web\n    actions:\n      - sse_truncate: {after_events: 1, end: clean}\n",
			rest:    "",
			check: func(st *reqState, info events.SSEInfo) bool {
				return info.ErrorInjected == "" && info.Cut == "events" && info.End == "clean" && !st.abortAfter &&
					effective(st, rules.KindSSETruncate) && !effective(st, rules.KindSSEError)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			hs := newHarness(t, upstream, c.removed+c.kept)
			st, r, budget := sseStage(t, hs, strings.NewReader(body))
			buf := make([]byte, len(first))
			if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || len(r.queue) == 0 {
				t.Fatalf("first read %q %v queue %d", buf[:n], err, len(r.queue))
			}
			recompileRules(t, hs, upstream, c.kept)
			rest, info, err := readStage(st, r, budget, len(first))
			if err != nil || rest != c.rest || !c.check(st, info) {
				t.Fatalf("rest %q %v sse %+v abort %v", rest, err, info, st.abortAfter)
			}
		})
	}
}

// moreThenRest asks r.more() as an outer truncate does at its cut and
// checks that it only looks ahead: it returns well within limit (no delay
// is waited), counts no event, and when it reports more the next read
// returns bytes. It returns the answer and the rest of the stream, read
// as readStage reads it after more().
func moreThenRest(t *testing.T, st *reqState, r *sseReader, budget *sse.Budget, n int, limit time.Duration) (bool, string, events.SSEInfo, error) {
	t.Helper()
	out := r.info.EventsOut
	start := time.Now()
	more, err := r.more()
	if took := time.Since(start); took >= limit {
		t.Errorf("more took %v (limit %v)", took, limit)
	}
	if r.info.EventsOut != out {
		t.Errorf("more counted %d events", r.info.EventsOut-out)
	}
	var next []byte
	if more {
		if err != nil {
			t.Errorf("more true with error %v", err)
		}
		buf := make([]byte, n)
		k, rerr := r.Read(buf)
		if k == 0 {
			t.Errorf("more reported bytes, the next read returned none (%v)", rerr)
		}
		next = buf[:k]
	}
	rest, info, rerr := readStage(st, r, budget, n)
	return more, string(next) + rest, info, rerr
}

// The duplicate's rule is removed while its copy waits in the queue, not
// begun, at the end of the stream: more() sees the copy withdrawn and
// reports that nothing follows, without taking a byte.
func TestSSEMoreAfterDuplicateRemoved(t *testing.T) {
	const upstream = "127.0.0.1:9"
	dupRule := "  - name: s\n    proxy: web\n    actions:\n      - sse_duplicate: {every_nth: 1}\n"
	kept := "  - name: k\n    proxy: web\n    actions:\n      - sse_drop: {every_nth: 1000}\n"
	hs := newHarness(t, upstream, dupRule+kept)
	first := numbered(1)[0]
	st, r, budget := sseStage(t, hs, strings.NewReader(first))
	buf := make([]byte, len(first))
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || len(r.queue) != 1 {
		t.Fatalf("first read %q %v queue %d", buf[:n], err, len(r.queue))
	}
	recompileRules(t, hs, upstream, kept)
	more, rest, info, err := moreThenRest(t, st, r, budget, len(first), 50*time.Millisecond)
	if more || err != nil || rest != "" {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if info.Duplicated != 0 || info.EventsOut != 1 || info.Passthrough != "" || effective(st, rules.KindSSEDuplicate) {
		t.Fatalf("sse %+v", info)
	}
}

// The truncate's rule is removed during the write that follows the
// event its end is due after, and a delay of another rule stays: more()
// sees the end withdrawn and reports the next event without deciding it
// (no delay waited, nothing counted, no byte taken); the stream then goes
// on complete, not cut.
func TestSSEMoreAfterEndRemoved(t *testing.T) {
	const upstream = "127.0.0.1:9"
	trRule := "  - name: e\n    proxy: web\n    actions:\n      - sse_truncate: {after_events: 1, end: abort}\n"
	kept := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n"
	hs := newHarness(t, upstream, trRule+kept)
	body := strings.Join(numbered(2), "")
	st, r, budget := sseStage(t, hs, strings.NewReader(body))
	buf := make([]byte, 64)
	first := numbered(1)[0]
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || !r.endPending {
		t.Fatalf("first read %q %v end %v", buf[:n], err, r.endPending)
	}
	recompileRules(t, hs, upstream, kept)
	more, rest, info, err := moreThenRest(t, st, r, budget, 64, 100*time.Millisecond)
	if !more || err != nil || first+rest != body {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if info.Cut != "" || info.End != "" || info.EventsOut != 2 || info.Passthrough != "" || st.abortAfter || st.sseCut.Load() || effective(st, rules.KindSSETruncate) {
		t.Fatalf("sse %+v abort %v cut %v", info, st.abortAfter, st.sseCut.Load())
	}
}

// With an end due and nothing queued or held, more() takes the end
// itself, as a read would have, and never reads on into the next event
// (no delay waited, nothing counted, no byte taken).
func TestSSEMoreTakesDueEnd(t *testing.T) {
	const upstream = "127.0.0.1:9"
	trRule := "  - name: e\n    proxy: web\n    actions:\n      - sse_truncate: {after_events: 1, end: abort}\n"
	kept := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n"
	hs := newHarness(t, upstream, trRule+kept)
	st, r, budget := sseStage(t, hs, strings.NewReader(strings.Join(numbered(2), "")))
	buf := make([]byte, 64)
	first := numbered(1)[0]
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || !r.endPending {
		t.Fatalf("first read %q %v end %v", buf[:n], err, r.endPending)
	}
	more, rest, info, err := moreThenRest(t, st, r, budget, 64, 100*time.Millisecond)
	if more || err != nil || rest != "" {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if info.Cut != "events" || info.End != "abort" || info.EventsOut != 1 || !st.abortAfter || !effective(st, rules.KindSSETruncate) {
		t.Fatalf("sse %+v abort %v", info, st.abortAfter)
	}
}

// An event is held back by a delay when the disconnect timer cuts the
// stream, and more() is asked as a truncate asks it at its cut: it takes
// the cut as a read would, so the held event is discarded and nothing
// follows (no delay waited, nothing counted, no byte taken), and the
// disconnect ends the stream. The event is held by a read straight from
// the stage; a truncate leaves one held at its cut only when the read it
// caps hands out just a leading byte order mark (see
// TestSSETruncateAtMarkHeldTimerCut).
func TestSSEMoreHeldEventAfterTimerCut(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: clean}\n"
	hs := newHarness(t, upstream, rule)
	evs := numbered(3)
	// The second event comes with the first, so the delay holds it; the
	// third is still upstream.
	src := strings.NewReader(evs[2])
	st, r, budget := sseStage(t, hs, io.MultiReader(strings.NewReader(evs[0]+evs[1]), src))
	buf := make([]byte, 64)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != evs[0] || r.pending == nil {
		t.Fatalf("first read %q %v held %v", buf[:n], err, r.pending != nil)
	}
	// The timer cuts the stream as it does when it fires.
	st.sseCut.Store(true)
	st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
	left := src.Len()
	more, rest, info, err := moreThenRest(t, st, r, budget, 64, 100*time.Millisecond)
	if more || err != nil || rest != "" {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if r.pending != nil || src.Len() != left || left == 0 {
		t.Fatalf("held %v, upstream read %d bytes", r.pending != nil, left-src.Len())
	}
	if info.Cut != "time" || info.End != "clean" || info.EventsOut != 1 || st.abortAfter || !effective(st, rules.KindSSEDisconnect) {
		t.Fatalf("sse %+v abort %v", info, st.abortAfter)
	}
}

// A copy waits in the queue when the disconnect timer cuts the stream:
// more() reports it, as a read hands out the queue before it takes the
// cut, and the stream then ends on the cut.
func TestSSEMoreQueuedAfterTimerCut(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_duplicate: {every_nth: 1}\n      - sse_disconnect: {after_ms: 3600000, end: clean}\n"
	hs := newHarness(t, upstream, rule)
	first := numbered(1)[0]
	st, r, budget := sseStage(t, hs, strings.NewReader(strings.Join(numbered(3), "")))
	buf := make([]byte, len(first))
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || len(r.queue) != 1 {
		t.Fatalf("first read %q %v queue %d", buf[:n], err, len(r.queue))
	}
	st.sseCut.Store(true)
	st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
	more, rest, info, err := moreThenRest(t, st, r, budget, len(first), 100*time.Millisecond)
	if !more || err != nil || rest != first {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if info.Cut != "time" || info.End != "clean" || info.EventsOut != 2 || info.Duplicated != 1 || st.abortAfter || !effective(st, rules.KindSSEDisconnect) {
		t.Fatalf("sse %+v abort %v", info, st.abortAfter)
	}
}

// An event is held back by a delay and the disconnect timer has not cut:
// more() reports it without waiting the delay, and the stream then goes
// on complete.
func TestSSEMoreHeldEventBeforeTimerCut(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: clean}\n"
	hs := newHarness(t, upstream, rule)
	body := strings.Join(numbered(3), "")
	st, r, budget := sseStage(t, hs, strings.NewReader(body))
	buf := make([]byte, 64)
	first := numbered(1)[0]
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || r.pending == nil {
		t.Fatalf("first read %q %v held %v", buf[:n], err, r.pending != nil)
	}
	more, rest, info, err := moreThenRest(t, st, r, budget, 64, 100*time.Millisecond)
	if !more || err != nil || first+rest != body {
		t.Fatalf("more %v rest %q %v", more, rest, err)
	}
	if info.Cut != "" || info.End != "" || info.EventsOut != 3 || st.abortAfter || st.sseCut.Load() || effective(st, rules.KindSSEDisconnect) {
		t.Fatalf("sse %+v abort %v cut %v", info, st.abortAfter, st.sseCut.Load())
	}
}

// heldAtEOF builds the stage over two events that the upstream returns
// with its end, under a delay and a disconnect with the given end, and
// reads the first event: the second is held back by the delay and the
// splitter has seen the upstream's end with no byte left. The timer then
// cuts the stream as it does when it fires.
func heldAtEOF(t *testing.T, end string) (*reqState, *sseReader, *sse.Budget) {
	t.Helper()
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: " + end + "}\n"
	hs := newHarness(t, upstream, rule)
	evs := numbered(2)
	st, r, budget := sseStage(t, hs, iotest.DataErrReader(strings.NewReader(evs[0]+evs[1])))
	buf := make([]byte, 64)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != evs[0] || r.pending == nil || !r.sp.AtEOF() || r.finished {
		t.Fatalf("first read %q %v held %v upstream ended %v", buf[:n], err, r.pending != nil, r.sp.AtEOF())
	}
	st.sseCut.Store(true)
	st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
	return st, r, budget
}

// The disconnect timer cuts the stream while the last event is held back
// by a delay and the upstream has already ended: the held event is
// discarded, so the cut is the disconnect's, with its end, although no
// byte is left upstream.
func TestSSETimerCutHeldEventAtEOF(t *testing.T) {
	for _, end := range []string{"clean", "abort"} {
		t.Run(end, func(t *testing.T) {
			st, r, budget := heldAtEOF(t, end)
			rest, info, err := readStage(st, r, budget, 64)
			if err != nil || rest != "" || r.pending != nil {
				t.Fatalf("rest %q %v held %v", rest, err, r.pending != nil)
			}
			if info.Cut != "time" || info.End != end || info.EventsOut != 1 || st.abortAfter != (end == "abort") || !effective(st, rules.KindSSEDisconnect) {
				t.Fatalf("sse %+v abort %v", info, st.abortAfter)
			}
		})
	}
}

// As TestSSETimerCutHeldEventAtEOF, with more() asked first as a
// truncate asks it at its cut: it reports that nothing follows, and the
// cut is the disconnect's.
func TestSSEMoreTimerCutHeldEventAtEOF(t *testing.T) {
	for _, end := range []string{"clean", "abort"} {
		t.Run(end, func(t *testing.T) {
			st, r, budget := heldAtEOF(t, end)
			more, rest, info, err := moreThenRest(t, st, r, budget, 64, 100*time.Millisecond)
			if more || err != nil || rest != "" || r.pending != nil {
				t.Fatalf("more %v rest %q %v held %v", more, rest, err, r.pending != nil)
			}
			if info.Cut != "time" || info.End != end || info.EventsOut != 1 || st.abortAfter != (end == "abort") || !effective(st, rules.KindSSEDisconnect) {
				t.Fatalf("sse %+v abort %v", info, st.abortAfter)
			}
		})
	}
}

// The disconnect timer cuts the stream when nothing is held back and the
// upstream has already ended with no byte left: the cut changes nothing
// and is not effective, whether a read or more() takes it.
func TestSSETimerCutNothingHeldAtEOF(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: abort}\n"
	for _, viaMore := range []bool{false, true} {
		name := "read"
		if viaMore {
			name = "more"
		}
		t.Run(name, func(t *testing.T) {
			hs := newHarness(t, upstream, rule)
			first := numbered(1)[0]
			st, r, budget := sseStage(t, hs, iotest.DataErrReader(strings.NewReader(first)))
			buf := make([]byte, len(first))
			if n, err := r.Read(buf); err != nil || string(buf[:n]) != first || r.pending != nil || !r.sp.AtEOF() || r.finished {
				t.Fatalf("first read %q %v held %v upstream ended %v", buf[:n], err, r.pending != nil, r.sp.AtEOF())
			}
			st.sseCut.Store(true)
			st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
			var (
				more bool
				rest string
				info events.SSEInfo
				err  error
			)
			if viaMore {
				more, rest, info, err = moreThenRest(t, st, r, budget, len(first), 100*time.Millisecond)
			} else {
				rest, info, err = readStage(st, r, budget, len(first))
			}
			if more || err != nil || rest != "" {
				t.Fatalf("more %v rest %q %v", more, rest, err)
			}
			if info.Cut != "" || info.End != "" || info.EventsOut != 1 || st.abortAfter || effective(st, rules.KindSSEDisconnect) {
				t.Fatalf("sse %+v abort %v", info, st.abortAfter)
			}
		})
	}
}

// A truncate of bytes, set up as streamedBody sets it up over the stage,
// ends at the first event, and the disconnect timer cuts the stream
// before the truncate looks past its cut: the truncate asks more(), which
// takes the cut, so the disconnect ends the stream and the truncate is
// not effective (no abort from it), with nothing more read upstream.
// Here the cut falls after a whole event, so nothing is held back there.
func TestSSEMoreTruncateAtTimerCut(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 0, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: clean}\n"
	hs := newHarness(t, upstream, rule)
	evs := numbered(3)
	src := strings.NewReader(evs[2])
	st, r, budget := sseStage(t, hs, io.MultiReader(strings.NewReader(evs[0]+evs[1]), src))
	limit := int64(len(evs[0]))
	ts := &step{rule: "t", kind: rules.KindTruncate, act: rules.Action{Truncate: &rules.TruncateAction{Bytes: &limit}}}
	resp := &http.Response{ContentLength: -1, Header: http.Header{}}
	body := (&handler{}).streamedBody(st, resp, []*step{ts}, r)
	if _, ok := body.(*truncReader); !ok {
		t.Fatalf("body %T, want the truncate", body)
	}
	buf := make([]byte, 64)
	if n, err := body.Read(buf); err != nil || string(buf[:n]) != evs[0] || r.pending != nil {
		t.Fatalf("first read %q %v held %v", buf[:n], err, r.pending != nil)
	}
	st.sseCut.Store(true)
	st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
	left := src.Len()
	start := time.Now()
	n, err := body.Read(buf)
	if took := time.Since(start); n != 0 || err != io.EOF || took >= 100*time.Millisecond {
		t.Fatalf("read %q %v in %v", buf[:n], err, took)
	}
	info, _ := st.finishSSE()
	st.sseCleanup()
	if u := budget.Used(); u != 0 {
		t.Fatalf("budget holds %d bytes", u)
	}
	if ts.effective || st.abortAfter || src.Len() != left || left == 0 {
		t.Fatalf("truncate effective %v abort %v, upstream read %d bytes", ts.effective, st.abortAfter, left-src.Len())
	}
	if info.Cut != "time" || info.End != "clean" || info.EventsOut != 1 || !effective(st, rules.KindSSEDisconnect) {
		t.Fatalf("sse %+v", *info)
	}
}

// A truncate of three bytes over a stream that starts with a byte order
// mark: the read it caps hands out only the mark, and the event behind it
// is held back by a delay when the disconnect timer cuts, after the
// upstream has ended. The truncate asks more(), which takes the cut: the
// disconnect ends the stream as configured (abort) and the truncate is
// not effective.
func TestSSETruncateAtMarkHeldTimerCut(t *testing.T) {
	const upstream = "127.0.0.1:9"
	rule := "  - name: k\n    proxy: web\n    actions:\n      - sse_delay: {first_ms: 200, each_ms: 200}\n      - sse_disconnect: {after_ms: 3600000, end: abort}\n"
	hs := newHarness(t, upstream, rule)
	ev := numbered(1)[0]
	st, r, budget := sseStage(t, hs, iotest.DataErrReader(strings.NewReader(string(byteOrderMark)+ev)))
	limit := int64(len(byteOrderMark))
	ts := &step{rule: "t", kind: rules.KindTruncate, act: rules.Action{Truncate: &rules.TruncateAction{Bytes: &limit}}}
	body := (&handler{}).streamedBody(st, &http.Response{ContentLength: -1, Header: http.Header{}}, []*step{ts}, r)
	if _, ok := body.(*truncReader); !ok {
		t.Fatalf("body %T", body)
	}
	buf := make([]byte, 64)
	if n, err := body.Read(buf); err != nil || string(buf[:n]) != string(byteOrderMark) || r.pending == nil || !r.sp.AtEOF() {
		t.Fatalf("first read %q %v held %v at end %v", buf[:n], err, r.pending != nil, r.sp.AtEOF())
	}
	st.sseCut.Store(true)
	st.sse.wakeOnce.Do(func() { close(st.sse.wake) })
	start := time.Now()
	n, err := body.Read(buf)
	if n != 0 || err != io.EOF || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("second read %q %v after %v", buf[:n], err, time.Since(start))
	}
	info, _ := st.finishSSE()
	st.sseCleanup()
	if ts.effective || info.Cut != "time" || info.End != "abort" || info.EventsOut != 0 || !st.abortAfter || !effective(st, rules.KindSSEDisconnect) {
		t.Fatalf("truncate effective %v abort %v sse %+v", ts.effective, st.abortAfter, *info)
	}
	if used := budget.Used(); used != 0 {
		t.Fatalf("budget %d", used)
	}
}
