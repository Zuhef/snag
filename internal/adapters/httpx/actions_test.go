package httpx

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
)

// bodyUpstream serves fixed bodies by path:
//
//	/cl/...      body with explicit Content-Length
//	/chunked/... body flushed in two parts (chunked encoding)
//	/json        JSON document
//	/gzjson      gzip-encoded JSON
//	/text        text/plain
func bodyUpstream(t *testing.T, body []byte, jsonDoc string) (*httptest.Server, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.add(r, nil)
		w.Header().Set("X-Upstream-Remove", "1")
		w.Header().Set("X-Upstream-Keep", "1")
		switch {
		case strings.HasPrefix(r.URL.Path, "/cl"):
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Write(body)
		case strings.HasPrefix(r.URL.Path, "/chunked"):
			w.Header().Set("Content-Type", "application/octet-stream")
			half := len(body) / 2
			w.Write(body[:half])
			http.NewResponseController(w).Flush()
			w.Write(body[half:])
		case r.URL.Path == "/json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			io.WriteString(w, jsonDoc)
		case r.URL.Path == "/gzjson":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, jsonDoc)
			zw.Close()
		case r.URL.Path == "/text":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, jsonDoc)
		default:
			w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, s
}

func get(t *testing.T, hs *harness, path string) (*http.Response, []byte, error) {
	t.Helper()
	resp, err := hs.client.Get(hs.url(path))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

func mustGet(t *testing.T, hs *harness, path string) (*http.Response, []byte) {
	t.Helper()
	resp, b, err := get(t, hs, path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp, b
}

func appliedKinds(e events.Event) []string {
	var out []string
	for _, a := range e.Applied {
		out = append(out, a.Action)
	}
	return out
}

func TestDelay(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: slow
    proxy: web
    actions: [{delay: {ms: 300, jitter_ms: 50}}]
`)
	t0 := time.Now()
	resp, b := mustGet(t, hs, "/x")
	el := time.Since(t0)
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if el < 240*time.Millisecond {
		t.Fatalf("elapsed %v, want >= ~250ms", el)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || e.Action != "delay" || e.Rule != "slow" || e.DurMS < 240 {
		t.Fatalf("event %+v", e)
	}
}

func TestAbortAndRateLimit(t *testing.T) {
	up, s := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: boom
    proxy: web
    match: {path: /abort}
    actions:
      - {set_headers: {response: {X-Chaos: "1"}}}
      - {abort: {status: 503, body: "down for chaos", content_type: text/x-chaos, headers: {X-Why: chaos}, retry_after_s: 7}}
      - {delay: {ms: 5000}}
  - name: empty
    proxy: web
    match: {path: /nocontent}
    actions: [{abort: {status: 204, body: ignored}}]
  - name: limit
    proxy: web
    match: {path: /limited}
    actions: [{rate_limit: {requests: 1, per: 1m}}]
`)
	resp, b := mustGet(t, hs, "/abort")
	if resp.StatusCode != 503 || string(b) != "down for chaos" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if resp.Header.Get("Content-Type") != "text/x-chaos" || resp.Header.Get("X-Why") != "chaos" ||
		resp.Header.Get("Retry-After") != "7" || resp.Header.Get("X-Chaos") != "1" {
		t.Fatalf("headers %v", resp.Header)
	}
	resp, b = mustGet(t, hs, "/nocontent")
	if resp.StatusCode != 204 || len(b) != 0 {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	resp, _ = mustGet(t, hs, "/limited")
	if resp.StatusCode != 200 {
		t.Fatalf("first limited request: %d", resp.StatusCode)
	}
	resp, _ = mustGet(t, hs, "/limited")
	if resp.StatusCode != 429 {
		t.Fatalf("second limited request: %d", resp.StatusCode)
	}
	if ra, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || ra < 1 || ra > 60 {
		t.Fatalf("Retry-After %q", resp.Header.Get("Retry-After"))
	}
	if n := s.count(); n != 1 {
		t.Fatalf("upstream saw %d requests, want 1", n)
	}
	ts := hs.rec.waitTerminals(t, 4)
	if got := appliedKinds(ts[0]); !reflect.DeepEqual(got, []string{"set_headers", "abort"}) {
		t.Fatalf("applied %v", got)
	}
	if ts[0].Status != 503 || ts[3].Status != 429 || ts[3].Action != "rate_limit" || ts[2].Kind != events.KindPass {
		t.Fatalf("events %+v", ts)
	}
}

func TestDrop(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		t.Run("l4="+strconv.FormatBool(wrap), func(t *testing.T) {
			up, s := bodyUpstream(t, []byte("ok"), "")
			hs := newHarness(t, up.Listener.Addr().String(), `
  - name: gone
    proxy: web
    actions: [drop]
`, harnessOpts{wrapL4: wrap})
			conn, err := net.Dial("tcp", hs.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(waitLimit))
			io.WriteString(conn, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n")
			n, err := conn.Read(make([]byte, 64))
			if n != 0 || err == nil {
				t.Fatalf("read %d bytes, err %v", n, err)
			}
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("err = %v, want connection reset", err)
			}
			e := hs.rec.waitTerminals(t, 1)[0]
			if e.Kind != events.KindFault || e.Action != "drop" || e.Status != 0 {
				t.Fatalf("event %+v", e)
			}
			if s.count() != 0 {
				t.Fatal("dropped request reached upstream")
			}
		})
	}
}

func TestHeaderActions(t *testing.T) {
	up, s := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: hdr
    proxy: web
    actions:
      - {set_headers: {request: {X-Added: added, Host: virtual.example}, response: {X-Resp: r1}}}
      - {remove_headers: {request: [X-Remove-Me], response: [X-Upstream-Remove]}}
`)
	req, _ := http.NewRequest("GET", hs.url("/h"), nil)
	req.Header.Set("X-Remove-Me", "1")
	req.Header.Set("X-Keep", "1")
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	r, _ := s.last(t)
	if r.Header.Get("X-Added") != "added" || r.Header.Get("X-Remove-Me") != "" || r.Header.Get("X-Keep") != "1" || r.Host != "virtual.example" {
		t.Fatalf("upstream request headers %v host %q", r.Header, r.Host)
	}
	if resp.Header.Get("X-Resp") != "r1" || resp.Header.Get("X-Upstream-Remove") != "" || resp.Header.Get("X-Upstream-Keep") != "1" {
		t.Fatalf("response headers %v", resp.Header)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if got := appliedKinds(e); !reflect.DeepEqual(got, []string{"set_headers", "remove_headers"}) {
		t.Fatalf("applied %v", got)
	}
}

func TestDelayBody(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefghij"), 10)
	up, _ := bodyUpstream(t, body, "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: pause
    proxy: web
    actions: [{delay_body: {after_bytes: 5, ms: 800}}]
`)
	resp, err := hs.client.Get(hs.url("/cl"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	t1 := time.Now()
	rest, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	gap := time.Since(t1)
	if !bytes.Equal(append(first, rest...), body) {
		t.Fatal("body changed")
	}
	if gap < 500*time.Millisecond {
		t.Fatalf("pause after first bytes %v, want ~800ms", gap)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Action != "delay_body" {
		t.Fatalf("event %+v", e)
	}
	// after_bytes 0: headers arrive before the pause.
	hs.setRules(`
  - name: pause
    proxy: web
    actions: [{delay_body: {after_bytes: 0, ms: 800}}]
`, up.Listener.Addr().String())
	t0 := time.Now()
	resp, err = hs.client.Get(hs.url("/cl"))
	if err != nil {
		t.Fatal(err)
	}
	hdrAt := time.Since(t0)
	b := readAll(t, resp)
	if total := time.Since(t0); !bytes.Equal(b, body) || total-hdrAt < 500*time.Millisecond {
		t.Fatalf("headers at %v, body done at %v", hdrAt, total)
	}
	hs.rec.waitTerminals(t, 2)

	// A body that ends before after_bytes is not paused.
	hs.setRules(`
  - name: pause
    proxy: web
    actions: [{delay_body: {after_bytes: 1000, ms: 2000}}]
`, up.Listener.Addr().String())
	t0 = time.Now()
	mustGet(t, hs, "/cl")
	if el := time.Since(t0); el > 1500*time.Millisecond {
		t.Fatalf("short body was paused: %v", el)
	}
	if e := hs.rec.waitTerminals(t, 3)[2]; e.Kind != events.KindPass {
		t.Fatalf("event %+v", e)
	}
}

func TestCorruptBody(t *testing.T) {
	body := bytes.Repeat([]byte{0x55}, 10_000)
	up, _ := bodyUpstream(t, body, "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: all
    proxy: web
    match: {path: /cl/all}
    actions: [{corrupt_body: {percent_bytes: 100}}]
  - name: half
    proxy: web
    match: {path: /cl/half}
    actions: [{corrupt_body: {percent_bytes: 50}}]
`)
	_, b := mustGet(t, hs, "/cl/all")
	if len(b) != len(body) {
		t.Fatalf("length %d", len(b))
	}
	for i := range b {
		if b[i] == body[i] {
			t.Fatalf("byte %d not corrupted", i)
		}
	}
	_, b = mustGet(t, hs, "/cl/half")
	diff := 0
	for i := range b {
		if b[i] != body[i] {
			diff++
		}
	}
	if diff < 4000 || diff > 6000 {
		t.Fatalf("50%% corruption flipped %d of %d bytes", diff, len(b))
	}
	ts := hs.rec.waitTerminals(t, 2)
	for _, e := range ts {
		if e.Action != "corrupt_body" {
			t.Fatalf("event %+v", e)
		}
	}
}

func TestCorruptDeterministic(t *testing.T) {
	body := bytes.Repeat([]byte("z"), 2000)
	up, _ := bodyUpstream(t, body, "")
	rulesYAML := `
  - name: c
    proxy: web
    actions: [{corrupt_body: {percent_bytes: 10}}]
`
	var got [][]byte
	for range 2 {
		hs := newHarness(t, up.Listener.Addr().String(), rulesYAML)
		_, b := mustGet(t, hs, "/cl")
		got = append(got, b)
		hs.close()
	}
	if !bytes.Equal(got[0], got[1]) {
		t.Fatal("same seed and request ID produced different corruption")
	}
}

func TestTruncate(t *testing.T) {
	body := randBytes(t, 1000)
	up, _ := bodyUpstream(t, body, "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: fixed-bytes
    proxy: web
    match: {path: /*/fixbytes}
    actions: [{truncate: {bytes: 300, fix_length: true}}]
  - name: fixed-fraction
    proxy: web
    match: {path: /*/fixfrac}
    actions: [{truncate: {fraction: 0.25, fix_length: true}}]
  - name: cut-fraction
    proxy: web
    match: {path: /*/cutfrac}
    actions: [{truncate: {fraction: 0.5}}]
  - name: cut-bytes
    proxy: web
    match: {path: /*/cutbytes}
    actions: [{truncate: {bytes: 123}}]
  - name: cut-zero
    proxy: web
    match: {path: /*/cutzero}
    actions: [{truncate: {bytes: 0}}]
  - name: noop
    proxy: web
    match: {path: /*/big}
    actions: [{truncate: {bytes: 5000}}]
`)
	for _, framing := range []string{"cl", "chunked"} {
		t.Run(framing, func(t *testing.T) {
			resp, b := mustGet(t, hs, "/"+framing+"/fixbytes")
			if !bytes.Equal(b, body[:300]) || (framing == "cl" && resp.ContentLength != 300) {
				t.Fatalf("fixbytes: len %d, CL %d", len(b), resp.ContentLength)
			}
			resp, b = mustGet(t, hs, "/"+framing+"/fixfrac")
			if !bytes.Equal(b, body[:250]) || resp.ContentLength != 250 {
				t.Fatalf("fixfrac: len %d, CL %d", len(b), resp.ContentLength)
			}
			for path, n := range map[string]int{"cutfrac": 500, "cutbytes": 123, "cutzero": 0} {
				resp, b, err := get(t, hs, "/"+framing+"/"+path)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("%s: err = %v, want unexpected EOF", path, err)
				}
				if resp.StatusCode != 200 || !bytes.Equal(b, body[:n]) {
					t.Fatalf("%s: status %d, got %d bytes, want %d", path, resp.StatusCode, len(b), n)
				}
				if framing == "cl" && resp.ContentLength != int64(len(body)) {
					t.Fatalf("%s: CL %d, want original %d", path, resp.ContentLength, len(body))
				}
				if framing == "chunked" && resp.ContentLength != -1 {
					t.Fatalf("%s: CL %d, want chunked", path, resp.ContentLength)
				}
			}
			_, b = mustGet(t, hs, "/"+framing+"/big")
			if !bytes.Equal(b, body) {
				t.Fatal("truncate longer than body changed it")
			}
		})
	}
	ts := hs.rec.waitTerminals(t, 12)
	for _, e := range ts {
		want := events.KindFault
		if strings.HasSuffix(e.Path, "/big") {
			want = events.KindPass
		}
		if e.Kind != want {
			t.Fatalf("event %+v", e)
		}
	}
}

func TestBodyActionsSkipHead(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("0123456789"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: cut
    proxy: web
    actions: [{truncate: {bytes: 3}}]
`)
	resp, err := hs.client.Head(hs.url("/cl"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength != 10 {
		t.Fatalf("HEAD: %d CL %d", resp.StatusCode, resp.ContentLength)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Kind != events.KindPass {
		t.Fatalf("event %+v", e)
	}
}

const testJSON = `{"a":{"b":[{"c":1},{"c":2}]},"x":"y","del":true,"list":[1,2,3]}`

func TestJSONMutate(t *testing.T) {
	up, _ := bodyUpstream(t, nil, testJSON)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: mut
    proxy: web
    actions:
      - json_mutate:
          set: {"a.b[1].c": 42, "new.key": "v", "x": {"o": [1, "two"]}, "x.o[0]": 9, "a.b[9].c": 0}
          delete: [del, "list[0]", missing.path]
`)
	resp, b := mustGet(t, hs, "/json")
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", b, err)
	}
	want := map[string]any{
		"a":    map[string]any{"b": []any{map[string]any{"c": 1.0}, map[string]any{"c": 42.0}}},
		"x":    map[string]any{"o": []any{9.0, "two"}},
		"new":  map[string]any{"key": "v"},
		"list": []any{2.0, 3.0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s", b)
	}
	if resp.ContentLength != int64(len(b)) {
		t.Fatalf("Content-Length %d, body %d", resp.ContentLength, len(b))
	}
	// The rule's configured values are not modified by applying them.
	if _, b2 := mustGet(t, hs, "/json"); !bytes.Equal(b, b2) {
		t.Fatalf("second mutation differs: %s vs %s", b, b2)
	}

	// Non-JSON content type: untouched, pass.
	_, b = mustGet(t, hs, "/text")
	if string(b) != testJSON {
		t.Fatalf("text body changed: %s", b)
	}
	// Encoded JSON: untouched, error event.
	resp, err := hs.client.Get(hs.url("/gzjson"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding %q", resp.Header.Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	resp.Body.Close()
	if err != nil || string(plain) != testJSON {
		t.Fatalf("gzip body changed: %q %v", plain, err)
	}
	ts := hs.rec.waitTerminals(t, 4)
	if ts[0].Kind != events.KindFault || ts[0].Action != "json_mutate" || ts[2].Kind != events.KindPass || ts[3].Kind != events.KindPass {
		t.Fatalf("events %+v", ts)
	}
	errs := hs.rec.errors()
	if len(errs) != 1 || !strings.Contains(errs[0].Detail, "encoded body not mutated") || errs[0].ReqID != ts[3].ReqID {
		t.Fatalf("errors %+v", errs)
	}
}

func TestJSONMutateRootArrayAndInvalid(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		if r.URL.Path == "/bad" {
			io.WriteString(w, `{"a":`)
			return
		}
		io.WriteString(w, `[{"name":"a"},{"name":"b"}]`)
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: mut
    proxy: web
    actions: [{json_mutate: {set: {"[1].name": "z"}}}]
`)
	_, b := mustGet(t, hs, "/arr")
	if string(b) != `[{"name":"a"},{"name":"z"}]` {
		t.Fatalf("got %s", b)
	}
	_, b = mustGet(t, hs, "/bad")
	if string(b) != `{"a":` {
		t.Fatalf("invalid JSON changed: %s", b)
	}
	ts := hs.rec.waitTerminals(t, 2)
	if ts[1].Kind != events.KindPass || len(hs.rec.errors()) != 1 {
		t.Fatalf("events %+v errors %+v", ts, hs.rec.errors())
	}
}

func TestOverCapPassesThrough(t *testing.T) {
	big := append(append([]byte(`{"pad":"`), bytes.Repeat([]byte("p"), MaxMutateBytes)...), []byte(`"}`)...)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/cl" {
			w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		}
		w.Write(big[:100])
		http.NewResponseController(w).Flush()
		w.Write(big[100:])
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: mut
    proxy: web
    actions: [{json_mutate: {set: {pad: x}}}]
`)
	for i, p := range []string{"/cl", "/chunked"} {
		_, b := mustGet(t, hs, p)
		if !bytes.Equal(b, big) {
			t.Fatalf("%s: over-cap body changed (%d bytes)", p, len(b))
		}
		e := hs.rec.waitTerminals(t, i+1)[i]
		if e.Kind != events.KindPass || e.Bytes != int64(len(big)) {
			t.Fatalf("%s: event %+v", p, e)
		}
	}
	errs := hs.rec.errors()
	if len(errs) != 2 || !strings.Contains(errs[0].Detail, "not mutated") {
		t.Fatalf("errors %+v", errs)
	}
}

func TestCaptureBodies(t *testing.T) {
	doc := `{"msg":"` + strings.Repeat("m", 500) + `","n":1}`
	up, _ := bodyUpstream(t, randBytes(t, 300), doc)
	rulesYAML := `
  - name: mut
    proxy: web
    match: {path: /json}
    actions: [{json_mutate: {set: {n: 2}}}]
  - name: flip
    proxy: web
    match: {path: /cl}
    actions: [{corrupt_body: {percent_bytes: 100}}]
`
	// Capture is off by default, also on a proxy that terminates TLS.
	for _, tlsOn := range []bool{false, true} {
		off := newHarness(t, up.Listener.Addr().String(), rulesYAML, harnessOpts{clientTLS: tlsOn})
		mustGet(t, off, "/json")
		if e := off.rec.waitTerminals(t, 1)[0]; e.Body != nil || e.Kind != events.KindFault || (e.TLS != nil) != tlsOn {
			t.Fatalf("capture off, tls %v: %+v", tlsOn, e)
		}
	}

	on := newHarness(t, up.Listener.Addr().String(), rulesYAML, harnessOpts{log: rulesLog(true, 64)})
	_, b := mustGet(t, on, "/json")
	e := on.rec.waitTerminals(t, 1)[0]
	if e.Body == nil || e.Body.Encoding != "" || !e.Body.Truncated {
		t.Fatalf("capture on: %+v", e.Body)
	}
	if e.Body.Before != doc[:64] || e.Body.After != string(b[:64]) {
		t.Fatalf("before %q after %q", e.Body.Before, e.Body.After)
	}
	mustGet(t, on, "/cl")
	e = on.rec.waitTerminals(t, 2)[1]
	if e.Body == nil || e.Body.Encoding != "base64" || len(e.Body.Before) > 100 || e.Body.Before == e.Body.After {
		t.Fatalf("binary capture: %+v", e.Body)
	}
	// Pass-through requests carry no body capture.
	mustGet(t, on, "/text")
	if e := on.rec.waitTerminals(t, 3)[2]; e.Body != nil {
		t.Fatalf("pass with body: %+v", e)
	}
}

func TestAbortInformationalStatus(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: early
    proxy: web
    actions: [{abort: {status: 103, body: x}}]
`)
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 103 ") {
		t.Fatalf("status line %q %v", line, err)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Status != 103 || e.Action != "abort" {
		t.Fatalf("event %+v", e)
	}
}

func TestClientGoneDuringDelay(t *testing.T) {
	up, s := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: slow
    proxy: web
    actions: [{delay: {ms: 60000}}]
`)
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n")
	conn.Close()
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Status != 0 || e.Kind != events.KindFault || !strings.Contains(e.Detail, "client gone") {
		t.Fatalf("event %+v", e)
	}
	if s.count() != 0 {
		t.Fatal("request forwarded after client left")
	}
}

// TestCanceledRequestWritesNothing pins that a request whose context ended
// is aborted rather than answered with net/http's implicit empty 200.
func TestCanceledRequestWritesNothing(t *testing.T) {
	up, _ := bodyUpstream(t, nil, "")
	hs := newHarness(t, up.Listener.Addr().String(), "")
	h := hs.h.(*handler)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st := &reqState{ctx: ctx}
	req := httptest.NewRequest("GET", "/x", nil).WithContext(context.WithValue(ctx, stateKey{}, st))
	rec := httptest.NewRecorder()
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", p)
		}
		if rec.Code != 200 || rec.Body.Len() != 0 || len(rec.Header()) != 0 || !st.clientGone {
			t.Fatalf("wrote a response: %d %v", rec.Code, rec.Header())
		}
	}()
	h.errorHandler(rec, req, context.Canceled)
}
