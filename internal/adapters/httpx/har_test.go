package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/internal/rules"
)

// harMsg is a decoded HAR request or response, as far as tests check it.
type harMsg struct {
	Method, URL, HTTPVersion string
	Status                   int
	Headers, Cookies         []struct{ Name, Value string }
	BodySize                 int64
	PostData                 *struct{ Text string }
	Content                  struct {
		Size           int64
		Text, Encoding string
	}
}

// header returns the values recorded for name.
func (m harMsg) header(name string) []string {
	var out []string
	for _, p := range m.Headers {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

type harJSON struct {
	Time              float64
	Request, Response harMsg
	Timings           struct{ Wait, Receive float64 }
	Snag              struct {
		Proxy                    string
		ReqID                    uint64 `json:"req_id"`
		Rules                    []events.Applied
		Mock                     string
		MockMiss                 bool `json:"mock_miss"`
		Notes                    string
		RetryAfter               *events.RetryAfterInfo `json:"retry_after"`
		SSE                      *events.SSEInfo
		Dropped                  bool
		ClientGone               bool `json:"client_gone"`
		UpstreamError            bool `json:"upstream_error"`
		Upgraded                 bool
		RequestBodyTruncated     bool   `json:"request_body_truncated"`
		ResponseBodyTruncated    bool   `json:"response_body_truncated"`
		RequestHeadersTruncated  bool   `json:"request_headers_truncated"`
		ResponseHeadersTruncated bool   `json:"response_headers_truncated"`
		BodyOmitted              string `json:"body_omitted"`
		TraceID                  string `json:"trace_id"`
		SpanID                   string `json:"span_id"`
	} `json:"_snag"`
}

var (
	bodiesOn  = har.NewPolicy(true, 1024, nil, nil)
	bodiesOff = har.NewPolicy(false, 0, nil, nil)
)

// newCaptures returns a manager recording proxy "web" into captures c0,
// c1, ... with the given policies.
func newCaptures(pols ...*har.Policy) *har.Manager {
	m := har.NewManager()
	var caps []har.CaptureConfig
	for i, p := range pols {
		caps = append(caps, har.CaptureConfig{Name: "c" + strconv.Itoa(i), Proxy: "web", Enabled: true, MaxEntries: 1000, MaxBytes: 64 << 20, Policy: p})
	}
	m.Reconcile(caps, []string{"web"})
	return m
}

// harEntries waits until capture name holds n entries and no body byte
// is reserved, then returns the entries as a checked HAR document decodes
// them.
func harEntries(t testing.TB, m *har.Manager, name string, n int) []harJSON {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for {
		s, _ := m.Status(name)
		if s.Entries >= n && m.Budget().Used() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("capture %s: %+v, %d bytes reserved; want %d entries", name, s, m.Budget().Used(), n)
		}
		time.Sleep(time.Millisecond)
	}
	snap, _ := m.Snapshot(name)
	var buf bytes.Buffer
	if err := har.Encode(&buf, "test", snap, snap.Valid); err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(buf.Bytes()); err != nil {
		t.Fatalf("harcheck: %v\n%s", err, buf.Bytes())
	}
	var doc struct{ Log struct{ Entries []harJSON } }
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != n {
		t.Fatalf("capture %s: %d entries, want %d\n%s", name, len(doc.Log.Entries), n, buf.Bytes())
	}
	return doc.Log.Entries
}

// oneEntry is the only entry of capture c0.
func oneEntry(t testing.TB, m *har.Manager) harJSON { t.Helper(); return harEntries(t, m, "c0", 1)[0] }

// A passed exchange is recorded once per policy group into each of the
// group's captures; a group without bodies gets the sizes only, one with
// a smaller cap the prefix.
func TestHARPassAndPolicyGroups(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			m := newCaptures(bodiesOn, bodiesOff, har.NewPolicy(true, 2, nil, nil), har.NewPolicy(true, 1024, nil, nil))
			hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m, clientTLS: tlsOn})
			req, _ := http.NewRequest("POST", hs.url("/echo?q=1&token=secret"), strings.NewReader("hello"))
			req.Header.Set("X-Test", "a")
			req.Header.Set("Authorization", "Bearer secret")
			req.Header.Set("Cookie", "sid=secret")
			req.Header.Set("X-Api-Key", "secret")
			req.Header.Set("X-Auth-Token", "secret")
			resp, err := hs.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if b := readAll(t, resp); string(b) != "hello" {
				t.Fatalf("body %q", b)
			}
			ev := hs.rec.waitTerminals(t, 1)[0]
			on, off := oneEntry(t, m), harEntries(t, m, "c1", 1)[0]
			for _, e := range []harJSON{on, off} {
				rq, rs := e.Request, e.Response
				if rq.Method != "POST" || rq.URL != hs.url("/echo?q=1&token=%5Bredacted%5D") || rq.HTTPVersion != "HTTP/1.1" ||
					rq.BodySize != 5 || !reflect.DeepEqual(rq.header("X-Test"), []string{"a"}) ||
					!reflect.DeepEqual(rq.header("Authorization"), []string{"[redacted]"}) || !reflect.DeepEqual(rq.header("Cookie"), []string{"[redacted]"}) ||
					!reflect.DeepEqual(rq.header("X-Api-Key"), []string{"[redacted]"}) || !reflect.DeepEqual(rq.header("X-Auth-Token"), []string{"[redacted]"}) {
					t.Fatalf("request %+v", rq)
				}
				if rs.Status != 200 || rs.HTTPVersion != "HTTP/1.1" || rs.BodySize != 5 || rs.Content.Size != 5 ||
					!reflect.DeepEqual(rs.header("X-Upstream"), []string{"yes"}) {
					t.Fatalf("response %+v", rs)
				}
				if e.Snag.Proxy != "web" || e.Snag.ReqID != ev.ReqID || e.Timings.Wait <= 0 || e.Timings.Receive < 0 ||
					e.Snag.RequestBodyTruncated || e.Snag.ResponseBodyTruncated || e.Snag.ClientGone {
					t.Fatalf("entry %+v", e)
				}
			}
			if on.Request.PostData == nil || on.Request.PostData.Text != "hello" || on.Response.Content.Text != "hello" {
				t.Fatalf("bodies %+v %+v", on.Request.PostData, on.Response.Content)
			}
			if off.Request.PostData != nil || off.Response.Content.Text != "" {
				t.Fatalf("bodies off %+v %+v", off.Request.PostData, off.Response.Content)
			}
			if e := harEntries(t, m, "c2", 1)[0]; e.Request.PostData == nil || e.Request.PostData.Text != "he" || e.Response.Content.Text != "he" ||
				!e.Snag.RequestBodyTruncated || !e.Snag.ResponseBodyTruncated || e.Request.BodySize != 5 || e.Response.BodySize != 5 {
				t.Fatalf("small cap %+v", e)
			}
			harEntries(t, m, "c3", 1)
			s0, _ := m.Snapshot("c0")
			s3, _ := m.Snapshot("c3")
			if s0.Slots[0].Entry != s3.Slots[0].Entry {
				t.Fatal("captures of one policy got different entries")
			}
		})
	}
}

// The request body is sized as read to EOF, else by its declared length
// and flagged unread for captures with bodies.
func TestHARRequestBodySizes(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	m := newCaptures(har.NewPolicy(true, 8, nil, nil), bodiesOff)
	rs := mockRS(t, up.Listener.Addr().String(), "{routes: [{name: m, match: {path: /m}, responses: [{body: M}]}]}", "", "")
	hs := newMockHarness(t, up.Listener.Addr().String(), rs, harnessOpts{captures: m})
	const hdr = " HTTP/1.1\r\nHost: localhost\r\n"
	for i, c := range []struct {
		name, req, text string
		size            int64
		trunc           bool
	}{
		{"no body", "GET /e" + hdr + "\r\n", "", 0, false},
		{"empty", "POST /e" + hdr + "Content-Length: 0\r\n\r\n", "", 0, false},
		{"empty with a reader", "", "", 0, false},
		{"read", "POST /e" + hdr + "Content-Length: 2\r\n\r\nhi", "hi", 2, false},
		{"read past cap", "POST /e" + hdr + "Content-Length: 12\r\n\r\nhello world!", "hello wo", 12, true},
		{"chunked", "POST /e" + hdr + "Transfer-Encoding: chunked\r\n\r\nc\r\nhello world!\r\n0\r\n\r\n", "hello wo", 12, true},
		{"mock unread", "POST /m" + hdr + "Content-Length: 3\r\n\r\nabc", "", 3, true},
		{"mock unread chunked", "POST /m" + hdr + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "", -1, true},
	} {
		if c.req == "" { // a declared empty body with a reader: ReverseProxy sends none
			r := httptest.NewRequest("POST", "http://localhost/e", nil)
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader("")), 0
			hs.h.(*handler).ServeHTTP(httptest.NewRecorder(), r)
		} else {
			rawDo(t, hs, c.req)
		}
		on, off := harEntries(t, m, "c0", i+1)[i], harEntries(t, m, "c1", i+1)[i]
		text := ""
		if pd := on.Request.PostData; pd != nil {
			text = pd.Text
		}
		if on.Request.BodySize != c.size || off.Request.BodySize != c.size || text != c.text || on.Snag.RequestBodyTruncated != c.trunc ||
			off.Request.PostData != nil || off.Snag.RequestBodyTruncated {
			t.Fatalf("%s: on %+v, off %+v", c.name, on, off)
		}
	}
}

// A client body that fails to read is answered 400 by the error handler;
// the body was not read to its end.
func TestHARClientBodyError(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	resp, body := rawDo(t, hs, "POST /e HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
	if resp.StatusCode != 400 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	e := oneEntry(t, m)
	if e.Response.Status != 400 || !reflect.DeepEqual(e.Response.header("Connection"), []string{"close"}) ||
		e.Response.Content.Text != "Bad Request\n" || e.Response.BodySize != 12 ||
		e.Request.BodySize != -1 || !e.Snag.RequestBodyTruncated || e.Snag.UpstreamError || !strings.Contains(e.Snag.Notes, "client body error") {
		t.Fatalf("entry %+v", e)
	}
}

// The transport's write goroutine can still read the client body while
// recordHAR runs: the byte count and EOF flag it updates must be safe to
// read concurrently, and the recorded size is either the bytes read to EOF
// or the declared length.
func TestHARBodyReadDuringRecord(t *testing.T) {
	m := newCaptures(har.NewPolicy(true, 1<<20, nil, nil))
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{captures: m})
	h := hs.h.(*handler)
	const reads = 2000
	for i := 0; i < 20; i++ {
		r := httptest.NewRequest("POST", "http://localhost/x", strings.NewReader("x"))
		r.ContentLength = 4 * reads
		st := &reqState{ctx: context.Background(), rs: h.ruleSet(), start: time.Now()}
		st.har = newHARState(httptest.NewRecorder(), r, m.Recorders("web"))
		st.har.returned = true
		done := make(chan struct{})
		go func() {
			defer close(done)
			for j := 0; j < reads; j++ {
				st.har.readBody([]byte("abcd"), nil)
			}
			st.har.readBody(nil, io.EOF)
		}()
		time.Sleep(time.Duration(i) * 20 * time.Microsecond) // vary where recordHAR lands in the reads
		h.recordHAR(st, &events.Event{})
		<-done
		e := harEntries(t, m, "c0", i+1)[i]
		if e.Request.BodySize != 4*reads {
			t.Fatalf("bodySize %d", e.Request.BodySize)
		}
		if pd := e.Request.PostData; pd != nil && (len(pd.Text)%4 != 0 || len(pd.Text) > 4*reads) {
			t.Fatalf("postData %d bytes", len(pd.Text))
		}
		if u := m.Budget().Used(); u != 0 {
			t.Fatalf("budget %d", u)
		}
	}
}

// A faulted response is recorded as the client got it: post-fault bytes
// and headers, a cut connection's bytes, and none past a Content-Length
// that net/http refused.
func TestHARFaultedResponses(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefghij"), 100)
	up, _ := bodyUpstream(t, body, "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: fix, proxy: web, match: {path: /cl/fix}, actions: [{set_headers: {response: {X-Chaos: "1"}}}, {truncate: {bytes: 300, fix_length: true}}]}
  - {name: cut, proxy: web, match: {path: /*/cut}, actions: [{truncate: {bytes: 123}}]}
  - {name: len, proxy: web, match: {path: /cl/len}, actions: [{set_headers: {response: {Content-Length: "2"}}}]}
  - {name: slow, proxy: web, match: {path: /cl/slow}, actions: [{delay_body: {after_bytes: 1, ms: 100}}]}
`, harnessOpts{captures: m})

	if resp, b := mustGet(t, hs, "/cl/fix"); resp.Header.Get("X-Chaos") != "1" || !bytes.Equal(b, body[:300]) {
		t.Fatalf("fix: %v %d bytes", resp.Header, len(b))
	}
	e := oneEntry(t, m)
	if e.Response.Status != 200 || e.Response.BodySize != 300 || e.Response.Content.Text != string(body[:300]) ||
		!reflect.DeepEqual(e.Response.header("Content-Length"), []string{"300"}) || !reflect.DeepEqual(e.Response.header("X-Chaos"), []string{"1"}) ||
		len(e.Snag.Rules) != 2 || e.Snag.Rules[1].Action != "truncate" || e.Snag.ResponseBodyTruncated {
		t.Fatalf("fix entry %+v", e)
	}

	if resp, b, err := get(t, hs, "/cl/cut"); err == nil || len(b) != 123 {
		t.Fatalf("cut: %v %d bytes %v", resp, len(b), err)
	}
	e = harEntries(t, m, "c0", 2)[1]
	if e.Response.Status != 200 || e.Response.BodySize != 123 || e.Response.Content.Text != string(body[:123]) ||
		!reflect.DeepEqual(e.Response.header("Content-Length"), []string{"1000"}) || e.Snag.ClientGone {
		t.Fatalf("cut entry %+v", e)
	}
	// Chunked, only the aborted connection (no last chunk) shows the cut.
	if resp, b, err := get(t, hs, "/chunked/cut"); err == nil || len(b) != 123 {
		t.Fatalf("chunked cut: %v %d bytes %v", resp, len(b), err)
	}
	if e = harEntries(t, m, "c0", 3)[2]; e.Response.BodySize != 123 || e.Response.Content.Text != string(body[:123]) {
		t.Fatalf("chunked cut entry %+v", e)
	}

	if _, _, err := get(t, hs, "/cl/len"); err == nil {
		t.Fatal("a body over its Content-Length reached the client")
	}
	e = harEntries(t, m, "c0", 4)[3]
	if e.Response.Status != 200 || e.Response.BodySize != 0 || e.Response.Content.Text != "" || e.Snag.ClientGone {
		t.Fatalf("length entry %+v", e)
	}

	mustGet(t, hs, "/cl/slow")
	if e = harEntries(t, m, "c0", 5)[4]; e.Timings.Receive < 90 || e.Timings.Wait >= 90 || e.Response.BodySize != 1000 {
		t.Fatalf("slow body timings %+v", e.Timings)
	}
}

// Aborts and rate limits record the response written for them; a HEAD
// response has no body bytes and a 204 none either.
func TestHARAborts(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: boom, proxy: web, match: {path: /abort}, actions: [{abort: {status: 503, body: down, headers: {X-Why: chaos}, retry_after_s: 7}}]}
  - {name: empty, proxy: web, match: {path: /empty}, actions: [{abort: {status: 204}}]}
  - {name: limit, proxy: web, match: {path: /limited}, actions: [{rate_limit: {requests: 1, per: 1m}}]}
`, harnessOpts{captures: m})
	mustGet(t, hs, "/abort")
	head, err := hs.client.Head(hs.url("/abort"))
	if err != nil || head.StatusCode != 503 {
		t.Fatalf("HEAD: %v %v", head, err)
	}
	readAll(t, head)
	mustGet(t, hs, "/empty")
	mustGet(t, hs, "/limited")
	if resp, _ := mustGet(t, hs, "/limited"); resp.StatusCode != 429 {
		t.Fatalf("limited: %d", resp.StatusCode)
	}
	es := harEntries(t, m, "c0", 5)
	byPath := map[string]harJSON{}
	for _, e := range es {
		byPath[e.Request.Method+" "+strings.TrimPrefix(e.Request.URL, "http://"+hs.addr)] = e
	}
	for key, want := range map[string]struct {
		status int
		size   int64
		text   string
	}{
		"GET /abort": {503, 4, "down"}, "HEAD /abort": {503, 0, ""}, "GET /empty": {204, 0, ""},
	} {
		e := byPath[key]
		if e.Response.Status != want.status || e.Response.BodySize != want.size || e.Response.Content.Text != want.text || e.Snag.ClientGone {
			t.Fatalf("%s: %+v", key, e)
		}
	}
	if e := byPath["GET /abort"]; !reflect.DeepEqual(e.Response.header("X-Why"), []string{"chaos"}) ||
		!reflect.DeepEqual(e.Response.header("Retry-After"), []string{"7"}) || e.Snag.Rules[0].Action != "abort" {
		t.Fatalf("abort %+v", e)
	}
	if e := es[4]; e.Response.Status != 429 || e.Response.Content.Text != "Too Many Requests\n" || e.Snag.Rules[0].Action != "rate_limit" ||
		len(e.Response.header("Retry-After")) != 1 {
		t.Fatalf("rate_limit %+v", e)
	}
}

// A Retry-After refault records the response it wrote and its retry info.
func TestHARRetryAfterRefault(t *testing.T) {
	up := newRAUpstream(t)
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.addr(), "", harnessOpts{captures: m})
	hs.rs.Store(compileRA(t, up.addr(), "  - {name: lim, proxy: web, trigger: {first_n: 1}, actions: [{abort: {status: 429, body: limited, retry_after_s: 60}}]}\n",
		"{source: injected, refault: true}", nil))
	hs.getRA(t, "/a")
	if r, _ := hs.getRA(t, "/a"); r.StatusCode != 429 || r.Header.Get("X-Snag-Simulated") != "true" {
		t.Fatalf("refault %d %v", r.StatusCode, r.Header)
	}
	e := harEntries(t, m, "c0", 2)[1]
	if e.Response.Status != 429 || e.Response.Content.Text != "Too Many Requests\n" || !reflect.DeepEqual(e.Response.header("X-Snag-Simulated"), []string{"true"}) ||
		len(e.Response.header("Retry-After")) != 1 || e.Snag.RetryAfter == nil || !e.Snag.RetryAfter.Refaulted || e.Snag.Rules[0].Action != "retry_after_refault" {
		t.Fatalf("refault entry %+v", e)
	}
}

// An informational abort is written on the hijacked connection; its entry
// has the status and headers written there.
func TestHARRawInformationalAbort(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: early, proxy: web, actions: [{abort: {status: 103, headers: {Link: "</a.css>; rel=preload"}}}]}
`, harnessOpts{captures: m})
	resp, _ := rawDo(t, hs, "GET / HTTP/1.0\r\n\r\n")
	if resp.StatusCode != 103 || resp.Proto != "HTTP/1.1" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	e := oneEntry(t, m)
	if e.Response.Status != 103 || e.Response.HTTPVersion != "HTTP/1.1" || e.Request.HTTPVersion != "HTTP/1.0" ||
		!reflect.DeepEqual(e.Response.header("Connection"), []string{"close"}) ||
		!reflect.DeepEqual(e.Response.header("Link"), []string{"</a.css>; rel=preload"}) || e.Response.BodySize != 0 ||
		e.Snag.Upgraded || e.Timings.Receive != 0 || e.Timings.Wait <= 0 {
		t.Fatalf("entry %+v", e)
	}
}

// A dropped connection has no response.
func TestHARDrop(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "  - {name: gone, proxy: web, actions: [drop]}\n", harnessOpts{captures: m})
	if _, _, err := get(t, hs, "/x"); err == nil {
		t.Fatal("dropped request answered")
	}
	e := oneEntry(t, m)
	if e.Response.Status != 0 || len(e.Response.Headers) != 0 || e.Response.BodySize != 0 || !e.Snag.Dropped || e.Timings.Receive != 0 {
		t.Fatalf("entry %+v", e)
	}
}

// An upgrade records the 101 the client got, without a body.
func TestHARUpgrade(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Up: 1\r\n\r\n")
		brw.Flush()
		line, _ := brw.ReadString('\n')
		brw.WriteString(line)
		brw.Flush()
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "  - {name: h, proxy: web, actions: [{set_headers: {response: {X-Op: '1'}}}]}\n", harnessOpts{captures: m})
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	io.WriteString(conn, "ping\n")
	if rest, err := io.ReadAll(br); err != nil || string(rest) != "ping\n" {
		t.Fatalf("relay %q %v", rest, err)
	}
	time.Sleep(50 * time.Millisecond) // the entry's time covers the tunnel
	conn.Close()                      // the tunnel, and so the request, ends when both sides are done
	e := oneEntry(t, m)
	if e.Response.Status != 101 || !e.Snag.Upgraded || e.Response.BodySize != 0 || e.Response.Content.Text != "" ||
		!reflect.DeepEqual(e.Response.header("Upgrade"), []string{"websocket"}) || !reflect.DeepEqual(e.Response.header("X-Op"), []string{"1"}) ||
		e.Timings.Receive != 0 || e.Snag.UpstreamError || e.Time < 50 || e.Timings.Wait < 50 {
		t.Fatalf("entry %+v", e)
	}
}

// A 101 the client got stays recorded when relaying it then fails: the
// error handler's 502 goes nowhere, though the event reports it.
func TestHARUpgradeFailsAfterHijack(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, _ := http.NewResponseController(w).Hijack()
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	r := httptest.NewRequest("GET", "http://localhost/ws", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	hs.h.(*handler).ServeHTTP(&errWriter{hdr: http.Header{}, err: http.ErrHijacked}, r)
	if ev := hs.rec.waitTerminals(t, 1)[0]; ev.Status != 502 || !ev.UpstreamError {
		t.Fatalf("event %+v", ev)
	}
	e := oneEntry(t, m)
	if e.Response.Status != 101 || !e.Snag.Upgraded || !e.Snag.UpstreamError || e.Snag.ClientGone || e.Response.BodySize != 0 {
		t.Fatalf("entry %+v", e)
	}
}

// Responses that never reached the client through the hijack they needed
// are recorded as what was written instead: the 502 of a failed upgrade,
// nothing for an informational abort.
func TestHARHijackFailed(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" {
			return
		}
		conn, brw, _ := http.NewResponseController(w).Hijack()
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "  - {name: early, proxy: web, match: {path: /early}, actions: [{abort: {status: 103}}]}\n", harnessOpts{captures: m})
	h := hs.h.(*handler)

	r := httptest.NewRequest("GET", "http://localhost/ws", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	h.ServeHTTP(httptest.NewRecorder(), r) // no Hijacker
	e := oneEntry(t, m)
	if e.Response.Status != 502 || e.Snag.Upgraded || !e.Snag.UpstreamError || e.Response.Content.Text != "Bad Gateway\n" {
		t.Fatalf("upgrade entry %+v", e)
	}

	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Fatalf("recovered %v", p)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://localhost/early", nil))
	}()
	e = harEntries(t, m, "c0", 2)[1]
	if e.Response.Status != 0 || len(e.Response.Headers) != 0 || e.Snag.Rules[0].Action != "abort" {
		t.Fatalf("abort entry %+v", e)
	}
}

// errWriter is a ResponseWriter that cannot flush and whose body writes
// fail with err (succeed when it is nil); its Hijack hands out a
// connection whose writes fail.
type errWriter struct {
	hdr http.Header
	err error
}

func (w *errWriter) Header() http.Header { return w.hdr }
func (w *errWriter) WriteHeader(int)     {}
func (w *errWriter) Write(p []byte) (int, error) {
	if w.err == nil {
		return len(p), nil
	}
	return 0, w.err
}
func (w *errWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, peer := net.Pipe()
	peer.Close()
	return c, bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c)), nil
}

// Only a body write that fails for a reason other than the writer
// refusing the bytes means the client is gone.
func TestHARClientGoneOnWrite(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("0123456789"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	h := hs.h.(*handler)
	errs := []error{http.ErrBodyNotAllowed, http.ErrContentLength, http.ErrHijacked, io.ErrClosedPipe}
	for i, err := range errs {
		h.ServeHTTP(&errWriter{hdr: http.Header{}, err: err}, httptest.NewRequest("GET", "http://localhost/cl", nil))
		e := harEntries(t, m, "c0", i+1)[i]
		if e.Snag.ClientGone != (err == io.ErrClosedPipe) || e.Response.Status != 200 || e.Response.BodySize != 0 {
			t.Fatalf("%v: entry %+v", err, e)
		}
	}

	// After a hijack the client has the response written on the conn: a
	// later status (an error handler's 502) never reaches it.
	w := &harWriter{ResponseWriter: &errWriter{hdr: http.Header{}, err: http.ErrHijacked}}
	c, _, err := w.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	w.WriteHeader(http.StatusBadGateway)
	w.Write([]byte("Bad Gateway\n"))
	if w.status != 0 || w.header != nil || w.clientGone || !w.hijacked || w.bytes != 0 {
		t.Fatalf("writer after hijack %+v", w)
	}
}

// Requests the proxy answers itself record their answer: an unreachable
// upstream's 502, an upstream-less proxy's refusals, the host guard's 421.
func TestHARProxyAnswers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, dead, "", harnessOpts{captures: m})
	resp, body := rawDo(t, hs, "GET /down HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if resp.StatusCode != 502 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	resp, _ = rawDo(t, hs, "GET /x HTTP/1.1\r\nHost: rebind.example\r\n\r\n")
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("host guard %d", resp.StatusCode)
	}
	es := harEntries(t, m, "c0", 2)
	if e := es[0]; e.Response.Status != 502 || !e.Snag.UpstreamError || e.Response.Content.Text != "Bad Gateway\n" {
		t.Fatalf("502 entry %+v", e)
	}
	if e := es[1]; e.Response.Status != 421 || e.Request.URL != "http://rebind.example/x" ||
		!strings.HasPrefix(e.Response.Content.Text, "snag: unexpected Host header") || e.Response.BodySize != int64(len(e.Response.Content.Text)) {
		t.Fatalf("421 entry %+v", e)
	}

	m = newCaptures(bodiesOn)
	hs = newMockHarness(t, "", compileRules(t, "127.0.0.1:1", ""), harnessOpts{captures: m})
	rawDo(t, hs, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	rawDo(t, hs, "GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: w\xc3\xa9b\r\n\r\n")
	es = harEntries(t, m, "c0", 2)
	if es[0].Response.Status != 405 || es[0].Request.Method != "CONNECT" || es[0].Snag.Notes != "request refused: CONNECT not supported" ||
		es[1].Response.Status != 400 || es[1].Snag.Notes != "request refused: invalid Upgrade" || es[1].Snag.UpstreamError {
		t.Fatalf("refusals %+v", es)
	}
}

// In panic mode traffic is recorded as it passes, without faults.
func TestHARPanicMode(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "  - {name: boom, proxy: web, actions: [{abort: {status: 503}}]}\n", harnessOpts{captures: m})
	hs.rs.Store(hs.rs.Load().WithPanic(true))
	if resp, b := mustGet(t, hs, "/x"); resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if e := oneEntry(t, m); e.Response.Status != 200 || e.Response.Content.Text != "ok" || len(e.Snag.Rules) != 0 {
		t.Fatalf("entry %+v", e)
	}
}

// Mock answers record the route, or the miss.
func TestHARMock(t *testing.T) {
	m := newCaptures(bodiesOn)
	hs := newMockHarness(t, "", mockRS(t, "", "{routes: [{name: a, match: {path: /a}, responses: [{body: A}]}]}", "", ""), harnessOpts{captures: m})
	hs.mockGet(t, "GET", "/a")
	hs.mockGet(t, "GET", "/b")
	es := harEntries(t, m, "c0", 2)
	if e := es[0]; e.Response.Status != 200 || e.Response.Content.Text != "A" || e.Snag.Mock != "a" || e.Snag.MockMiss {
		t.Fatalf("hit %+v", e)
	}
	if e := es[1]; e.Response.Status != 404 || !e.Snag.MockMiss || e.Response.Content.Text != "snag: no mock route matched\n" {
		t.Fatalf("miss %+v", e)
	}
}

// A mock template reflecting a header HAR files do not hide is recorded
// as answered.
func TestHARMockTemplateEcho(t *testing.T) {
	m := newCaptures(bodiesOn)
	hs := newMockHarness(t, "", mockRS(t, "", "{routes: [{name: e, responses: [{template: true, content_type: text/plain, "+
		"headers: {X-Echo: '{{request.header.X-Trace-Id}}'}, body: 't={{request.header.X-Trace-Id}}'}]}]}", "", ""), harnessOpts{captures: m})
	hs.mockGet(t, "GET", "/e", "X-Trace-Id", "trace42")
	e := oneEntry(t, m)
	if got := e.Response.header("X-Echo"); !slices.Equal(got, []string{"trace42"}) || e.Response.Content.Text != "t=trace42" {
		t.Fatalf("X-Echo %q, body %q", got, e.Response.Content.Text)
	}
	if got := e.Request.header("X-Trace-Id"); !slices.Equal(got, []string{"trace42"}) {
		t.Fatalf("X-Trace-Id %q", got)
	}
}

// Redaction is by name and place: a capture's own redact names hide the
// request's values, but the same values copied into another response
// header or a body, by a mock template or by the upstream, are recorded
// as sent.
func TestHARRedactNamesNotFollowed(t *testing.T) {
	pol := har.NewPolicy(true, 1024, []string{"x-tenant"}, []string{"email"})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Ten", r.Header.Get("X-Tenant"))
		w.Header().Set("X-Echo-Mail", r.URL.Query().Get("email"))
		io.WriteString(w, "m="+r.URL.Query().Get("email"))
	}))
	t.Cleanup(up.Close)
	mock := newCaptures(pol)
	mockHS := newMockHarness(t, "", mockRS(t, "", "{routes: [{name: e, responses: [{template: true, content_type: text/plain, "+
		"headers: {X-Echo-Ten: '{{request.header.X-Tenant}}', X-Echo-Mail: '{{request.query.email}}'}, body: 'm={{request.query.email}}'}]}]}", "", ""),
		harnessOpts{captures: mock})
	pass := newCaptures(pol)
	passHS := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: pass})
	passTLS := newCaptures(pol)
	passTLSHS := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: passTLS, clientTLS: true})
	for name, c := range map[string]struct {
		hs *harness
		m  *har.Manager
	}{"mock": {mockHS, mock}, "upstream": {passHS, pass}, "upstream over TLS": {passTLSHS, passTLS}} {
		c.hs.mockGet(t, "GET", "/e?email=mail42", "X-Tenant", "ten42")
		e := oneEntry(t, c.m)
		if got := e.Request.header("X-Tenant"); !slices.Equal(got, []string{"[redacted]"}) || !strings.HasPrefix(e.Request.URL, c.hs.url("/")) || !strings.Contains(e.Request.URL, "email=%5Bredacted%5D") {
			t.Fatalf("%s: request X-Tenant %q, URL %q", name, got, e.Request.URL)
		}
		if ten, mail := e.Response.header("X-Echo-Ten"), e.Response.header("X-Echo-Mail"); !slices.Equal(ten, []string{"ten42"}) ||
			!slices.Equal(mail, []string{"mail42"}) || e.Response.Content.Text != "m=mail42" {
			t.Fatalf("%s: X-Echo-Ten %q, X-Echo-Mail %q, body %q", name, ten, mail, e.Response.Content.Text)
		}
	}
}

// A client gone before any header has an entry without a response.
func TestHARClientGoneBeforeHeaders(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "  - {name: slow, proxy: web, actions: [{delay: {ms: 60000}}]}\n", harnessOpts{captures: m})
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n")
	conn.Close()
	e := oneEntry(t, m)
	if e.Response.Status != 0 || len(e.Response.Headers) != 0 || !e.Snag.ClientGone || e.Snag.Dropped || e.Timings.Receive != 0 {
		t.Fatalf("entry %+v", e)
	}
}

// An event stream is recorded at its end, its body cut at the cap.
func TestHARSSECapped(t *testing.T) {
	up := sseUpstream(t, staticStream(numbered(40)...))
	m := newCaptures(har.NewPolicy(true, 64, nil, nil), bodiesOff)
	hs := newHarness(t, addrOf(up), sseRule("      - sse_drop: {every_nth: 2}\n"), harnessOpts{captures: m})
	_, body, err := getBody(t, hs, "/")
	if err != nil {
		t.Fatal(err)
	}
	e, off := oneEntry(t, m), harEntries(t, m, "c1", 1)[0]
	if e.Response.BodySize != int64(len(body)) || e.Response.Content.Text != body[:64] || !e.Snag.ResponseBodyTruncated ||
		e.Snag.SSE == nil || e.Snag.SSE.Dropped == 0 {
		t.Fatalf("entry %+v", e)
	}
	if off.Response.BodySize != int64(len(body)) || off.Response.Content.Text != "" || off.Snag.ResponseBodyTruncated {
		t.Fatalf("bodies off %+v", off)
	}
}

// Recorders are taken at the start of a request: a capture disabled while
// it is in flight still gets it, a capture tightened meanwhile drops it.
func TestHARCaptureChangedInFlight(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	cfg := har.CaptureConfig{Name: "c0", Proxy: "web", Enabled: true, MaxEntries: 10, MaxBytes: 1 << 20, Policy: bodiesOn}
	for _, c := range []struct {
		name   string
		change func(*har.CaptureConfig)
	}{
		{"disabled", func(c *har.CaptureConfig) { c.Enabled = false }},
		{"tightened", func(c *har.CaptureConfig) { c.Policy = bodiesOff }},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := har.NewManager()
			m.Reconcile([]har.CaptureConfig{cfg}, []string{"web"})
			hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
			done := make(chan error, 1)
			go func() { _, _, err := get(t, hs, "/x"); done <- err }()
			<-arrived
			next := cfg
			c.change(&next)
			m.Reconcile([]har.CaptureConfig{next}, []string{"web"})
			release <- struct{}{}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			hs.rec.waitTerminals(t, 1)
			if c.name == "disabled" {
				oneEntry(t, m)
				return
			}
			for deadline := time.Now().Add(waitLimit); ; time.Sleep(time.Millisecond) {
				if s, _ := m.Status("c0"); s.Dropped.PolicyChanged == 1 && s.Entries == 0 && m.Budget().Used() == 0 {
					break
				}
				if time.Now().After(deadline) {
					s, _ := m.Status("c0")
					t.Fatalf("status %+v", s)
				}
			}
		})
	}
}

// An upstream's 103 reaches the client; the entry records the final 200.
func TestHAREarlyHints(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("X-Final", "1")
		io.WriteString(w, "done")
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET /eh HTTP/1.1\r\nHost: localhost\r\n\r\n")
	br := bufio.NewReader(conn)
	if hint, err := http.ReadResponse(br, nil); err != nil || hint.StatusCode != http.StatusEarlyHints || hint.Header.Get("Link") == "" {
		t.Fatalf("first response %v %v", hint, err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "done" {
		t.Fatalf("final %d %q", resp.StatusCode, b)
	}
	e := oneEntry(t, m)
	if e.Response.Status != 200 || e.Response.Content.Text != "done" || len(e.Response.header("Link")) != 0 ||
		!reflect.DeepEqual(e.Response.header("X-Final"), []string{"1"}) {
		t.Fatalf("entry %+v", e)
	}
}

// Request headers are recorded as the client sent them, the trigger header
// included and the request header edits excluded, and snag leaves the
// request's own headers alone.
func TestHARRequestHeadersAsReceived(t *testing.T) {
	up, s := echoUpstream(t, nil)
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: ops, proxy: web, trigger: {header: x-snag-fault}, actions: [{set_headers: {request: {X-Added: "1", X-Keep: changed}}}, {remove_headers: {request: [X-Remove]}}]}
`, harnessOpts{captures: m})
	r := httptest.NewRequest("GET", "http://localhost/x", nil)
	for k, v := range map[string]string{"X-Snag-Fault": "on", "X-Remove": "r", "X-Keep": "k"} {
		r.Header.Set(k, v)
	}
	before := r.Header.Clone()
	hs.h.(*handler).ServeHTTP(httptest.NewRecorder(), r)
	if !reflect.DeepEqual(r.Header, before) {
		t.Fatalf("request headers changed: %v, were %v", r.Header, before)
	}
	got, _ := s.last(t)
	if got.Header.Get("X-Added") != "1" || got.Header.Get("X-Keep") != "changed" || got.Header.Get("X-Remove") != "" || got.Header.Get("X-Snag-Fault") != "" {
		t.Fatalf("upstream got %v", got.Header)
	}
	e := oneEntry(t, m)
	for k, v := range map[string]string{"X-Snag-Fault": "on", "X-Remove": "r", "X-Keep": "k"} {
		if !reflect.DeepEqual(e.Request.header(k), []string{v}) {
			t.Fatalf("%s: %v", k, e.Request.Headers)
		}
	}
	if len(e.Request.header("X-Added")) != 0 || len(e.Snag.Rules) != 2 {
		t.Fatalf("entry %+v", e)
	}
}

// A flood of response headers and cookies is recorded within the caps.
func TestHARResponseHeaderFlood(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for i := range 70000 {
			h["X-F"+strconv.Itoa(i)] = []string{"v"}
		}
		for i := range 1000 {
			h.Add("Set-Cookie", fmt.Sprintf("c%d=v; Path=/", i))
		}
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	resp, b := mustGet(t, hs, "/")
	if string(b) != "ok" || len(resp.Header.Values("Set-Cookie")) != 1000 {
		t.Fatalf("%q, %d cookies", b, len(resp.Header.Values("Set-Cookie")))
	}
	e := oneEntry(t, m)
	if !e.Snag.ResponseHeadersTruncated || len(e.Response.Headers) > har.MaxHeaderPairs ||
		len(e.Response.Cookies) == 0 || len(e.Response.Cookies) > har.MaxCookies || e.Response.Content.Text != "ok" {
		t.Fatalf("%d headers, %d cookies, %+v", len(e.Response.Headers), len(e.Response.Cookies), e.Snag)
	}
}

// Trailers come after the headers the entry keeps and are not recorded.
func TestHARTrailersNotRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Resp-Trailer")
		io.WriteString(w, "resp")
		w.Header().Set("X-Resp-Trailer", "t2")
	}))
	defer up.Close()
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	if resp, b := mustGet(t, hs, "/"); string(b) != "resp" || resp.Trailer.Get("X-Resp-Trailer") != "t2" {
		t.Fatalf("%q trailer %v", b, resp.Trailer)
	}
	if e := oneEntry(t, m); len(e.Response.header("X-Resp-Trailer")) != 0 || e.Response.Content.Text != "resp" {
		t.Fatalf("entry headers %v", e.Response.Headers)
	}
}

// With the in-flight budget full, entries keep no body and say why.
func TestHARBudgetFull(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	m := newCaptures(bodiesOn, bodiesOff)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	if !m.Budget().TryReserve(har.MaxInflightCaptureBytes) {
		t.Fatal("budget in use")
	}
	resp, err := hs.client.Post(hs.url("/e"), "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	hs.rec.waitTerminals(t, 1)
	m.Budget().Release(har.MaxInflightCaptureBytes)
	on, off := oneEntry(t, m), harEntries(t, m, "c1", 1)[0]
	if on.Snag.BodyOmitted != "budget" || on.Request.PostData != nil || on.Response.Content.Text != "" || on.Response.BodySize != 5 || on.Request.BodySize != 5 {
		t.Fatalf("entry %+v", on)
	}
	if off.Snag.BodyOmitted != "" {
		t.Fatalf("bodies off %+v", off)
	}
	if s, _ := m.Status("c0"); s.Dropped.BudgetBodies != 1 {
		t.Fatalf("status %+v", s)
	}
	if s, _ := m.Status("c1"); s.Dropped.BudgetBodies != 0 {
		t.Fatalf("bodies off status %+v", s)
	}
}

func TestHARRequestURL(t *testing.T) {
	secure := httptest.NewRequest("GET", "/s", nil)
	secure.TLS = &tls.ConnectionState{}
	plainAbs := httptest.NewRequest("GET", "https://abs.example/p", nil)
	plainAbs.TLS = nil // an absolute-form target sent over plain HTTP
	for _, c := range []struct {
		req  *http.Request
		want string
	}{
		{httptest.NewRequest("GET", "/p?q=1", nil), "http://example.com/p?q=1"},
		{httptest.NewRequest("GET", "http://other.example/abs?x", nil), "http://other.example/abs?x"},
		{secure, "https://example.com/s"},
		{plainAbs, "https://abs.example/p"},
		{httptest.NewRequest("OPTIONS", "*", nil), "http://example.com/*"},
	} {
		got := requestURL(c.req)
		if _, err := url.Parse(got); got != c.want || err != nil {
			t.Errorf("%v: %q (%v), want %q", c.req.URL, got, err, c.want)
		}
	}
}

// The response headers are recorded as net/http sends them.
func TestHARSentHeader(t *testing.T) {
	for _, c := range []struct {
		code     int
		in, want http.Header
	}{
		{200, http.Header{"Content-Length": {"5"}, "Content-Type": {"a"}}, http.Header{"Content-Length": {"5"}, "Content-Type": {"a"}}},
		{200, http.Header{"Content-Length": {"abc"}}, http.Header{}},
		{200, http.Header{"Content-Length": {"-1"}}, http.Header{}},
		{200, http.Header{"Content-Length": {"5"}, "Transfer-Encoding": {"chunked"}}, http.Header{}},
		{200, http.Header{"Content-Length": {"5"}, "Transfer-Encoding": {"identity"}}, http.Header{"Content-Length": {"5"}}},
		{204, http.Header{"Content-Length": {"0"}, "Content-Type": {"a"}}, http.Header{"Content-Type": {"a"}}},
		{304, http.Header{"Content-Length": {"9"}, "Content-Type": {"a"}, "Etag": {"x"}}, http.Header{"Etag": {"x"}}},
	} {
		in := c.in.Clone()
		if got := sentHeader(c.code, c.in); !reflect.DeepEqual(got, c.want) || !reflect.DeepEqual(c.in, in) {
			t.Errorf("%d %v: %v, want %v", c.code, in, got, c.want)
		}
	}
}

// rawHead sends req on a new connection and returns the status and
// header lines the client read.
func rawHead(t *testing.T, hs *harness, req string) (int, textproto.MIMEHeader) {
	t.Helper()
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, req)
	tr := textproto.NewReader(bufio.NewReader(c))
	line, err := tr.ReadLine()
	if err != nil || len(line) < 12 {
		t.Fatalf("status line %q: %v", line, err)
	}
	code, _ := strconv.Atoi(line[9:12])
	h, err := tr.ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	return code, h
}

// Every response header an entry records is one the client got: none of
// those net/http leaves out of a 204, a 304 or a response whose
// Content-Length it refuses.
func TestHARHeadersAsSent(t *testing.T) {
	raw := func(resp string) string {
		return rawUpstream(t, func(c net.Conn, br *bufio.Reader) { io.WriteString(c, resp) })
	}
	ok := raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	mock := mockRS(t, "", "{routes: [{name: nc, match: {path: /m204}, responses: [{status: 204}]},"+
		"{name: nm, match: {path: /m304}, responses: [{status: 304, headers: {ETag: x}}]}]}", "", "")
	for _, c := range []struct {
		upstream, rules, path string
		mock                  bool
		code                  int
		want                  string // a header the entry must keep
	}{
		{raw("HTTP/1.1 304 Not Modified\r\nContent-Type: text/html\r\nContent-Length: 1234\r\nEtag: x\r\n\r\n"), "", "/", false, 304, "Etag"},
		{raw("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Up: 1\r\n\r\n"), "", "/", false, 204, "X-Up"},
		{ok, "  - {name: cl, proxy: web, actions: [{set_headers: {response: {Content-Length: abc, X-Op: '1'}}}]}\n", "/", false, 200, "X-Op"},
		{ok, "  - {name: te, proxy: web, actions: [{set_headers: {response: {Transfer-Encoding: chunked, X-Op: '1'}}}]}\n", "/", false, 200, "X-Op"},
		{"", "", "/m204", true, 204, ""},
		{"", "", "/m304", true, 304, "Etag"},
	} {
		m := newCaptures(bodiesOn)
		o := harnessOpts{captures: m}
		if c.mock {
			o.rs = mock
		}
		hs := newHarness(t, c.upstream, c.rules, o)
		code, got := rawHead(t, hs, "GET "+c.path+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		e := oneEntry(t, m)
		if code != c.code || e.Response.Status != code || (c.want != "" && len(e.Response.header(c.want)) == 0) {
			t.Fatalf("%s %s: client %d %v, entry %+v", c.path, c.rules, code, got, e.Response)
		}
		for _, p := range e.Response.Headers {
			if !slices.Contains(got[textproto.CanonicalMIMEHeaderKey(p.Name)], p.Value) {
				t.Errorf("%s %s: entry header %s: %q, client got %v", c.path, c.rules, p.Name, p.Value, got)
			}
		}
	}
}

// A handler aborted before its response was flushed sent nothing: an
// upstream that fails after its headers, before any body byte, is
// recorded without a response, as the client saw it.
func TestHARAbortedBeforeFlush(t *testing.T) {
	for _, c := range []struct {
		resp   string
		w      http.ResponseWriter
		status int
		size   int64
	}{
		{"x", &errWriter{hdr: http.Header{}}, 0, 0}, // takes the byte, cannot flush it
		{"x", httptest.NewRecorder(), 200, 1},       // its body write is flushed
	} {
		up := rawUpstream(t, func(conn net.Conn, br *bufio.Reader) {
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nX-Up: 1\r\n\r\n"+c.resp)
		})
		m := newCaptures(bodiesOn)
		hs := newHarness(t, up, "", harnessOpts{captures: m})
		r := httptest.NewRequest("GET", "http://localhost/x", nil)
		// ReverseProxy aborts on a failed copy only inside a server.
		r = r.WithContext(context.WithValue(r.Context(), http.ServerContextKey, &http.Server{}))
		func() {
			defer func() {
				if p := recover(); p != http.ErrAbortHandler {
					t.Fatalf("recovered %v", p)
				}
			}()
			hs.h.(*handler).ServeHTTP(c.w, r)
		}()
		e := oneEntry(t, m)
		if e.Response.Status != c.status || (len(e.Response.header("X-Up")) == 1) != (c.status != 0) ||
			e.Response.BodySize != c.size || (e.Response.Content.Text != "") != (c.size != 0) || (c.status == 0) != (e.Timings.Receive == 0) ||
			!e.Snag.UpstreamError || e.Snag.ClientGone {
			t.Fatalf("%q: entry %+v", c.resp, e)
		}
	}

	// Through a real server either can happen; the entry follows the client.
	up := rawUpstream(t, func(conn net.Conn, br *bufio.Reader) {
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nX-Up: 1\r\n\r\n")
	})
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up, "", harnessOpts{captures: m})
	for i := range 10 {
		c, err := net.Dial("tcp", hs.addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(waitLimit))
		io.WriteString(c, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n")
		got, _ := io.ReadAll(c)
		c.Close()
		e := harEntries(t, m, "c0", i+1)[i]
		if e.Response.Status != map[bool]int{false: 0, true: 200}[len(got) > 0] || (len(e.Response.header("X-Up")) == 1) != (len(got) > 0) {
			t.Fatalf("client got %q, entry %+v", got, e)
		}
	}
}

// A client gone mid-response is recorded so, with the bytes it was sent.
func TestHARClientGoneMidBody(t *testing.T) {
	up := rawUpstream(t, func(c net.Conn, br *bufio.Reader) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
		io.Copy(io.Discard, br) // until snag gives up on it
	})
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up, "", harnessOpts{captures: m})
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(c, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	e := oneEntry(t, m)
	if e.Response.Status != 200 || e.Response.BodySize != 10 || e.Response.Content.Text != "0123456789" || !e.Snag.ClientGone {
		t.Fatalf("entry %+v", e)
	}
}

// A body written without a status is sent with 200, so it is recorded so.
func TestHARWriterImplicitStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &harWriter{ResponseWriter: rec}
	rec.Header().Set("X-A", "1")
	rec.Header().Set("Content-Length", "abc") // net/http drops it
	w.Write([]byte("hi"))
	rec.Header().Set("X-B", "late")
	if w.status != 200 || w.header.Get("X-A") != "1" || w.header.Get("X-B") != "" || w.header.Get("Content-Length") != "" || w.bytes != 2 || w.headerAt.IsZero() {
		t.Fatalf("writer %+v", w)
	}
}

// Flushes reach the inner writer.
func TestHARWriterFlush(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := http.NewResponseController(&harWriter{ResponseWriter: rec}).Flush(); err != nil || !rec.Flushed {
		t.Fatalf("flushed %v, err %v", rec.Flushed, err)
	}
	rec = httptest.NewRecorder()
	if (&harWriter{ResponseWriter: rec}).Flush(); !rec.Flushed {
		t.Fatal("Flush did not flush")
	}
}

// Without a capture of its own a proxy allocates exactly as without
// captures at all.
func TestHARNoCaptureNoAlloc(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: hello}]}]}", "", "")
	other := har.NewManager()
	other.Reconcile([]har.CaptureConfig{{Name: "a", Proxy: "api", Enabled: true, MaxEntries: 10, MaxBytes: 1 << 20}}, []string{"web", "api"})
	allocs := func(captures func() []*har.Recorder) float64 {
		env := testEnv("")
		env.RuleSet = func() *rules.RuleSet { return rs }
		env.Captures = captures
		h, err := New(env)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Shutdown(t.Context())
		r := httptest.NewRequest("GET", "http://localhost/", nil)
		serve := func() {
			w := httptest.NewRecorder()
			h.(*handler).ServeHTTP(w, r)
			if w.Code != 200 || w.Body.String() != "hello" {
				t.Fatalf("%d %q", w.Code, w.Body)
			}
		}
		serve() // warm up pools and lazily built state
		return testing.AllocsPerRun(200, serve)
	}
	none := allocs(nil)
	if empty, another := allocs(func() []*har.Recorder { return nil }), allocs(func() []*har.Recorder { return other.Recorders("web") }); empty != none || another != none {
		t.Fatalf("allocations per request: %v without captures, %v with none, %v with another proxy's", none, empty, another)
	}
}

// Requests and responses flooded with tiny headers hold no more memory
// once recorded than the capture's max_bytes, and are flagged truncated.
func TestHARHeaderFloodMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("heap measurements need a normal build")
	}
	// About 0.8 MiB of headers per side: tiny ones in the response, 400
	// longer ones in the request (net/http accepts 500 request values).
	const n, pairs = 8, 60_000
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for i := range pairs {
			h["X-R"+strconv.Itoa(i)] = []string{"v"}
		}
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	m := har.NewManager()
	m.Reconcile([]har.CaptureConfig{{Name: "c0", Proxy: "web", Enabled: true, MaxEntries: 1000, MaxBytes: 1 << 20, Policy: bodiesOn}}, []string{"web"})
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{captures: m})
	before := heapAfterGC()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			req, _ := http.NewRequest("GET", hs.url("/"), nil)
			req.Header["X-Q"] = slices.Repeat([]string{strings.Repeat("v", 2000)}, 400)
			resp, err := hs.client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			if b, _ := io.ReadAll(resp.Body); string(b) != "ok" {
				t.Errorf("body %q", b)
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	for _, e := range harEntries(t, m, "c0", n) {
		if !e.Snag.RequestHeadersTruncated || !e.Snag.ResponseHeadersTruncated || e.Response.Content.Text != "ok" {
			t.Fatalf("entry %+v", e.Snag)
		}
	}
	hs.close()
	held := int64(heapAfterGC()) - int64(before)
	runtime.KeepAlive(m)
	// The headers sent were about 13 MiB, the entries hold a few KiB each.
	const slack = 2 << 20
	if held > 1<<20+slack {
		t.Fatalf("captures hold %.1f MiB, want at most %.1f MiB", float64(held)/(1<<20), float64(1<<20+slack)/(1<<20))
	}
}

// Headers net/http adds as it writes the response (Date, Transfer-Encoding,
// a computed Content-Length) reach the client but are not recorded; Host
// is part of the URL, not of the header list.
func TestHARWriteTimeHeadersNotRecorded(t *testing.T) {
	up := rawUpstream(t, func(c net.Conn, br *bufio.Reader) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Up: 1\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	})
	m := newCaptures(bodiesOn)
	hs := newHarness(t, up, "", harnessOpts{captures: m})
	resp, body := rawDo(t, hs, "GET /w HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if body != "hello" || resp.Header.Get("Date") == "" || resp.TransferEncoding == nil {
		t.Fatalf("client got %v %v %q", resp.Header, resp.TransferEncoding, body)
	}
	// The host guard's answer: net/http computes its Content-Length.
	resp, _ = rawDo(t, hs, "GET /g HTTP/1.1\r\nHost: rebind.example\r\n\r\n")
	if resp.StatusCode != http.StatusMisdirectedRequest || resp.Header.Get("Content-Length") == "" || resp.Header.Get("Date") == "" {
		t.Fatalf("guard: %d %v", resp.StatusCode, resp.Header)
	}
	es := harEntries(t, m, "c0", 2)
	for i, e := range es {
		for _, name := range []string{"Date", "Transfer-Encoding", "Content-Length"} {
			if v := e.Response.header(name); len(v) != 0 {
				t.Fatalf("entry %d: %s %v", i, name, v)
			}
		}
		if len(e.Request.header("Host")) != 0 {
			t.Fatalf("entry %d request headers %v", i, e.Request.Headers)
		}
	}
	if e := es[0]; len(e.Response.header("Content-Type")) != 0 || !reflect.DeepEqual(e.Response.header("X-Up"), []string{"1"}) ||
		e.Request.URL != "http://localhost/w" || e.Response.Content.Text != "hello" {
		t.Fatalf("entry %+v", e)
	}
	if e := es[1]; e.Request.URL != "http://rebind.example/g" || e.Response.BodySize != int64(len(e.Response.Content.Text)) {
		t.Fatalf("guard entry %+v", e)
	}
}
