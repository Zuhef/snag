package httpx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
)

// rawUpstream accepts connections on 127.0.0.1:0, reads one request head
// and hands the connection to serve.
func rawUpstream(t *testing.T, serve func(c net.Conn, br *bufio.Reader)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * waitLimit))
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				serve(c, br)
			}()
		}
	}()
	return ln.Addr().String()
}

// TestUpstreamDiesMidBody: an upstream that closes after part of a
// declared body is a proxy error: the client sees an unexpected EOF and an
// error event accompanies the single terminal event.
func TestUpstreamDiesMidBody(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) {
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nContent-Type: text/plain\r\n\r\n")
				c.Write(bytes.Repeat([]byte("a"), 100))
			})
			hs := newHarness(t, addr, "", harnessOpts{clientTLS: tlsOn})
			resp, b, err := get(t, hs, "/mid?token=SECRETQ")
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want unexpected EOF", err)
			}
			if resp.StatusCode != 200 || len(b) != 100 {
				t.Fatalf("status %d, %d bytes", resp.StatusCode, len(b))
			}
			ts := hs.rec.waitTerminals(t, 1)
			// Give a stray second terminal a chance to show up.
			time.Sleep(50 * time.Millisecond)
			if n := len(hs.rec.terminals()); n != 1 {
				t.Fatalf("%d terminal events", n)
			}
			errs := hs.rec.errors()
			if len(errs) != 1 || errs[0].ReqID != ts[0].ReqID || !strings.Contains(errs[0].Detail, "upstream") {
				t.Fatalf("errors %+v terminal %+v", errs, ts[0])
			}
			if !strings.Contains(ts[0].Detail, "upstream error") || (ts[0].TLS != nil) != tlsOn {
				t.Fatalf("terminal detail %q tls %+v", ts[0].Detail, ts[0].TLS)
			}
			if all := eventsJSON(t, hs.rec.all()); strings.Contains(all, "SECRET") {
				t.Fatalf("secret leaked: %s", all)
			}
		})
	}
}

// TestMalformedUpstreamResponseRedacted: transport parse errors quote the
// offending upstream bytes; none of them may reach an event.
func TestMalformedUpstreamResponseRedacted(t *testing.T) {
	for name, answer := range map[string]string{
		"header": "HTTP/1.1 200 OK\r\nSet-Cookie session=SECRETCOOKIE\r\n\r\n",
		"status": "HTTP/1.1 SECRETSTATUS OK\r\n\r\n",
		"proto":  "SECRETPROTO 200 OK\r\n\r\n",
	} {
		for _, tlsOn := range []bool{false, true} {
			t.Run(name+"/tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
				addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) { io.WriteString(c, answer) })
				hs := newHarness(t, addr, "", harnessOpts{clientTLS: tlsOn})
				resp, _, err := get(t, hs, "/bad")
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("status %d", resp.StatusCode)
				}
				hs.rec.waitTerminals(t, 1)
				errs := hs.rec.errors()
				if len(errs) != 1 || !strings.HasPrefix(errs[0].Detail, "upstream") || (errs[0].TLS != nil) != tlsOn {
					t.Fatalf("errors %+v", errs)
				}
				if all := eventsJSON(t, hs.rec.all()); strings.Contains(all, "SECRET") {
					t.Fatalf("upstream bytes leaked into events: %s", all)
				}
			})
		}
	}
}

// noHalfClose hides every method of the wrapped conn but net.Conn's.
type noHalfClose struct{ net.Conn }

// TestUpgradeUpstreamCloseReachesClient: when the upstream ends a relayed
// upgrade and the client conn cannot half-close, the client must still see
// the end of the stream.
func TestUpgradeUpstreamCloseReachesClient(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nbye")
		brw.Flush()
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		hs.h.ServeConn(context.Background(), noHalfClose{c}, 77)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v", err)
	}
	t0 := time.Now()
	rest, err := io.ReadAll(br)
	if err != nil || string(rest) != "bye" {
		t.Fatalf("relay ended with %q %v after %v", rest, err, time.Since(t0))
	}
	select {
	case <-served:
	case <-time.After(waitLimit):
		t.Fatal("ServeConn did not return")
	}
}

// TestTruncateKnownLengthDoesNotWaitForUpstream: a cut at a known length
// ends the client response at the cut, without waiting for the upstream to
// produce the bytes past it.
func TestTruncateKnownLengthDoesNotWaitForUpstream(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.Write(bytes.Repeat([]byte("s"), 50))
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Write(bytes.Repeat([]byte("s"), 950))
	}))
	defer up.Close()
	defer close(release) // before up.Close: the handler may be parked
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: cut
    proxy: web
    match: {path: /cut}
    actions: [{truncate: {bytes: 50}}]
  - name: fix
    proxy: web
    match: {path: /fix}
    actions: [{truncate: {bytes: 50, fix_length: true}}]
`)
	for _, p := range []string{"/cut", "/fix"} {
		done := make(chan error, 1)
		var got []byte
		go func() {
			_, b, err := get(t, hs, p)
			got = b
			done <- err
		}()
		select {
		case err := <-done:
			if p == "/cut" && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%s: err %v", p, err)
			}
			if p == "/fix" && err != nil {
				t.Fatalf("%s: err %v", p, err)
			}
			if len(got) != 50 {
				t.Fatalf("%s: %d bytes", p, len(got))
			}
		case <-time.After(waitLimit):
			t.Fatalf("%s: response waited for the stalled upstream", p)
		}
	}
	ts := hs.rec.waitTerminals(t, 2)
	for _, e := range ts {
		if e.Kind != events.KindFault || e.Action != "truncate" {
			t.Fatalf("event %+v", e)
		}
	}
}

// logRecorder collects log records at or above Warn.
type logRecorder struct {
	mu   sync.Mutex
	msgs []string
}

func (l *logRecorder) Enabled(_ context.Context, lv slog.Level) bool { return lv >= slog.LevelWarn }
func (l *logRecorder) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	l.msgs = append(l.msgs, r.Message)
	l.mu.Unlock()
	return nil
}
func (l *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logRecorder) WithGroup(string) slog.Handler      { return l }

// TestShutdownLogsNoWarning: a normal shutdown is not reported as a
// server failure.
func TestShutdownLogsNoWarning(t *testing.T) {
	lr := &logRecorder{}
	for range 50 {
		env := testEnv("127.0.0.1:1")
		env.Logger = slog.New(lr)
		h, err := New(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if len(lr.msgs) != 0 {
		t.Fatalf("warnings on shutdown: %q", lr.msgs)
	}
}

// TestTrailersAndHopByHop: response trailers survive, a chunked request
// body with a trailer reaches the upstream intact, and a header named in
// Connection is not forwarded.
func TestTrailersAndHopByHop(t *testing.T) {
	type got struct {
		body    string
		trailer string
		hop     string
		te      []string
	}
	gc := make(chan got, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gc <- got{string(b), r.Trailer.Get("X-Req-Trailer"), r.Header.Get("X-Hop"), r.TransferEncoding}
		w.Header().Set("Trailer", "X-Resp-Trailer")
		io.WriteString(w, "resp")
		w.Header().Set("X-Resp-Trailer", "t2")
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "")
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "POST /t HTTP/1.1\r\nHost: localhost\r\nTE: trailers\r\nConnection: X-Hop\r\nX-Hop: 1\r\n"+
		"Transfer-Encoding: chunked\r\nTrailer: X-Req-Trailer\r\n\r\n"+
		"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Req-Trailer: t1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "resp" || resp.Trailer.Get("X-Resp-Trailer") != "t2" {
		t.Fatalf("body %q err %v trailer %v", b, err, resp.Trailer)
	}
	g := <-gc
	if g.body != "hello world" || g.trailer != "t1" || g.hop != "" {
		t.Fatalf("upstream saw %+v", g)
	}
}

// TestExpectContinueAndHTTP10: Expect: 100-continue uploads and HTTP/1.0
// clients work through the proxy. A client may get two 100 Continue
// responses: the server sends one when the body is first read and the
// proxy forwards the upstream's, in either order. Clients must accept
// any number of interim responses (RFC 9110, section 15.2).
func TestExpectContinueAndHTTP10(t *testing.T) {
	up, s := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), "")
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	br := bufio.NewReader(conn)
	io.WriteString(conn, "PUT /e HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 100") {
		t.Fatalf("interim %q %v", line, err)
	}
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "data")
	var resp *http.Response
	for interim := 0; ; interim++ {
		resp, err = http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusContinue {
			break
		}
		if interim == 1 {
			t.Fatal("more than two 100 Continue responses")
		}
	}
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || string(b) != "data" {
		t.Fatalf("status %d echo %q", resp.StatusCode, b)
	}

	c10, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c10.Close()
	c10.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(c10, "POST /old HTTP/1.0\r\nContent-Length: 3\r\n\r\nabc")
	all, err := io.ReadAll(c10)
	if err != nil || !strings.HasPrefix(string(all), "HTTP/1.0 200") || !strings.HasSuffix(string(all), "\r\n\r\nabc") {
		t.Fatalf("HTTP/1.0 response %q %v", all, err)
	}
	if s.count() != 2 {
		t.Fatalf("upstream saw %d", s.count())
	}
}

// TestCaptureDefaultAndSecretsInHeaders: max_body_bytes 0 means the 4096
// default, and secrets in upstream Set-Cookie or in configured header
// values never reach events.
func TestCaptureDefaultAndSecretsInHeaders(t *testing.T) {
	doc := `{"pad":"` + strings.Repeat("p", 6000) + `","n":1}`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=SECRETSETCOOKIE")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, doc)
	}))
	defer up.Close()
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			hs := newHarness(t, up.Listener.Addr().String(), `
  - name: mut
    proxy: web
    actions:
      - {set_headers: {request: {X-Api-Token: SECRETTOKEN}, response: {X-Session-Secret: SECRETRESP}}}
      - {json_mutate: {set: {n: 2}}}
`, harnessOpts{log: rulesLog(true, 0), clientTLS: tlsOn})
			resp, b := mustGet(t, hs, "/j")
			if resp.Header.Get("X-Session-Secret") != "SECRETRESP" || !strings.Contains(string(b), `"n":2`) {
				t.Fatalf("response %v %d bytes", resp.Header, len(b))
			}
			e := hs.rec.waitTerminals(t, 1)[0]
			if e.Body == nil || len(e.Body.Before) != 4096 || len(e.Body.After) != 4096 || !e.Body.Truncated || (e.TLS != nil) != tlsOn {
				t.Fatalf("capture %+v tls %+v", e.Body, e.TLS)
			}
			if all := eventsJSON(t, hs.rec.all()); strings.Contains(all, "SECRET") {
				t.Fatalf("secret leaked: %s", all)
			}
		})
	}
}

// TestBufferedBodyUpstreamFailure: an upstream body that fails while a
// buffering action reads it answers 502 with exactly one error event.
func TestBufferedBodyUpstreamFailure(t *testing.T) {
	addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nContent-Type: application/json\r\n\r\n")
		c.Write(bytes.Repeat([]byte(" "), 100))
	})
	hs := newHarness(t, addr, `
  - name: mut
    proxy: web
    actions: [{json_mutate: {set: {a: 1}}}]
`)
	resp, _, err := get(t, hs, "/j")
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %v err %v", resp, err)
	}
	ts := hs.rec.waitTerminals(t, 1)
	time.Sleep(50 * time.Millisecond)
	if n := len(hs.rec.terminals()); n != 1 || ts[0].Status != http.StatusBadGateway {
		t.Fatalf("%d terminals, first %+v", n, ts[0])
	}
	if errs := hs.rec.errors(); len(errs) != 1 || errs[0].ReqID != ts[0].ReqID {
		t.Fatalf("errors %+v", errs)
	}
}

// TestHeaderOverrideBadValues: client-controlled override values never
// crash the proxy or leave a request hanging.
func TestHeaderOverrideBadValues(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: opt-in
    proxy: web
    trigger: {header: x-snag-fault}
    actions: [{abort: {status: 500}}, {delay: {ms: 1}}]
`)
	for _, v := range []string{"abort=99999", "abort=-1", "abort=abc", "delay=abc", "delay=99999999999999999999", "delay=-5", "abort=503,delay=1e309", ""} {
		req, _ := http.NewRequest("GET", hs.url("/o"), nil)
		req.Header.Set("X-Snag-Fault", v)
		t0 := time.Now()
		resp, err := hs.client.Do(req)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		readAll(t, resp)
		if resp.StatusCode < 100 || resp.StatusCode > 599 || time.Since(t0) > 5*time.Second {
			t.Fatalf("%q: status %d after %v", v, resp.StatusCode, time.Since(t0))
		}
	}
}

// An upstream's 103 Early Hints reaches the client before the final
// response, with its own headers.
func TestUpstreamEarlyHintsForwarded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("X-Final", "1")
		io.WriteString(w, "done")
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "")
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET /eh HTTP/1.1\r\nHost: localhost\r\n\r\n")
	br := bufio.NewReader(conn)
	hint, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hint.StatusCode != http.StatusEarlyHints || hint.Header.Get("Link") == "" {
		t.Fatalf("first response %d %v, want 103 with Link", hint.StatusCode, hint.Header)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(b) != "done" || resp.Header.Get("X-Final") != "1" {
		t.Fatalf("final %d %q %v err %v", resp.StatusCode, b, resp.Header, err)
	}
	if ev := hs.rec.waitTerminals(t, 1)[0]; ev.Status != http.StatusOK {
		t.Fatalf("terminal status %d, want 200", ev.Status)
	}
}
