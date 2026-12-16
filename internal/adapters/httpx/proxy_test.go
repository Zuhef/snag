package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// seen records what the upstream received.
type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (s *seen) add(r *http.Request, b []byte) {
	s.mu.Lock()
	s.reqs = append(s.reqs, r)
	s.body = append(s.body, b)
	s.mu.Unlock()
}

func (s *seen) last(t *testing.T) (*http.Request, []byte) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		t.Fatal("upstream saw no request")
	}
	return s.reqs[len(s.reqs)-1], s.body[len(s.body)-1]
}

func (s *seen) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func randBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// echoUpstream echoes request bodies and serves /blob with a fixed body.
func echoUpstream(t *testing.T, blob []byte) (*httptest.Server, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.add(r, b)
		w.Header().Set("X-Upstream", "yes")
		switch r.URL.Path {
		case "/blob":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(blob)
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(b)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, s
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func TestPassThroughByteIdentical(t *testing.T) {
	blob := randBytes(t, 300_000)
	up, s := echoUpstream(t, blob)
	hs := newHarness(t, up.Listener.Addr().String(), "")

	resp, err := hs.client.Get(hs.url("/blob?x=1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, resp); !bytes.Equal(got, blob) {
		t.Fatalf("GET body differs: %d vs %d bytes", len(got), len(blob))
	}
	if resp.StatusCode != 200 || resp.Header.Get("X-Upstream") != "yes" {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}

	payload := randBytes(t, 1<<20)
	resp, err = hs.client.Post(hs.url("/echo"), "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, resp); !bytes.Equal(got, payload) {
		t.Fatalf("POST echo differs")
	}
	if _, b := s.last(t); !bytes.Equal(b, payload) {
		t.Fatalf("upstream got a different request body")
	}

	ts := hs.rec.waitTerminals(t, 2)
	for i, e := range ts {
		if e.Kind != events.KindPass || e.ReqID == 0 || e.ConnID == 0 || e.Status != 200 || len(e.Applied) != 0 {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
	if ts[0].Method != "GET" || ts[0].Path != "/blob" || ts[1].Method != "POST" || ts[1].Path != "/echo" {
		t.Fatalf("method/path: %+v", ts)
	}
	if ts[0].ReqID == ts[1].ReqID {
		t.Fatal("request IDs not unique")
	}
	if ts[0].Bytes != int64(len(blob)) {
		t.Fatalf("bytes = %d, want %d", ts[0].Bytes, len(blob))
	}
	if len(hs.rec.errors()) != 0 {
		t.Fatalf("unexpected errors: %+v", hs.rec.errors())
	}
}

func TestHostRewriteAndTransparency(t *testing.T) {
	up, s := echoUpstream(t, nil)
	upAddr := up.Listener.Addr().String()
	// A foreign front-end name needs allow_remote (DNS rebinding guard).
	hs := newHarness(t, upAddr, "", harnessOpts{allowRemote: true})

	req, _ := http.NewRequest("GET", hs.url("/p/a%2Fb?a=1;b=2&c"), nil)
	req.Host = "front.example:8080"
	req.Header.Set("X-Forwarded-For", "10.1.2.3")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	r, _ := s.last(t)
	if r.Host != upAddr {
		t.Fatalf("upstream Host = %q, want %q", r.Host, upAddr)
	}
	if r.URL.RawQuery != "a=1;b=2&c" {
		t.Fatalf("query = %q", r.URL.RawQuery)
	}
	if r.URL.EscapedPath() != "/p/a%2Fb" {
		t.Fatalf("path = %q", r.URL.EscapedPath())
	}
	if got := r.Header.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "10.1.2.3" {
		t.Fatalf("X-Forwarded-For = %v", got)
	}
	if r.Header.Get("Accept-Encoding") != "gzip" {
		t.Fatalf("Accept-Encoding = %q", r.Header.Get("Accept-Encoding"))
	}

	resp, err = hs.client.Get(hs.url("/plain"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	r, _ = s.last(t)
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
		if _, ok := r.Header[h]; ok {
			t.Fatalf("proxy added %s", h)
		}
	}
}

func TestTriggerHeaderStrippedAndOverride(t *testing.T) {
	up, s := echoUpstream(t, nil)
	upAddr := up.Listener.Addr().String()
	hs := newHarness(t, upAddr, `
  - name: opt-in
    proxy: web
    match: {path: /fault*}
    trigger: {header: x-snag-fault}
    actions: [{abort: {status: 500}}]
`)
	// Rule does not fire (path mismatch), header still stripped.
	req, _ := http.NewRequest("GET", hs.url("/other"), nil)
	req.Header.Set("X-Snag-Fault", "abort=503")
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if r, _ := s.last(t); r.Header.Get("X-Snag-Fault") != "" {
		t.Fatal("trigger header forwarded upstream")
	}

	// Override abort=503.
	req, _ = http.NewRequest("GET", hs.url("/fault/x"), nil)
	req.Header.Set("X-Snag-Fault", "abort=503")
	resp, err = hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	if resp.StatusCode != 503 {
		t.Fatalf("override: status %d", resp.StatusCode)
	}
	// Without the header: no fault.
	resp, err = hs.client.Get(hs.url("/fault/x"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("no header: status %d", resp.StatusCode)
	}
	if s.count() != 2 {
		t.Fatalf("upstream saw %d requests, want 2", s.count())
	}
	ts := hs.rec.waitTerminals(t, 3)
	if ts[1].Kind != events.KindFault || ts[1].Status != 503 || ts[1].Rule != "opt-in" || ts[1].Action != "abort" {
		t.Fatalf("fault event: %+v", ts[1])
	}
}

func TestEveryNth(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: every4
    proxy: web
    trigger: {every_nth: 4}
    actions: [{abort: {status: 503}}]
`)
	for i := 1; i <= 20; i++ {
		resp, err := hs.client.Get(hs.url("/n"))
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
		want := 200
		if i%4 == 0 {
			want = 503
		}
		if resp.StatusCode != want {
			t.Fatalf("request %d: status %d, want %d", i, resp.StatusCode, want)
		}
	}
	ts := hs.rec.waitTerminals(t, 20)
	faults := 0
	for _, e := range ts {
		if e.Kind == events.KindFault {
			faults++
		}
	}
	if faults != 5 {
		t.Fatalf("faults = %d, want 5", faults)
	}
}

func TestEveryNthConcurrent(t *testing.T) {
	up, s := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: every4
    proxy: web
    trigger: {every_nth: 4}
    actions: [{abort: {status: 503}}]
`)
	const n = 40
	var wg sync.WaitGroup
	statuses := make(chan int, n)
	for range n {
		wg.Go(func() {
			resp, err := hs.client.Get(hs.url("/c"))
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			statuses <- resp.StatusCode
		})
	}
	wg.Wait()
	close(statuses)
	faults := 0
	for st := range statuses {
		if st == 503 {
			faults++
		}
	}
	if faults != n/4 || s.count() != n-n/4 {
		t.Fatalf("faults = %d, upstream saw %d", faults, s.count())
	}
}

func TestUpstreamTLS(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto+" "+r.Host)
	}))
	up.EnableHTTP2 = true
	up.Config.ErrorLog = log.New(io.Discard, "", 0)
	up.StartTLS()
	defer up.Close()
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	cfg := &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12}
	addr := up.Listener.Addr().String()
	hs := newHarness(t, addr, "", harnessOpts{tls: cfg})
	resp, err := hs.client.Get(hs.url("/tls"))
	if err != nil {
		t.Fatal(err)
	}
	b := readAll(t, resp)
	if resp.StatusCode != 200 || string(b) != "HTTP/1.1 "+addr {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if len(cfg.NextProtos) != 0 {
		t.Fatal("shared TLS config was modified")
	}

	// A wrong server name fails verification: 502.
	bad := &tls.Config{RootCAs: pool, ServerName: "wrong.invalid", MinVersion: tls.VersionTLS12}
	hb := newHarness(t, addr, "", harnessOpts{tls: bad})
	resp, err = hb.client.Get(hb.url("/tls"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	if resp.StatusCode != http.StatusBadGateway || len(hb.rec.errors()) != 1 {
		t.Fatalf("status %d errors %+v", resp.StatusCode, hb.rec.errors())
	}
}

func TestKeepAliveReuse(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), "")
	reused := 0
	for range 5 {
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
			if i.Reused {
				reused++
			}
		}}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), "GET", hs.url("/k"), nil)
		resp, err := hs.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
	}
	if reused != 4 {
		t.Fatalf("reused = %d, want 4", reused)
	}
	if n := hs.conns.Load(); n != 1 {
		t.Fatalf("accepted %d connections, want 1", n)
	}
	ts := hs.rec.waitTerminals(t, 5)
	for _, e := range ts {
		if e.ConnID != ts[0].ConnID {
			t.Fatalf("conn IDs differ: %+v", ts)
		}
	}
}

func TestUpstreamDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			hs := newHarness(t, dead, "", harnessOpts{clientTLS: tlsOn})
			req, _ := http.NewRequest("GET", hs.url("/x?token=SECRETQUERY"), nil)
			req.Header.Set("Authorization", "Bearer SECRETAUTH")
			resp, err := hs.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readAll(t, resp)
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d", resp.StatusCode)
			}
			ts := hs.rec.waitTerminals(t, 1)
			if ts[0].Status != 502 || ts[0].Kind != events.KindPass || (ts[0].TLS != nil) != tlsOn {
				t.Fatalf("terminal: %+v", ts[0])
			}
			errs := hs.rec.errors()
			if len(errs) != 1 || errs[0].ReqID != ts[0].ReqID || !strings.Contains(errs[0].Detail, "upstream") {
				t.Fatalf("errors: %+v", errs)
			}
			if all := eventsJSON(t, hs.rec.all()); strings.Contains(all, "SECRET") {
				t.Fatalf("secret leaked into events: %s", all)
			}
		})
	}
}

func TestSSEStreamsUnbuffered(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "data: two\n\n")
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "")

	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", hs.url("/events"), nil)
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("first event: %q %v", line, err)
	}
	close(release)
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "\ndata: two\n\n" {
		t.Fatalf("rest = %q", rest)
	}
}

// wsUpstream answers an Upgrade with 101 and echoes raw bytes.
func wsUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		buf := make([]byte, 1024)
		for {
			n, err := brw.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWebSocketUpgradeEcho(t *testing.T) {
	up := wsUpstream(t)
	hs := newHarness(t, up.Listener.Addr().String(), "")
	conn, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(waitLimit))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, msg := range []string{"ping", "hello websocket"} {
		io.WriteString(conn, msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != msg {
			t.Fatalf("echo %q, want %q", got, msg)
		}
	}
	conn.Close()
	ts := hs.rec.waitTerminals(t, 1)
	if ts[0].Status != 101 || ts[0].Kind != events.KindPass {
		t.Fatalf("terminal: %+v", ts[0])
	}
}

// TestRedaction: secrets in request headers and the query never reach
// events, on a plaintext proxy and on one that terminates client TLS.
func TestRedaction(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			up, _ := echoUpstream(t, []byte(`{"ok":true}`))
			hs := newHarness(t, up.Listener.Addr().String(), `
  - name: hdrs
    proxy: web
    match: {path: /a*}
    actions:
      - {set_headers: {request: {X-Added: v}, response: {X-Resp: v}}}
      - {abort: {status: 418, headers: {X-Why: teapot}}}
  - name: mut
    proxy: web
    match: {path: /blob}
    actions: [{json_mutate: {set: {ok: false}}}]
`, harnessOpts{log: rulesLog(true, 4096), clientTLS: tlsOn})
			for _, p := range []string{"/a?token=SECRETQ", "/blob?password=SECRETQ2", "/pass?k=SECRETQ3"} {
				req, _ := http.NewRequest("GET", hs.url(p), nil)
				req.Header.Set("Authorization", "Bearer SECRETAUTH")
				req.Header.Set("Cookie", "session=SECRETCOOKIE")
				req.Header.Set("X-Api-Key", "SECRETKEY")
				req.Header.Set("X-Auth-Token", "SECRETTOKEN")
				resp, err := hs.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				readAll(t, resp)
			}
			for _, e := range hs.rec.waitTerminals(t, 3) {
				if (e.TLS != nil) != tlsOn {
					t.Fatalf("event tls %+v", e.TLS)
				}
			}
			all := eventsJSON(t, hs.rec.all())
			for _, s := range []string{"SECRET", "Authorization", "Cookie", "Bearer"} {
				if strings.Contains(all, s) {
					t.Fatalf("%q leaked into events: %s", s, all)
				}
			}
		})
	}
}

func TestServeConnAfterShutdownAndCtxCancel(t *testing.T) {
	up, _ := echoUpstream(t, nil)
	hs := newHarness(t, up.Listener.Addr().String(), "")

	// ctx cancel ends an idle connection.
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		hs.h.ServeConn(ctx, a, 999)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(waitLimit):
		t.Fatal("ServeConn did not return after ctx cancel")
	}
	b.SetReadDeadline(time.Now().Add(waitLimit))
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("conn not closed")
	}
	b.Close()

	hs.close()
	a, b = net.Pipe()
	done = make(chan struct{})
	go func() {
		hs.h.ServeConn(context.Background(), a, 1000)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitLimit):
		t.Fatal("ServeConn after Shutdown blocked")
	}
	b.SetReadDeadline(time.Now().Add(waitLimit))
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read after shutdown: %v", err)
	}
	b.Close()
	// Shutdown is idempotent.
	if err := hs.h.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
}

func TestShutdownGraceful(t *testing.T) {
	started := make(chan struct{}, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		time.Sleep(300 * time.Millisecond)
		io.WriteString(w, "done")
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "")
	type result struct {
		body string
		err  error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := hs.client.Get(hs.url("/slow"))
		if err != nil {
			res <- result{err: err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		res <- result{string(b), err}
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.h.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	r := <-res
	if r.err != nil || r.body != "done" {
		t.Fatalf("in-flight request: %q %v", r.body, r.err)
	}
}

func TestShutdownForcesInFlight(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	defer close(release)
	hs := newHarness(t, up.Listener.Addr().String(), "")
	errc := make(chan error, 1)
	go func() {
		resp, err := hs.client.Get(hs.url("/hang"))
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		errc <- err
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	err := hs.h.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown err = %v, want deadline exceeded", err)
	}
	if el := time.Since(t0); el > 5*time.Second {
		t.Fatalf("Shutdown took %v", el)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("client request succeeded after forced shutdown")
		}
	case <-time.After(waitLimit):
		t.Fatal("client still blocked")
	}
	ts := hs.rec.waitTerminals(t, 1)
	if ts[0].Status != 0 {
		t.Fatalf("terminal: %+v", ts[0])
	}
}

func TestNewRejectsBadEnv(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil env accepted")
	}
	if _, err := New(&adapter.Env{Spec: rules.ProxySpec{Upstream: "127.0.0.1:1"}}); err == nil {
		t.Fatal("env without callbacks accepted")
	}
	// "" is an upstream-less proxy (mock_test.go).
	for _, u := range []string{"nohost", "127.0.0.1", ":80"} {
		if h, err := New(testEnv(u)); err == nil {
			h.Shutdown(context.Background())
			t.Fatalf("upstream %q accepted", u)
		}
	}
}

func TestGoroutineBaseline(t *testing.T) {
	base := runtimeGoroutines()
	func() {
		blob := randBytes(t, 50_000)
		up, _ := echoUpstream(t, blob)
		ws := wsUpstream(t)
		hs := newHarness(t, up.Listener.Addr().String(), `
  - name: cut
    proxy: web
    match: {path: /cut}
    actions: [{truncate: {bytes: 100}}]
  - name: drop
    proxy: web
    match: {path: /drop}
    actions: [drop]
  - name: slowbody
    proxy: web
    match: {path: /slowbody}
    actions: [{delay_body: {after_bytes: 10, ms: 50}}]
`)
		for _, p := range []string{"/blob", "/cut", "/drop", "/slowbody", "/blob"} {
			resp, err := hs.client.Get(hs.url(p))
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
		// WebSocket through a second handler pointed at the ws upstream.
		hw := newHarness(t, ws.Listener.Addr().String(), "")
		conn, err := net.Dial("tcp", hw.addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		br := bufio.NewReader(conn)
		if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 101 {
			t.Fatalf("upgrade: %v", err)
		}
		hs.rec.waitTerminals(t, 5)
		// Shut down with the WebSocket still open: it is force-closed.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		hw.h.Shutdown(ctx)
		cancel()
		conn.Close()
		hw.close()
		hs.close()
		up.Close()
		ws.Close()
	}()
	waitGoroutines(t, base)
}

func BenchmarkPassThrough(b *testing.B) { benchPassThrough(b, harnessOpts{}) }

// The same exchange recorded into a capture without bodies, and into one
// with bodies at the default 64 KiB cap (the whole 4 KiB body is kept).
func BenchmarkCaptureHeadersOnly(b *testing.B) {
	benchPassThrough(b, harnessOpts{captures: benchCaptures(har.NewPolicy(false, 0, nil, nil))})
}

func BenchmarkCaptureBodies64K(b *testing.B) {
	benchPassThrough(b, harnessOpts{captures: benchCaptures(har.NewPolicy(true, 64<<10, nil, nil))})
}

func benchCaptures(p *har.Policy) *har.Manager {
	m := har.NewManager()
	m.Reconcile([]har.CaptureConfig{{Name: "c0", Proxy: "web", Enabled: true, MaxEntries: 1000, MaxBytes: 16 << 20, Policy: p}}, []string{"web"})
	return m
}

func benchPassThrough(b *testing.B, o harnessOpts) {
	body := bytes.Repeat([]byte("x"), 4096)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	}))
	defer up.Close()
	hs := newHarness(b, up.Listener.Addr().String(), "", o)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for b.Loop() {
		resp, err := hs.client.Get(hs.url("/bench"))
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// TestL4Wrapped reruns representative tests with client connections
// wrapped by l4.WrapConn (queued writes, background close), as in
// production.
func TestL4Wrapped(t *testing.T) {
	forceL4 = true
	defer func() { forceL4 = false }()
	for name, f := range map[string]func(*testing.T){
		"passthrough":    TestPassThroughByteIdentical,
		"keepalive":      TestKeepAliveReuse,
		"truncate":       TestTruncate,
		"delay_body":     TestDelayBody,
		"sse":            TestSSEStreamsUnbuffered,
		"websocket":      TestWebSocketUpgradeEcho,
		"drop":           TestDrop,
		"shutdown_force": TestShutdownForcesInFlight,
		"shutdown_grace": TestShutdownGraceful,
		"upstream_down":  TestUpstreamDown,
		"baseline":       TestGoroutineBaseline,
		"mid_body":       TestUpstreamDiesMidBody,
		"trunc_stall":    TestTruncateKnownLengthDoesNotWaitForUpstream,
		"trailers":       TestTrailersAndHopByHop,
		"otel":           TestOTelPropagation,
	} {
		t.Run(name, f)
	}
}

// TestHARWrapped reruns the transparency tests with every harness
// recording into captures: what the client sees must not change, and each
// capture must hold one valid entry per request with no body byte left
// reserved.
func TestHARWrapped(t *testing.T) {
	forceHAR = true
	defer func() { forceHAR = false }()
	for name, f := range map[string]func(*testing.T){
		"passthrough":       TestPassThroughByteIdentical,
		"keepalive":         TestKeepAliveReuse,
		"truncate":          TestTruncate,
		"delay_body":        TestDelayBody,
		"sse":               TestSSEStreamsUnbuffered,
		"websocket":         TestWebSocketUpgradeEcho,
		"drop":              TestDrop,
		"shutdown_force":    TestShutdownForcesInFlight,
		"shutdown_grace":    TestShutdownGraceful,
		"upstream_down":     TestUpstreamDown,
		"baseline":          TestGoroutineBaseline,
		"mid_body":          TestUpstreamDiesMidBody,
		"trunc_stall":       TestTruncateKnownLengthDoesNotWaitForUpstream,
		"trailers":          TestTrailersAndHopByHop,
		"expect_continue":   TestExpectContinueAndHTTP10,
		"mock_unread":       TestMockUnreadRequestBody,
		"abort_1xx":         TestAbortInformationalStatus,
		"abort_rate_limit":  TestAbortAndRateLimit,
		"retry_after":       TestRetryAfterRefaultAndHonoured,
		"rebinding":         TestRebindingHostRefused,
		"upstream_error":    TestUpstreamErrorFlag,
		"sse_flush":         TestSSEFlushPerEvent,
		"sse_client_gone":   TestSSEPassThroughClientGone,
		"delay_client_gone": TestClientGoneDuringDelay,
		"mock_client_gone":  TestMockClientGone,
		"mock_sse":          TestMockSSE,
		"upgrade_close":     TestUpgradeUpstreamCloseReachesClient,
		"early_hints":       TestUpstreamEarlyHintsForwarded,
		"otel":              TestOTelPropagation,
		"otel_answered":     TestOTelAnsweredBySnag,
	} {
		before := forcedHAR.Load()
		t.Run(name, f)
		if forcedHAR.Load() == before {
			t.Errorf("%s: no harness was checked", name)
		}
	}
}
