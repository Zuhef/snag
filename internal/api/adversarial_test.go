package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/events"
)

// Square brackets are IPv6 literal syntax: "[localhost]:port" and
// "[127.0.0.1]:port" are not among the Host values the API allows (docs/API.md),
// and with AllowRemote a bracketed IPv4 literal is no IP literal either.
func TestHostBracketsOnlyForIPv6(t *testing.T) {
	for _, c := range []struct {
		port, host string
		remote     bool
		want       bool
	}{
		{"8475", "127.0.0.1:8475", false, true},
		{"8475", "localhost:8475", false, true},
		{"8475", "[::1]:8475", false, true},
		{"8475", "[localhost]:8475", false, false},
		{"8475", "[127.0.0.1]:8475", false, false},
		{"8475", "[LocalHost]:8475", false, false},
		{"8475", "[::1]:8475", true, true},
		{"8475", "192.0.2.7:8475", true, true},
		{"8475", "[2001:db8::1]:8475", true, true},
		{"8475", "[192.0.2.7]:8475", true, false},
		{"8475", "[localhost]:8475", true, false},
		{"80", "localhost", false, true},
		{"80", "[::1]", false, true},
		{"80", "[localhost]", false, false},
		{"80", "[127.0.0.1]", false, false},
		{"80", "[192.0.2.7]", true, false},
	} {
		s := &Server{port: c.port, opts: Options{AllowRemote: c.remote}}
		if got := s.hostAllowed(c.host); got != c.want {
			t.Errorf("port %s remote %v Host %q: allowed %v, want %v", c.port, c.remote, c.host, got, c.want)
		}
	}

	h := newHarness(t)
	_, port, _ := net.SplitHostPort(h.addr)
	for _, host := range []string{"[localhost]:" + port, "[127.0.0.1]:" + port} {
		res := h.rawRequest(fmt.Sprintf("GET /v1/state HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\nConnection: close\n\n", host, testToken))
		if res.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status %d, want 421", host, res.StatusCode)
		}
	}
}

// wsReader reads every frame of c into a channel until the connection
// ends; the channel is then closed.
func wsReader(ctx context.Context, c *websocket.Conn) <-chan wsFrame {
	out := make(chan wsFrame, 64)
	go func() {
		defer close(out)
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var f wsFrame
			if json.Unmarshal(data, &f) != nil {
				continue
			}
			select {
			case out <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// Filter swaps racing with concurrent publishers: whatever moment each
// swap happens at, every event published after the dial that matches
// every filter in use arrives exactly once, in Seq order. Each burst is
// smaller than a subscriber buffer and the test waits for it to arrive
// before the next, so no drop is legitimate.
func TestWebSocketSwapConcurrentPublish(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	c, _, err := h.dialWSQuery(ctx, "kind=probe")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	frames := wsReader(ctx, c)
	for f := range frames {
		if f.Type == "state" {
			break
		}
	}
	filters := []string{
		`{"type":"filter","rule":"r"}`,
		`{"type":"filter","proxy":"p","kind":"probe"}`,
		`{"type":"filter"}`,
		`{"type":"filter","proxy":"p","rule":"r"}`,
		`{"type":"filter","kind":"probe"}`,
	}
	const (
		bursts     = 20
		publishers = 4
		perPub     = 100
	)
	var lastSeen uint64
	for b := range bursts {
		var wg sync.WaitGroup
		stop := make(chan struct{})
		swapDone := make(chan error, 1)
		go func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					swapDone <- nil
					return
				default:
				}
				if err := c.Write(ctx, websocket.MessageText, []byte(filters[(b+i)%len(filters)])); err != nil {
					swapDone <- err
					return
				}
			}
		}()
		for p := range publishers {
			wg.Go(func() {
				for i := range perPub {
					bus.Publish(events.Event{Kind: "probe", Proxy: "p", Rule: "r", Detail: fmt.Sprintf("b%d-p%d-%d", b, p, i)})
				}
			})
		}
		wg.Wait()
		close(stop)
		if err := <-swapDone; err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{}
		for p := range publishers {
			for i := range perPub {
				want[fmt.Sprintf("b%d-p%d-%d", b, p, i)] = true
			}
		}
		for len(want) > 0 {
			var f wsFrame
			var ok bool
			select {
			case f, ok = <-frames:
			case <-ctx.Done():
				t.Fatalf("burst %d: %d events never arrived", b, len(want))
			}
			if !ok {
				t.Fatalf("burst %d: stream ended", b)
			}
			switch f.Type {
			case "dropped":
				t.Fatalf("burst %d: %d events dropped", b, f.N)
			case "event":
				if f.Event.Seq <= lastSeen {
					t.Fatalf("burst %d: seq %d after %d (duplicate or reordered)", b, f.Event.Seq, lastSeen)
				}
				lastSeen = f.Event.Seq
				if !want[f.Event.Detail] {
					t.Fatalf("burst %d: unexpected event %q", b, f.Event.Detail)
				}
				delete(want, f.Event.Detail)
			}
		}
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// swapStorm writes filter messages to c until ctx is done or a write
// fails, publishing an event after each.
func swapStorm(ctx context.Context, c *websocket.Conn, bus *events.Bus) {
	msgs := []string{`{"type":"filter","proxy":"a"}`, `{"type":"filter","proxy":"b"}`, `{"type":"filter"}`}
	proxies := []string{"a", "b"}
	for i := 0; ctx.Err() == nil; i++ {
		if c.Write(ctx, websocket.MessageText, []byte(msgs[i%len(msgs)])) != nil {
			return
		}
		bus.Publish(events.Event{Kind: "probe", Proxy: proxies[i%len(proxies)]})
	}
}

// waitSlots waits until no WebSocket slot is held.
func waitSlots(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(s.wsSlots) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d WebSocket slots still held", len(s.wsSlots))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A client that vanishes in the middle of a swap storm releases its slot,
// its subscription and every goroutine (the harness checks goroutines).
func TestWebSocketAbortMidSwap(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	for range 20 {
		c, _, err := h.dialWSQuery(ctx, "proxy=a")
		if err != nil {
			t.Fatal(err)
		}
		sctx, scancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Go(func() { swapStorm(sctx, c, bus) })
		// Read a little, so the server is mid-stream, then drop the TCP
		// connection without a close handshake.
		for range 5 {
			if _, _, err := c.Read(ctx); err != nil {
				break
			}
		}
		_ = c.CloseNow()
		scancel()
		wg.Wait()
	}
	waitSlots(t, h.srv)
}

// Shutdown while several sessions are mid swap storm: every session gets
// a going-away close, Shutdown returns in time and nothing is left
// running.
func TestWebSocketShutdownMidSwap(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bus := h.eng.Bus()
	const n = 8
	var wg sync.WaitGroup
	closeStatus := make(chan websocket.StatusCode, n)
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	for range n {
		c, _, err := h.dialWSQuery(ctx, "kind=probe")
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseNow()
		wg.Go(func() { swapStorm(sctx, c, bus) })
		wg.Go(func() {
			for {
				if _, _, err := c.Read(ctx); err != nil {
					closeStatus <- websocket.CloseStatus(err)
					return
				}
			}
		})
	}
	sdctx, sdcancel := context.WithTimeout(ctx, 4*time.Second)
	defer sdcancel()
	start := time.Now()
	// The clients keep reading, so every close handshake completes and
	// Shutdown is graceful.
	if err := h.srv.Shutdown(sdctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	for range n {
		select {
		case st := <-closeStatus:
			if st != websocket.StatusGoingAway {
				t.Errorf("close status %v", st)
			}
		case <-ctx.Done():
			t.Fatal("a session never ended")
		}
	}
	scancel()
	wg.Wait()
	waitSlots(t, h.srv)
}

// Many concurrent upgrades with query filters: at most MaxWebSockets are
// served, the others get 503 before the upgrade, and every slot comes back.
func TestWebSocketCapConcurrentDials(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const n = 3 * MaxWebSockets
	var (
		mu      sync.Mutex
		conns   []*websocket.Conn
		refused int
		other   []string
	)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			c, res, err := h.dialWSQuery(ctx, "proxy="+url.QueryEscape(fmt.Sprintf("p-%d", i))+"&kind=fault")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				conns = append(conns, c)
			case res != nil && res.StatusCode == http.StatusServiceUnavailable:
				refused++
			default:
				other = append(other, fmt.Sprint(err))
			}
		})
	}
	close(start)
	wg.Wait()
	if len(other) > 0 {
		t.Fatalf("unexpected dial failures: %v", other)
	}
	if len(conns) > MaxWebSockets || len(conns)+refused != n || len(conns) == 0 {
		t.Fatalf("%d served, %d refused of %d", len(conns), refused, n)
	}
	for _, c := range conns {
		c.Close(websocket.StatusNormalClosure, "")
	}
	waitSlots(t, h.srv)
	c, _, err := h.dialWSQuery(ctx, "")
	if err != nil {
		t.Fatalf("dial after the burst: %v", err)
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// Filter values with control characters, NUL, CRLF and invalid UTF-8 are
// opaque bytes: accepted when short enough, compared exactly, never
// echoed. The 128-byte limit counts bytes, not runes.
func TestWebSocketQueryFilterOddBytes(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	odd := "\x00\r\nSet-Cookie: x=1\xff<script>"
	c, _, err := h.dialWSQuery(ctx, "proxy="+url.QueryEscape(odd))
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: "probe", Proxy: odd[:len(odd)-1], Detail: "near-miss"})
	bus.Publish(events.Event{Kind: "probe", Proxy: odd, Detail: "hit"})
	f := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "event" })
	if f.Event.Detail != "hit" {
		t.Fatalf("got %q", f.Event.Detail)
	}
	c.Close(websocket.StatusNormalClosure, "")

	// 32 four-byte runes are exactly 128 bytes; one more is too long.
	rune4 := "\U0001F600"
	c2, _, err := h.dialWSQuery(ctx, "rule="+url.QueryEscape(strings.Repeat(rune4, 32)))
	if err != nil {
		t.Fatalf("128 bytes refused: %v", err)
	}
	c2.Close(websocket.StatusNormalClosure, "")
	_, res, err := h.dialWSQuery(ctx, "rule="+url.QueryEscape(strings.Repeat(rune4, 33)))
	if err == nil || res == nil || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("132 bytes: %v %v", res, err)
	}
	var body ErrorBody
	_ = json.NewDecoder(res.Body).Decode(&body)
	if body.Field != FilterParamRule || strings.Contains(body.Error, rune4) {
		t.Fatalf("error body %+v", body)
	}
	// A query near MaxHeaderBytes is refused cleanly, not with a 5xx.
	_, res, err = h.dialWSQuery(ctx, strings.Repeat("x=1&", 15000))
	if err == nil || res == nil || (res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusRequestHeaderFieldsTooLarge) {
		t.Fatalf("huge query: %v %v", res, err)
	}
	waitSlots(t, h.srv)
}

// Any web page the user visits can fire GET /auth?t=<guess> as an image,
// script or fetch. Browsers mark those requests with Sec-Fetch-Dest and
// Sec-Fetch-Mode (which pages cannot forge), and they must not drain the
// /auth limiter: otherwise a page left open keeps the dashboard login
// blocked for as long as it likes. The login link is opened as a page.
func TestAuthSubresourceRequestsDoNotLockOutLogin(t *testing.T) {
	h := newHarness(t)
	for _, hdr := range []map[string]string{
		{"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Dest": "script", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-site"},
		{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Mode": "no-cors"},
	} {
		for range authFailBurst + 5 {
			opts := []reqOpt{noAuth()}
			for k, v := range hdr {
				opts = append(opts, withHeader(k, v))
			}
			r := h.do(http.MethodGet, "/auth?t=guess-guess-guess", nil, opts...)
			expect(t, r, http.StatusForbidden)
			if len(r.header.Values("Set-Cookie")) != 0 {
				t.Fatalf("%v: cookie set", hdr)
			}
			// Not even the right token is accepted that way.
			r = h.do(http.MethodGet, "/auth?t="+testToken, nil, opts...)
			expect(t, r, http.StatusForbidden)
			if len(r.header.Values("Set-Cookie")) != 0 {
				t.Fatalf("%v: cookie set for the right token", hdr)
			}
		}
	}
	// The login link opened as a page still works.
	r := h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth(),
		withHeader("Sec-Fetch-Dest", "document"), withHeader("Sec-Fetch-Mode", "navigate"), withHeader("Sec-Fetch-Site", "none"))
	expect(t, r, http.StatusSeeOther)
	// Clients that send no Sec-Fetch headers are unaffected.
	expect(t, h.do(http.MethodGet, "/auth?t="+testToken, nil, noAuth()), http.StatusSeeOther)
}

// Concurrent wrong tokens cannot get more guesses checked than the bucket
// holds: with the clock frozen (no refill), at most authFailBurst wrong
// tokens are compared per channel however many requests race.
func TestFailLimiterConcurrentGuesses(t *testing.T) {
	h := newHarness(t)
	frozen := time.Now()
	for _, l := range []*failLimiter{h.srv.bearerLimiter, h.srv.authLimiter} {
		l.mu.Lock()
		l.now = func() time.Time { return frozen }
		l.mu.Unlock()
	}
	for _, c := range []struct {
		name   string
		target string
		header string
	}{
		{"bearer", "/v1/state", "Bearer wrong-token-wrong-token-xx"},
		{"auth", "/auth?t=wrong-token-wrong-token-xx", ""},
	} {
		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			counts = map[int]int{}
		)
		start := make(chan struct{})
		for range 2000 {
			wg.Go(func() {
				<-start
				req := httptest.NewRequest(http.MethodGet, c.target, nil)
				req.Host = h.addr
				if c.header != "" {
					req.Header.Set("Authorization", c.header)
				}
				rec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(rec, req)
				mu.Lock()
				counts[rec.Code]++
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()
		if counts[http.StatusUnauthorized] != authFailBurst || counts[http.StatusTooManyRequests] != 2000-authFailBurst {
			t.Errorf("%s: %v, want %d checked and the rest throttled", c.name, counts, authFailBurst)
		}
	}
}
