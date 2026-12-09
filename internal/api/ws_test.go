package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/events"
)

// wsFrame is any server frame.
type wsFrame struct {
	Type           string          `json:"type"`
	Event          *events.Event   `json:"event"`
	Stats          json.RawMessage `json:"stats"`
	Version        uint64          `json:"version"`
	Panic          bool            `json:"panic"`
	N              uint64          `json:"n"`
	PanicExpiresAt string          `json:"panic_expires_at"`
}

func (h *harness) dialWS(ctx context.Context, header http.Header) (*websocket.Conn, *http.Response, error) {
	if header == nil {
		header = http.Header{}
	}
	if header.Get("Authorization") == "" && header.Get("Cookie") == "" {
		header.Set("Authorization", "Bearer "+testToken)
	}
	return websocket.Dial(ctx, "ws://"+h.addr+"/v1/events", &websocket.DialOptions{
		HTTPHeader: header,
		HTTPClient: &http.Client{Transport: h.tr},
	})
}

// nextFrame reads frames until match returns true.
func nextFrame(t *testing.T, ctx context.Context, c *websocket.Conn, match func(wsFrame) bool) wsFrame {
	t.Helper()
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var f wsFrame
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatalf("frame %q: %v", data, err)
		}
		if match(f) {
			return f
		}
	}
}

func TestWebSocketFrames(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, http.Header{"Origin": {"http://" + h.addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()

	f := nextFrame(t, ctx, c, func(f wsFrame) bool { return true })
	if f.Type != "state" || f.Version != h.eng.Version() {
		t.Fatalf("first frame %+v", f)
	}
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "stats" && len(f.Stats) > 2 })
	// Periodic stats keep coming.
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "stats" })

	// A mutation produces a config event and a state frame.
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":true}`), http.StatusOK)
	ev := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "event" })
	if ev.Event == nil || ev.Event.Kind != events.KindConfig {
		t.Fatalf("event frame %+v", ev)
	}
	st := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	if !st.Panic {
		t.Errorf("state frame %+v", st)
	}
	expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)

	// Filter: only conn_open events from now on. The server swaps its
	// subscription asynchronously, so probe until a config event followed
	// by a connection yields only the conn_open, then assert once more.
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"filter","kind":"conn_open"}`)); err != nil {
		t.Fatal(err)
	}
	probe := func() (clean bool) {
		recent := h.eng.Bus().Recent(events.Query{Limit: 1})
		cut := recent[len(recent)-1].Seq
		expect(t, h.do(http.MethodPost, "/v1/panic", `{"on":false}`), http.StatusOK)
		conn, err := net.Dial("tcp", h.eng.Status()[0].Addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		clean = true
		for {
			got := nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "event" && f.Event.Seq > cut })
			if got.Event.Kind == events.KindConnOpen {
				return clean
			}
			clean = false
		}
	}
	for i := 0; !probe(); i++ {
		if i == 50 {
			t.Fatal("filter never took effect")
		}
	}
	if !probe() {
		t.Fatal("filtered stream delivered a config event")
	}
	// Version change shows up as a state frame.
	v := h.eng.Version()
	expect(t, h.do(http.MethodPost, "/v1/rules/slow/enable", nil), http.StatusOK)
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" && f.Version > v })

	// An invalid client message closes the stream with a policy violation.
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"bogus"}`)); err != nil {
		t.Fatal(err)
	}
	for {
		_, _, err := c.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("close: %v", err)
			}
			break
		}
	}
}

func TestWebSocketOversizedMessage(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	big := make([]byte, 8192)
	for i := range big {
		big[i] = 'a'
	}
	_ = c.Write(ctx, websocket.MessageText, big)
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if s := websocket.CloseStatus(err); s != websocket.StatusMessageTooBig && s != -1 {
				t.Fatalf("close status %v (%v)", s, err)
			}
			return
		}
	}
}

func TestWebSocketAuthAndOrigin(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	for _, origin := range []string{"http://evil.example", "https://" + h.addr, "null"} {
		_, res, err := h.dialWS(ctx, http.Header{"Origin": {origin}})
		if err == nil {
			t.Fatalf("origin %s accepted", origin)
		}
		if res == nil || res.StatusCode != http.StatusForbidden {
			t.Fatalf("origin %s: %v %v", origin, res, err)
		}
		if res.Header.Get("Content-Security-Policy") != ContentSecurityPolicy {
			t.Error("403 without CSP")
		}
	}
	_, res, err := h.dialWS(ctx, http.Header{"Authorization": {"Bearer wrong"}})
	if err == nil || res == nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %v %v", res, err)
	}
	// Cookie auth works for the upgrade without the CSRF header (browsers
	// cannot set it); Origin protects it. The session key travels in the
	// query.
	cookie := h.cookieLogin()
	c, _, err := h.dialWSURL(ctx, SessionKeyParam+"="+loginKey(cookie.Value), http.Header{"Cookie": {cookie.String()}, "Origin": {"http://" + h.addr}})
	if err != nil {
		t.Fatal(err)
	}
	c.Close(websocket.StatusNormalClosure, "")
	// Plain GET without upgrade.
	expect(t, h.do(http.MethodGet, "/v1/events", nil), http.StatusUpgradeRequired)
}

func TestWebSocketShutdown(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	done := make(chan error, 1)
	go func() {
		for {
			if _, _, err := c.Read(ctx); err != nil {
				done <- err
				return
			}
		}
	}()
	start := time.Now()
	h.shutdown()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	select {
	case err := <-done:
		if websocket.CloseStatus(err) != websocket.StatusGoingAway {
			t.Errorf("close: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("client not closed")
	}
	if _, _, err := h.dialWS(ctx, nil); err == nil {
		t.Error("dial after shutdown succeeded")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Error("dial after shutdown hung")
	}
}

func TestWebSocketBusClosed(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	h.eng.Close()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if websocket.CloseStatus(err) != websocket.StatusGoingAway {
				t.Errorf("close: %v", err)
			}
			break
		}
	}
	// Mutations on a closed engine answer 503.
	expect(t, h.do(http.MethodPost, "/v1/rules/slow/disable", nil), http.StatusServiceUnavailable)
	expect(t, h.do(http.MethodPost, "/v1/reset", nil), http.StatusServiceUnavailable)
}

func TestParseFilterMessage(t *testing.T) {
	f, err := parseFilterMessage(websocket.MessageText, []byte(`{"type":"filter","proxy":"db","rule":"r","kind":"fault"}`))
	if err != nil || f != (events.Filter{Proxy: "db", Rule: "r", Kind: "fault"}) {
		t.Fatalf("%+v %v", f, err)
	}
	for _, bad := range []string{`{"type":"filter","x":1}`, `{"type":"other"}`, `nope`, `{"type":"filter"} {}`} {
		if _, err := parseFilterMessage(websocket.MessageText, []byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := parseFilterMessage(websocket.MessageBinary, []byte(`{"type":"filter"}`)); err == nil {
		t.Error("binary accepted")
	}
}

func TestWebSocketShutdownStuckClient(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "state" })
	// The client stops reading, so the close handshake can never finish.
	h.tr.CloseIdleConnections()
	sctx, scancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer scancel()
	start := time.Now()
	err = h.srv.Shutdown(sctx)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestWebSocketPingKeepalive(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := h.dialWS(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	// The client keeps reading (which answers pings); the session stays up
	// across several ping intervals and keeps sending stats.
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		nextFrame(t, ctx, c, func(f wsFrame) bool { return f.Type == "stats" })
	}
}
