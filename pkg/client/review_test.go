package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// leakCheck fails the test if goroutines started during it are still
// running shortly after it ends. Register it first so it runs last.
func leakCheck(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("goroutine leak: %d before, %d after\n%s", before, runtime.NumGoroutine(), buf)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

// wsStub is a loopback WebSocket server for /v1/events. It sends a state
// frame on connect, then writes every frame pushed to out until the test
// ends or a nil frame is pushed, which closes the stream with 1001. It
// records the raw query of each upgrade request in queries and the client
// messages in msgs (when there is room), but applies no filter.
type wsStub struct {
	srv     *httptest.Server
	out     chan any
	queries chan string
	msgs    chan string
}

func newWSStub(t *testing.T) *wsStub {
	t.Helper()
	st := &wsStub{out: make(chan any, 64), queries: make(chan string, 16), msgs: make(chan string, 16)}
	done := make(chan struct{})
	st.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case st.queries <- r.URL.RawQuery:
		default:
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		readerDone := make(chan struct{})
		defer func() {
			cancel()
			_ = c.CloseNow()
			<-readerDone
		}()
		go func() {
			defer close(readerDone)
			defer cancel()
			for {
				_, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				select {
				case st.msgs <- string(data):
				default:
				}
			}
		}()
		write := func(v any) bool {
			data, _ := json.Marshal(v)
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return c.Write(wctx, websocket.MessageText, data) == nil
		}
		if !write(map[string]any{"type": "state", "version": 1}) {
			return
		}
		for {
			select {
			case v := <-st.out:
				if v == nil {
					_ = c.Close(websocket.StatusGoingAway, "bye")
					return
				}
				if !write(v) {
					return
				}
			case <-ctx.Done():
				return
			case <-done:
				return
			}
		}
	}))
	t.Cleanup(func() {
		close(done)
		st.srv.Close()
	})
	return st
}

func eventFrame(kind, proxy string) map[string]any {
	return map[string]any{"type": "event", "event": map[string]any{"kind": kind, "proxy": proxy}}
}

// untilMarker reads frames until a state frame with the given version,
// returning the event kinds seen before it.
func untilMarker(t *testing.T, s *Stream, version uint64) []string {
	t.Helper()
	var kinds []string
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case f, ok := <-s.Frames():
			if !ok {
				t.Fatalf("stream ended: %v", s.Err())
			}
			if f.Type == FrameState && f.Version == version {
				return kinds
			}
			if f.Type == FrameEvent {
				kinds = append(kinds, f.Event.Kind)
			}
		case <-timer.C:
			t.Fatalf("no state marker %d", version)
		}
	}
}

// The client filters event frames itself, so a server that ignores (or
// has not yet applied) the filter cannot deliver non-matching events.
func TestStreamLocalFilter(t *testing.T) {
	leakCheck(t)
	st := newWSStub(t)
	c, err := New(st.srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := c.Events(ctx, Filter{Kind: KindPass})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	st.out <- eventFrame(KindFault, "a")
	st.out <- eventFrame(KindPass, "a")
	st.out <- eventFrame(KindConnOpen, "a")
	st.out <- map[string]any{"type": "future-frame-type"}
	st.out <- map[string]any{"type": "state", "version": 2}
	if got := untilMarker(t, s, 2); len(got) != 1 || got[0] != KindPass {
		t.Fatalf("events delivered with filter kind=pass: %v", got)
	}

	if err := s.SetFilter(ctx, Filter{Kind: KindFault}); err != nil {
		t.Fatal(err)
	}
	st.out <- eventFrame(KindPass, "a")
	st.out <- eventFrame(KindFault, "a")
	st.out <- map[string]any{"type": "state", "version": 3}
	if got := untilMarker(t, s, 3); len(got) != 1 || got[0] != KindFault {
		t.Fatalf("events delivered with filter kind=fault: %v", got)
	}
}

// Events sends the initial filter as query parameters of the upgrade
// request, so the server applies it from the first event, and sends no
// filter message for it; SetFilter still sends one.
func TestEventsFilterInQuery(t *testing.T) {
	leakCheck(t)
	st := newWSStub(t)
	c, err := New(st.srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	s, err := c.Events(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if q := <-st.queries; q != "" {
		t.Errorf("zero filter: query %q", q)
	}
	s.Close()

	f := Filter{Proxy: "p&q=1 x", Rule: "r", Kind: KindFault}
	s, err = c.Events(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q, err := url.ParseQuery(<-st.queries)
	if err != nil {
		t.Fatal(err)
	}
	if len(q) != 3 || q.Get("proxy") != f.Proxy || q.Get("rule") != f.Rule || q.Get("kind") != f.Kind {
		t.Fatalf("query %v for filter %+v", q, f)
	}
	// Only Rule set: only rule is sent.
	s2, err := c.Events(ctx, Filter{Rule: "only"})
	if err != nil {
		t.Fatal(err)
	}
	if q := <-st.queries; q != "rule=only" {
		t.Errorf("rule-only filter: query %q", q)
	}
	s2.Close()

	// The first message the server sees on the stream is SetFilter's.
	if err := s.SetFilter(ctx, Filter{Kind: KindPass}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-st.msgs:
		if m != `{"type":"filter","kind":"pass"}` {
			t.Fatalf("first client message %s", m)
		}
	case <-ctx.Done():
		t.Fatal("SetFilter message not received")
	}
}

// A stream that the server ends must release its context watcher even if
// the caller never calls Close (with a context that is not a standard
// cancelable one, the watcher is a goroutine).
func TestStreamEndReleasesContextWatcher(t *testing.T) {
	leakCheck(t)
	st := newWSStub(t)
	c, err := New(st.srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := opaqueCtx{Context: context.Background(), done: make(chan struct{})}
	defer close(ctx.done)
	s, err := c.Events(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	st.out <- nil // server closes with 1001
	for range s.Frames() {
	}
	if !errors.Is(s.Err(), ErrServerClosed) {
		t.Fatalf("Err: %v", s.Err())
	}
	s.mu.Lock()
	stop := s.stopWatch
	s.mu.Unlock()
	if stop != nil && stop() {
		t.Fatal("context watcher still registered after the stream ended")
	}
}

// opaqueCtx hides the standard cancelation machinery from
// context.AfterFunc, which then has to start a goroutine.
type opaqueCtx struct {
	context.Context
	done chan struct{}
}

func (c opaqueCtx) Done() <-chan struct{} { return c.done }

func (c opaqueCtx) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func TestEventsDialRedirectNotFollowed(t *testing.T) {
	leakCheck(t)
	var followed atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/events", http.StatusFound)
	}))
	defer srv.Close()
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Events(context.Background(), Filter{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusFound {
		t.Fatalf("redirected dial: %v", err)
	}
	if followed.Load() {
		t.Fatal("WebSocket dial followed a redirect")
	}
}

// Error text from the server is shown in terminals and the TUI: control
// characters (escape sequences, bidi overrides, newlines) are removed from
// every field, including JSON ones that echo request input.
func TestAPIErrorSanitized(t *testing.T) {
	leakCheck(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		fmt.Fprint(w, `{"error":"bad \u001b[2J\nthing","field":"a\u001b]0;x\u0007b",`+
			`"errors":[{"field":"x‮.y","error":"m\u001b[31msg"}]}`)
	}))
	defer srv.Close()
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.State(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("error %v", err)
	}
	all := ae.Error() + ae.Message + ae.Field + ae.Errors[0].Field + ae.Errors[0].Message
	if strings.ContainsAny(all, "\x1b\x07\n‮") {
		t.Fatalf("control characters kept: %q", all)
	}
	if ae.Message != "bad [2J thing" || ae.Field != "a]0;xb" || ae.Errors[0].Field != "x.y" {
		t.Fatalf("sanitized %+v", ae)
	}
}

// The token must not appear however the client value is formatted,
// including a dereferenced Client (where String is not used).
func TestTokenNotFormatted(t *testing.T) {
	c, err := New("http://127.0.0.1:8475", unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, s := range []string{
		fmt.Sprintf("%v %+v %#v", *c, *c, *c),
		fmt.Sprintf("%v %+v %#v", c, c, c),
		fmt.Sprintf("%+v", struct{ C Client }{*c}),
	} {
		if strings.Contains(s, unitToken) {
			t.Fatalf("token printed: %s", s)
		}
	}
}

func TestLoopbackOnlyDial(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:80", "127.9.9.9:1", "[::1]:8475"} {
		if err := loopbackOnly("tcp", addr, nil); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"192.0.2.1:80", "[2001:db8::1]:80", "0.0.0.0:80", "localhost:80", "garbage"} {
		if err := loopbackOnly("tcp", addr, nil); err == nil {
			t.Fatalf("%s accepted", addr)
		}
	}
}

func FuzzParseBaseURL(f *testing.F) {
	for _, s := range []string{
		"http://127.0.0.1:8475", "127.0.0.1:8475", "localhost:1", "[::1]:8475",
		"https://example.com", "http://user@127.0.0.1", "http://127.0.0.1/x?y#z",
		"http://[::ffff:127.0.0.1]:1", "http://0x7f.1:80", "ws://127.0.0.1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := parseBaseURL(raw, false)
		if err != nil {
			return
		}
		if u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("%q -> %q", raw, u)
		}
		if h := u.Hostname(); h != "localhost" && !strings.EqualFold(h, "localhost") {
			if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
				t.Fatalf("%q -> non-loopback host %q", raw, h)
			}
		}
	})
}

// The default transport itself refuses non-loopback addresses, whatever a
// host name resolved to. Control runs before connect: nothing is sent.
func TestDefaultTransportLoopbackOnly(t *testing.T) {
	c, err := New("http://localhost:8475", unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tr, ok := c.hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.hc.Transport)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "192.0.2.1:80")
	if err == nil {
		conn.Close()
		t.Fatal("non-loopback dial allowed")
	}
	if !strings.Contains(err.Error(), "refusing to dial") {
		t.Fatalf("dial error: %v", err)
	}

	remote, err := New("http://192.0.2.1:8475", unitToken, WithAllowRemote())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if remote.hc.Transport.(*http.Transport).DialContext == nil {
		t.Fatal("no dialer")
	}
}
