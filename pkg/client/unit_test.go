package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const unitToken = "unit-token-0123456789abcdef"

func TestParseBaseURL(t *testing.T) {
	ok := map[string]string{
		"http://127.0.0.1:8475":  "http://127.0.0.1:8475",
		"http://127.0.0.1:8475/": "http://127.0.0.1:8475",
		"127.0.0.1:8475":         "http://127.0.0.1:8475",
		"  HTTP://localhost:9 ":  "http://localhost:9",
		"http://[::1]:8475":      "http://[::1]:8475",
		"http://127.5.6.7":       "http://127.5.6.7",
		"localhost:1":            "http://localhost:1",
	}
	for in, want := range ok {
		u, err := parseBaseURL(in, false)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if u.String() != want {
			t.Errorf("%q: got %q, want %q", in, u, want)
		}
	}
	bad := map[string]string{
		"":                             "empty",
		"http://example.com:8475":      "non-loopback",
		"http://10.0.0.1:8475":         "non-loopback",
		"http://0.0.0.0:8475":          "non-loopback",
		"https://127.0.0.1:8475":       "scheme",
		"ftp://127.0.0.1:1":            "scheme",
		"ws://127.0.0.1:1":             "scheme",
		"http://u:p@127.0.0.1:1":       "credentials",
		"http://127.0.0.1:1/v1":        "path",
		"http://127.0.0.1:1/?x=1":      "query",
		"http://127.0.0.1:1#frag":      "fragment",
		"http://127.0.0.1:99999":       "port",
		"http://127.0.0.1:0":           "port",
		"http://:8475":                 "no host",
		"http://localhost.evil.com:80": "non-loopback",
	}
	for in, want := range bad {
		_, err := parseBaseURL(in, false)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want it to mention %q", in, err, want)
		}
	}
	for _, in := range []string{"http://example.com:8475", "https://snag.example.com", "http://10.0.0.1:1"} {
		if _, err := parseBaseURL(in, true); err != nil {
			t.Errorf("%q with allowRemote: %v", in, err)
		}
	}
	if _, err := New("http://example.com", unitToken); err == nil {
		t.Error("New accepted a remote host by default")
	}
	c, err := New("http://example.com", unitToken, WithAllowRemote())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestCheckToken(t *testing.T) {
	for _, tok := range []string{"", "has space", "line\nbreak", "tab\there", "nul\x00", "ünïcode", strings.Repeat("a", MaxTokenBytes+1)} {
		err := checkToken(tok)
		if err == nil {
			t.Errorf("token %q accepted", tok)
			continue
		}
		if tok != "" && strings.Contains(err.Error(), tok) {
			t.Errorf("error repeats the token: %v", err)
		}
	}
	if err := checkToken(unitToken); err != nil {
		t.Fatal(err)
	}
}

// A trace ID filter is sent: in the upgrade query of Events, in the
// filter message of SetFilter, and as trace_id of Log. A malformed one is
// refused before anything is sent.
func TestCheckFilterTraceID(t *testing.T) {
	const tid = "0af7651916cd43dd8448eb211c80319c"
	for _, bad := range []string{"0AF7651916CD43DD8448EB211C80319C", tid[:31], strings.Repeat("0", 32), tid + "0"} {
		if err := checkFilter(Filter{TraceID: bad}); err == nil {
			t.Errorf("trace ID %q accepted", bad)
		}
	}
	if err := checkFilter(Filter{TraceID: tid}); err != nil {
		t.Fatal(err)
	}
	queries, msgs := make(chan string, 4), make(chan string, 4)
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.RawQuery
		if r.URL.Path == "/v1/log" {
			w.Write([]byte(`{"events":[{"seq":1,"trace_id":"` + tid + `"},{"seq":2}]}`))
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		data, _ := json.Marshal(map[string]any{"type": "state", "version": 1})
		if c.Write(r.Context(), websocket.MessageText, data) != nil {
			return
		}
		_, data, err = c.Read(r.Context())
		if err == nil {
			msgs <- string(data)
		}
		c.Read(r.Context())
	})
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := c.Events(ctx, Filter{TraceID: tid})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if q := <-queries; q != "trace_id="+tid {
		t.Fatalf("upgrade query %q", q)
	}
	if err := s.SetFilter(ctx, Filter{TraceID: "nope"}); err == nil {
		t.Fatal("bad trace ID sent")
	}
	if err := s.SetFilter(ctx, Filter{Kind: KindPass, TraceID: tid}); err != nil {
		t.Fatal(err)
	}
	if m := <-msgs; m != `{"type":"filter","kind":"pass","trace_id":"`+tid+`"}` {
		t.Fatalf("filter message %s", m)
	}
	evs, err := c.Log(ctx, LogQuery{TraceID: tid})
	if err != nil {
		t.Fatal(err)
	}
	if q := <-queries; q != "trace_id="+tid || len(evs) != 1 || evs[0].Seq != 1 {
		t.Fatalf("log query %q, events %+v", q, evs)
	}
}

func TestMatchFilter(t *testing.T) {
	e := &Event{Kind: KindFault, Proxy: "db", Rule: "a", Applied: []Applied{{Rule: "a"}, {Rule: "b"}}, TraceID: "0af7651916cd43dd8448eb211c80319c"}
	cases := []struct {
		f    Filter
		want bool
	}{
		{Filter{}, true},
		{Filter{TraceID: "0af7651916cd43dd8448eb211c80319c"}, true},
		{Filter{TraceID: "1af7651916cd43dd8448eb211c80319c"}, false},
		{Filter{Proxy: "db"}, true},
		{Filter{Proxy: "x"}, false},
		{Filter{Kind: KindFault}, true},
		{Filter{Kind: KindPass}, false},
		{Filter{Rule: "a"}, true},
		{Filter{Rule: "b"}, true},
		{Filter{Rule: "c"}, false},
		{Filter{Proxy: "db", Kind: KindFault, Rule: "b"}, true},
	}
	for _, tc := range cases {
		if got := matchFilter(tc.f, e); got != tc.want {
			t.Errorf("%+v: got %v", tc.f, got)
		}
	}
}

// stubServer runs a loopback HTTP server for transport-level tests.
func stubServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestRedirectsNotFollowed(t *testing.T) {
	var followed atomic.Bool
	target := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
	})
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+unitToken {
			t.Errorf("Authorization header %q", r.Header.Get("Authorization"))
		}
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	})
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.State(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusFound {
		t.Fatalf("redirect: %v", err)
	}
	if followed.Load() {
		t.Fatal("redirect was followed")
	}
}

func TestNonJSONErrorBody(t *testing.T) {
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow\ndown\x00" + strings.Repeat("x", 1000)))
	})
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Stats(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusTooManyRequests || ae.RetryAfter != 3*time.Second {
		t.Fatalf("429: %#v", err)
	}
	if strings.ContainsAny(ae.Message, "\n\x00") || len(ae.Message) > maxErrorMessageLen+10 || !strings.HasPrefix(ae.Message, "slow down") {
		t.Fatalf("message %q", ae.Message)
	}

	empty := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c2, err := New(empty.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, err = c2.Stats(context.Background())
	if !errors.As(err, &ae) || ae.Message != "service unavailable" {
		t.Fatalf("empty body: %#v", err)
	}
}

func TestTimeoutAndDecodeErrors(t *testing.T) {
	block := make(chan struct{})
	slow := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	defer close(block)
	c, err := New(slow.URL, unitToken, WithTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if _, err := c.State(context.Background()); err == nil {
		t.Fatal("no timeout")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("timeout took %v", d)
	}

	garbage := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	})
	c2, err := New(garbage.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.State(context.Background()); err == nil || !strings.Contains(err.Error(), "decoding") {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := c2.State(nil); err == nil {
		t.Fatal("nil context accepted")
	}
}

func TestWithHTTPClient(t *testing.T) {
	var hits atomic.Int32
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"version":3,"seed":1,"panic":false,"proxies":[],"rules":[]}`))
	})
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}}
	c, err := New(srv.URL, unitToken, WithHTTPClient(hc))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()
	st, err := c.State(context.Background())
	if err != nil || st.Version != 3 || hits.Load() != 1 {
		t.Fatalf("state %+v %v", st, err)
	}
	if hc.CheckRedirect != nil || hc.Timeout != 0 {
		t.Fatal("the caller's http.Client was modified")
	}
	c.Close()
}
