package client

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// localhostStub serves /v1/state and /v1/events on 127.0.0.1 only, as
// "snag up --api localhost:P" does (net.Listen binds the first IPv4
// address of a host name), and records the Host headers it sees.
func localhostStub(t *testing.T) (srv *httptest.Server, hosts func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host)
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/state":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":7}`))
		case "/v1/events":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			data, _ := json.Marshal(map[string]any{"type": "state", "version": 7})
			if c.Write(r.Context(), websocket.MessageText, data) != nil {
				return
			}
			for {
				if _, _, err := c.Read(r.Context()); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// dialTrace records name lookups and connect addresses of one request.
type dialTrace struct {
	mu       sync.Mutex
	lookups  []string
	connects []string
}

func (d *dialTrace) ctx(parent context.Context) context.Context {
	return httptrace.WithClientTrace(parent, &httptrace.ClientTrace{
		DNSStart: func(i httptrace.DNSStartInfo) {
			d.mu.Lock()
			d.lookups = append(d.lookups, i.Host)
			d.mu.Unlock()
		},
		ConnectStart: func(_, addr string) {
			d.mu.Lock()
			d.connects = append(d.connects, addr)
			d.mu.Unlock()
		},
	})
}

func (d *dialTrace) check(t *testing.T, want string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.lookups) != 0 {
		t.Errorf("localhost was resolved (lookups %q); it must be dialled as 127.0.0.1, where snag binds it", d.lookups)
	}
	if len(d.connects) == 0 {
		t.Errorf("no connection was traced")
	}
	for _, a := range d.connects {
		if a != want {
			t.Errorf("connected to %s, want %s", a, want)
		}
	}
}

// A client given "localhost" must connect to 127.0.0.1, the only address
// snag binds for "localhost", and never resolve the name: on dual-stack
// hosts Go dials ::1 first, where another local user could listen on the
// same port and collect the bearer token. The Host header still says
// localhost, which the API accepts.
func TestLocalhostDialsIPv4Loopback(t *testing.T) {
	leakCheck(t)
	srv, hosts := localhostStub(t)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	for _, opts := range [][]Option{nil, {WithAllowRemote()}} {
		hostsToTry := []string{"localhost", "LocalHost"}
		if len(opts) > 0 {
			hostsToTry = append(hostsToTry, "localhost.") // only WithAllowRemote accepts the trailing dot
		}
		for _, host := range hostsToTry {
			base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
			c, err := New(base, unitToken, opts...)
			if err != nil {
				t.Fatal(err)
			}
			if c.BaseURL() != base {
				t.Errorf("BaseURL %q, want %q", c.BaseURL(), base)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			before := len(hosts())

			var rest dialTrace
			st, err := c.State(rest.ctx(ctx))
			if err != nil {
				t.Fatalf("%s: State: %v", base, err)
			}
			if st.Version != 7 {
				t.Errorf("State version %d", st.Version)
			}
			rest.check(t, want)

			var ws dialTrace
			s, err := c.Events(ws.ctx(ctx), Filter{})
			if err != nil {
				t.Fatalf("%s: Events: %v", base, err)
			}
			ws.check(t, want)
			_ = s.Close()
			cancel()
			_ = c.Close()

			for _, h := range hosts()[before:] {
				if h != net.JoinHostPort(host, strconv.Itoa(port)) {
					t.Errorf("server saw Host %q", h)
				}
			}
		}
	}
}

// With a squatter on [::1] at snag's port, a localhost client still talks
// to snag on 127.0.0.1. Skipped where IPv6 loopback is unavailable.
func TestLocalhostIgnoresIPv6Squatter(t *testing.T) {
	leakCheck(t)
	srv, _ := localhostStub(t)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	sq, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("cannot listen on [::1]:%d: %v", port, err)
	}
	got := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := sq.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		got <- string(buf[:n])
	}()
	defer func() { sq.Close(); <-done }()

	c, err := New((&url.URL{Scheme: "http", Host: net.JoinHostPort("localhost", strconv.Itoa(port))}).String(), unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.State(ctx); err != nil {
		t.Fatalf("State: %v", err)
	}
	select {
	case req := <-got:
		t.Fatalf("squatter on [::1] received a request:\n%s", req)
	default:
	}
}
