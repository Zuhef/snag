package httpx

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zuhef/snag/internal/events"
)

// rawGet sends one GET with the given raw Host header line (omitted when
// host is "-") and returns the response.
func rawGet(t *testing.T, addr, proto, host string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	req := "GET /secret " + proto + "\r\n"
	if host != "-" {
		req += "Host: " + host + "\r\n"
	}
	req += "Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("Host %q: %v", host, err)
	}
	readAll(t, resp)
	return resp
}

func countingUpstream(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("SECRET"))
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), &hits
}

// TestRebindingHostRefused: a DNS-rebinding page reaches the loopback
// listener with its own host name in Host. Such requests must not reach
// the upstream, whose own Host checks snag would otherwise defeat.
func TestRebindingHostRefused(t *testing.T) {
	up, hits := countingUpstream(t)
	hs := newHarness(t, up, "")
	_, port, _ := net.SplitHostPort(hs.addr)
	for _, host := range []string{
		"evil.example:" + port,
		"evil.example",
		"127.0.0.1.evil.example:" + port,
		"localhost.evil.example:" + port,
		"attacker.test.:" + port,
		"0x7f000001:" + port,
	} {
		resp := rawGet(t, hs.addr, "HTTP/1.1", host)
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status %d, want 421", host, resp.StatusCode)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("upstream saw %d requests with a foreign Host", n)
	}
	errs := hs.rec.errors()
	if len(errs) == 0 || !strings.Contains(errs[0].Detail, "allow_remote") {
		t.Fatalf("want an error event naming allow_remote, got %+v", errs)
	}
	for _, e := range hs.rec.terminals() {
		if e.Kind != events.KindPass || e.Status != http.StatusMisdirectedRequest {
			t.Fatalf("terminal event %+v, want pass with status 421", e)
		}
	}
}

// TestLoopbackHostsAccepted: loopback names, IP literals (which cannot be
// rebound) and requests without Host keep working.
func TestLoopbackHostsAccepted(t *testing.T) {
	up, hits := countingUpstream(t)
	hs := newHarness(t, up, "")
	_, port, _ := net.SplitHostPort(hs.addr)
	cases := []struct{ proto, host string }{
		{"HTTP/1.1", "127.0.0.1:" + port},
		{"HTTP/1.1", "localhost:" + port},
		{"HTTP/1.1", "LOCALHOST:" + port},
		{"HTTP/1.1", "localhost"},
		{"HTTP/1.1", "localhost.:" + port},
		{"HTTP/1.1", "app.localhost:" + port},
		{"HTTP/1.1", "[::1]:" + port},
		{"HTTP/1.1", "[::1]"},
		{"HTTP/1.1", "127.0.0.2:9999"},
		{"HTTP/1.1", "192.168.1.10:" + port},
		{"HTTP/1.0", "-"},
	}
	for _, c := range cases {
		resp := rawGet(t, hs.addr, c.proto, c.host)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Host %q: status %d, want 200", c.host, resp.StatusCode)
		}
	}
	if n := hits.Load(); n != int64(len(cases)) {
		t.Fatalf("upstream saw %d requests, want %d", n, len(cases))
	}
}

// TestAllowRemoteAcceptsAnyHost: allow_remote: true is the opt-out for
// proxies reached by other host names.
func TestAllowRemoteAcceptsAnyHost(t *testing.T) {
	up, hits := countingUpstream(t)
	hs := newHarness(t, up, "", harnessOpts{allowRemote: true})
	resp := rawGet(t, hs.addr, "HTTP/1.1", "api.dev.test:8080")
	if resp.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("status %d, upstream hits %d; want 200 and 1", resp.StatusCode, hits.Load())
	}
}

func TestHostAllowedTable(t *testing.T) {
	ok := []string{"", "127.0.0.1", "127.0.0.1:80", "10.0.0.1:1", "[::1]:8080", "[::1]", "::1",
		"localhost", "LocalHost:1", "localhost.", "localhost.:9", "a.localhost", "a.b.localhost.:1", "[localhost]:1"}
	bad := []string{"evil.example", "evil.example:80", "127.0.0.1.evil.example", "localhost.evil.example:1",
		"localhostx", "xlocalhost:1", "evil.localhost.example", "[evil.example]:1", "0x7f000001", "2130706433x",
		"localhost..", "[fe80::1%25eth0]:1", "attacker.test."}
	for _, h := range ok {
		if !hostAllowed(h) {
			t.Errorf("hostAllowed(%q) = false, want true", h)
		}
	}
	for _, h := range bad {
		if hostAllowed(h) {
			t.Errorf("hostAllowed(%q) = true, want false", h)
		}
	}
}
