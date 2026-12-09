package httpx

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestUpstreamErrorFlag: the terminal event carries upstream_error when
// the exchange with the upstream failed, also when a rule fired too, and
// never for snag's own decisions.
func TestUpstreamErrorFlag(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		hs := newHarness(t, closedAddr(t), "")
		resp, _, err := get(t, hs, "/x")
		if err != nil || resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("resp %v err %v", resp, err)
		}
		ts := hs.rec.waitTerminals(t, 1)
		if !ts[0].UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", ts[0])
		}
	})
	t.Run("unreachable with a fault", func(t *testing.T) {
		hs := newHarness(t, closedAddr(t), "  - {name: slow, proxy: web, actions: [{delay: {ms: 1}}]}\n")
		_, _, _ = get(t, hs, "/x")
		ts := hs.rec.waitTerminals(t, 1)
		if ts[0].Kind != "fault" || !ts[0].UpstreamError {
			t.Fatalf("terminal %+v, want a fault with upstream_error", ts[0])
		}
	})
	t.Run("reset mid body", func(t *testing.T) {
		addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
			c.Write(bytes.Repeat([]byte("a"), 100))
		})
		hs := newHarness(t, addr, "")
		_, _, _ = get(t, hs, "/mid")
		ts := hs.rec.waitTerminals(t, 1)
		if !ts[0].UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", ts[0])
		}
	})
	t.Run("malformed response", func(t *testing.T) {
		addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) { io.WriteString(c, "NOT HTTP\r\n\r\n") })
		hs := newHarness(t, addr, "")
		_, _, _ = get(t, hs, "/bad")
		if ts := hs.rec.waitTerminals(t, 1); !ts[0].UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", ts[0])
		}
	})

	// A request body does not change the verdict when the upstream is the
	// one that failed.
	postSet := func(t *testing.T, hs *harness) {
		t.Helper()
		resp, err := hs.client.Post(hs.url("/post"), "text/plain", strings.NewReader(strings.Repeat("b", 64<<10)))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status %d, want 502", resp.StatusCode)
		}
		ts := hs.rec.waitTerminals(t, 1)
		if !ts[0].UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", ts[0])
		}
		if errs := hs.rec.errors(); len(errs) == 0 || !strings.HasPrefix(errs[0].Detail, "upstream:") {
			t.Fatalf("error events %+v, want an upstream error", errs)
		}
	}
	t.Run("post to unreachable", func(t *testing.T) {
		postSet(t, newHarness(t, closedAddr(t), ""))
	})
	t.Run("post to upstream that resets after the head", func(t *testing.T) {
		addr := rawUpstream(t, func(c net.Conn, _ *bufio.Reader) {
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
		})
		postSet(t, newHarness(t, addr, ""))
	})

	notSet := func(t *testing.T, hs *harness, path string, host string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, hs.url(path), nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		resp, err := hs.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		hs.rec.waitTerminals(t, 1)
		time.Sleep(20 * time.Millisecond)
		for _, e := range hs.rec.all() {
			if e.UpstreamError {
				t.Fatalf("event %+v has upstream_error", e)
			}
		}
	}
	t.Run("abort 502 fault", func(t *testing.T) {
		up, _ := bodyUpstream(t, []byte("ok"), "{}")
		hs := newHarness(t, up.Listener.Addr().String(), "  - {name: bad, proxy: web, actions: [{abort: {status: 502}}]}\n")
		notSet(t, hs, "/x", "")
	})
	t.Run("mutate over cap", func(t *testing.T) {
		big := bytes.Repeat([]byte(" "), MaxMutateBytes+10)
		big[0] = '{'
		big[len(big)-1] = '}'
		hs := newHarness(t, jsonUpstream(t, big), "  - {name: mut, proxy: web, actions: [{json_mutate: {set: {a: 1}}}]}\n")
		notSet(t, hs, "/", "")
		if len(hs.rec.errors()) == 0 {
			t.Fatal("over-cap mutate should still report its error event")
		}
	})
	t.Run("refused host", func(t *testing.T) {
		up, _ := bodyUpstream(t, []byte("ok"), "{}")
		hs := newHarness(t, up.Listener.Addr().String(), "")
		notSet(t, hs, "/x", "rebind.example.com")
	})
	t.Run("plain pass", func(t *testing.T) {
		up, _ := bodyUpstream(t, []byte("ok"), "{}")
		hs := newHarness(t, up.Listener.Addr().String(), "")
		notSet(t, hs, "/x", "")
	})
	t.Run("malformed client body", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			io.WriteString(w, "ok")
		}))
		t.Cleanup(up.Close)
		hs := newHarness(t, up.Listener.Addr().String(), "")
		c, err := net.Dial("tcp", hs.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(waitLimit))
		// The chunk size line "ZZZ" is not hexadecimal.
		io.WriteString(c, "POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nZZZ\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d, want 400", resp.StatusCode)
		}
		ts := hs.rec.waitTerminals(t, 1)
		if ts[0].Status != http.StatusBadRequest {
			t.Fatalf("terminal %+v, want status 400", ts[0])
		}
		time.Sleep(20 * time.Millisecond)
		for _, e := range hs.rec.all() {
			if e.UpstreamError || strings.HasPrefix(e.Detail, "upstream") {
				t.Fatalf("event %+v blames the upstream", e)
			}
		}
	})
}
