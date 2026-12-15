package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// TestNewRefusesTerminateWithoutConfig: a proxy that terminates client TLS
// never starts without a server TLS config, so it cannot serve plaintext.
func TestNewRefusesTerminateWithoutConfig(t *testing.T) {
	for _, upstream := range []string{"127.0.0.1:1", ""} {
		env := testEnv(upstream)
		env.Spec.TLS = &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: []string{"localhost"}}
		if h, err := New(env); err == nil || !strings.Contains(err.Error(), "tls.client") {
			if h != nil {
				h.Shutdown(t.Context())
			}
			t.Fatalf("upstream %q: New without ClientTLS: %v", upstream, err)
		}
		env.ClientTLS = &tls.Config{MinVersion: tls.VersionTLS12}
		h, err := New(env)
		if err != nil {
			t.Fatalf("upstream %q: New with ClientTLS: %v", upstream, err)
		}
		h.Shutdown(t.Context())
	}
}

// testCertNames are the names of the proxy certificate of a clientTLS
// harness.
var testCertNames = []string{"api.test", "127.0.0.1"}

// testCert is a throwaway self-signed ECDSA P-256 certificate for names.
func testCert(t testing.TB, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "snag test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// serverTLS is a server config shaped like the one snag serves for an
// http proxy, with a throwaway certificate for testCertNames, and a pool
// that trusts it.
func serverTLS(t testing.TB) (*tls.Config, *x509.CertPool) {
	cert := testCert(t, testCertNames...)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{"http/1.1"},
		GetConfigForClient: adapter.HelloHook,
	}, pool
}

// halfHello is the start of a ClientHello record: a TLS server reads the
// record header and then waits for the rest.
var halfHello = []byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03}

// waitServed waits until n ServeConn calls returned.
func (hs *harness) waitServed(t testing.TB, n int64) {
	t.Helper()
	for deadline := time.Now().Add(45 * time.Second); hs.served.Load() < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d connections served", hs.served.Load(), n)
		}
	}
}

// handshakeErrors waits until the one connection the test made was
// served and returns the error events.
func (hs *harness) handshakeErrors(t testing.TB) []events.Event {
	t.Helper()
	hs.waitServed(t, 1)
	return hs.rec.errors()
}

// dialRaw opens a plain TCP connection to the harness.
func dialRaw(t testing.TB, hs *harness) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", hs.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(time.Minute))
	return c
}

// recConn records the bytes a TLS client reads, so a test can see the
// record types the server sent.
type recConn struct {
	net.Conn
	mu sync.Mutex
	b  []byte
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.b = append(c.b, p[:n]...)
	c.mu.Unlock()
	return n, err
}

// alerts counts the alert records (content type 21) received. Under TLS
// 1.2 an alert sent after the handshake keeps its record type.
func (c *recConn) alerts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for b := c.b; len(b) >= 5; {
		l := 5 + (int(b[3])<<8 | int(b[4]))
		if len(b) < l {
			break
		}
		if b[0] == 21 {
			n++
		}
		b = b[l:]
	}
	return n
}

// dialTLS12 opens a TLS 1.2 connection to the harness over a recConn.
func dialTLS12(t testing.TB, hs *harness) (*tls.Conn, *recConn) {
	t.Helper()
	rc := &recConn{Conn: dialRaw(t, hs)}
	tc := tls.Client(rc, &tls.Config{RootCAs: hs.pool, ServerName: "api.test", MaxVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc, rc
}

// getOn sends GET path on c and reads the response head.
func getOn(t testing.TB, c net.Conn, path string, extra string) (*http.Response, error) {
	t.Helper()
	if _, err := io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\n"+extra+"\r\n"); err != nil {
		t.Fatal(err)
	}
	return http.ReadResponse(bufio.NewReader(c), nil)
}

// TestTLSGet: requests over client TLS reach the upstream, and their pass
// and fault events carry the connection's TLS session; plaintext proxies
// have none.
func TestTLSGet(t *testing.T) {
	up, s := bodyUpstream(t, []byte("hello"), "")
	const rule = `
  - name: a
    proxy: web
    match: {path: /abort}
    actions: [{abort: {status: 503}}]
`
	hs := newHarness(t, up.Listener.Addr().String(), rule, harnessOpts{clientTLS: true})
	resp, body := hs.mockGet(t, "GET", "/cl")
	if resp.StatusCode != 200 || body != "hello" || resp.TLS == nil {
		t.Fatalf("GET /cl: %d %q", resp.StatusCode, body)
	}
	if r, _ := s.last(t); r.Header.Get("X-Forwarded-Proto") != "" {
		t.Fatalf("snag added X-Forwarded-Proto: %v", r.Header)
	}
	named := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: hs.pool, ServerName: "api.test", NextProtos: []string{"h2", "http/1.1"}}}}
	defer named.CloseIdleConnections()
	resp, err := named.Get(hs.url("/abort"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("GET /abort: %d", resp.StatusCode)
	}
	ts := hs.rec.waitTerminals(t, 2)
	if e := ts[0]; e.Kind != events.KindPass || e.TLS == nil || *e.TLS != (events.TLSInfo{Version: "1.3"}) {
		t.Fatalf("pass event %+v tls %+v", e, e.TLS)
	}
	if e := ts[1]; e.Kind != events.KindFault || e.TLS == nil || *e.TLS != (events.TLSInfo{Version: "1.3", ALPN: "http/1.1", SNI: "api.test"}) {
		t.Fatalf("fault event %+v tls %+v", e, e.TLS)
	}

	plain := newHarness(t, up.Listener.Addr().String(), rule)
	plain.mockGet(t, "GET", "/cl")
	plain.mockGet(t, "GET", "/abort")
	for _, e := range plain.rec.waitTerminals(t, 2) {
		if e.TLS != nil {
			t.Fatalf("plaintext event has tls: %+v", e.TLS)
		}
	}
}

// TestTLSKeepAliveConcurrent: concurrent requests over several TLS
// connections share each connection's session info.
func TestTLSKeepAliveConcurrent(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("hello"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				resp, err := hs.client.Get(hs.url("/cl"))
				if err != nil {
					t.Error(err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	for _, e := range hs.rec.waitTerminals(t, 40) {
		if e.TLS == nil || e.TLS.Version != "1.3" {
			t.Fatalf("event %+v", e)
		}
	}
}

// TestTLSMockOnly: an http proxy without an upstream terminates TLS and
// answers from its mock routes.
func TestTLSMockOnly(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: ok}]}]}", "", "")
	hs := newMockHarness(t, "", rs, harnessOpts{clientTLS: true})
	resp, body := hs.mockGet(t, "GET", "/x")
	if resp.StatusCode != 200 || body != "ok" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Mock != "a" || e.TLS == nil {
		t.Fatalf("event %+v", e)
	}
}

// TestTLSPlaintextRequest: a plaintext HTTP request on a TLS port gets
// net/http's 400 and one error event.
func TestTLSPlaintextRequest(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	got, _ := io.ReadAll(c)
	if string(got) != "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n" {
		t.Fatalf("reply %q", got)
	}
	errs := hs.handshakeErrors(t)
	if len(errs) != 1 || errs[0].Detail != "client TLS handshake failed: not TLS" || errs[0].ConnID != 1 || errs[0].ReqID != 0 {
		t.Fatalf("error events %+v", errs)
	}
	if ts := hs.rec.terminals(); len(ts) != 0 {
		t.Fatalf("terminal events %+v", ts)
	}
}

// TestTLSProbesNoEvent: a connection that sends nothing and closes, at
// once or after a while, is a port probe: no error event.
func TestTLSProbesNoEvent(t *testing.T) {
	for _, wait := range []time.Duration{0, time.Second} {
		t.Run(wait.String(), func(t *testing.T) {
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
			c := dialRaw(t, hs)
			time.Sleep(wait)
			c.Close()
			if errs := hs.handshakeErrors(t); len(errs) != 0 {
				t.Fatalf("error events %+v", errs)
			}
		})
	}
}

// TestTLSHalfHelloThenClose: a client that sent part of a ClientHello and
// hung up gets one error event.
func TestTLSHalfHelloThenClose(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	c.Write(halfHello)
	c.Close()
	errs := hs.handshakeErrors(t)
	if len(errs) != 1 || errs[0].Detail != "client TLS handshake failed: connection closed" {
		t.Fatalf("error events %+v", errs)
	}
}

// TestTLSHandshakeRefused: a client that does not trust the certificate,
// and an h2-only client, fail the handshake with one classified event
// that carries no TLS library text.
func TestTLSHandshakeRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		cfg    func(pool *x509.CertPool) *tls.Config
		detail string
	}{
		{"untrusted", func(*x509.CertPool) *tls.Config { return &tls.Config{ServerName: "api.test"} },
			"client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=api.test)"},
		{"untrusted tls1.2", func(*x509.CertPool) *tls.Config {
			return &tls.Config{ServerName: "api.test", MaxVersion: tls.VersionTLS12}
		}, "client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=api.test)"},
		{"h2 only", func(p *x509.CertPool) *tls.Config {
			return &tls.Config{RootCAs: p, ServerName: "127.0.0.1", NextProtos: []string{"h2"}}
		},
			"client TLS handshake failed: no common application protocol (ALPN)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
			tc := tls.Client(dialRaw(t, hs), c.cfg(hs.pool))
			if err := tc.Handshake(); err == nil {
				t.Fatal("handshake succeeded")
			}
			tc.Close()
			errs := hs.handshakeErrors(t)
			if len(errs) != 1 || errs[0].Detail != c.detail || errs[0].ConnID != 1 || errs[0].ReqID != 0 {
				t.Fatalf("error events %+v", errs)
			}
			if d := errs[0].Detail; strings.Contains(d, "tls:") || strings.Contains(d, "remote error") {
				t.Fatalf("detail has TLS library text: %q", d)
			}
		})
	}
}

// TestTLSHostCheck: over TLS a Host equal to a DNS cert name passes the
// DNS rebinding guard; over plaintext it does not.
func TestTLSHostCheck(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true})
	plain := newHarness(t, up.Listener.Addr().String(), "")
	for _, c := range []struct {
		hs   *harness
		host string
		want int
	}{
		{hs, "api.test", 200},
		{hs, "API.Test:8443", 200},
		{hs, "localhost", 200},
		{hs, "127.0.0.1", 200},
		{hs, "other.test", 421},
		{hs, "api.test.evil", 421},
		{plain, "api.test", 421},
	} {
		if resp, _ := c.hs.mockGet(t, "GET", "/cl", "Host", c.host); resp.StatusCode != c.want {
			t.Errorf("%s Host %q: %d, want %d", c.hs.scheme, c.host, resp.StatusCode, c.want)
		}
	}
}

// TestTLSStripsHSTS: a terminating proxy removes Strict-Transport-Security
// and Alt-Svc from upstream responses, also on 101, before rule actions,
// so a set_headers rule can put them back.
func TestTLSStripsHSTS(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nStrict-Transport-Security: max-age=9\r\nAlt-Svc: h3=\":443\"\r\n\r\n")
			brw.Flush()
			io.Copy(io.Discard, brw)
			return
		}
		if r.URL.Path == "/103" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.Header().Set("Alt-Svc", `h3=":443"`)
			w.Header().Set("Link", "</a.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.Header().Set("X-Keep", "1")
		io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	const rule = `
  - name: re
    proxy: web
    match: {path: /re}
    actions: [{set_headers: {response: {Strict-Transport-Security: max-age=1}}}]
`
	hs := newHarness(t, up.Listener.Addr().String(), rule, harnessOpts{clientTLS: true})
	resp, _ := hs.mockGet(t, "GET", "/x")
	if resp.Header.Get("Strict-Transport-Security") != "" || resp.Header.Get("Alt-Svc") != "" || resp.Header.Get("X-Keep") != "1" {
		t.Fatalf("TLS headers %v", resp.Header)
	}
	resp, _ = hs.mockGet(t, "GET", "/re")
	if resp.Header.Get("Strict-Transport-Security") != "max-age=1" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("rule headers %v", resp.Header)
	}
	tc := tls.Client(dialRaw(t, hs), &tls.Config{RootCAs: hs.pool, ServerName: "api.test"})
	resp, err := getOn(t, tc, "/ws", "Upgrade: websocket\r\nConnection: Upgrade\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Strict-Transport-Security") != "" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("101 %d %v", resp.StatusCode, resp.Header)
	}
	tc.Close()
	// Informational responses bypass the response hook.
	tc = tls.Client(dialRaw(t, hs), &tls.Config{RootCAs: hs.pool, ServerName: "api.test"})
	resp, err = getOn(t, tc, "/103", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 103 || resp.Header.Get("Link") == "" || resp.Header.Get("Strict-Transport-Security") != "" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("103 %d %v", resp.StatusCode, resp.Header)
	}
	tc.Close()

	plain := newHarness(t, up.Listener.Addr().String(), "")
	resp, _ = plain.mockGet(t, "GET", "/x")
	if resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("Alt-Svc") == "" {
		t.Fatalf("plaintext headers %v", resp.Header)
	}
}

// TestTLSMockKeepsHSTS: headers a mock reply is configured with are the
// user's, not the upstream's: they stay.
func TestTLSMockKeepsHSTS(t *testing.T) {
	rs := mockRS(t, "", "{routes: [{name: a, responses: [{body: ok, headers: {Strict-Transport-Security: max-age=5}}]}]}", "", "")
	hs := newMockHarness(t, "", rs, harnessOpts{clientTLS: true})
	if resp, _ := hs.mockGet(t, "GET", "/x"); resp.Header.Get("Strict-Transport-Security") != "max-age=5" {
		t.Fatalf("headers %v", resp.Header)
	}
}

// TestTLSXForwardedProto: a set_headers rule can tell the upstream the
// client used https.
func TestTLSXForwardedProto(t *testing.T) {
	up, s := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), `
  - name: xfp
    proxy: web
    actions: [{set_headers: {request: {X-Forwarded-Proto: https}}}]
`, harnessOpts{clientTLS: true})
	hs.mockGet(t, "GET", "/cl")
	if r, _ := s.last(t); r.Header.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("upstream headers %v", r.Header)
	}
}

// TestTLSWebSocket: an upgraded connection relays over TLS.
func TestTLSWebSocket(t *testing.T) {
	up := wsUpstream(t)
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true})
	tc := tls.Client(dialRaw(t, hs), &tls.Config{RootCAs: hs.pool, ServerName: "api.test"})
	io.WriteString(tc, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	for _, msg := range []string{"ping", "hello websocket"} {
		io.WriteString(tc, msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
			t.Fatalf("echo %q %v", got, err)
		}
	}
	tc.Close()
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Status != 101 || e.TLS == nil {
		t.Fatalf("terminal %+v", e)
	}
}

// TestTLSDropResets: drop over TLS resets the connection without a
// close_notify, with or without L4 wrapping, as plaintext drop does.
func TestTLSDropResets(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run("l4="+strconv.FormatBool(wrap)+"/"+tls.VersionName(v), func(t *testing.T) {
				up, s := bodyUpstream(t, []byte("ok"), "")
				hs := newHarness(t, up.Listener.Addr().String(), `
  - name: gone
    proxy: web
    actions: [drop]
`, harnessOpts{clientTLS: true, wrapL4: wrap})
				rc := &recConn{Conn: dialRaw(t, hs)}
				tc := tls.Client(rc, &tls.Config{RootCAs: hs.pool, ServerName: "api.test", MaxVersion: v})
				_, err := getOn(t, tc, "/x", "")
				if !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("err = %v, want connection reset", err)
				}
				if n := rc.alerts(); n != 0 {
					t.Fatalf("%d alert records", n)
				}
				if e := hs.rec.waitTerminals(t, 1)[0]; e.Action != "drop" || e.TLS == nil {
					t.Fatalf("event %+v", e)
				}
				if s.count() != 0 {
					t.Fatal("dropped request reached upstream")
				}
			})
		}
	}
}

// TestTLSAbortDeliversCut: a truncate without fix_length and an SSE end:
// abort deliver every byte up to the cut over TLS, even to a client that
// reads late with a small receive buffer, and then end the connection
// without a close_notify, so a client reading Content-Length or chunked
// framing sees an unexpected EOF. Plaintext gets the same bytes.
func TestTLSAbortDeliversCut(t *testing.T) {
	body := []byte(strings.Repeat("x", 8<<20))
	bodyUp, _ := bodyUpstream(t, body, "")
	sseUp := sseUpstream(t, staticStream(numbered(5)...))
	for _, c := range []struct {
		name, up, rule, path, want string
	}{
		{"truncate", bodyUp.Listener.Addr().String(), "    actions: [{truncate: {fraction: 0.5}}]\n", "/cl", strings.Repeat("x", 4<<20)},
		{"sse abort", addrOf(sseUp), "    actions:\n      - sse_truncate: {after_events: 1, end: abort}\n", "/s", "data: 1\n\n"},
	} {
		for _, wrap := range []bool{false, true} {
			t.Run(c.name+"/l4="+strconv.FormatBool(wrap), func(t *testing.T) {
				rule := "  - name: r\n    proxy: web\n" + c.rule
				for _, useTLS := range []bool{true, false} {
					hs := newHarness(t, c.up, rule, harnessOpts{clientTLS: useTLS, wrapL4: wrap})
					raw := dialRaw(t, hs)
					raw.(*net.TCPConn).SetReadBuffer(64 << 10)
					rc := &recConn{Conn: raw}
					var conn net.Conn = rc
					if useTLS {
						tc := tls.Client(rc, &tls.Config{RootCAs: hs.pool, ServerName: "api.test", MaxVersion: tls.VersionTLS12})
						if err := tc.Handshake(); err != nil {
							t.Fatal(err)
						}
						conn = tc
					}
					resp, err := getOn(t, conn, c.path, "")
					if err != nil {
						t.Fatal(err)
					}
					// A late reader: snag finishes writing long before the
					// client drains its buffers.
					time.Sleep(time.Second)
					got, err := io.ReadAll(resp.Body)
					if len(got) != len(c.want) || string(got) != c.want || !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatalf("tls=%v: got %d of %d bytes, err %v; want the cut and an unexpected EOF", useTLS, len(got), len(c.want), err)
					}
					if n := rc.alerts(); useTLS && n != 0 {
						t.Fatalf("%d alert records", n)
					}
				}
			})
		}
	}
}

// TestTLSCloseNotify: a connection snag closes after a complete response
// ends with a close_notify, so the client reads a clean end.
func TestTLSCloseNotify(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("hello"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true})
	tc, rc := dialTLS12(t, hs)
	br := bufio.NewReader(tc)
	io.WriteString(tc, "GET /cl HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); string(b) != "hello" || err != nil {
		t.Fatalf("body %q %v", b, err)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after response: %v, want io.EOF", err)
	}
	if n := rc.alerts(); n != 1 {
		t.Fatalf("%d alert records, want 1 close_notify", n)
	}
}

// TestTLSShutdownStalledHandshake: Shutdown does not wait for a client
// stalled in the handshake, which is tracked while it lasts.
func TestTLSShutdownStalledHandshake(t *testing.T) {
	hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true})
	c := dialRaw(t, hs)
	c.Write(halfHello)
	h := hs.h.(*handler)
	for deadline := time.Now().Add(waitLimit); ; time.Sleep(time.Millisecond) {
		h.mu.Lock()
		n := len(h.conns)
		h.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("handshaking connection not tracked")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := hs.h.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Shutdown took %v", d)
	}
	if errs := hs.handshakeErrors(t); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestTLSHAR: HAR entries of a TLS proxy have https URLs.
func TestTLSHAR(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	m := har.NewManager()
	m.Reconcile([]har.CaptureConfig{{Name: "c", Proxy: "*", Enabled: true, MaxEntries: 10, MaxBytes: 1 << 20, Policy: har.NewPolicy(false, 0, nil, nil)}}, []string{"web"})
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true, captures: m})
	hs.mockGet(t, "GET", "/cl?q=1")
	hs.rec.waitTerminals(t, 1)
	if e := harEntries(t, m, "c", 1)[0]; e.Request.URL != "https://"+hs.addr+"/cl?q=1" {
		t.Fatalf("URL %q", e.Request.URL)
	}
}

// TestTLSOTel: the span exported for a TLS request says url.scheme https.
func TestTLSOTel(t *testing.T) {
	bodies := make(chan []byte, 4)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- b
	}))
	t.Cleanup(recv.Close)
	up := newTraceUpstream(t)
	hs := newHarness(t, up.addr, "", harnessOpts{rs: otelRS(t, up.addr, "{}", ""), clientTLS: true})
	ev := hs.send(t, http.Header{})
	if ev.TraceID == "" || ev.TLS == nil {
		t.Fatalf("event %+v", ev)
	}
	ev.Proxy, ev.Protocol = "web", "http" // the engine's Emit stamps these
	x := otel.NewExporter(otel.ExporterOptions{})
	x.Reconfigure(&otel.Settings{Endpoint: recv.URL, BatchTimeout: time.Minute, MaxQueueSpans: 16})
	x.Start()
	x.Offer(&ev)
	x.Shutdown(t.Context()) // flushes the queued span
	var b []byte
	select {
	case b = <-bodies:
	default:
		t.Fatal("the receiver got no request")
	}
	// The KeyValue as protobuf: key "url.scheme" (field 1), then the
	// AnyValue (field 2) holding the string "https" (its field 1).
	if !bytes.Contains(b, []byte("\x0a\x0aurl.scheme\x12\x07\x0a\x05https")) {
		t.Fatalf("exported span has no url.scheme https: %q", b)
	}
}

// TestTLSLongSSE: a response streaming longer than the handshake limit
// and the header timeout is not cut: no conn deadline is left over.
func TestTLSLongSSE(t *testing.T) {
	t.Parallel()
	const n = 40
	up := sseUpstream(t, func(_ http.ResponseWriter, r *http.Request, send func(string)) {
		for i := range n {
			send("data: " + strconv.Itoa(i+1) + "\n\n")
			select {
			case <-time.After(time.Second):
			case <-r.Context().Done():
				return
			}
		}
	})
	hs := newHarness(t, addrOf(up), "", harnessOpts{clientTLS: true})
	_, body, err := getBody(t, hs, "/s")
	if err != nil || strings.Count(body, "data: ") != n {
		t.Fatalf("%d events, err %v", strings.Count(body, "data: "), err)
	}
}

// TestTLSL4Latency: latency on every hop of the handshake still fits the
// handshake limit.
func TestTLSL4Latency(t *testing.T) {
	t.Parallel()
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true,
		l4: l4.Params{Up: l4.DirParams{LatencyMS: 6000}, Down: l4.DirParams{LatencyMS: 6000}}})
	resp, body := hs.mockGet(t, "GET", "/cl")
	if resp.StatusCode != 200 || body != "ok" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestTLSL4Bandwidth: bandwidth at its 1 kbps minimum (125 bytes/s) in
// direction down lets a current client's handshake finish within the
// limit (a flight of about 1.8 KB with one certificate takes about 15 s).
func TestTLSL4Bandwidth(t *testing.T) {
	t.Parallel()
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true,
		l4: l4.Params{Down: l4.DirParams{BandwidthKbps: 1}}})
	rc := &recConn{Conn: dialRaw(t, hs)}
	start := time.Now()
	tc := tls.Client(rc, &tls.Config{RootCAs: hs.pool, ServerName: "api.test"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	n := len(rc.b)
	rc.mu.Unlock()
	t.Logf("server flight %d bytes in %v", n, time.Since(start))
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestTLSHandshakeTimeout: a handshake that does not finish within the
// limit gives one timeout event, marked when an L4 fault was active; a
// silent client gives none, and neither does a connection the L4 stall
// timeout ended first (the manager reports that one).
func TestTLSHandshakeTimeout(t *testing.T) {
	t.Parallel()
	stall := l4.DirParams{Stall: l4.StallParams{Enabled: true}}
	for _, c := range []struct {
		name   string
		l4     l4.Params
		send   []byte
		detail string // "" for no event
	}{
		{"half hello", l4.Params{}, halfHello, "client TLS handshake failed: timeout"},
		{"silent", l4.Params{}, nil, ""},
		{"stalled hello", l4.Params{Up: stall}, halfHello, "client TLS handshake failed: timeout (an L4 fault was active on this connection)"},
		{"stall timeout", l4.Params{Up: l4.DirParams{Stall: l4.StallParams{Enabled: true, CloseAfterMS: 1000}}}, halfHello, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: true, l4: c.l4})
			conn := dialRaw(t, hs)
			start := time.Now()
			conn.Write(c.send)
			io.Copy(io.Discard, conn) // until snag closes
			errs := hs.handshakeErrors(t)
			if c.detail == "" {
				if len(errs) != 0 {
					t.Fatalf("error events %+v", errs)
				}
				return
			}
			if len(errs) != 1 || errs[0].Detail != c.detail {
				t.Fatalf("error events %+v", errs)
			}
			if d := time.Since(start); d < adapter.ClientHandshakeLimit-time.Second {
				t.Fatalf("closed after %v", d)
			}
		})
	}
}

// TestTLSShutdownStalledIdle: Shutdown is not held up by the close_notify
// of an idle TLS connection whose client side an L4 stall has stopped.
func TestTLSShutdownStalledIdle(t *testing.T) {
	up, _ := bodyUpstream(t, []byte("ok"), "")
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{clientTLS: true,
		l4: l4.Params{Down: l4.DirParams{Stall: l4.StallParams{Enabled: true, AfterMS: 1500}}}})
	tc, _ := dialTLS12(t, hs)
	defer tc.Close()
	resp, err := getOn(t, tc, "/cl", "")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	time.Sleep(2 * time.Second) // the connection is idle and the stall is on
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if err := hs.h.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Shutdown took %v", d)
	}
}

// TestTLSRequestErrorEvent: a request's error events (an upstream that
// cannot be reached, a refused Host) carry the connection's TLS session
// over TLS and none over plaintext.
func TestTLSRequestErrorEvent(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		hs := newHarness(t, "127.0.0.1:1", "", harnessOpts{clientTLS: useTLS})
		if resp, _ := hs.mockGet(t, "GET", "/x"); resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("tls=%v: dial failure answered %d", useTLS, resp.StatusCode)
		}
		if resp, _ := hs.mockGet(t, "GET", "/x", "Host", "evil.example"); resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("tls=%v: foreign Host answered %d", useTLS, resp.StatusCode)
		}
		hs.rec.waitTerminals(t, 2)
		errs := hs.rec.errors()
		if len(errs) != 2 {
			t.Fatalf("tls=%v: error events %+v", useTLS, errs)
		}
		for _, e := range errs {
			if e.ReqID == 0 || (e.TLS != nil) != useTLS || useTLS && e.TLS.Version == "" {
				t.Fatalf("tls=%v: error event %+v tls %+v", useTLS, e, e.TLS)
			}
		}
	}
}
