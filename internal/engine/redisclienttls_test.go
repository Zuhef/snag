package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

const redisTLSProxy = `proxies:
  - {name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: %q, tls: {client: terminate, cert_names: [cache.test, 127.0.0.1]}}
`

// redisTLSServer is a server TLS config shaped like the one snag serves
// for a redis proxy (no ALPN), with a leaf for cache.test and 127.0.0.1
// issued by a throwaway ECDSA P-256 CA. It returns the config, a pool
// holding the CA and the CA's PEM.
func redisTLSServer(t testing.TB) (*tls.Config, *x509.CertPool, []byte) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := key(), key()
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "snag test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cache.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"cache.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		Certificates:       []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
		GetConfigForClient: adapter.HelloHook,
	}, pool, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

// redisTLSRig is a redisRig whose proxy terminates client TLS in front of
// upstream. dials counts the upstream connections opened; logs holds the
// handler's debug log.
type redisTLSRig struct {
	*redisRig
	pool  *x509.CertPool
	caPEM []byte
	dials atomic.Int64
	logMu sync.Mutex
	logs  bytes.Buffer
}

func newRedisTLSRig(t *testing.T, upstream, ruleYAML string) *redisTLSRig {
	t.Helper()
	return newRedisTLSRigUp(t, upstream, ruleYAML, nil)
}

// newRedisTLSRigUp is newRedisTLSRig with upTLS as the upstream TLS config.
func newRedisTLSRigUp(t *testing.T, upstream, ruleYAML string, upTLS *tls.Config) *redisTLSRig {
	t.Helper()
	doc := fmt.Sprintf("seed: 11\n"+redisTLSProxy, upstream)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := &redisTLSRig{redisRig: &redisRig{t: t}}
	r.rs.Store(rs)
	r.log.Store(&cfg.Log)
	var serverTLS *tls.Config
	serverTLS, r.pool, r.caPEM = redisTLSServer(t)
	h, err := newRedisHandler(&adapter.Env{
		Spec:    cfg.Proxies[0],
		RuleSet: r.rs.Load,
		Log:     func() rules.LogConfig { return *r.log.Load() },
		Emit: func(e events.Event) {
			r.mu.Lock()
			r.evs = append(r.evs, e)
			r.mu.Unlock()
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			r.dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream)
		},
		NextReqID:   func() uint64 { return r.reqs.Add(1) },
		ClientTLS:   serverTLS,
		UpstreamTLS: upTLS,
		Logger:      slog.New(slog.NewTextHandler(lockedWriter{&r.logMu, &r.logs}, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	r.h = h.(*redisHandler)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.h.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	return r
}

// debugLog returns the handler's debug log so far.
func (r *redisTLSRig) debugLog() string {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	return r.logs.String()
}

// serveL4 serves one connection wrapped by the L4 layer with p, as the
// proxy manager does, and returns the client side.
func (r *redisRig) serveL4(t *testing.T, p l4.Params) (net.Conn, uint64, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	_ = client.SetDeadline(time.Now().Add(2 * adapter.ClientHandshakeLimit))
	id := 1000 + r.ids.Add(1)
	wc := l4.WrapConn(t.Context(), srv, l4.Static(p), l4.Up, l4.Down, l4.Options{Seed: id})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.h.ServeConn(t.Context(), wc, id)
	}()
	return client, id, done
}

// tlsClient runs a client handshake on c, trusting the rig's CA.
func (r *redisTLSRig) tlsClient(t *testing.T, c net.Conn, maxVersion uint16) *tls.Conn {
	t.Helper()
	tc := tls.Client(c, &tls.Config{RootCAs: r.pool, ServerName: "cache.test", MaxVersion: maxVersion})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc
}

// listen serves the rig on a loopback listener until the test ends and
// returns its address.
func (r *redisTLSRig) listen(t *testing.T) string {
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
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := 1000 + r.ids.Add(1)
			wg.Go(func() { r.h.ServeConn(t.Context(), c, id) })
		}
	})
	return ln.Addr().String()
}

// TestRedisNewRefusesTerminateWithoutConfig: a redis proxy that terminates
// client TLS never starts without a server TLS config, so it cannot serve
// plaintext.
func TestRedisNewRefusesTerminateWithoutConfig(t *testing.T) {
	cfg, err := rules.Load(fmt.Appendf(nil, redisTLSProxy, "127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	env := &adapter.Env{
		Spec:      cfg.Proxies[0],
		RuleSet:   func() *rules.RuleSet { return nil },
		Emit:      func(events.Event) {},
		Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
		NextReqID: func() uint64 { return 1 },
	}
	if h, err := newRedisHandler(env); err == nil || !strings.Contains(err.Error(), "tls.client") {
		if h != nil {
			h.Shutdown(t.Context())
		}
		t.Fatalf("without ClientTLS: %v", err)
	}
	env.ClientTLS = &tls.Config{MinVersion: tls.VersionTLS12}
	h, err := newRedisHandler(env)
	if err != nil {
		t.Fatalf("with ClientTLS: %v", err)
	}
	h.Shutdown(t.Context())
}

// TestRedisTLSLive relays commands over client TLS (1.3 and 1.2) to a real
// server: replies and faults reach the client inside TLS, every event of
// the connection carries its TLS session, the error that ends it too, and
// none records the password sent with AUTH.
func TestRedisTLSLive(t *testing.T) {
	addr, user, pass := redisLiveURL(t)
	for _, v := range []struct {
		max  uint16
		name string
	}{{tls.VersionTLS13, "1.3"}, {tls.VersionTLS12, "1.2"}} {
		t.Run(v.name, func(t *testing.T) {
			checkGoroutines(t)
			r := newRedisTLSRig(t, addr, `
  - {name: ro, proxy: cache, match: {redis_command: set, redis_key: "snag-tls:ro*"}, actions: [{redis_error: {preset: redis_readonly}}]}
  - {name: cold, proxy: cache, match: {redis_command: get, redis_key: "snag-tls:cold*"}, actions: [redis_miss]}
`)
			raw, id, done := r.serve()
			c := r.tlsClient(t, raw, v.max)
			rr := resp.NewReplyReader(c)
			key := "snag-tls:k" + v.name
			for _, s := range []struct{ cmd, want string }{
				{redisArgs("AUTH", user, pass), "+OK\r\n"},
				{redisArgs("PING"), "+PONG\r\n"},
				{redisArgs("SET", key, "v"), "+OK\r\n"},
				{redisArgs("GET", key), "$1\r\nv\r\n"},
				{redisArgs("SET", "snag-tls:ro", "v"), "-READONLY You can't write against a read only replica.\r\n"},
				{redisArgs("SET", "snag-tls:cold", "v"), "+OK\r\n"},
				{redisArgs("GET", "snag-tls:cold"), "$-1\r\n"},
				{redisArgs("DEL", key, "snag-tls:cold"), ":2\r\n"},
			} {
				io.WriteString(c, s.cmd)
				if got := redisRead(t, rr); got != s.want {
					t.Fatalf("%q: got %q, want %q", s.cmd, got, s.want)
				}
			}
			// A multibulk POST ends the connection with an error event.
			io.WriteString(c, redisArgs("POST", "/"))
			if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
				t.Fatalf("after POST: n=%d err=%v", n, err)
			}
			waitDone(t, done)
			want := events.TLSInfo{Version: v.name, SNI: "cache.test"}
			var got []string
			for _, ev := range r.events() {
				if ev.ConnID != id || ev.TLS == nil || *ev.TLS != want {
					t.Fatalf("event %+v tls %+v, want conn %d tls %+v", ev, ev.TLS, id, want)
				}
				if b, _ := json.Marshal(ev); pass != "" && strings.Contains(string(b), pass) {
					t.Fatalf("event records the password: %s", b)
				}
				got = append(got, ev.Kind+":"+ev.Method)
			}
			if w := "pass:auth pass:ping pass:set pass:get fault:set pass:set fault:get pass:del error:"; strings.Join(got, " ") != w {
				t.Fatalf("events %v, want %s", got, w)
			}
		})
	}
}

// TestRedisPlaintextNoTLSInfo: the events of a plaintext proxy carry no
// TLS session.
func TestRedisPlaintextNoTLSInfo(t *testing.T) {
	r := newRedisRig(t, "", false)
	c, _, done := r.serve()
	io.WriteString(c, redisArgs("PING"))
	if got := redisRead(t, resp.NewReplyReader(c)); got != "+PONG\r\n" {
		t.Fatalf("PING: %q", got)
	}
	c.Close()
	waitDone(t, done)
	if ev := r.only(t); ev.Kind != events.KindPass || ev.TLS != nil {
		t.Fatalf("event %+v tls %+v", ev, ev.TLS)
	}
}

// TestRedisTLSStartupFault: on a terminating proxy the startup error is
// written inside TLS. Nothing precedes the ServerHello, and the TLS client
// reads the error line, then the end of the connection; the upstream is
// never dialed.
func TestRedisTLSStartupFault(t *testing.T) {
	checkGoroutines(t)
	r := newRedisTLSRig(t, "127.0.0.1:1", `
  - {name: s, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
`)
	raw, id, done := r.serve()
	_ = raw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := raw.Read(make([]byte, 64)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("before the ClientHello the proxy sent %d bytes (%v)", n, err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(20 * time.Second))
	rc := &recordConn{Conn: raw}
	c := r.tlsClient(t, rc, 0)
	got, err := io.ReadAll(c)
	if string(got) != "-ERR max number of clients reached\r\n" || err != nil {
		t.Fatalf("got %q, %v", got, err)
	}
	waitDone(t, done)
	if b := rc.bytes(); len(b) < 6 || b[0] != 22 || b[5] != 2 {
		t.Fatalf("first record from the proxy is not a ServerHello: % x", b[:min(len(b), 6)])
	}
	ev := r.only(t)
	if ev.Kind != events.KindFault || ev.ConnID != id || ev.ReqID != 0 || ev.Detail != "startup" ||
		ev.TLS == nil || ev.TLS.Version != "1.3" || ev.TLS.SNI != "cache.test" {
		t.Fatalf("event %+v tls %+v", ev, ev.TLS)
	}
	if r.dials.Load() != 0 {
		t.Fatal("dialed for a startup fault")
	}
}

// recordConn records what a TLS client reads.
type recordConn struct {
	net.Conn
	mu sync.Mutex
	b  []byte
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.b = append(c.b, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.b...)
}

// redisHalfHello is the start of a ClientHello record: a TLS server reads
// the record header and then waits for the rest.
var redisHalfHello = []byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03}

// TestRedisTLSHandshakeFailures: a failed handshake is one error event
// with a fixed class and no TLS library text, a port probe is none, and
// neither reaches the startup phase or dials the upstream. A plaintext
// client gets nothing written back.
func TestRedisTLSHandshakeFailures(t *testing.T) {
	for _, c := range []struct {
		name   string
		client func(r *redisTLSRig, c net.Conn)
		detail string // "" for no event
	}{
		{"untrusting client", func(r *redisTLSRig, c net.Conn) {
			tc := tls.Client(c, &tls.Config{ServerName: "cache.test"})
			if err := tc.Handshake(); err == nil {
				t.Error("handshake succeeded")
			}
		}, "client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=cache.test)"},
		{"plaintext", func(r *redisTLSRig, c net.Conn) {
			io.WriteString(c, redisArgs("PING"))
			if b, err := io.ReadAll(c); len(b) != 0 {
				t.Errorf("plaintext client got %q (%v)", b, err)
			}
		}, "client TLS handshake failed: not TLS"},
		{"plaintext inline", func(r *redisTLSRig, c net.Conn) {
			io.WriteString(c, "PING\r\n")
			if b, err := io.ReadAll(c); len(b) != 0 {
				t.Errorf("plaintext client got %q (%v)", b, err)
			}
		}, "client TLS handshake failed: not TLS"},
		{"TLS 1.1 client", func(r *redisTLSRig, c net.Conn) {
			// The TLS library answers with its alert, and nothing else.
			rc := &recordConn{Conn: c}
			tc := tls.Client(rc, &tls.Config{RootCAs: r.pool, ServerName: "cache.test", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
			if err := tc.Handshake(); err == nil {
				t.Error("handshake succeeded")
			}
			io.Copy(io.Discard, rc)
			if b := rc.bytes(); len(b) != 7 || b[0] != 0x15 {
				t.Errorf("proxy sent % x, want one alert record", b)
			}
		}, "client TLS handshake failed: no common TLS version or cipher suite (sni=cache.test)"},
		{"half hello then close", func(r *redisTLSRig, c net.Conn) { c.Write(redisHalfHello) }, "client TLS handshake failed: connection closed"},
		{"probe", func(r *redisTLSRig, c net.Conn) {}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkGoroutines(t)
			r := newRedisTLSRig(t, "127.0.0.1:1", `
  - {name: s, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
`)
			raw, id, done := r.serve()
			c.client(r, raw)
			raw.Close()
			waitDone(t, done)
			evs := r.events()
			switch {
			case c.detail == "" && len(evs) != 0,
				c.detail != "" && (len(evs) != 1 || evs[0].Kind != events.KindError || evs[0].Detail != c.detail ||
					evs[0].ConnID != id || evs[0].ReqID != 0 || evs[0].TLS != nil):
				t.Fatalf("events %+v, want one error %q", evs, c.detail)
			}
			if r.dials.Load() != 0 {
				t.Fatal("dialed the upstream")
			}
		})
	}
}

// TestRedisTLSNoDialBeforeCommand: a client that completes the handshake
// and sends nothing holds no upstream connection.
func TestRedisTLSNoDialBeforeCommand(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	r := newRedisTLSRig(t, up.addr, "")
	raw, _, done := r.serve()
	c := r.tlsClient(t, raw, 0)
	time.Sleep(100 * time.Millisecond)
	if r.dials.Load() != 0 {
		t.Fatal("dialed before the first command")
	}
	io.WriteString(c, redisArgs("PING"))
	if got := redisRead(t, resp.NewReplyReader(c)); got != "+PONG\r\n" {
		t.Fatalf("PING: %q", got)
	}
	c.Close()
	waitDone(t, done)
	if r.dials.Load() != 1 {
		t.Fatalf("%d dials", r.dials.Load())
	}
}

// TestRedisTLSShutdownStalledHandshake: Shutdown does not wait for clients
// that sent nothing or stalled in their handshake, and reports no error
// for them.
func TestRedisTLSShutdownStalledHandshake(t *testing.T) {
	checkGoroutines(t)
	r := newRedisTLSRig(t, "127.0.0.1:1", "")
	silent, _, done1 := r.serve()
	stalled, _, done2 := r.serve()
	stalled.Write(redisHalfHello)
	waitFor(t, "both connections tracked", func() bool {
		r.h.mu.Lock()
		defer r.h.mu.Unlock()
		return len(r.h.conns) == 2
	})
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := r.h.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Shutdown took %v", d)
	}
	waitDone(t, done1)
	waitDone(t, done2)
	for _, c := range []net.Conn{silent, stalled} {
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("connection still open: n=%d err=%v", n, err)
		}
	}
	if evs := r.events(); len(evs) != 0 {
		t.Fatalf("events %+v", evs)
	}
}

// TestRedisTLSRedisCli runs redis-cli --tls against a terminating proxy in
// front of a real server.
func TestRedisTLSRedisCli(t *testing.T) {
	addr, user, pass := redisLiveURL(t)
	cli, err := exec.LookPath("redis-cli")
	if err != nil {
		t.Skip("redis-cli not installed")
	}
	if help, _ := exec.Command(cli, "--help").CombinedOutput(); !strings.Contains(string(help), "--cacert") {
		t.Skip("redis-cli is built without TLS (no --cacert in --help)")
	}
	checkGoroutines(t)
	r := newRedisTLSRig(t, addr, "")
	host, port, _ := net.SplitHostPort(r.listen(t))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, r.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "-h", host, "-p", port, "--tls", "--cacert", ca, "--sni", "cache.test", "--user", user, "--no-auth-warning")
	cmd.Env = append(os.Environ(), "REDISCLI_AUTH="+pass)
	cmd.Stdin = strings.NewReader("PING\nSET snag-tls:cli v\nGET snag-tls:cli\nDEL snag-tls:cli\n")
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "PONG\nOK\nv\n1\n" {
		t.Fatalf("redis-cli: %v\n%s", err, out)
	}
	waitFor(t, "AUTH and four command events", func() bool { return len(r.events()) >= 5 })
	for _, ev := range r.events() {
		if ev.TLS == nil || ev.TLS.SNI != "cache.test" || ev.Kind == events.KindError {
			t.Fatalf("event %+v tls %+v", ev, ev.TLS)
		}
	}
}

// redisTLSRecordDetail is the Detail of a client TLS failure after the
// handshake.
const redisTLSRecordDetail = "client TLS error after the handshake (bad record or alert); closing"

// TestRedisTLSRecordError: bytes that break the client's TLS stream after
// the handshake end the connection with one error event of fixed text,
// with the TLS session, never the TLS library's own text.
func TestRedisTLSRecordError(t *testing.T) {
	zeros := make([]byte, 48)
	for _, c := range []struct {
		name string
		rec  []byte
	}{
		{"bad MAC", append([]byte{0x17, 0x03, 0x03, 0x00, 0x30}, zeros...)},
		{"bad version", []byte("hello world, not a TLS record")},
		{"oversized", []byte{0x17, 0x03, 0x03, 0xff, 0xff}},
		{"unknown type", append([]byte{0x18, 0x03, 0x03, 0x00, 0x30}, zeros...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkGoroutines(t)
			up := newRedisUpstream(t)
			r := newRedisTLSRig(t, up.addr, "")
			raw, id, done := r.serve()
			tc := r.tlsClient(t, raw, tls.VersionTLS12)
			io.WriteString(tc, redisArgs("PING"))
			if got := redisRead(t, resp.NewReplyReader(tc)); got != "+PONG\r\n" {
				t.Fatalf("PING: %q", got)
			}
			raw.Write(c.rec)
			io.Copy(io.Discard, raw)
			waitDone(t, done)
			evs := r.events()
			if len(evs) != 2 || evs[1].Kind != events.KindError || evs[1].Detail != redisTLSRecordDetail ||
				evs[1].ConnID != id || evs[1].TLS == nil || evs[1].TLS.Version != "1.2" {
				t.Fatalf("events %+v", evs)
			}
		})
	}
}

// eofConn records whether a read of the transport returned io.EOF.
type eofConn struct {
	net.Conn
	eof atomic.Bool
}

func (c *eofConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		c.eof.Store(true)
	}
	return n, err
}

// TestRedisTLSCloseNotify: redis_drop and redis_terminate end a client's
// TLS session with a close_notify. crypto/tls reports both a close_notify
// and a bare TCP close at a record boundary as io.EOF, so the test checks
// that the client's io.EOF came before the transport's.
func TestRedisTLSCloseNotify(t *testing.T) {
	for _, action := range []string{"redis_drop", "redis_terminate"} {
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s/%s", action, tls.VersionName(v)), func(t *testing.T) {
				checkGoroutines(t)
				up := newRedisUpstream(t)
				r := newRedisTLSRig(t, up.addr, "\n  - {name: c, proxy: cache, match: {redis_command: ping}, actions: ["+action+"]}\n")
				raw, _, done := r.serve()
				_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
				ec := &eofConn{Conn: raw}
				tc := r.tlsClient(t, ec, v)
				io.WriteString(tc, redisArgs("PING"))
				if n, err := tc.Read(make([]byte, 64)); n != 0 || err != io.EOF {
					t.Fatalf("read %d bytes, %v; want io.EOF", n, err)
				}
				if ec.eof.Load() {
					t.Fatal("transport closed with no close_notify")
				}
				raw.Close()
				waitDone(t, done)
			})
		}
	}
}

// TestRedisTLSDropThenBadRecord: a broken client record while a redis_drop
// discards client input and a large earlier reply is still being written
// is reported once, with the fixed text, whether the read failure during
// the discard or the write it then fails ends the connection first.
func TestRedisTLSDropThenBadRecord(t *testing.T) {
	checkGoroutines(t)
	addr, user, pass := redisLiveURL(t)
	t.Cleanup(func() {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(c, redisArgs("AUTH", user, pass)+redisArgs("DEL", "snag-tls:big"))
		_, _ = io.ReadAll(io.LimitReader(c, 9))
	})
	r := newRedisTLSRig(t, addr, `
  - {name: d, proxy: cache, match: {redis_command: ping}, actions: [redis_drop]}
`)
	raw, id, done := r.serve()
	_ = raw.SetDeadline(time.Now().Add(60 * time.Second))
	c := r.tlsClient(t, raw, tls.VersionTLS12)
	rr := resp.NewReplyReader(c)
	io.WriteString(c, redisArgs("AUTH", user, pass))
	if got := redisRead(t, rr); got != "+OK\r\n" {
		t.Fatalf("AUTH: %q", got)
	}
	io.WriteString(c, redisArgs("SET", "snag-tls:big", strings.Repeat("x", 32<<20)))
	if got := redisRead(t, rr); got != "+OK\r\n" {
		t.Fatalf("SET: %q", got)
	}
	// The client stops reading, so the GET reply stalls in the proxy.
	io.WriteString(c, redisArgs("GET", "snag-tls:big")+redisArgs("PING"))
	time.Sleep(500 * time.Millisecond)
	raw.Write(append([]byte{0x17, 0x03, 0x03, 0x00, 0x30}, make([]byte, 48)...))
	time.Sleep(300 * time.Millisecond)
	io.Copy(io.Discard, raw)
	waitDone(t, done)
	var errs []events.Event
	for _, ev := range r.events() {
		if ev.ConnID != id || ev.TLS == nil {
			t.Fatalf("event %+v tls %+v", ev, ev.TLS)
		}
		if ev.Kind == events.KindError {
			errs = append(errs, ev)
		}
	}
	if len(errs) != 1 || errs[0].Detail != redisTLSRecordDetail {
		t.Fatalf("error events %+v, want one with %q", errs, redisTLSRecordDetail)
	}
}

// heldConn holds what is written to it while held is set, so a test can
// send a TLS client's records in one write with raw bytes after them.
type heldConn struct {
	net.Conn
	held *bytes.Buffer
}

func (c *heldConn) Write(p []byte) (int, error) {
	if c.held != nil {
		return c.held.Write(p)
	}
	return c.Conn.Write(p)
}

// TestRedisTLSBadAlertDuringDelay: a broken alert record read together
// with two commands, while the second sleeps in a redis_delay and the
// first's reply goes back to the client, is reported once with the fixed
// text: the TLS layer then fails that reply's write with its own text too.
func TestRedisTLSBadAlertDuringDelay(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	r := newRedisTLSRig(t, up.addr, `
  - {name: d, proxy: cache, match: {redis_command: ping}, actions: [{redis_delay: {ms: 2000}}]}
`)
	raw, id, done := r.serve()
	hc := &heldConn{Conn: raw}
	c := r.tlsClient(t, hc, tls.VersionTLS12)
	hc.held = new(bytes.Buffer)
	io.WriteString(c, redisArgs("GET", "a")+redisArgs("PING"))
	raw.Write(append(hc.held.Bytes(), append([]byte{0x15, 0x03, 0x03, 0x00, 0x30}, make([]byte, 48)...)...))
	io.Copy(io.Discard, raw)
	waitDone(t, done)
	var errs []events.Event
	for _, ev := range r.events() {
		if ev.Kind == events.KindError {
			errs = append(errs, ev)
		}
	}
	if len(errs) != 1 || errs[0].ConnID != id || errs[0].Detail != redisTLSRecordDetail || errs[0].TLS == nil || errs[0].TLS.Version != "1.2" {
		t.Fatalf("error events %+v, want one with %q and the TLS session", errs, redisTLSRecordDetail)
	}
}

// TestRedisTLSL4ResetDuringDrop: an L4 reset while a redis_drop waits for
// its reply ends a terminating proxy's connection as it ends a plaintext
// one: the drop is reported as applied and the reset is no error event.
func TestRedisTLSL4ResetDuringDrop(t *testing.T) {
	checkGoroutines(t)
	const rule = `
  - {name: d, proxy: cache, match: {redis_command: blackhole}, actions: [redis_drop]}
`
	up := newRedisUpstream(t)
	tr := newRedisTLSRig(t, up.addr, rule)
	for _, c := range []struct {
		name string
		rig  *redisRig
		wrap func(net.Conn) net.Conn
	}{
		{"plaintext", newRedisRig(t, rule, false), func(c net.Conn) net.Conn { return c }},
		{"tls", tr.redisRig, func(c net.Conn) net.Conn { return tr.tlsClient(t, c, 0) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, id, done := c.rig.serveL4(t, l4.Params{Reset: l4.ResetParams{Enabled: true, AfterMS: 800}})
			io.WriteString(c.wrap(raw), redisArgs("BLACKHOLE"))
			io.Copy(io.Discard, raw)
			waitDone(t, done)
			if errs := c.rig.connEvents(id, events.KindError); len(errs) != 0 {
				t.Fatalf("error events %+v", errs)
			}
			var cmds []events.Event
			for _, ev := range c.rig.events() {
				if ev.ConnID == id && ev.Redis != nil {
					cmds = append(cmds, ev)
				}
			}
			if len(cmds) != 1 || cmds[0].Kind != events.KindFault || cmds[0].Rule != "d" ||
				cmds[0].Action != "redis_drop" || cmds[0].Redis.Reply != "dropped" {
				t.Fatalf("command events %+v", cmds)
			}
		})
	}
}

// TestRedisTLSHandshakeL4: with the L4 layer under the TLS layer, a
// handshake the L4 layer ended is no event (its own report is), one that
// does not finish within the limit is a timeout, with the suffix when an
// L4 fault acted on the connection.
func TestRedisTLSHandshakeL4(t *testing.T) {
	stallAfter := func(after, closeAfter int64) l4.Params {
		return l4.Params{Up: l4.DirParams{Stall: l4.StallParams{Enabled: true, AfterMS: after, CloseAfterMS: closeAfter}}}
	}
	for _, c := range []struct {
		name   string
		p      l4.Params
		detail string // "" for no event, only the debug log
	}{
		{"half hello", l4.Params{}, "client TLS handshake failed: timeout"},
		{"stalled hello", stallAfter(300, 0), "client TLS handshake failed: timeout (an L4 fault was active on this connection)"},
		{"stall close_after", stallAfter(300, 1000), ""},
		{"reset_peer", l4.Params{Reset: l4.ResetParams{Enabled: true, AfterMS: 600}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newRedisTLSRig(t, "127.0.0.1:1", "")
			raw, id, done := r.serveL4(t, c.p)
			start := time.Now()
			raw.Write(redisHalfHello)
			time.Sleep(500 * time.Millisecond)
			raw.Write([]byte{0x00, 0x01}) // held by a stall armed after 300 ms
			io.Copy(io.Discard, raw)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("ServeConn did not return")
			}
			evs := r.events()
			if c.detail == "" {
				if len(evs) != 0 || !strings.Contains(r.debugLog(), "client TLS handshake ended") {
					t.Fatalf("events %+v, log %q", evs, r.debugLog())
				}
				return
			}
			if len(evs) != 1 || evs[0].Kind != events.KindError || evs[0].Detail != c.detail || evs[0].ConnID != id {
				t.Fatalf("events %+v", evs)
			}
			if d := time.Since(start); d < adapter.ClientHandshakeLimit-time.Second {
				t.Fatalf("closed after %v", d)
			}
		})
	}
}

// startRedisTLSServer starts a TLS-only redis-server (SNAG_REDIS_BIN,
// default redis-server on PATH) of its own on a random loopback port, with
// a certificate for 127.0.0.1 and a password generated for the test in a
// 0600 config file, and kills it by PID when the test ends. It returns the
// address, the password and a client config that trusts it, and skips
// when the binary is missing or built without TLS.
func startRedisTLSServer(t *testing.T) (addr, pass string, cfg *tls.Config) {
	t.Helper()
	bin, err := exec.LookPath(cmp.Or(os.Getenv("SNAG_REDIS_BIN"), "redis-server"))
	if err != nil {
		t.Skip("redis-server not installed")
	}
	if exe, err := os.ReadFile(bin); err != nil {
		t.Fatal(err)
	} else if !bytes.Contains(exe, []byte("SSL_CTX_new")) {
		t.Skipf("%s is built without TLS", bin)
	}
	srvTLS, pool, caPEM := redisTLSServer(t)
	cert := srvTLS.Certificates[0]
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{
		"server.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		"ca.crt":     caPEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pw := make([]byte, 16)
	rand.Read(pw)
	pass = fmt.Sprintf("%x", pw)
	cfg = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	conf, logf := filepath.Join(dir, "redis.conf"), filepath.Join(dir, "log")
	q := func(name string) string { return strconv.Quote(filepath.Join(dir, name)) }
	for attempt := 1; ; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = ln.Addr().String()
		_, port, _ := net.SplitHostPort(addr)
		ln.Close()
		text := fmt.Sprintf("bind 127.0.0.1\nport 0\ntls-port %s\ntls-cert-file %s\ntls-key-file %s\ntls-ca-cert-file %s\ntls-auth-clients no\nrequirepass %s\nsave \"\"\nappendonly no\ndir %s\nlogfile %s\ndaemonize no\n",
			port, q("server.crt"), q("server.key"), q("ca.crt"), pass, strconv.Quote(dir), strconv.Quote(logf))
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, conf)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		stop := func() {
			_ = cmd.Process.Kill()
			<-exited
		}
		if pingRedisTLS(addr, pass, cfg, exited) {
			t.Cleanup(stop)
			return addr, pass, cfg
		}
		stop()
		log, _ := os.ReadFile(logf)
		if attempt < 5 && bytes.Contains(log, []byte("Address already in use")) {
			continue
		}
		t.Fatalf("the TLS redis-server did not start on %s:\n%s", addr, log)
	}
}

// pingRedisTLS waits up to 10 s for the server at addr to answer AUTH and
// PING over TLS, until exited is closed.
func pingRedisTLS(addr, pass string, cfg *tls.Config, exited chan struct{}) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case <-exited:
			return false
		default:
		}
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, cfg)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(c, redisArgs("AUTH", pass)+redisArgs("PING"))
		b, _ := io.ReadAll(io.LimitReader(c, 12))
		c.Close()
		if string(b) == "+OK\r\n+PONG\r\n" {
			return true
		}
	}
	return false
}

// TestRedisTLSBothSides terminates client TLS in front of a TLS-only
// real server reached with tls.upstream: commands and faults are relayed
// as over plaintext, every event carries the client's TLS session, and a
// broken client record with a blocking command in flight ends the
// connection with the fixed error and the command's reply lost.
func TestRedisTLSBothSides(t *testing.T) {
	checkGoroutines(t)
	addr, pass, upTLS := startRedisTLSServer(t)
	r := newRedisTLSRigUp(t, addr, `
  - {name: ro, proxy: cache, match: {redis_command: set, redis_key: "ro*"}, actions: [{redis_error: {preset: redis_readonly}}]}
`, upTLS)
	raw, id, done := r.serve()
	c := r.tlsClient(t, raw, 0)
	rr := resp.NewReplyReader(c)
	for _, s := range []struct{ cmd, want string }{
		{redisArgs("AUTH", pass), "+OK\r\n"},
		{redisArgs("PING"), "+PONG\r\n"},
		{redisArgs("SET", "k", "v"), "+OK\r\n"},
		{redisArgs("GET", "k"), "$1\r\nv\r\n"},
		{redisArgs("SET", "ro", "v"), "-READONLY You can't write against a read only replica.\r\n"},
	} {
		io.WriteString(c, s.cmd)
		if got := redisRead(t, rr); got != s.want {
			t.Fatalf("%q: got %q, want %q", s.cmd, got, s.want)
		}
	}
	io.WriteString(c, redisArgs("BLPOP", "empty", "0"))
	waitFor(t, "BLPOP relayed", func() bool { return r.dials.Load() == 1 })
	time.Sleep(100 * time.Millisecond)
	raw.Write(append([]byte{0x17, 0x03, 0x03, 0x00, 0x30}, make([]byte, 48)...))
	io.Copy(io.Discard, raw)
	waitDone(t, done)
	var got []string
	for _, ev := range r.events() {
		if ev.ConnID != id || ev.TLS == nil || ev.TLS.SNI != "cache.test" {
			t.Fatalf("event %+v tls %+v", ev, ev.TLS)
		}
		reply := ""
		if ev.Redis != nil {
			reply = ev.Redis.Reply
		}
		got = append(got, ev.Kind+":"+ev.Method+":"+reply)
		if ev.Kind == events.KindError && ev.Detail != redisTLSRecordDetail {
			t.Fatalf("error detail %q", ev.Detail)
		}
	}
	if w := "pass:auth: pass:ping: pass:set: pass:get: fault:set: pass:blpop:lost error::"; strings.Join(got, " ") != w {
		t.Fatalf("events %v, want %s", got, w)
	}
}
