//go:build integration

package integration

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRedisClientTLS terminates client TLS on a redis proxy started by the
// binary with a persistent local CA: redis-cli --tls and a Go client that
// trust only the root run commands through it, their events carry tls,
// the proxy reports status.tls, and a plaintext client or one that does
// not trust the root gets one error event each.
func TestRedisClientTLS(t *testing.T) {
	srv := redisFromEnv(t)
	dir := t.TempDir()
	root, pool, info := newLocalCA(t, dir)
	snag := startSnagIn(t, dir, yamlf(`version: 1
proxies:
  - name: cache
    protocol: redis
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
`, srv.addr))
	e := &redisEnv{srv: srv, snag: snag, addr: snag.Addr("cache")}

	t.Run("go client", func(t *testing.T) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", e.addr,
			&tls.Config{RootCAs: pool, ServerName: "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if p := c.ConnectionState().NegotiatedProtocol; p != "" {
			t.Errorf("ALPN %q, want none", p)
		}
		rc := &respConn{t: t, c: c, r: bufio.NewReader(c)}
		k := e.key(t, "go")
		rc.expect("+OK\r\n", "AUTH", srv.user, srv.pass)
		rc.expect("+OK\r\n", "SELECT", redisTestDB)
		rc.expect("+OK\r\n", "SET", k, "v")
		rc.expect("$1\r\nv\r\n", "GET", k)
		rc.expect(":1\r\n", "DEL", k)
		var seen bool
		for _, ev := range proxyEvents(t, snag, "cache", "") {
			if ev.Method != "get" {
				continue
			}
			seen = true
			if ev.TLS == nil || ev.TLS.SNI != "localhost" || ev.TLS.ALPN != "" || (ev.TLS.Version != "1.3" && ev.TLS.Version != "1.2") {
				t.Errorf("event %+v tls %+v", ev, ev.TLS)
			}
		}
		if !seen {
			t.Error("no get event")
		}
		v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), "cache")
		if err != nil {
			t.Fatal(err)
		}
		if st := v.Status.TLS; st == nil || st.Mode != "terminate" || st.CASHA256 != info.SHA256 {
			t.Errorf("status.tls %+v, CA %s", st, info.SHA256)
		}
	})

	t.Run("redis-cli", func(t *testing.T) {
		cli := lookTool(t, "redis-cli")
		if out, _, _ := runToolErr(t, 10*time.Second, nil, "", cli, "--help"); !strings.Contains(out, "--tls") {
			t.Skip("this redis-cli is built without TLS")
		}
		host, port, _ := net.SplitHostPort(e.addr)
		k := e.key(t, "cli")
		out := runTool(t, 30*time.Second, []string{"REDISCLI_AUTH=" + srv.pass}, "PING\nSET "+k+" v\nGET "+k+"\nDEL "+k+"\n", cli,
			"--tls", "--cacert", root, "--sni", "localhost", "-h", host, "-p", port, "--user", srv.user, "-n", redisTestDB, "--no-auth-warning")
		if want := "PONG\nOK\nv\n1\n"; out != want {
			t.Errorf("redis-cli output %q, want %q", out, want)
		}
	})

	t.Run("plaintext and untrusting clients", func(t *testing.T) {
		before := len(handshakeErrors(t, snag, "cache"))
		rc := e.anon(t)
		rc.send("PING")
		if line, err := rc.readLine(10 * time.Second); err == nil {
			t.Errorf("plaintext client got %q", line)
		}
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", e.addr,
			&tls.Config{RootCAs: x509.NewCertPool(), ServerName: "localhost"})
		if err == nil {
			c.Close()
			t.Fatal("a client trusting no root completed the handshake")
		}
		var got []string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if got = handshakeErrors(t, snag, "cache")[before:]; len(got) == 2 {
				break
			}
		}
		// The two connections' events are not ordered against each other.
		slices.Sort(got)
		if len(got) != 2 || !strings.Contains(got[0], "client rejected the certificate") || !strings.Contains(got[1], "not TLS") {
			t.Errorf("handshake errors %q", got)
		}
	})
}
