//go:build integration

package integration

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// mysqlTLSProxy terminates client TLS. The leaf names localhost only, so a
// client that checks the name connects to localhost, and 127.0.0.1 is a
// name mismatch. Neither test server's certificate names a host, so the
// upstream leg is not verified.
const mysqlTLSProxy = "    mysql: {client_tls: terminate}\n    tls: {upstream: true, insecure_skip_verify: true, cert_names: [localhost]}\n"

// mysqlTLSRules faults one statement.
const mysqlTLSRules = `rules:
  - {name: tlsfault, proxy: db, match: {statement: "snag_tls_fault"}, actions: [{mysql_error: {errno: 1105, message: tls fault}}]}
`

// startMySQLTLS starts snag with --ephemeral-ca and a terminating mysql
// proxy in front of srv, and returns it with the CA root in a 0600 file.
func startMySQLTLS(t *testing.T, srv mysqlServer) (*mysqlEnv, string) {
	t.Helper()
	e := startMySQLSnag(t, srv, mysqlTLSProxy, mysqlTLSRules, "--ephemeral-ca", "--log-level", "debug")
	info, err := e.snag.Client.CA(ctxFor(t, 10*time.Second))
	if err != nil || info.Source != "ephemeral" {
		t.Fatalf("GET /v1/ca: %+v %v", info, err)
	}
	if v, err := e.snag.Client.Proxy(ctxFor(t, 10*time.Second), "db"); err != nil || v.Status.TLS == nil || v.Status.TLS.Mode != "terminate" {
		t.Fatalf("status.tls: %+v %v", v, err)
	}
	return e, writeSecret(t, "root.pem", []byte(info.RootPEM))
}

// wantSessionTLS checks that every statement and error event of evs, the
// events of one connection, carries a client TLS of version (none when
// version is "") without ALPN, and that conn_open and conn_close carry
// none.
func wantSessionTLS(t testing.TB, evs []client.Event, version string) {
	t.Helper()
	n := 0
	for _, ev := range evs {
		switch {
		case ev.Kind == client.KindConnOpen || ev.Kind == client.KindConnClose:
			if ev.TLS != nil {
				t.Errorf("%s with tls %+v", ev.Kind, ev.TLS)
			}
		case version == "":
			if ev.TLS != nil {
				t.Errorf("plaintext session: %s event with tls %+v", ev.Kind, ev.TLS)
			}
		default:
			n++
			if ev.TLS == nil || ev.TLS.Version != version || ev.TLS.ALPN != "" {
				t.Errorf("%s event %q: tls %+v, want version %s", ev.Kind, ev.Detail, ev.TLS, version)
			}
		}
	}
	if version != "" && n == 0 {
		t.Error("no statement or error event to carry tls")
	}
}

// mysqlFullAuthErr is the event of a caching_sha2_password full
// authentication that a plaintext client leg cannot complete over a TLS
// upstream leg.
const mysqlFullAuthErr = "error authentication failed after caching_sha2_password full authentication; with tls.upstream the server expects a cleartext password the plaintext client leg will not send (warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough)"

// mariadbCLI runs the MariaDB 11.4 client of the pinned image on the host
// network with the option file cnf (and protocol=TCP added by the caller)
// and, when root is set, that file at /w/root.pem.
func mariadbCLI(t testing.TB, cnf, root string, args ...string) (string, error) {
	t.Helper()
	if os.Getenv("SNAG_TEST_MARIADB_DSN") == "" {
		t.Skip("MariaDB client NOT RUN: SNAG_TEST_MARIADB_DSN not set (it needs a Docker daemon)")
	}
	d := []string{"run", "--rm", "--pull=never", "--network", "host", "-v", cnf + ":/w/client.cnf:ro"}
	if root != "" {
		d = append(d, "-v", root+":/w/root.pem:ro")
	}
	d = append(d, mariadbImage, "mariadb", "--defaults-file=/w/client.cnf", "-N", "-B")
	return runClient(t, "", "docker", append(d, args...)...)
}

// mysqlSSLRequest is an SSLRequest packet (seq 1) asking for the default
// flags and TLS.
func mysqlSSLRequest() []byte {
	p := make([]byte, 32)
	binary.LittleEndian.PutUint32(p, mysqltest.DefaultCaps|mysqltest.CapSSL)
	binary.LittleEndian.PutUint32(p[4:], 1<<24)
	p[8] = 45
	return mysqltest.Packets(1, p)
}

// dialMySQLGreeted connects to the proxy and reads its greeting.
func dialMySQLGreeted(t *testing.T, e *mysqlEnv) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", e.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	g := make([]byte, int(hdr[0])|int(hdr[1])<<8|int(hdr[2])<<16)
	if _, err := io.ReadFull(c, g); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestMySQLClientTLS terminates MySQL client TLS through the snag binary
// with an ephemeral local CA, on mysqld and MariaDB: the mysql 8.0 client
// with VERIFY_IDENTITY over TLS 1.2 and 1.3, every authentication plugin
// of the server over TLS (caching_sha2_password full and fast
// authentication, mysql_native_password, ed25519), plaintext clients on
// the same proxy, a statement fault over TLS, the MariaDB 11.4 client with
// and without the root, refusals, and event.tls. No password and no
// statement literal sent over TLS reaches an event or snag's log.
func TestMySQLClientTLS(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e, root := startMySQLTLS(t, srv)
		verify := []string{"ssl-mode=VERIFY_IDENTITY", "ssl-ca=" + root, "host=localhost"}

		t.Run("mysql client VERIFY_IDENTITY", func(t *testing.T) {
			for _, v := range []string{"1.2", "1.3"} {
				since := e.mark()
				out, err := e.cli(t, e.cnf(t, e.acct, append(verify, "tls-version=TLSv"+v)...), "-e", "SELECT 'tls'")
				if err != nil || out != "tls" {
					t.Fatalf("TLS %s: %v %s", v, err, out)
				}
				evs := e.connEvents(t, since)
				wantPassed(t, evs, cliHello, "query SELECT ?")
				wantSessionTLS(t, evs, v)
			}
		})

		t.Run("statement fault over TLS", func(t *testing.T) {
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct, verify...), "-e", "SELECT 'snag_tls_fault'")
			if err == nil || out != "ERROR 1105 (HY000) at line 1: tls fault" {
				t.Fatalf("fault: %v %s", err, out)
			}
			evs := e.connEvents(t, since)
			wantLines(t, evs, "pass "+cliHello, "fault query SELECT ? [tlsfault/mysql_error] 1105 HY000")
			wantSessionTLS(t, evs, "1.3")
		})

		t.Run("statement literal over TLS", func(t *testing.T) {
			lit := rand.Text()
			e.secrets = append(e.secrets, lit)
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct, verify...), "-e", "SELECT '"+lit+"'")
			if err != nil || out != lit {
				t.Fatalf("literal: %v %s", err, out)
			}
			evs := e.connEvents(t, since)
			wantPassed(t, evs, cliHello, "query SELECT ?")
			wantSessionTLS(t, evs, "1.3")
		})

		t.Run("caching_sha2_password", func(t *testing.T) {
			if srv.name == "mariadb" {
				e.wantNoSha2(t)
				return
			}
			// A new account's cache is cold: its first login over TLS is a
			// full authentication, the cleartext password inside TLS on
			// both legs, which over plaintext would need the server's key.
			a := e.account(t, "caching_sha2_password")
			for _, step := range []string{"cold", "warm"} {
				since := e.mark()
				if out, err := e.cli(t, e.cnf(t, a, verify...), "-e", "SELECT '"+step+"'"); err != nil || out != step {
					t.Fatalf("%s login over TLS: %v %s", step, err, out)
				}
				evs := e.connEvents(t, since)
				wantPassed(t, evs, cliHello, "query SELECT ?")
				wantSessionTLS(t, evs, "1.3")
			}
			// The cache is warm now: a plaintext client on the same proxy
			// gets fast authentication. Another test can empty the cache
			// in between, so warm it again over TLS then.
			for try := 1; ; try++ {
				since := e.mark()
				c, err := mysqltest.Dial(e.addr, mysqltest.Config{User: a.user, Password: a.pass, DB: e.db})
				if errors.Is(err, mysqltest.ErrFullAuth) && try < 3 {
					e.connEvents(t, since)
					since = e.mark()
					if out, err := e.cli(t, e.cnf(t, a, verify...), "-e", "SELECT 'warm'"); err != nil || out != "warm" {
						t.Fatalf("warming over TLS: %v %s", err, out)
					}
					e.connEvents(t, since)
					continue
				}
				if err != nil || !c.FastAuth {
					t.Fatalf("plaintext warm login: %v (fast auth %v)", err, c != nil && c.FastAuth)
				}
				query(t, c, "SELECT 'fast'")
				c.Close()
				evs := e.connEvents(t, since)
				wantPassed(t, evs, "query SELECT ?")
				wantSessionTLS(t, evs, "")
				break
			}
			// A cold account from a plaintext client: the TLS upstream leg
			// wants the cleartext password, which the plaintext client
			// leg does not send, exactly as with client_tls: deny.
			for _, c := range []struct{ line, want string }{
				{"get-server-public-key", "ERROR 1045 (28000): Access denied for user '"},
				{"", "ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection."},
			} {
				a := e.account(t, "caching_sha2_password")
				since := e.mark()
				out, err := e.cli(t, e.cnf(t, a, "ssl-mode=DISABLED", c.line), "-e", "SELECT 'cold'")
				if err == nil || !strings.HasPrefix(out, c.want) {
					t.Fatalf("cold plaintext login %q: %v %s, want %s", c.line, err, out, c.want)
				}
				wantLines(t, e.connEvents(t, since), mysqlFullAuthErr)
			}
		})

		t.Run("default ssl-mode", func(t *testing.T) {
			// PREFERRED takes the TLS the greeting offers, unverified.
			since := e.mark()
			if out, err := e.cli(t, e.cnf(t, e.acct), "-e", "SELECT 'preferred'"); err != nil || out != "preferred" {
				t.Fatalf("ssl-mode=PREFERRED: %v %s", err, out)
			}
			evs := e.connEvents(t, since)
			wantPassed(t, evs, cliHello, "query SELECT ?")
			wantSessionTLS(t, evs, "1.3")
		})

		t.Run("plaintext client", func(t *testing.T) {
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct, "ssl-mode=DISABLED"), "-e", "SELECT 'plain'")
			if err != nil || out != "plain" {
				t.Fatalf("ssl-mode=DISABLED: %v %s", err, out)
			}
			evs := e.connEvents(t, since)
			wantPassed(t, evs, cliHello, "query SELECT ?")
			wantSessionTLS(t, evs, "")
		})

		t.Run("mysql client refusals", func(t *testing.T) {
			// A root the client does not trust: one classified event.
			other, _, _ := newLocalCA(t, t.TempDir())
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct, "ssl-mode=VERIFY_CA", "ssl-ca="+other), "-e", "SELECT 1")
			if err == nil || !strings.HasPrefix(out, "ERROR 2026 (HY000): SSL connection error:") {
				t.Fatalf("untrusted root: %v %s", err, out)
			}
			wantLines(t, e.connEvents(t, since), "error "+handshakeFailed+"client rejected the certificate (does it trust the snag CA?)")
			// 127.0.0.1 is not among the leaf's names.
			since = e.mark()
			out, err = e.cli(t, e.cnf(t, e.acct, "ssl-mode=VERIFY_IDENTITY", "ssl-ca="+root), "-e", "SELECT 1")
			if err == nil || !strings.HasPrefix(out, "ERROR 2026 (HY000): SSL connection error:") {
				t.Fatalf("name mismatch: %v %s", err, out)
			}
			// The mysql client checks the name inside the handshake: the
			// same event.
			wantLines(t, e.connEvents(t, since), "error "+handshakeFailed+"client rejected the certificate (does it trust the snag CA?)")
		})

		t.Run("MariaDB client", func(t *testing.T) {
			accts := []mysqlAccount{e.acct}
			switch srv.name {
			case "mysqld":
				accts = append(accts, e.account(t, "caching_sha2_password"))
			case "mariadb":
				accts = append(accts, e.account(t, "ed25519"))
			}
			for _, a := range accts {
				since := e.mark()
				out, err := mariadbCLI(t, e.cnf(t, a, "protocol=TCP", "host=localhost"), root,
					"--ssl", "--ssl-ca=/w/root.pem", "--ssl-verify-server-cert", "-e", "SELECT CURRENT_USER()")
				if err != nil || !strings.HasPrefix(out, a.user+"@") {
					t.Fatalf("%s: %v %s", a.user, err, out)
				}
				evs := e.connEvents(t, since)
				wantPassed(t, evs, "query SELECT CURRENT_USER()")
				wantSessionTLS(t, evs, "1.3")
			}
			// With the root on 127.0.0.1, which is not among the leaf's
			// names: the client checks the chain but not the name.
			since := e.mark()
			if out, err := mariadbCLI(t, e.cnf(t, e.acct, "protocol=TCP"), root,
				"--ssl", "--ssl-ca=/w/root.pem", "--ssl-verify-server-cert", "-e", "SELECT 'loopback name'"); err != nil || out != "loopback name" {
				t.Fatalf("127.0.0.1 with the root: %v %s", err, out)
			}
			wantSessionTLS(t, e.connEvents(t, since), "1.3")
			// Without the root, the client accepts any certificate on a
			// loopback address, and refuses snag's for a host name: in
			// front of MariaDB after the login, as its check of the
			// certificate through the password exchange cannot match (snag
			// presents its own certificate); in front of mysqld, which
			// offers no such check, at once.
			since = e.mark()
			if out, err := mariadbCLI(t, e.cnf(t, e.acct, "protocol=TCP"), "", "-e", "SELECT 'loopback'"); err != nil || out != "loopback" {
				t.Fatalf("127.0.0.1 without the root: %v %s", err, out)
			}
			wantSessionTLS(t, e.connEvents(t, since), "1.3")
			since = e.mark()
			out, err := mariadbCLI(t, e.cnf(t, e.acct, "protocol=TCP", "host=localhost"), "", "-e", "SELECT 1")
			want := "ERROR 2026 (HY000): TLS/SSL error: Certificate verification failure: The certificate is NOT trusted."
			if srv.name == "mysqld" {
				want = "ERROR 2026 (HY000): TLS/SSL error: unable to get local issuer certificate"
			}
			if err == nil || out != want {
				t.Fatalf("localhost without the root: %v %s", err, out)
			}
			wantLines(t, e.connEvents(t, since))
			// Another CA's root: refused after the handshake, no event.
			other, _, _ := newLocalCA(t, t.TempDir())
			since = e.mark()
			out, err = mariadbCLI(t, e.cnf(t, e.acct, "protocol=TCP", "host=localhost"), other, "--ssl-ca=/w/root.pem", "--ssl-verify-server-cert", "-e", "SELECT 1")
			if err == nil || out != "ERROR 2026 (HY000): TLS/SSL error: unable to get local issuer certificate" {
				t.Fatalf("another CA's root: %v %s", err, out)
			}
			wantLines(t, e.connEvents(t, since))
			// --skip-ssl: a plaintext session on the same proxy.
			since = e.mark()
			if out, err := mariadbCLI(t, e.cnf(t, e.acct, "protocol=TCP"), "", "--skip-ssl", "-e", "SELECT 'plain'"); err != nil || out != "plain" {
				t.Fatalf("--skip-ssl: %v %s", err, out)
			}
			wantSessionTLS(t, e.connEvents(t, since), "")
		})

		t.Run("SSLRequest refusals", func(t *testing.T) {
			// Plaintext sent with the SSLRequest: refused, never a
			// handshake, and one event.
			since := e.mark()
			c := dialMySQLGreeted(t, e)
			if _, err := c.Write(append(mysqlSSLRequest(), mysqltest.Packets(2, []byte("plaintext after the TLS request"))...)); err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(c)
			if len(b) < 7 || b[4] != 0xFF || binary.LittleEndian.Uint16(b[5:]) != 1043 || !strings.Contains(string(b), "nothing may come before TLS") {
				t.Fatalf("stuffed SSLRequest answered % x", b)
			}
			wantLines(t, e.connEvents(t, since), "error protocol violation: client sent data with its TLS request; nothing may come before TLS")
			// A probe: SSLRequest, then close before a ClientHello. No event.
			since = e.mark()
			c = dialMySQLGreeted(t, e)
			if _, err := c.Write(mysqlSSLRequest()); err != nil {
				t.Fatal(err)
			}
			c.Close()
			wantLines(t, e.connEvents(t, since))
		})

		t.Run("server gives up during the handshake", func(t *testing.T) {
			// The server's connect_timeout (10 s by default) counts from
			// accept and ends a stalled handshake, or snag's 30 s limit
			// does: one timeout event, nothing written into the handshake.
			since := e.mark()
			c := dialMySQLGreeted(t, e)
			if _, err := c.Write(append(mysqlSSLRequest(), 0x16, 0x03, 0x01, 0x00, 0x80)); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_ = c.SetDeadline(start.Add(40 * time.Second))
			if b, err := io.ReadAll(c); len(b) > 0 || err != nil {
				t.Fatalf("stalled handshake answered % x (%v)", b, err)
			}
			if d := time.Since(start); d > 35*time.Second {
				t.Fatalf("closed after %s", d)
			}
			wantLines(t, e.connEvents(t, since), "error client TLS handshake failed: timeout")
		})
	})
}

// TestMySQLClientTLSStalledShutdown: snag stops without waiting out its
// shutdown grace while a client that sent its SSLRequest never sends its
// ClientHello.
func TestMySQLClientTLSStalledShutdown(t *testing.T) {
	e, _ := startMySQLTLS(t, mysqlFromEnv(t, "mysqld"))
	c := dialMySQLGreeted(t, e)
	if _, err := c.Write(mysqlSSLRequest()); err != nil {
		t.Fatal(err)
	}
	// Nothing answers an SSLRequest: give snag time to read it.
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	e.snag.Stop()
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("stop took %s with a stalled handshake", d)
	}
}
