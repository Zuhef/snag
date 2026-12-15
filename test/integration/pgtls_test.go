//go:build integration

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/pkg/client"
)

// pgTLSConfig is a pg proxy that terminates client TLS, with statement
// logging and one statement fault.
const pgTLSConfig = `version: 1
seed: 5
log: { pg_statements: true }
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %s
    pg: { client_tls: terminate }
    tls: { cert_names: [localhost, 127.0.0.1] }
rules:
  - name: ser-fail
    proxy: db
    match: { statement: 'snag_tls_40001' }
    actions:
      - pg_error: { preset: serialization_failure }
`

// startPGTLS starts snag with a persistent local CA and a terminating pg
// proxy in front of SNAG_TEST_PG_DSN. It returns the process, its home
// dir, the CA root's path and a pool holding it, and the upstream config.
func startPGTLS(t *testing.T) (*snagProc, string, string, *x509.CertPool, *pgx.ConnConfig) {
	snag, dir, root, pool, _, up := startPGTLSInfo(t)
	return snag, dir, root, pool, up
}

// startPGTLSInfo is startPGTLS that also returns the CA's info.
func startPGTLSInfo(t *testing.T) (*snagProc, string, string, *x509.CertPool, localca.Info, *pgx.ConnConfig) {
	t.Helper()
	cfg, err := pgx.ParseConfig(pgDSN(t))
	if err != nil {
		t.Fatalf("SNAG_TEST_PG_DSN: %v", err)
	}
	dir := t.TempDir()
	root, pool, info := newLocalCA(t, dir)
	snag := startSnagIn(t, dir, yamlf(pgTLSConfig, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))))
	return snag, dir, root, pool, info, cfg
}

// pgConnTLS reads the TLS of the newest statement event of db whose
// statement contains marker (pg_statements is on), waiting for it.
func pgConnTLS(t *testing.T, snag *snagProc, marker string) *client.TLSInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs := proxyEvents(t, snag, "db", "")
		for i := len(evs) - 1; i >= 0; i-- {
			if e := evs[i]; (e.Kind == "pass" || e.Kind == "fault") && strings.Contains(e.Detail, marker) {
				return e.TLS
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no statement event for %s", marker)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// psqlTLS runs psql through proxy db with the extra conninfo, HOME set to
// home, and returns its output.
func psqlTLS(t *testing.T, psql, home string, snag *snagProc, up *pgx.ConnConfig, conninfo, sql string) (string, error) {
	t.Helper()
	_, port, _ := net.SplitHostPort(snag.Addr("db"))
	cmd := exec.Command(psql, "port="+port+" user="+up.User+" dbname="+up.Database+" connect_timeout=10 "+conninfo, "-XAtc", sql)
	cmd.Env = append(baseEnv(home), "PGPASSWORD="+up.Password)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// connectPGTLS connects pgx to proxy db over TLS verified against pool
// for serverName, or in plaintext when pool is nil.
func connectPGTLS(t *testing.T, snag *snagProc, up *pgx.ConnConfig, pool *x509.CertPool, serverName string) (*pgx.Conn, error) {
	t.Helper()
	cfg := up.Copy()
	host, port, _ := net.SplitHostPort(snag.Addr("db"))
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks, cfg.TLSConfig = host, uint16(p), nil, nil
	cfg.ConnectTimeout = 10 * time.Second
	if pool != nil {
		cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: serverName}
	}
	c, err := pgx.ConnectConfig(ctxFor(t, 15*time.Second), cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Close(ctxFor(t, 5*time.Second)) })
	}
	return c, err
}

// sslRequest is the 8-byte Postgres SSLRequest.
var sslRequest = []byte{0, 0, 0, 8, 4, 210, 22, 47}

// TestPGClientTLS terminates Postgres client TLS with a persistent local
// CA through the snag binary: psql in every sslmode, channel binding with
// a plaintext upstream leg, a Go client, statement faults over TLS,
// event.tls, refusals and handshake failure events.
func TestPGClientTLS(t *testing.T) {
	snag, dir, root, pool, info, up := startPGTLSInfo(t)
	// The banner ends with the seed, after the API line startSnagIn waits for.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(snag.stdout.String(), "Seed: ") && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if out := snag.stdout.String(); !strings.Contains(out, "Local CA: sha256 "+info.SHA256+"\n") {
		t.Errorf("banner does not name the root:\n%s", out)
	}
	if v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), "db"); err != nil || v.Status.TLS == nil || v.Status.TLS.Mode != "terminate" {
		t.Fatalf("status.tls: %+v %v", v.Status.TLS, err)
	}

	t.Run("psql", func(t *testing.T) {
		psql, _ := interopTool(t, "psql", "--version")
		for i, c := range []struct {
			conninfo string
			tls      bool
			sni      string
		}{
			{"host=127.0.0.1 sslmode=require", true, ""},
			{"host=127.0.0.1 sslmode=verify-ca sslrootcert=" + root, true, ""},
			{"host=localhost hostaddr=127.0.0.1 sslmode=verify-full sslrootcert=" + root, true, "localhost"},
			{"host=127.0.0.1 sslmode=disable", false, ""},
			// allow tries plaintext first, which snag accepts.
			{"host=127.0.0.1 sslmode=allow", false, ""},
			// Without a root.crt, prefer takes the TLS snag offers.
			{"host=127.0.0.1 sslmode=prefer", true, ""},
			{"host=127.0.0.1 sslmode=require channel_binding=disable", true, ""},
			{"host=127.0.0.1 sslmode=require channel_binding=prefer", true, ""},
		} {
			marker := "snag_psql_" + strconv.Itoa(i)
			out, err := psqlTLS(t, psql, dir, snag, up, c.conninfo, "select 1 as "+marker)
			if err != nil || out != "1" {
				t.Fatalf("%s: %v\n%s", c.conninfo, err, out)
			}
			ti := pgConnTLS(t, snag, marker)
			if c.tls != (ti != nil) || ti != nil && (ti.Version != "1.3" || ti.SNI != c.sni || ti.ALPN != "" && ti.ALPN != "postgresql") {
				t.Fatalf("%s: event.tls %+v", c.conninfo, ti)
			}
		}
		// A statement fault over TLS.
		out, err := psqlTLS(t, psql, dir, snag, up, "host=127.0.0.1 sslmode=verify-ca sslrootcert="+root, "select 1 as snag_tls_40001")
		if err == nil || !strings.Contains(out, "could not serialize access") {
			t.Fatalf("fault over TLS: %v\n%s", err, out)
		}
		if ti := pgConnTLS(t, snag, "snag_tls_40001"); ti == nil {
			t.Fatal("fault event without event.tls")
		}
		for _, c := range []struct{ conninfo, want string }{
			{"host=other.localhost hostaddr=127.0.0.1 sslmode=verify-full sslrootcert=" + root,
				`server certificate for "localhost" (and 1 other name) does not match host name "other.localhost"`},
			{"host=127.0.0.1 sslmode=require channel_binding=require",
				"channel binding is required, but server did not offer an authentication method that supports channel binding"},
		} {
			if out, err := psqlTLS(t, psql, dir, snag, up, c.conninfo, "select 1"); err == nil || !strings.Contains(out, c.want) {
				t.Errorf("%s: %v\n%s", c.conninfo, err, out)
			}
		}
		// libpq checks the host name after the handshake, so a name
		// mismatch is not a failed handshake: no event. Under load libpq
		// can close before snag has finished its side of the handshake,
		// which is reported as connection closed; nothing else may appear.
		// A client that rejects the certificate and closes at once can
		// likewise be reported as connection closed instead of rejected.
		const closed = handshakeFailed + "connection closed"
		mismatch := closed + " (sni=other.localhost)"
		refusals := func() []string {
			var out []string
			for _, d := range handshakeErrors(t, snag, "db") {
				if d != mismatch {
					out = append(out, d)
				}
			}
			return out
		}
		if errs := refusals(); len(errs) != 0 {
			t.Fatalf("handshake errors %q", errs)
		}

		// A client whose root.crt does not hold snag's root: require fails,
		// prefer falls back to plaintext; each refusal is one event.
		other, _, _ := newLocalCA(t, t.TempDir())
		pgdir := filepath.Join(dir, ".postgresql")
		b, err := os.ReadFile(other)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(pgdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pgdir, "root.crt"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(pgdir)
		if out, err := psqlTLS(t, psql, dir, snag, up, "host=127.0.0.1 sslmode=require", "select 1"); err == nil || !strings.Contains(out, "certificate verify failed") {
			t.Fatalf("require with a root.crt without snag's root: %v\n%s", err, out)
		}
		out, err = psqlTLS(t, psql, dir, snag, up, "host=127.0.0.1 sslmode=prefer", "select 1 as snag_prefer_fallback")
		if err != nil || out != "1" {
			t.Fatalf("prefer with a root.crt without snag's root: %v\n%s", err, out)
		}
		if ti := pgConnTLS(t, snag, "snag_prefer_fallback"); ti != nil {
			t.Fatalf("prefer fell back with event.tls %+v", ti)
		}
		const rejected = handshakeFailed + "client rejected the certificate (does it trust the snag CA?)"
		waitForCount(t, "handshake errors", 2, func() int { return len(refusals()) })
		for _, d := range refusals() {
			if d != rejected && d != closed {
				t.Fatalf("handshake error %q", d)
			}
		}
	})

	before := len(handshakeErrors(t, snag, "db"))
	t.Run("go client", func(t *testing.T) {
		c, err := connectPGTLS(t, snag, up, pool, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		var one int
		if err := c.QueryRow(ctxFor(t, 10*time.Second), "select 1 as snag_go_tls").Scan(&one); err != nil || one != 1 {
			t.Fatalf("select: %v", err)
		}
		_, err = c.Exec(ctxFor(t, 10*time.Second), "select 1 as snag_tls_40001_go")
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "40001" {
			t.Fatalf("fault over TLS: %v", err)
		}
		for _, m := range []string{"snag_go_tls", "snag_tls_40001_go"} {
			if ti := pgConnTLS(t, snag, m); ti == nil || ti.Version != "1.3" || ti.SNI != "localhost" {
				t.Fatalf("%s: event.tls %+v", m, ti)
			}
		}
		p, err := connectPGTLS(t, snag, up, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := p.QueryRow(ctxFor(t, 10*time.Second), "select 1 as snag_go_plain").Scan(&one); err != nil {
			t.Fatal(err)
		}
		if ti := pgConnTLS(t, snag, "snag_go_plain"); ti != nil {
			t.Fatalf("plaintext session with event.tls %+v", ti)
		}
		// A client that trusts no root: one classified event.
		if _, err := connectPGTLS(t, snag, up, x509.NewCertPool(), "localhost"); err == nil {
			t.Fatal("connected without trusting the CA")
		}
		waitForCount(t, "handshake error", before+1, func() int { return len(handshakeErrors(t, snag, "db")) })
		if d := handshakeErrors(t, snag, "db")[before]; d != handshakeFailed+"client rejected the certificate (does it trust the snag CA?) (sni=localhost)" {
			t.Fatalf("handshake error %q", d)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		n := len(handshakeErrors(t, snag, "db"))
		closes := len(proxyEvents(t, snag, "db", "conn_close"))
		// Plaintext sent with the SSLRequest: FATAL 08P01, no handshake.
		c := dialPG(t, snag)
		sm, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber,
			Parameters: map[string]string{"user": up.User, "database": up.Database}}).Encode(nil)
		if _, err := c.Write(append(append([]byte{}, sslRequest...), sm...)); err != nil {
			t.Fatal(err)
		}
		wantFatal(t, c, "received unencrypted data after encryption request")

		// A second SSLRequest inside TLS.
		c = dialPG(t, snag)
		tc := tlsAfterSSLRequest(t, c, pool)
		if _, err := tc.Write(sslRequest); err != nil {
			t.Fatal(err)
		}
		wantFatal(t, tc, "encryption already negotiated")

		// A probe: SSLRequest, 'S', close. No event.
		c = dialPG(t, snag)
		if _, err := c.Write(sslRequest); err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(io.LimitReader(c, 1)); err != nil || string(b) != "S" {
			t.Fatalf("probe got %q %v", b, err)
		}
		c.Close()
		waitForCount(t, "probe closed", closes+3, func() int { return len(proxyEvents(t, snag, "db", "conn_close")) })
		if errs := handshakeErrors(t, snag, "db"); len(errs) != n {
			t.Fatalf("handshake errors %q", errs[n:])
		}
		for _, e := range proxyEvents(t, snag, "db", "error") {
			if strings.Contains(e.Detail, "tls:") {
				t.Fatalf("TLS library text in %q", e.Detail)
			}
		}
	})
}

// TestPGClientTLSDirect: a client that starts TLS without an SSLRequest
// (direct TLS, PostgreSQL 17's sslnegotiation=direct) through the snag
// binary: pgx with sslnegotiation=direct and verify-full runs statements
// and a statement fault, whose events carry event.tls with ALPN
// postgresql; a client that offers no ALPN, or only h2, is refused with
// one classified error event and no Postgres error.
func TestPGClientTLSDirect(t *testing.T) {
	snag, _, root, pool, up := startPGTLS(t)
	u := url.URL{Scheme: "postgres", User: url.UserPassword(up.User, up.Password), Host: snag.Addr("db"), Path: "/" + up.Database,
		RawQuery: url.Values{"sslnegotiation": {"direct"}, "sslmode": {"verify-full"}, "sslrootcert": {root}, "connect_timeout": {"10"}}.Encode()}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	// verify-full against 127.0.0.1 sends no SNI; name the server instead.
	cfg.TLSConfig.ServerName = "localhost"
	cfg.Fallbacks = nil
	c, err := pgx.ConnectConfig(ctxFor(t, 15*time.Second), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctxFor(t, 5*time.Second))
	var one int
	if err := c.QueryRow(ctxFor(t, 10*time.Second), "select 1 as snag_direct").Scan(&one); err != nil || one != 1 {
		t.Fatalf("select: %v", err)
	}
	_, err = c.Exec(ctxFor(t, 10*time.Second), "select 1 as snag_tls_40001_direct")
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "40001" {
		t.Fatalf("fault over direct TLS: %v", err)
	}
	for _, m := range []string{"snag_direct", "snag_tls_40001_direct"} {
		if ti := pgConnTLS(t, snag, m); ti == nil || ti.Version != "1.3" || ti.ALPN != "postgresql" || ti.SNI != "localhost" {
			t.Fatalf("%s: event.tls %+v", m, ti)
		}
	}

	for i, alpn := range [][]string{nil, {"h2"}} {
		raw := dialPG(t, snag)
		rec := &readRecorder{Conn: raw}
		tc := tls.Client(rec, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: alpn})
		err := tc.Handshake()
		if (alpn == nil) != (err == nil) {
			t.Fatalf("ALPN %q: handshake %v", alpn, err)
		}
		if err == nil {
			if b, err := io.ReadAll(tc); len(b) != 0 || err != nil {
				t.Fatalf("no ALPN: read %q %v after the handshake", b, err)
			}
		}
		if strings.Contains(string(rec.read), "FATAL") {
			t.Fatalf("ALPN %q: Postgres error in plaintext", alpn)
		}
		waitForCount(t, "ALPN error", i+1, func() int { return len(handshakeErrors(t, snag, "db")) })
		if d := handshakeErrors(t, snag, "db")[i]; d != handshakeFailed+"no common application protocol (ALPN) (sni=localhost)" {
			t.Fatalf("ALPN %q: %q", alpn, d)
		}
	}
}

// readRecorder keeps what it reads.
type readRecorder struct {
	net.Conn
	read []byte
}

func (c *readRecorder) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read = append(c.read, p[:n]...)
	return n, err
}

// TestPGClientTLSStalledShutdown: snag stops without waiting out its 2 s
// shutdown grace while a client that got 'S' never sends its ClientHello,
// or a direct TLS client stalls after its ClientHello.
func TestPGClientTLSStalledShutdown(t *testing.T) {
	for _, direct := range []bool{false, true} {
		snag, _, _, _, _ := startPGTLS(t)
		c := dialPG(t, snag)
		if direct {
			if _, err := c.Write(clientHelloRecord(t)); err != nil {
				t.Fatal(err)
			}
			// The ServerHello shows the handshake is running.
			if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := c.Write(sslRequest); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(io.LimitReader(c, 1)); err != nil || string(b) != "S" {
				t.Fatalf("got %q %v", b, err)
			}
		}
		start := time.Now()
		snag.Stop()
		if d := time.Since(start); d > 1500*time.Millisecond {
			t.Fatalf("direct %v: stop took %s with a stalled handshake", direct, d)
		}
	}
}

// clientHelloRecord returns the ClientHello of a TLS client that offers
// ALPN postgresql for localhost.
func clientHelloRecord(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "localhost", NextProtos: []string{"postgresql"}}).Handshake()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func dialPG(t *testing.T, snag *snagProc) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", snag.Addr("db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

// tlsAfterSSLRequest sends SSLRequest on c and completes a TLS handshake
// trusting pool after the 'S'.
func tlsAfterSSLRequest(t *testing.T, c net.Conn, pool *x509.CertPool) *tls.Conn {
	t.Helper()
	if _, err := c.Write(sslRequest); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'S' {
		t.Fatalf("SSLRequest answered %q %v", b[0], err)
	}
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc
}

// wantFatal reads a FATAL 08P01 with message msg from c, then the close.
func wantFatal(t *testing.T, c io.Reader, msg string) {
	t.Helper()
	fe := pgproto3.NewFrontend(c, io.Discard)
	m, err := fe.Receive()
	if er, ok := m.(*pgproto3.ErrorResponse); err != nil || !ok || er.Severity != "FATAL" || er.Code != "08P01" || er.Message != msg {
		t.Fatalf("want FATAL 08P01 %q, got %#v %v", msg, m, err)
	}
	if _, err := fe.Receive(); err == nil {
		t.Fatal("connection open after FATAL")
	}
}

// waitForCount waits until n() reaches want.
func waitForCount(t *testing.T, what string, want int, n func() int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for n() < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d, want %d", what, n(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
