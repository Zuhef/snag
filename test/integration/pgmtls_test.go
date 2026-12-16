//go:build integration

package integration

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zuhef/snag/pkg/client"
)

// pgMTLSConfig has two pg proxies in front of the same server that
// terminate client TLS and check client certificates: db requires one,
// dbo takes one optionally. Statement logging is on and db has one
// statement fault.
const pgMTLSConfig = `version: 1
seed: 5
log: { pg_statements: true }
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %[1]s
    pg: { client_tls: terminate }
    tls: { cert_names: [localhost, 127.0.0.1], client_auth: require, client_ca_file: '%[2]s' }
  - name: dbo
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %[1]s
    pg: { client_tls: terminate }
    tls: { cert_names: [localhost, 127.0.0.1], client_auth: optional, client_ca_file: '%[2]s' }
rules:
  - name: ser-fail
    proxy: db
    match: { statement: 'snag_mtls_40001' }
    actions:
      - pg_error: { preset: serialization_failure }
`

const (
	plaintextRefused    = "client TLS required: plaintext startup refused"
	plaintextRefusedMsg = "snag: this proxy requires TLS (it checks client certificates)"
)

// stmtTLS waits for the newest statement event of proxy whose statement
// contains marker and returns its TLS.
func stmtTLS(t *testing.T, snag *snagProc, proxy, marker string) *client.TLSInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs := proxyEvents(t, snag, proxy, "")
		for i := len(evs) - 1; i >= 0; i-- {
			if e := evs[i]; (e.Kind == "pass" || e.Kind == "fault") && strings.Contains(e.Detail, marker) {
				return e.TLS
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no statement event for %s on %s", marker, proxy)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// refusals returns the plaintext-startup refusal events of proxy.
func refusals(t *testing.T, snag *snagProc, proxy string) []client.Event {
	t.Helper()
	var out []client.Event
	for _, e := range proxyEvents(t, snag, proxy, "error") {
		if e.Detail == plaintextRefused {
			out = append(out, e)
		}
	}
	return out
}

// wantOneRefusal waits for exactly one refusal event of proxy more than
// before; it carries no tls.
func wantOneRefusal(t *testing.T, snag *snagProc, proxy string, before int) {
	t.Helper()
	waitForCount(t, "refusal events", before+1, func() int { return len(refusals(t, snag, proxy)) })
	time.Sleep(300 * time.Millisecond) // a second event would arrive by now
	evs := refusals(t, snag, proxy)
	if len(evs) != before+1 || evs[before].TLS != nil {
		t.Fatalf("refusal events %+v, want one more than %d without tls", evs, before)
	}
}

// connectPGMTLS connects pgx to proxy with tlsCfg (plaintext when nil).
func connectPGMTLS(t *testing.T, snag *snagProc, proxy string, up *pgx.ConnConfig, tlsCfg *tls.Config) (*pgx.Conn, error) {
	t.Helper()
	cfg := up.Copy()
	host, port, _ := net.SplitHostPort(snag.Addr(proxy))
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks, cfg.TLSConfig = host, uint16(p), nil, tlsCfg
	cfg.ConnectTimeout = 10 * time.Second
	c, err := pgx.ConnectConfig(ctxFor(t, 15*time.Second), cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Close(ctxFor(t, 5*time.Second)) })
	}
	return c, err
}

// TestPGMTLS runs the snag binary with pg proxies that check client
// certificates in front of a real Postgres, and connects with psql and
// pgx: a valid certificate works and is on the events, one from another
// CA or none is refused in the handshake, and a plaintext startup is
// refused with FATAL 28000 so the check cannot be skipped. A plaintext
// CancelRequest still cancels a query of a TLS session.
func TestPGMTLS(t *testing.T) {
	up, err := pgx.ParseConfig(pgDSN(t))
	if err != nil {
		t.Fatalf("SNAG_TEST_PG_DSN: %v", err)
	}
	dir := t.TempDir()
	root, pool, _ := newLocalCA(t, dir)
	ca, other := newTestCA(t, "pg-client-ca"), newTestCA(t, "pg-other-ca")
	caFile := ca.pemFile(t, dir)
	snag := startSnagIn(t, dir, yamlf(pgMTLSConfig, net.JoinHostPort(up.Host, strconv.Itoa(int(up.Port))), caFile))
	for proxy, mode := range map[string]string{"db": "require", "dbo": "optional"} {
		v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), proxy)
		if err != nil || v.Status.TLS == nil || v.Status.TLS.ClientAuth != mode || v.TLS == nil || v.TLS.ClientCAFile != caFile {
			t.Fatalf("%s: status.tls %+v spec.tls %+v %v", proxy, v.Status.TLS, v.TLS, err)
		}
	}
	valid, wrong := ca.clientCert(t), other.clientCert(t)
	sum := sha256.Sum256(valid.Certificate[0])
	validFP := hex.EncodeToString(sum[:])
	const (
		required  = handshakeFailed + "client certificate required (sni=localhost)"
		untrusted = handshakeFailed + "client certificate not trusted (sni=localhost)"
	)

	t.Run("psql", func(t *testing.T) {
		psql, _ := interopTool(t, "psql", "--version")
		files := t.TempDir()
		vcrt, vkey := certFiles(t, files, "valid", valid)
		wcrt, wkey := certFiles(t, files, "wrong", wrong)
		full := "host=localhost hostaddr=127.0.0.1 sslmode=verify-full sslrootcert=" + root

		out, err := psqlTLS(t, psql, dir, snag, up, full+" sslcert="+vcrt+" sslkey="+vkey, "select 1 as snag_mtls_psql")
		if err != nil || out != "1" {
			t.Fatalf("valid certificate: %v\n%s", err, out)
		}
		if ti := stmtTLS(t, snag, "db", "snag_mtls_psql"); ti == nil || ti.ClientCert != validFP || ti.SNI != "localhost" {
			t.Fatalf("event.tls %+v, want client_cert %s", ti, validFP)
		}
		out, err = psqlTLS(t, psql, dir, snag, up, full+" sslcert="+vcrt+" sslkey="+vkey, "select 1 as snag_mtls_40001")
		if err == nil || !strings.Contains(out, "could not serialize access") {
			t.Fatalf("fault: %v\n%s", err, out)
		}
		if ti := stmtTLS(t, snag, "db", "snag_mtls_40001"); ti == nil || ti.ClientCert != validFP {
			t.Fatalf("fault event.tls %+v, want client_cert %s", ti, validFP)
		}

		// psqlOut is the TLS alert psql prints, as quoted in docs/CONFIG.md.
		for _, c := range []struct{ name, conninfo, want, psqlOut string }{
			{"another CA", full + " sslcert=" + wcrt + " sslkey=" + wkey, untrusted, "SSL error: tlsv1 alert unknown ca"},
			{"no certificate", full, required, "SSL error: tlsv13 alert certificate required"},
			{"no certificate over TLS 1.2", full + " ssl_max_protocol_version=TLSv1.2", required, "SSL error: sslv3 alert handshake failure"},
		} {
			before := len(handshakeErrors(t, snag, "db"))
			out, err := psqlTLS(t, psql, dir, snag, up, c.conninfo, "select 1")
			if err == nil || !strings.Contains(out, c.psqlOut) {
				t.Fatalf("%s: %v, want psql to print %q\n%s", c.name, err, c.psqlOut, out)
			}
			waitHandshakeError(t, snag, "db", before, c.want, true)
		}

		before := len(refusals(t, snag, "db"))
		out, err = psqlTLS(t, psql, dir, snag, up, "host=127.0.0.1 sslmode=disable", "select 1")
		t.Logf("sslmode=disable: %v\n%s", err, out)
		if err == nil || !strings.Contains(out, "FATAL:  "+plaintextRefusedMsg) {
			t.Fatalf("plaintext: %v\n%s", err, out)
		}
		wantOneRefusal(t, snag, "db", before)

		// prefer falls back to plaintext after any certificate refusal in a
		// TLS 1.2 handshake and is then refused there too; over TLS 1.3 the
		// alert comes after the handshake, so there is no plaintext retry.
		for _, cert := range []struct{ name, conninfo, want string }{
			{"no certificate", "", required},
			{"another CA", " sslcert=" + wcrt + " sslkey=" + wkey, untrusted},
		} {
			for _, c := range []struct {
				version string
				retry   bool
			}{{"TLSv1.2", true}, {"TLSv1.3", false}} {
				hs, ref := len(handshakeErrors(t, snag, "db")), len(refusals(t, snag, "db"))
				out, err := psqlTLS(t, psql, dir, snag, up, "host=localhost hostaddr=127.0.0.1 sslmode=prefer ssl_max_protocol_version="+c.version+cert.conninfo, "select 1")
				t.Logf("sslmode=prefer %s, %s: %v\n%s", c.version, cert.name, err, out)
				if err == nil || strings.Contains(out, plaintextRefusedMsg) != c.retry {
					t.Fatalf("sslmode=prefer %s, %s: %v, want plaintext retry %v\n%s", c.version, cert.name, err, c.retry, out)
				}
				waitHandshakeError(t, snag, "db", hs, cert.want, true)
				if c.retry {
					wantOneRefusal(t, snag, "db", ref)
				} else if n := len(refusals(t, snag, "db")); n != ref {
					t.Fatalf("sslmode=prefer %s, %s: %d refusal events, want %d", c.version, cert.name, n, ref)
				}
			}
		}

		// allow starts in plaintext and, refused, connects again with TLS.
		before = len(refusals(t, snag, "db"))
		out, err = psqlTLS(t, psql, dir, snag, up, "host=127.0.0.1 sslmode=allow sslcert="+vcrt+" sslkey="+vkey, "select 1 as snag_mtls_allow")
		if err != nil || out != "1" {
			t.Fatalf("sslmode=allow: %v\n%s", err, out)
		}
		if ti := stmtTLS(t, snag, "db", "snag_mtls_allow"); ti == nil || ti.ClientCert != validFP {
			t.Fatalf("sslmode=allow: event.tls %+v, want client_cert %s", ti, validFP)
		}
		wantOneRefusal(t, snag, "db", before)
	})

	t.Run("pgx", func(t *testing.T) {
		withCert := &tls.Config{RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{*valid}}
		var one int
		for _, proxy := range []string{"db", "dbo"} {
			c, err := connectPGMTLS(t, snag, proxy, up, withCert)
			if err != nil {
				t.Fatalf("%s: valid certificate: %v", proxy, err)
			}
			m := "snag_mtls_pgx_" + proxy
			if err := c.QueryRow(ctxFor(t, 10*time.Second), "select 1 as "+m).Scan(&one); err != nil {
				t.Fatal(err)
			}
			if ti := stmtTLS(t, snag, proxy, m); ti == nil || ti.ClientCert != validFP {
				t.Fatalf("%s: event.tls %+v, want client_cert %s", proxy, ti, validFP)
			}

			// Plaintext is refused under optional too.
			before := len(refusals(t, snag, proxy))
			_, err = connectPGMTLS(t, snag, proxy, up, nil)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Severity != "FATAL" || pe.Code != "28000" || pe.Message != plaintextRefusedMsg {
				t.Fatalf("%s: plaintext: %v", proxy, err)
			}
			wantOneRefusal(t, snag, proxy, before)
		}

		// optional serves a TLS client without a certificate.
		c, err := connectPGMTLS(t, snag, "dbo", up, &tls.Config{RootCAs: pool, ServerName: "localhost"})
		if err != nil {
			t.Fatalf("optional without a certificate: %v", err)
		}
		if err := c.QueryRow(ctxFor(t, 10*time.Second), "select 1 as snag_mtls_nocert").Scan(&one); err != nil {
			t.Fatal(err)
		}
		if ti := stmtTLS(t, snag, "dbo", "snag_mtls_nocert"); ti == nil || ti.ClientCert != "" {
			t.Fatalf("event.tls %+v, want tls without client_cert", ti)
		}

		// Direct TLS (no SSLRequest) gets the same certificate check.
		direct := up.Copy()
		direct.SSLNegotiation = "direct"
		withCertDirect := withCert.Clone()
		withCertDirect.NextProtos = []string{"postgresql"}
		c, err = connectPGMTLS(t, snag, "db", direct, withCertDirect)
		if err != nil {
			t.Fatalf("direct, valid certificate: %v", err)
		}
		if err := c.QueryRow(ctxFor(t, 10*time.Second), "select 1 as snag_mtls_direct").Scan(&one); err != nil {
			t.Fatal(err)
		}
		if ti := stmtTLS(t, snag, "db", "snag_mtls_direct"); ti == nil || ti.ClientCert != validFP || ti.ALPN != "postgresql" {
			t.Fatalf("direct: event.tls %+v, want client_cert %s and ALPN postgresql", ti, validFP)
		}
		before := len(handshakeErrors(t, snag, "db"))
		if _, err := connectPGMTLS(t, snag, "db", direct, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"postgresql"}}); err == nil {
			t.Fatal("direct, no certificate: connected")
		}
		waitHandshakeError(t, snag, "db", before, required, true)

		for _, c := range []struct {
			name, proxy string
			cfg         *tls.Config
			want        string
		}{
			{"no certificate", "db", &tls.Config{RootCAs: pool, ServerName: "localhost"}, required},
			{"another CA", "db", sendCert(pool, wrong), untrusted},
			{"another CA optional", "dbo", sendCert(pool, wrong), untrusted},
		} {
			before := len(handshakeErrors(t, snag, c.proxy))
			if _, err := connectPGMTLS(t, snag, c.proxy, up, c.cfg); err == nil {
				t.Fatalf("%s: connected", c.name)
			}
			waitHandshakeError(t, snag, c.proxy, before, c.want, true)
		}
	})

	t.Run("plaintext cancel", func(t *testing.T) {
		c, err := connectPGMTLS(t, snag, "db", up, &tls.Config{RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{*valid}})
		if err != nil {
			t.Fatal(err)
		}
		pid, key := c.PgConn().PID(), c.PgConn().SecretKey()
		before := len(refusals(t, snag, "db"))
		done := make(chan error, 1)
		go func() {
			_, err := c.Exec(ctxFor(t, 30*time.Second), "select pg_sleep(20)")
			done <- err
		}()
		msg := make([]byte, 12, 12+len(key))
		binary.BigEndian.PutUint32(msg[0:4], uint32(12+len(key)))
		binary.BigEndian.PutUint32(msg[4:8], 80877102)
		binary.BigEndian.PutUint32(msg[8:12], pid)
		msg = append(msg, key...)
		// A cancel that arrives before the statement runs is ignored, so
		// send one every 200ms until the query ends.
		deadline := time.After(15 * time.Second)
	wait:
		for {
			if _, err := dialPG(t, snag).Write(msg); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				var pe *pgconn.PgError
				if !errors.As(err, &pe) || pe.Code != "57014" {
					t.Fatalf("query after a plaintext cancel: %v, want 57014", err)
				}
				break wait
			case <-deadline:
				t.Fatal("plaintext CancelRequest did not cancel the query")
			case <-time.After(200 * time.Millisecond):
			}
		}
		if n := len(refusals(t, snag, "db")); n != before {
			t.Fatalf("refusal events %d, want %d", n, before)
		}
	})

	for _, e := range proxyEvents(t, snag, "", "error") {
		if strings.Contains(e.Detail, "tls:") {
			t.Fatalf("TLS library text in %q", e.Detail)
		}
	}
}
