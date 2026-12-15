//go:build integration

package integration

import (
	"crypto/tls"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// pgSCRAMConfig has three pg proxies in front of the same server:
// terminating with TLS to the server (tlsup), terminating with plaintext
// to the server (plainup), and deny with TLS to the server (deny).
const pgSCRAMConfig = `version: 1
proxies:
  - name: tlsup
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %[1]s
    pg: { client_tls: terminate }
    tls: { upstream: true, insecure_skip_verify: true, cert_names: [localhost, 127.0.0.1] }
  - name: plainup
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %[1]s
    pg: { client_tls: terminate }
    tls: { cert_names: [localhost, 127.0.0.1] }
  - name: deny
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %[1]s
    tls: { upstream: true, insecure_skip_verify: true }
`

// bindingHint is the Detail of the event that explains a SCRAM channel
// binding failure on a terminating proxy.
const bindingHint = "authentication failed; the server offers SCRAM-SHA-256-PLUS, whose channel binding cannot pass TLS termination (client: channel_binding=disable)"

// TestPGSCRAMMatrix logs in with psql and pgx, over TLS and in plaintext,
// with each channel_binding, through terminating proxies that reach the
// server with and without TLS, and through a deny proxy that reaches it
// with TLS. It pins the client error texts the docs quote and checks that
// only a TLS client leg rejected with 28000 after the server offered
// SCRAM-SHA-256-PLUS gets the explanation event. The rows with TLS to the
// server need a server with TLS (SNAG_PG_TLS=1 scripts/pg-test-server.sh
// start, as scripts/integration.sh does) and skip without one; the others
// run against any test server.
func TestPGSCRAMMatrix(t *testing.T) {
	up, err := pgx.ParseConfig(pgDSN(t))
	if err != nil {
		t.Fatalf("SNAG_TEST_PG_DSN: %v", err)
	}
	upAddr := net.JoinHostPort(up.Host, strconv.Itoa(int(up.Port)))
	serverTLS := serverOffersTLS(t, upAddr)
	dir := t.TempDir()
	_, pool, _ := newLocalCA(t, dir)
	snag := startSnagIn(t, dir, yamlf(pgSCRAMConfig, upAddr))
	psql, _ := interopTool(t, "psql", "--version")

	const (
		checkFailed   = "SCRAM channel binding check failed"
		wrongPassword = `password authentication failed for user "` // + user
		libpqNoPlus   = "channel binding is required, but server did not offer an authentication method that supports channel binding"
		pgxNoPlus     = "channel binding required but server does not support SCRAM-SHA-256-PLUS"
		libpqNonSSL   = "server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection"
		libpqNoSSL    = "channel binding required, but SSL not in use"
		pgxNoData     = "channel binding required but channel binding data is not available"
	)
	type row struct {
		proxy, tool string // tool psql-prefer: psql with sslmode=prefer
		tls         bool
		cb          string
		wrongPW     bool
		want        string // "" logs in; else each line is in the error
		hint        bool
	}
	rows := []row{
		// Plaintext from snag to the server: no SCRAM-SHA-256-PLUS.
		{"plainup", "psql", true, "disable", false, "", false},
		{"plainup", "psql", true, "prefer", false, "", false},
		{"plainup", "psql", true, "require", false, libpqNoPlus, false},
		{"plainup", "pgx", true, "disable", false, "", false},
		{"plainup", "pgx", true, "prefer", false, "", false},
		{"plainup", "pgx", true, "require", false, pgxNoPlus, false},
		{"plainup", "psql", false, "disable", false, "", false},
		{"plainup", "psql", false, "prefer", false, "", false},
		{"plainup", "psql", false, "require", false, libpqNoSSL, false},
		{"plainup", "pgx", false, "disable", false, "", false},
		{"plainup", "pgx", false, "prefer", false, "", false},
		{"plainup", "pgx", false, "require", false, pgxNoPlus, false},
		// TLS from snag to the server: it offers SCRAM-SHA-256-PLUS.
		{"tlsup", "psql", true, "disable", false, "", false},
		{"tlsup", "psql", true, "prefer", false, checkFailed, true},
		// libpq's default sslmode=prefer then tries again in plaintext.
		{"tlsup", "psql-prefer", true, "prefer", false, checkFailed + "\n" + libpqNonSSL, true},
		{"tlsup", "psql-prefer", true, "require", false, checkFailed + "\n" + libpqNoSSL, true},
		{"tlsup", "psql", true, "require", false, checkFailed, true},
		{"tlsup", "pgx", true, "disable", false, "", false},
		{"tlsup", "pgx", true, "prefer", false, checkFailed, true},
		{"tlsup", "pgx", true, "require", false, checkFailed, true},
		{"tlsup", "psql", true, "disable", true, wrongPassword + up.User, false},
		{"tlsup", "pgx", true, "disable", true, wrongPassword + up.User, false},
		// A plaintext client leg.
		{"tlsup", "psql", false, "disable", false, libpqNonSSL, false},
		{"tlsup", "psql", false, "prefer", false, libpqNonSSL, false},
		{"tlsup", "psql", false, "require", false, libpqNoSSL, false},
		{"tlsup", "pgx", false, "disable", false, "", false},
		{"tlsup", "pgx", false, "prefer", false, "", false},
		{"tlsup", "pgx", false, "require", false, pgxNoData, false},
		{"deny", "psql", false, "prefer", false, libpqNonSSL, false},
		{"deny", "psql", false, "require", false, libpqNoSSL, false},
		{"deny", "pgx", false, "prefer", false, "", false},
	}
	hints := map[string]int{}
	for _, r := range rows {
		name := r.proxy + "/" + r.tool + "/tls=" + strconv.FormatBool(r.tls) + "/channel_binding=" + r.cb
		if r.wrongPW {
			name += "/wrong password"
		}
		t.Run(name, func(t *testing.T) {
			if r.proxy != "plainup" && !serverTLS {
				t.Skip("the test server does not offer TLS (SNAG_PG_TLS=1 scripts/pg-test-server.sh start)")
			}
			password := up.Password
			if r.wrongPW {
				password = "snag-wrong-password"
			}
			host, port, _ := net.SplitHostPort(snag.Addr(r.proxy))
			var out string
			var err error
			switch r.tool {
			case "psql", "psql-prefer":
				sslmode := "disable"
				if r.tls {
					sslmode = "require"
				}
				if r.tool == "psql-prefer" {
					sslmode = "prefer"
				}
				cmd := exec.Command(psql, "host=localhost hostaddr="+host+" port="+port+" user="+up.User+" dbname="+up.Database+" connect_timeout=10 sslmode="+sslmode+" channel_binding="+r.cb, "-XAtc", "select 1")
				cmd.Env = append(baseEnv(dir), "PGPASSWORD="+password)
				var b []byte
				b, err = cmd.CombinedOutput()
				out = strings.TrimSpace(string(b))
			case "pgx":
				cfg := up.Copy()
				p, _ := strconv.Atoi(port)
				cfg.Host, cfg.Port, cfg.Fallbacks, cfg.TLSConfig = host, uint16(p), nil, nil
				cfg.ConnectTimeout, cfg.ChannelBinding, cfg.Password = 10*time.Second, r.cb, password
				if r.tls {
					cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: "localhost"}
				}
				var c *pgx.Conn
				if c, err = pgx.ConnectConfig(ctxFor(t, 15*time.Second), cfg); err == nil {
					var one int
					err = c.QueryRow(ctxFor(t, 10*time.Second), "select 1").Scan(&one)
					_ = c.Close(ctxFor(t, 5*time.Second))
				} else {
					out = err.Error()
				}
			}
			t.Logf("%s: %v: %s", name, err, out)
			if r.want == "" && err != nil || r.want != "" && err == nil {
				t.Errorf("%s: want %q, got %v\n%s", name, r.want, err, out)
			}
			for _, w := range strings.Split(r.want, "\n") {
				if !strings.Contains(out, w) {
					t.Errorf("%s: want %q in\n%s", name, w, out)
				}
			}
			if r.hint {
				hints[r.proxy]++
			}
		})
	}
	for _, p := range []string{"tlsup", "plainup", "deny"} {
		waitForCount(t, p+" sessions closed", len(proxyEvents(t, snag, p, "conn_open")), func() int { return len(proxyEvents(t, snag, p, "conn_close")) })
		errs := proxyEvents(t, snag, p, "error")
		if len(errs) != hints[p] {
			t.Errorf("%s: %d error events, want %d: %+v", p, len(errs), hints[p], errs)
		}
		for _, e := range errs {
			if e.Detail != bindingHint || e.TLS == nil || e.TLS.Version != "1.3" || e.TLS.SNI != "localhost" {
				t.Errorf("%s: error event %q tls %+v", p, e.Detail, e.TLS)
			}
		}
	}
}

// serverOffersTLS reports whether the Postgres server at addr answers an
// SSLRequest with 'S'.
func serverOffersTLS(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(sslRequest); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	return b[0] == 'S'
}
