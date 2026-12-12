//go:build integration

package integration

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// mysqlAuthRules fault statements of TestMySQLAuth.
const mysqlAuthRules = `rules:
  - {name: exp, proxy: db, match: {statement: "^select 'expired'"}, actions: [{mysql_error: {errno: 1105, message: expired refused}}]}
  - {name: expdl, proxy: db, match: {statement: "^select 'deadlocked'"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
`

// direct returns lines for cnf that log in to the server itself rather
// than to the proxy.
func (e *mysqlEnv) direct(t testing.TB) []string {
	t.Helper()
	host, port, err := net.SplitHostPort(e.srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	return []string{"host=" + host, "port=" + port}
}

// wantNoLogin checks, on mysqld, that the server saw no login of a.
// MariaDB keeps no per-account count without performance_schema.
func (e *mysqlEnv) wantNoLogin(t testing.TB, a mysqlAccount) {
	t.Helper()
	if e.srv.name != "mysqld" {
		return
	}
	if got := e.scalar(t, fmt.Sprintf("SELECT COUNT(*) FROM performance_schema.accounts WHERE USER = '%s'", a.user)); got != "0" {
		t.Errorf("the server saw %s logins of the account", got)
	}
}

// wantNoSha2 checks that MariaDB has no caching_sha2_password plugin.
func (e *mysqlEnv) wantNoSha2(t testing.TB) {
	t.Helper()
	user := "snag_it_" + strings.ToLower(rand.Text()[:12])
	t.Cleanup(func() { e.admin.Query("DROP USER IF EXISTS '" + user + "'@'%'") })
	_, err := e.admin.Query("CREATE USER '" + user + "'@'%' IDENTIFIED VIA caching_sha2_password USING PASSWORD('" + rand.Text() + "')")
	var se *mysqltest.ServerError
	if !errors.As(err, &se) || se.Code != 1524 || se.Message != "Plugin 'caching_sha2_password' is not loaded" {
		t.Errorf("MariaDB caching_sha2_password account: %v, want ERROR 1524", err)
	}
}

// TestMySQLAuth logs in through the snag binary on mysqld and MariaDB
// with expired passwords, idle timeouts, the caching_sha2_password cache,
// an upstream TLS leg and clients that require TLS.
func TestMySQLAuth(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", mysqlAuthRules, "--log-level", "debug")

		t.Run("expired password", func(t *testing.T) {
			a := e.account(t, "mysql_native_password")
			e.exec(t, fmt.Sprintf("ALTER USER '%s'@'%%' PASSWORD EXPIRE", a.user))
			// The server's sandbox refuses the SIGNAL that replaces the
			// faulted statement like any other statement, and the client
			// sees that refusal; the reset then works on the same
			// connection.
			newPass := mysqlAccount{a.user, "n" + a.pass}
			reset, msg := "ALTER USER CURRENT_USER() IDENTIFIED BY '"+newPass.pass+"'", "You must reset your password using ALTER USER statement before executing this statement."
			if srv.name == "mariadb" {
				reset, msg = "SET PASSWORD = PASSWORD('"+newPass.pass+"')", "You must SET PASSWORD before executing this statement"
			}
			since := e.mark()
			out, err := e.cliScript(t, e.cnf(t, a), "SELECT 'expired';\n"+reset+";\nSELECT 'after';\n", "--connect-expired-password", "--force")
			if want := "ERROR 1820 (HY000) at line 1: " + msg + "\nafter"; err != nil || out != want {
				t.Fatalf("mysql: %v\n%s\nwant:\n%s", err, out, want)
			}
			evs := e.connEvents(t, since)
			reset = "SET PASSWORD = PASSWORD(?)"
			if srv.name == "mysqld" {
				reset = "ALTER USER CURRENT_USER() IDENTIFIED BY ?"
			}
			wantLines(t, evs, "pass "+cliHello, "pass query SELECT ? 1820 HY000", "pass query "+reset, "pass query SELECT ?")
			for _, ev := range evs {
				if strings.Contains(evJSON(ev), newPass.pass) {
					t.Errorf("an event holds the new password: %s", evJSON(ev))
				}
			}
			if out, err := e.cli(t, e.cnf(t, newPass, e.direct(t)...), "-e", "SELECT 'reset'"); err != nil || out != "reset" {
				t.Errorf("login with the new password: %v %s", err, out)
			}
		})

		t.Run("expired password and a rollback fault", func(t *testing.T) {
			a := e.account(t, "mysql_native_password")
			e.exec(t, fmt.Sprintf("ALTER USER '%s'@'%%' PASSWORD EXPIRE", a.user))
			// The sandbox refuses the ROLLBACK the deadlock asks for, so
			// the client gets the deadlock and loses the connection rather
			// than be told of a rollback that did not happen.
			since := e.mark()
			out, err := e.cliScript(t, e.cnf(t, a), "SELECT 'deadlocked';\nSELECT 'after';\n", "--connect-expired-password", "--force")
			if want := "ERROR 1213 (40001) at line 1: " + deadlockMsg + "\nERROR 2013 (HY000) at line 2: Lost connection to MySQL server during query"; err != nil || out != want {
				t.Fatalf("mysql: %v\n%s\nwant:\n%s", err, out, want)
			}
			wantLines(t, e.connEvents(t, since), "pass "+cliHello, "pass query SELECT ? 1213 40001", "error rollback refused by server; connection closed so snag never reports a rollback that did not happen")
		})

		t.Run("idle wait_timeout", func(t *testing.T) {
			since := e.mark()
			c := e.dial(t, e.acct, 0)
			query(t, c, "SET SESSION wait_timeout = 2")
			// mysqld says why it ends the idle session; MariaDB just
			// closes it.
			seq, p, err := c.ReadPacket()
			if srv.name == "mysqld" {
				if err != nil || seq != 0 || len(p) < 3 || p[0] != 0xFF || int(p[1])|int(p[2])<<8 != 4031 {
					t.Fatalf("idle session: seq %d % x %v, want ERR 4031 at seq 0", seq, p, err)
				}
				_, p, err = c.ReadPacket()
			}
			if err == nil {
				t.Fatalf("idle session: % x after the timeout, want EOF", p)
			}
			waitFor(t, "the session to leave the process list", func() bool {
				return e.scalar(t, fmt.Sprintf("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = %d", c.Greeting.ConnID)) == "0"
			})
			wantLines(t, e.connEvents(t, since), "pass query SET SESSION wait_timeout = ?")
		})

		t.Run("caching_sha2 cold cache", func(t *testing.T) {
			if srv.name == "mariadb" {
				e.wantNoSha2(t)
				return
			}
			// A new account's cache is cold, so its first login needs full
			// authentication, which a plaintext client completes only with
			// the server's public key. snag sees just a close.
			a := e.account(t, "caching_sha2_password")
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, a), "-e", "SELECT 'cold'")
			if err == nil || !strings.HasPrefix(out, "ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.") {
				t.Fatalf("cold cache without the key: %v %s, want ERROR 2061", err, out)
			}
			wantLines(t, e.connEvents(t, since))
			since = e.mark()
			if out, err := e.cli(t, e.cnf(t, a, "get-server-public-key"), "-e", "SELECT 'cold'"); err != nil || out != "cold" {
				t.Fatalf("cold cache with the key: %v %s", err, out)
			}
			wantPassed(t, e.connEvents(t, since), cliHello, "query SELECT ?")

			// That login filled the cache: a plaintext login now takes fast
			// authentication. Another test can empty the cache in between,
			// so warm and try again then.
			for try := 1; ; try++ {
				since = e.mark()
				c, err := mysqltest.Dial(e.addr, mysqltest.Config{User: a.user, Password: a.pass, DB: e.db})
				if errors.Is(err, mysqltest.ErrFullAuth) && try < 3 {
					e.connEvents(t, since)
					if out, err := e.cli(t, e.cnf(t, a, append(e.direct(t), "get-server-public-key")...), "-e", "SELECT 'warm'"); err != nil || out != "warm" {
						t.Fatalf("warming the cache: %v %s", err, out)
					}
					continue
				}
				if err != nil || !c.FastAuth {
					t.Fatalf("warm cache: %v (fast auth %v)", err, c != nil && c.FastAuth)
				}
				query(t, c, "SELECT 'fast'")
				c.Close()
				wantPassed(t, e.connEvents(t, since), "query SELECT ?")
				break
			}
		})

		t.Run("client requires TLS", func(t *testing.T) {
			// snag does not offer TLS to clients by default, so a client
			// that requires it gives up after the greeting.
			a := e.account(t, "mysql_native_password")
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, a, "ssl-mode=REQUIRED"), "-e", "SELECT 'tls'")
			if err == nil || out != "ERROR 2026 (HY000): SSL connection error: SSL is required but the server doesn't support it" {
				t.Fatalf("ssl-mode=REQUIRED: %v %s, want ERROR 2026", err, out)
			}
			wantLines(t, e.connEvents(t, since))
			e.wantNoLogin(t, a)
		})

		t.Run("passthrough with a client that requires TLS", func(t *testing.T) {
			p := startMySQLSnag(t, srv, "    mysql: {client_tls: passthrough}\n", "", "--log-level", "debug")
			since := p.mark()
			out, err := p.cli(t, p.cnf(t, p.acct, "ssl-mode=REQUIRED"), "-e", "SHOW SESSION STATUS LIKE 'Ssl_version'")
			if err != nil || !strings.HasPrefix(out, "Ssl_version\tTLSv1.") {
				t.Fatalf("ssl-mode=REQUIRED through passthrough: %v %s", err, out)
			}
			// snag sees only TLS records: no statement events.
			wantLines(t, p.connEvents(t, since))
		})

		t.Run("tls.upstream", func(t *testing.T) {
			// Neither server's own certificate names a host, so snag can
			// reach them over TLS only without verification.
			u := startMySQLSnag(t, srv, "    tls: {upstream: true, insecure_skip_verify: true}\n", "", "--log-level", "debug")
			// snag warns at start, per proxy, that full authentication
			// cannot work here; a plaintext upstream leg gets no warning.
			const warning = `level=WARN msg="caching_sha2_password full authentication cannot work over tls.upstream from a plaintext client;`
			if n := strings.Count(u.snag.stderr.String(), warning); n != 1 || !strings.Contains(u.snag.stderr.String(), warning+` warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough" proxy=db`) {
				t.Errorf("%d startup warnings for the tls.upstream proxy db, want one:\n%s", n, u.snag.stderr.String())
			}
			if strings.Contains(e.snag.stderr.String(), "cannot work over tls.upstream") {
				t.Errorf("the plaintext proxy warned about tls.upstream:\n%s", e.snag.stderr.String())
			}
			ssl := func(t *testing.T, c *mysqltest.Client) {
				t.Helper()
				if r := query(t, c, "SHOW SESSION STATUS LIKE 'Ssl_version'"); !strings.HasPrefix(rows(t, r), "Ssl_version\tTLSv1.") {
					t.Errorf("the upstream leg is not TLS: %q", rows(t, r))
				}
			}

			since := u.mark()
			c := u.dial(t, u.acct, 0)
			if c.Plugin != "mysql_native_password" {
				t.Errorf("plugin %q", c.Plugin)
			}
			ssl(t, c)
			c.Close()
			wantPassed(t, u.connEvents(t, since), "query SHOW SESSION STATUS LIKE ?")

			if srv.name == "mariadb" {
				u.wantNoSha2(t)
				return
			}

			// Fast authentication: one direct login over TLS fills the
			// server's cache. Another test's FLUSH PRIVILEGES can empty
			// it again before snag's login, so warm and try again then.
			a := u.account(t, "caching_sha2_password")
			for try := 1; ; try++ {
				if out, err := u.cli(t, u.cnf(t, a, append(u.direct(t), "ssl-mode=REQUIRED")...), "-e", "SELECT 'warm'"); err != nil || out != "warm" {
					t.Fatalf("direct TLS login: %v %s", err, out)
				}
				since = u.mark()
				c, err := mysqltest.Dial(u.addr, mysqltest.Config{User: a.user, Password: a.pass, DB: u.db})
				if errors.Is(err, mysqltest.ErrFullAuth) && try < 3 {
					u.connEvents(t, since)
					continue
				}
				if err != nil || !c.FastAuth {
					t.Fatalf("warm cache: %v (fast auth %v)", err, c != nil && c.FastAuth)
				}
				ssl(t, c)
				c.Close()
				wantPassed(t, u.connEvents(t, since), "query SHOW SESSION STATUS LIKE ?")
				break
			}

			// Full authentication: the server wants the password in clear
			// over the TLS leg, which the plaintext client does not send;
			// it asks for the key, which the server reads as a password.
			// Without the key the client gives up itself. snag reports
			// both the same way.
			const fullAuthErr = "error authentication failed after caching_sha2_password full authentication; with tls.upstream the server expects a cleartext password the plaintext client leg will not send (warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough)"
			a = u.account(t, "caching_sha2_password")
			since = u.mark()
			out, err := u.cli(t, u.cnf(t, a, "get-server-public-key"), "-e", "SELECT 'cold'")
			if err == nil || !strings.HasPrefix(out, "ERROR 1045 (28000): Access denied for user '"+a.user+"'@") {
				t.Fatalf("cold cache over tls.upstream: %v %s, want ERROR 1045", err, out)
			}
			wantLines(t, u.connEvents(t, since), fullAuthErr)
			a = u.account(t, "caching_sha2_password")
			since = u.mark()
			out, err = u.cli(t, u.cnf(t, a), "-e", "SELECT 'cold'")
			if err == nil || !strings.HasPrefix(out, "ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.") {
				t.Fatalf("cold cache over tls.upstream without the key: %v %s, want ERROR 2061", err, out)
			}
			wantLines(t, u.connEvents(t, since), fullAuthErr)
		})

		t.Run("tls.upstream verifies the certificate", func(t *testing.T) {
			// The certificates the servers generate name no host, so
			// they cannot be verified for the upstream address. Nor for
			// the name mysqld's own CA, kept in its data directory, put
			// in the common name: Go reads names from SANs only.
			host, _, err := net.SplitHostPort(srv.addr)
			if err != nil {
				t.Fatal(err)
			}
			tlsSpec, why := "{upstream: true}", "x509: cannot validate certificate for "+host+" because it doesn't contain any IP SANs"
			if srv.name == "mysqld" {
				ca := filepath.Join(e.scalar(t, "SELECT @@datadir"), "ca.pem")
				if _, err := os.Stat(ca); err != nil {
					t.Fatal(err)
				}
				version, _, _ := strings.Cut(e.scalar(t, "SELECT VERSION()"), "-")
				tlsSpec = fmt.Sprintf("{upstream: true, ca_file: %q, server_name: MySQL_Server_%s_Auto_Generated_Server_Certificate}", ca, version)
				why = "x509: certificate relies on legacy Common Name field, use SANs instead"
			}
			v := startMySQLSnag(t, srv, "    tls: "+tlsSpec+"\n", "", "--log-level", "debug")
			since := v.mark()
			_, err = mysqltest.Dial(v.addr, mysqltest.Config{User: v.acct.user, Password: v.acct.pass, DB: v.db, Timeout: 20 * time.Second})
			var se *mysqltest.ServerError
			if !errors.As(err, &se) || se.Code != 1043 || !strings.Contains(se.Message, why) {
				t.Fatalf("login: %v, want ERROR 1043 naming %q", err, why)
			}
			lines := statementLines(t, v.connEvents(t, since))
			if len(lines) != 1 || !strings.HasPrefix(lines[0], "error ") || !strings.Contains(lines[0], why) {
				t.Errorf("events %q, want one error naming %q", lines, why)
			}
			v.wantNoLogin(t, v.acct)
		})
	})
}
