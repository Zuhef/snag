//go:build integration

package mysqldrivers_test

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestClientTLS logs in with this driver through a proxy with
// mysql.client_tls: terminate, over TLS 1.2 and 1.3 with snag's
// certificate verified against the root of its ephemeral CA: the native
// account, on mysqld a new caching_sha2_password account (a cold cache,
// so full authentication with the password inside TLS on both legs) and
// on MariaDB an ed25519 account. A statement fault applies over TLS,
// every statement event of a TLS session carries its version and SNI,
// and a plaintext client works on the same proxy, except caching_sha2
// full authentication, which fails as it does with client_tls: deny.
func TestClientTLS(t *testing.T) {
	forEachServer(t, func(t *testing.T, srv server) {
		e := startProxy(t, srv, ", mysql: {client_tls: terminate}, tls: {upstream: true, insecure_skip_verify: true, cert_names: [localhost]}", `rules:
  - {name: tf, proxy: db, match: {statement: "snag_tls_fault"}, actions: [{mysql_error: {errno: 1105, message: tls fault}}]}
`, "--ephemeral-ca")
		var ca struct {
			RootPEM string `json:"root_pem"`
		}
		e.get(t, "/v1/ca", &ca)
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca.RootPEM)) {
			t.Fatalf("GET /v1/ca: no root: %+v", ca)
		}
		// account creates an account of plugin with every privilege on the
		// scratch database.
		account := func(plugin string) (string, string) {
			user, pass := "snag_dr_"+strings.ToLower(rand.Text()[:12]), rand.Text()
			auth := fmt.Sprintf("IDENTIFIED WITH %s BY '%s'", plugin, pass)
			if srv.name == "mariadb" {
				auth = fmt.Sprintf("IDENTIFIED VIA %s USING PASSWORD('%s')", plugin, pass)
			}
			t.Cleanup(func() { e.admin.Exec(fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", user)) })
			e.exec(t, fmt.Sprintf("CREATE USER '%s'@'%%' %s", user, auth))
			e.exec(t, fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO '%s'@'%%'", e.db, user))
			e.secrets = append(e.secrets, pass)
			return user, pass
		}
		open := func(user, pass string, tc *tls.Config) *sql.DB {
			cfg := mysql.NewConfig()
			cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName, cfg.TLS = user, pass, "tcp", e.addr, e.db, tc
			conn, err := mysql.NewConnector(cfg)
			if err != nil {
				t.Fatal(err)
			}
			db := sql.OpenDB(conn)
			db.SetMaxOpenConns(1)
			t.Cleanup(func() { db.Close() })
			return db
		}
		type login struct{ user, pass string }
		logins := []login{{e.user, e.pass}}
		plugin := map[string]string{"mysqld": "caching_sha2_password", "mariadb": "ed25519"}[srv.name]

		var want [][]string
		var wantTLS []string
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			u, p := account(plugin)
			for _, lg := range append(logins, login{u, p}) {
				db := open(lg.user, lg.pass, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: v, MaxVersion: v})
				var who string
				if err := db.QueryRow("SELECT CURRENT_USER()").Scan(&who); err != nil || !strings.HasPrefix(who, lg.user+"@") {
					t.Fatalf("%s over TLS %x: %q, %v", lg.user, v, who, err)
				}
				var me *mysql.MySQLError
				if _, err := db.Exec("SELECT 'snag_tls_fault'"); !errors.As(err, &me) || me.Number != 1105 {
					t.Fatalf("fault over TLS: %v", err)
				}
				db.Close()
				want = append(want, []string{"pass query SELECT CURRENT_USER()", "fault query SELECT ? [tf/mysql_error] 1105 HY000"})
				wantTLS = append(wantTLS, map[uint16]string{tls.VersionTLS12: "1.2 localhost", tls.VersionTLS13: "1.3 localhost"}[v])
			}
		}

		// Plaintext on the same proxy.
		db := open(e.user, e.pass, nil)
		if _, err := db.Exec("SELECT 'plain'"); err != nil {
			t.Fatalf("plaintext login: %v", err)
		}
		db.Close()
		want, wantTLS = append(want, []string{"pass query SELECT ?"}), append(wantTLS, "")
		if srv.name == "mysqld" {
			u, p := account(plugin)
			_, err := open(u, p, nil).Exec("SELECT 'cold'")
			var me *mysql.MySQLError
			if !errors.As(err, &me) || me.Number != 1045 {
				t.Fatalf("cold caching_sha2_password from a plaintext client: %v, want ERROR 1045", err)
			}
			want = append(want, []string{"error authentication failed after caching_sha2_password full authentication; with tls.upstream the server expects a cleartext password the plaintext client leg will not send (warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough)"})
			wantTLS = append(wantTLS, "")
		}

		// An unverified root: one classified event, no login.
		_, err := open(e.user, e.pass, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "localhost"}).Exec("SELECT 1")
		if err == nil {
			t.Fatal("connected without trusting the root")
		}
		want = append(want, []string{"error client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=localhost)"})
		wantTLS = append(wantTLS, "")

		wantConns(t, e.closed(t, db), want...)
		if got := e.sessionTLS(t); fmt.Sprint(got) != fmt.Sprint(wantTLS) {
			t.Errorf("TLS per connection (version and SNI):\n got %q\nwant %q", got, wantTLS)
		}
	})
}

// sessionTLS returns, per proxied connection in the order they opened,
// the client TLS ("<version> <sni>") that its statement events carry, ""
// when they carry none. Every statement and error event of a connection
// must carry the same, without ALPN, and conn_open and conn_close none.
func (e *env) sessionTLS(t testing.TB) []string {
	t.Helper()
	var log struct {
		Events []struct {
			Kind   string `json:"kind"`
			ConnID uint64 `json:"conn_id"`
			Detail string `json:"detail"`
			TLS    *struct {
				Version string `json:"version"`
				SNI     string `json:"sni"`
				ALPN    string `json:"alpn"`
			} `json:"tls"`
		} `json:"events"`
	}
	e.get(t, "/v1/log?proxy=db&limit=10000", &log)
	var out []string
	index := map[uint64]int{}
	seen := map[uint64]bool{}
	for _, ev := range log.Events {
		s := ""
		if ev.TLS != nil {
			s = ev.TLS.Version + " " + ev.TLS.SNI
			if ev.TLS.ALPN != "" {
				t.Errorf("event %q with ALPN %q", ev.Detail, ev.TLS.ALPN)
			}
		}
		switch ev.Kind {
		case "conn_open":
			index[ev.ConnID] = len(out)
			out = append(out, "")
			fallthrough
		case "conn_close":
			if s != "" {
				t.Errorf("%s with tls %s", ev.Kind, s)
			}
			continue
		}
		i := index[ev.ConnID]
		if seen[ev.ConnID] && out[i] != s {
			t.Errorf("connection %d: event %q with tls %q after %q", ev.ConnID, ev.Detail, s, out[i])
		}
		seen[ev.ConnID], out[i] = true, s
	}
	return out
}
