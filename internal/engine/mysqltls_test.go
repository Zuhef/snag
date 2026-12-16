package engine

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// TestMySQLHandlerClientTLSFailsClosed: a terminating mysql proxy needs a
// client TLS config, one that does not terminate refuses it, and a config
// that asks for client certificates is refused.
func TestMySQLHandlerClientTLSFailsClosed(t *testing.T) {
	env := func(clientTLS string, cfg *tls.Config) *adapter.Env {
		return &adapter.Env{
			Spec:      rules.ProxySpec{Name: "db", Protocol: rules.ProtocolMySQL, MySQL: &rules.MySQLOptions{ClientTLS: clientTLS}},
			RuleSet:   func() *rules.RuleSet { return nil },
			Emit:      func(events.Event) {},
			Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
			NextReqID: func() uint64 { return 1 },
			ClientTLS: cfg,
			Logger:    slog.New(slog.DiscardHandler),
		}
	}
	if _, err := newMySQLHandler(env(rules.ClientTLSTerminate, nil)); err == nil || !strings.Contains(err.Error(), "needs a server TLS config") {
		t.Errorf("terminate without a config: %v", err)
	}
	for _, mode := range []string{"", rules.ClientTLSDeny, rules.ClientTLSPassthrough} {
		if _, err := newMySQLHandler(env(mode, &tls.Config{})); err == nil || !strings.Contains(err.Error(), "cannot terminate client TLS") {
			t.Errorf("%q with a config: %v", mode, err)
		}
	}
	if _, err := newMySQLHandler(env(rules.ClientTLSTerminate, &tls.Config{})); err != nil {
		t.Errorf("terminate with a config: %v", err)
	}
	for _, auth := range []tls.ClientAuthType{tls.VerifyClientCertIfGiven, tls.RequireAndVerifyClientCert} {
		if _, err := newMySQLHandler(env(rules.ClientTLSTerminate, &tls.Config{ClientAuth: auth})); err == nil || !strings.Contains(err.Error(), "do not check client certificates") {
			t.Errorf("terminate with ClientAuth %v: %v", auth, err)
		}
	}
}

// TestMySQLClientTLSStartupLogs: a mysql proxy with tls.upstream logs the
// caching_sha2_password warning once when it is built, and on a
// terminating proxy it names connecting with TLS as the fix; a deny proxy
// names terminate in its client TLS note.
func TestMySQLClientTLSStartupLogs(t *testing.T) {
	const warn = `level=WARN msg="caching_sha2_password full authentication cannot work over tls.upstream from a plaintext client; `
	for _, c := range []struct {
		mode     string
		upstream bool
		want     string // the whole WARN message after warn; "" for none
	}{
		{rules.ClientTLSTerminate, true, `connect the client with TLS, warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough"`},
		{rules.ClientTLSDeny, true, `warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough"`},
		{rules.ClientTLSDeny, false, ""},
		{rules.ClientTLSPassthrough, true, ""},
	} {
		var buf strings.Builder
		env := &adapter.Env{
			Spec:      rules.ProxySpec{Name: "db", Protocol: rules.ProtocolMySQL, MySQL: &rules.MySQLOptions{ClientTLS: c.mode}},
			RuleSet:   func() *rules.RuleSet { return nil },
			Emit:      func(events.Event) {},
			Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
			NextReqID: func() uint64 { return 1 },
			Logger:    slog.New(slog.NewTextHandler(&buf, nil)),
		}
		if c.mode == rules.ClientTLSTerminate {
			env.ClientTLS = &tls.Config{}
		}
		if c.upstream {
			env.UpstreamTLS = &tls.Config{}
		}
		if _, err := newMySQLHandler(env); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		n := strings.Count(out, "level=WARN")
		if c.want == "" && n != 0 || c.want != "" && (n != 1 || !strings.Contains(out, warn+c.want)) {
			t.Errorf("%s upstream=%v: logged %q", c.mode, c.upstream, out)
		}
		if c.mode == rules.ClientTLSDeny && !strings.Contains(out, "use client_tls: terminate (with tls.upstream and tls.cert_names) to terminate it with the local CA, or client_tls: passthrough to relay TLS untouched") {
			t.Errorf("deny: no client TLS note naming terminate: %q", out)
		}
	}
}

// mysqlTLSEngine starts an engine with a mysql proxy db that terminates
// client TLS in front of a fake server that speaks TLS, and returns it
// with a pool holding the root of the engine's CA.
func mysqlTLSEngine(t *testing.T, ruleYAML string, grace time.Duration) (*Engine, *x509.CertPool) {
	t.Helper()
	srvCfg, _, caPEM := redisTLSServer(t)
	f := &mysqlFake{}
	f.srv = &mysqltest.Server{Users: map[string]mysqltest.User{"u": {Password: "p"}}, Respond: f.respond, TLS: srvCfg}
	if err := f.srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.srv.Close() })
	caFile := filepath.Join(t.TempDir(), "upstream-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`
seed: 9
proxies:
  - {name: db, protocol: mysql, listen: "127.0.0.1:0", upstream: %q, mysql: {client_tls: terminate}, tls: {upstream: true, ca_file: %q, cert_names: [localhost, 127.0.0.1]}}
`, f.srv.Addr(), caFile)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	src := ephemeralCA(t)
	info, _ := src.Info()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(info.RootPEM)) {
		t.Fatal("no root")
	}
	return newEngine(t, doc, Options{CA: src, ShutdownGrace: grace}), pool
}

// mysqlTLSDial logs in to the db proxy of e as u, over TLS verified
// against pool for serverName (at most version max) when pool is set,
// else in plaintext.
func mysqlTLSDial(t *testing.T, e *Engine, pool *x509.CertPool, serverName string, max uint16, cfg mysqltest.Config) (*mysqltest.Client, error) {
	t.Helper()
	if cfg.User == "" {
		cfg.User, cfg.Password = "u", "p"
	}
	if pool != nil {
		cfg.TLS = &tls.Config{RootCAs: pool, ServerName: serverName, MaxVersion: max}
	}
	c, err := mysqltest.Dial(status(t, e, "db").Addr, cfg)
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

// TestMySQLClientTLSThroughEngine terminates client TLS on a mysql proxy
// with a CA, over TLS 1.2 and 1.3: TLS and plaintext sessions on the same
// proxy, event.tls (version and SNI, no ALPN) on the statement and error
// events of a TLS session and on none of a plaintext one, status.tls, one
// classified event for a client that does not trust the CA, none for a
// probe or for a handshake an L4 fault ended, and no event.tls on a
// startup fault, which is decided before any TLS.
func TestMySQLClientTLSThroughEngine(t *testing.T) {
	checkGoroutines(t)
	e, pool := mysqlTLSEngine(t, `
  - {name: tls-fault, proxy: db, match: {statement: snag_tls_fault}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
`, 0)
	if st := status(t, e, "db"); st.TLS == nil || st.TLS.Mode != "terminate" || st.TLS.ClientAuth != "none" || len(st.TLS.CertNames) != 2 {
		t.Fatalf("status.tls %+v", st.TLS)
	}
	versions := map[uint16]string{tls.VersionTLS12: "1.2", tls.VersionTLS13: "1.3"}
	n := 0
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		c, err := mysqlTLSDial(t, e, pool, "localhost", v, mysqltest.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Query("SELECT 1 AS snag_tls_pass"); err != nil {
			t.Fatal(err)
		}
		_, err = c.Query("SELECT 1 AS snag_tls_fault")
		wantServerError(t, err, 1213, "40001")
		n++
		waitFor(t, "TLS events", func() bool { return len(dbEvents(e, events.KindPass)) == n && len(dbEvents(e, events.KindFault)) == n })
		for _, ev := range append(dbEvents(e, events.KindPass), dbEvents(e, events.KindFault)...) {
			if ev.ConnID != newestConn(t, e) {
				continue
			}
			if ev.TLS == nil || ev.TLS.Version != versions[v] || ev.TLS.SNI != "localhost" || ev.TLS.ALPN != "" {
				t.Fatalf("%s event of a TLS %s session: tls %+v", ev.Kind, versions[v], ev.TLS)
			}
		}
	}

	p, err := mysqlTLSDial(t, e, nil, "", 0, mysqltest.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Query("SELECT 2 AS snag_plain"); err != nil {
		t.Fatal(err)
	}
	_, err = p.Query("SELECT 2 AS snag_tls_fault")
	wantServerError(t, err, 1213, "40001")
	waitFor(t, "plaintext events", func() bool { return len(dbEvents(e, events.KindPass)) == 3 && len(dbEvents(e, events.KindFault)) == 3 })
	plainConn := newestConn(t, e)
	for _, ev := range append(dbEvents(e, events.KindPass), dbEvents(e, events.KindFault)...) {
		if (ev.ConnID == plainConn) != (ev.TLS == nil) {
			t.Fatalf("event %+v of conn %d (plaintext conn %d): tls %+v", ev.Kind, ev.ConnID, plainConn, ev.TLS)
		}
	}

	// A client that does not trust the CA: one classified error event.
	if _, err := mysqlTLSDial(t, e, x509.NewCertPool(), "localhost", 0, mysqltest.Config{}); err == nil {
		t.Fatal("connected without trusting the CA")
	}
	waitFor(t, "handshake error", func() bool { return len(dbEvents(e, events.KindError)) == 1 })
	if ev := dbEvents(e, events.KindError)[0]; ev.Detail != "client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=localhost)" || ev.ConnID == 0 || ev.ReqID != 0 || ev.TLS != nil {
		t.Fatalf("handshake error event %+v", ev)
	}

	// An error after the handshake carries event.tls: a client asserting
	// compression, which snag never offers.
	if _, err := mysqlTLSDial(t, e, pool, "127.0.0.1", 0, mysqltest.Config{Caps: mysqltest.DefaultCaps | 1<<5, Force: true}); err == nil {
		t.Fatal("logged in with compression")
	}
	waitFor(t, "refusal", func() bool { return len(dbEvents(e, events.KindError)) == 2 })
	if ev := dbEvents(e, events.KindError)[1]; !strings.Contains(ev.Detail, "CLIENT_COMPRESS") || ev.TLS == nil || ev.TLS.SNI != "" || ev.TLS.Version == "" {
		t.Fatalf("refusal event %+v tls %+v", ev, ev.TLS)
	}

	// A probe (greeting, SSLRequest, close) gives no event.
	closes := len(dbEvents(e, events.KindConnClose))
	sslRequest := mysqltest.Packets(1, append(binary.LittleEndian.AppendUint32(nil, mysqltest.DefaultCaps|mysqltest.CapSSL), make([]byte, 28)...))
	probe := dial(t, status(t, e, "db").Addr)
	if _, _, err := mysqltest.ReadPacket(probe); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Write(sslRequest); err != nil {
		t.Fatal(err)
	}
	probe.Close()
	waitFor(t, "probe closed", func() bool { return len(dbEvents(e, events.KindConnClose)) >= closes+1 })

	// An L4 reset during the handshake is the manager's event only.
	if _, err := e.Apply(setRule(rules.Rule{Name: "rst", Proxy: "db", Enabled: true,
		Actions: []rules.Action{{ResetPeer: &rules.ResetPeerAction{AfterMS: 200}}}})); err != nil {
		t.Fatal(err)
	}
	half := dial(t, status(t, e, "db").Addr)
	if _, _, err := mysqltest.ReadPacket(half); err != nil {
		t.Fatal(err)
	}
	// The SSLRequest and the start of a ClientHello record, then nothing.
	if _, err := half.Write(append(sslRequest, 0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(half)
	waitFor(t, "reset closed", func() bool { return len(dbEvents(e, events.KindConnClose)) >= closes+2 })
	if fs := dbEvents(e, events.KindFault); fs[len(fs)-1].Action != "reset_peer" {
		t.Fatalf("no reset_peer fault: %+v", fs[len(fs)-1])
	}
	if errs := dbEvents(e, events.KindError); len(errs) != 2 {
		t.Fatalf("error events %+v", errs)
	}

	// A startup fault is sent in place of the greeting, before any TLS.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = append(c.Rules[:1], rules.Rule{Name: "boot", Proxy: "db", Enabled: true,
			Actions: []rules.Action{{MySQLError: &rules.MySQLErrorAction{Preset: "mysql_too_many_connections"}}}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err = mysqlTLSDial(t, e, pool, "localhost", 0, mysqltest.Config{})
	wantServerError(t, err, 1040, "")
	var boot []events.Event
	waitFor(t, "startup fault", func() bool {
		boot = boot[:0]
		for _, f := range dbEvents(e, events.KindFault) {
			if f.Rule == "boot" {
				boot = append(boot, f)
			}
		}
		return len(boot) > 0
	})
	if len(boot) != 1 || boot[0].TLS != nil {
		t.Fatalf("startup fault events %+v", boot)
	}
}

// TestMySQLStalledHandshakeShutdown: closing the engine does not wait out
// the shutdown grace for a client that sent its SSLRequest and never its
// ClientHello, and publishes no event for it.
func TestMySQLStalledHandshakeShutdown(t *testing.T) {
	checkGoroutines(t)
	e, _ := mysqlTLSEngine(t, "", 5*time.Second)
	c := dial(t, status(t, e, "db").Addr)
	if _, _, err := mysqltest.ReadPacket(c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(mysqltest.Packets(1, append(binary.LittleEndian.AppendUint32(nil, mysqltest.DefaultCaps|mysqltest.CapSSL), make([]byte, 28)...))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "conn open", func() bool { return status(t, e, "db").ActiveConns == 1 })
	time.Sleep(300 * time.Millisecond) // the relay reaches the handshake; nothing shows it
	start := time.Now()
	e.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %s with a stalled handshake", d)
	}
	if errs := dbEvents(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestMySQLClientTLSLive terminates client TLS in front of the real
// servers (TLS on both legs): on mysqld, caching_sha2_password full and
// fast authentication and mysql_native_password; on MariaDB, its DSN user;
// over TLS 1.2 and 1.3, with event.tls on the statements.
func TestMySQLClientTLSLive(t *testing.T) {
	for _, s := range mysqlLiveEnvs {
		t.Run(s.name, func(t *testing.T) {
			checkGoroutines(t)
			l := mysqlLiveServer(t, s.name, s.env, "")
			src := ephemeralCA(t)
			info, _ := src.Info()
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(info.RootPEM)) {
				t.Fatal("no root")
			}
			e := newEngine(t, fmt.Sprintf(`
seed: 9
proxies:
  - {name: db, protocol: mysql, listen: "127.0.0.1:0", upstream: %q, mysql: {client_tls: terminate}, tls: {upstream: true, insecure_skip_verify: true, cert_names: [localhost]}}
`, l.addr), Options{CA: src})
			// mysqld: the native user and, per TLS version, a fresh
			// caching_sha2_password user whose cold cache makes its first
			// login a full authentication (the cleartext password inside
			// TLS on both legs) and its second a fast one. Other users'
			// caches are left alone.
			n, plugins := 0, map[string]bool{}
			for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				type login struct {
					user, pass string
					cold       bool // a fresh caching_sha2_password user
				}
				logins := []login{{l.user, l.pass, false}}
				if s.user != "" {
					u, pw := "snag_tls_"+strings.ToLower(rand.Text()[:8]), rand.Text()
					mysqlExec(t, l.admin, fmt.Sprintf("CREATE USER '%s'@'%%' IDENTIFIED WITH caching_sha2_password BY '%s'", u, pw))
					t.Cleanup(func() { l.admin.Query(fmt.Sprintf("DROP USER '%s'@'%%'", u)) })
					mysqlExec(t, l.admin, fmt.Sprintf("GRANT ALL ON %s.* TO '%s'@'%%'", l.db, u))
					logins = append(logins, login{s.user, l.pass, false}, login{u, pw, true})
				}
				for _, lg := range logins {
					plugin := scalar(t, mysqlExec(t, l.admin, fmt.Sprintf("SELECT plugin FROM mysql.user WHERE user = '%s' LIMIT 1", lg.user)))
					plugins[plugin] = true
					for i := range 2 {
						c, err := mysqlTLSDial(t, e, pool, "localhost", v, mysqltest.Config{User: lg.user, Password: lg.pass, DB: l.db})
						if err != nil {
							t.Fatalf("%s TLS %x: %v", lg.user, v, err)
						}
						if got := scalar(t, mysqlExec(t, c, "SELECT CURRENT_USER()")); !strings.HasPrefix(got, lg.user+"@") {
							t.Fatalf("CURRENT_USER() %q, want %s", got, lg.user)
						}
						if lg.cold && c.FastAuth != (i == 1) {
							t.Fatalf("%s TLS %x login %d: fast auth %v", lg.user, v, i, c.FastAuth)
						}
						c.Close()
						n++
					}
				}
			}
			if s.name == "mysqld" && (!plugins["caching_sha2_password"] || !plugins["mysql_native_password"]) {
				t.Fatalf("auth plugins covered: %v", plugins)
			}
			t.Logf("auth plugins: %v", plugins)
			waitFor(t, "statement events", func() bool { return len(dbEvents(e, events.KindPass)) >= n })
			for _, ev := range dbEvents(e, events.KindPass) {
				if ev.TLS == nil || ev.TLS.SNI != "localhost" || ev.TLS.ALPN != "" {
					t.Fatalf("event of a TLS session: tls %+v", ev.TLS)
				}
			}
		})
	}
}
