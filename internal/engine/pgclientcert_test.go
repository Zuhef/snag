package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/proxy"
	"github.com/zuhef/snag/internal/rules"
)

const (
	plaintextRefusedDetail = "client TLS required: plaintext startup refused"
	plaintextRefusedMsg    = "snag: this proxy requires TLS (it checks client certificates)"
)

// pgMTLSDoc is a pg proxy "db" in front of upstream that terminates
// client TLS with client_auth auth and client_ca_file file, plus rules.
func pgMTLSDoc(upstream, auth, file, ruleYAML string) string {
	tlsBlock := "{cert_names: [localhost, 127.0.0.1], client_auth: " + auth
	if file != "" {
		tlsBlock += ", client_ca_file: '" + file + "'"
	}
	doc := fmt.Sprintf("seed: 9\nproxies:\n  - {name: db, protocol: pg, listen: '127.0.0.1:0', upstream: %q, pg: {client_tls: terminate}, tls: %s}}\n", upstream, tlsBlock)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	return doc
}

// pgMTLSEngine starts an engine running pgMTLSDoc and returns it with a
// pool holding the root of its CA.
func pgMTLSEngine(t *testing.T, upstream, auth, file, ruleYAML string) (*Engine, *x509.CertPool) {
	t.Helper()
	e := newEngine(t, pgMTLSDoc(upstream, auth, file, ruleYAML), Options{CA: ephemeralCA(t)})
	info, _ := e.CAInfo()
	root := x509.NewCertPool()
	if !root.AppendCertsFromPEM([]byte(info.RootPEM)) {
		t.Fatal("no root")
	}
	return e, root
}

// fakePG accepts connections, reads one startup packet from each and
// answers AuthenticationOk and ReadyForQuery. It returns its address and
// the number of connections it accepted.
func fakePG(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				be := pgproto3.NewBackend(c, c)
				if _, err := be.ReceiveStartupMessage(); err != nil {
					return
				}
				be.Send(&pgproto3.AuthenticationOk{})
				be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				_ = be.Flush()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return ln.Addr().String(), &n
}

// pgRawTLS sends SSLRequest to addr, runs a TLS handshake with cfg after
// 'S', sends a StartupMessage for user and reads the first reply byte.
func pgRawTLS(addr string, cfg *tls.Config, user string) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'S' {
		return fmt.Errorf("SSLRequest answered %q: %v", b[0], err)
	}
	tc := tls.Client(c, cfg)
	if err := tc.Handshake(); err != nil {
		return err
	}
	sm, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber,
		Parameters: map[string]string{"user": user, "database": user}}).Encode(nil)
	if _, err := tc.Write(sm); err != nil {
		return err
	}
	_, err = io.ReadFull(tc, b[:])
	return err
}

// pgConfig is a pgx config for addr: the user and password of
// SNAG_TEST_PG_DSN when set, TLS with tlsCfg (plaintext when nil).
func pgConfig(t *testing.T, addr string, tlsCfg *tls.Config) *pgx.ConnConfig {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		dsn = "postgres://snag@127.0.0.1/snag?sslmode=disable&connect_timeout=10"
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	// No fallbacks: pgx would retry in plaintext and open a second session.
	cfg.Host, cfg.Port, cfg.Fallbacks, cfg.TLSConfig = host, uint16(p), nil, tlsCfg
	return cfg
}

// oneError waits for the error event of the connection that ended after
// mark, checks that it is the only event of that connection besides
// conn_open and conn_close, and returns it.
func oneError(t *testing.T, e *Engine, mark uint64) events.Event {
	t.Helper()
	waitFor(t, "error event", func() bool { return len(since(e, "db", events.KindError, mark)) > 0 })
	id := since(e, "db", events.KindError, mark)[0].ConnID
	waitFor(t, "conn_close", func() bool {
		for _, ev := range since(e, "db", events.KindConnClose, mark) {
			if ev.ConnID == id {
				return true
			}
		}
		return false
	})
	var errs []events.Event
	for _, ev := range e.Bus().Recent(events.Query{Proxy: "db", SinceSeq: mark, Limit: 10000}) {
		switch {
		case ev.Kind == events.KindError:
			errs = append(errs, ev)
		case ev.Kind != events.KindConnOpen && ev.Kind != events.KindConnClose:
			t.Fatalf("unexpected %s event %+v", ev.Kind, ev)
		}
	}
	if len(errs) != 1 || strings.Contains(errs[0].Detail, "tls:") {
		t.Fatalf("error events %+v, want one without TLS library text", errs)
	}
	return errs[0]
}

// wantPlaintextRefused checks a client error for the plaintext refusal.
func wantPlaintextRefused(t *testing.T, err error) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "28000" || pe.Severity != "FATAL" || pe.Message != plaintextRefusedMsg {
		t.Fatalf("want FATAL 28000 %q, got %v", plaintextRefusedMsg, err)
	}
}

// TestPGRequireClientTLSFollowsClientAuth: the pg handler refuses
// plaintext startups exactly when the server TLS config that
// proxy.ClientTLSConfig builds for the spec verifies client certificates.
func TestPGRequireClientTLSFollowsClientAuth(t *testing.T) {
	checkGoroutines(t)
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, newClientPKI(t, "client CA").pem)
	for mode, want := range map[string]tls.ClientAuthType{
		rules.ClientAuthNone:     tls.NoClientCert,
		rules.ClientAuthOptional: tls.VerifyClientCertIfGiven,
		rules.ClientAuthRequire:  tls.RequireAndVerifyClientCert,
	} {
		spec := rules.ProxySpec{Name: "db", Protocol: rules.ProtocolPG, PG: &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate},
			TLS: &rules.TLSSpec{CertNames: []string{"localhost"}, ClientAuth: mode}}
		if mode != rules.ClientAuthNone {
			spec.TLS.ClientCAFile = file
		}
		cfg, _, err := proxy.ClientTLSConfig(spec, ephemeralCA(t), nil)
		if err != nil || cfg.ClientAuth != want {
			t.Fatalf("%s: config %v, %v", mode, cfg.ClientAuth, err)
		}
		var dials atomic.Int64
		var evs []events.Event
		h, err := newPGHandler(&adapter.Env{Spec: spec, ClientTLS: cfg,
			RuleSet:   func() *rules.RuleSet { return nil },
			Emit:      func(ev events.Event) { evs = append(evs, ev) },
			Dial:      func(context.Context) (net.Conn, error) { dials.Add(1); return nil, errors.New("no upstream") },
			NextReqID: func() uint64 { return 1 }})
		if err != nil {
			t.Fatal(err)
		}
		cl, srv := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); h.ServeConn(t.Context(), srv, 7) }()
		sm, _ := (&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "u"}}).Encode(nil)
		_ = cl.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = cl.Write(sm)
		reply, _ := pgproto3.NewFrontend(cl, io.Discard).Receive()
		cl.Close()
		<-done
		er, _ := reply.(*pgproto3.ErrorResponse)
		refused := er != nil && er.Code == "28000" && er.Message == plaintextRefusedMsg
		if refused != (want != tls.NoClientCert) || refused && (dials.Load() != 0 || len(evs) != 1 || evs[0].Detail != plaintextRefusedDetail || evs[0].TLS != nil) {
			t.Fatalf("%s: reply %#v, %d dials, events %+v", mode, reply, dials.Load(), evs)
		}
		if !refused && dials.Load() != 1 {
			t.Fatalf("%s: plaintext startup not passed on (%d dials)", mode, dials.Load())
		}
	}
}

// TestPGPlaintextStartupRefused: under client_auth optional and require a
// plaintext pgx client gets FATAL 28000 with the refusal text, the proxy
// publishes exactly one error event (no fault event although a startup
// rule matches) and dials nothing; under none the startup rule decides.
func TestPGPlaintextStartupRefused(t *testing.T) {
	checkGoroutines(t)
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, newClientPKI(t, "client CA").pem)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, mode := range []string{rules.ClientAuthOptional, rules.ClientAuthRequire, rules.ClientAuthNone} {
		t.Run(mode, func(t *testing.T) {
			up, accepted := fakePG(t)
			f := file
			if mode == rules.ClientAuthNone {
				f = ""
			}
			e, _ := pgMTLSEngine(t, up, mode, f, "  - {name: boot, proxy: db, actions: [{pg_error: {preset: cannot_connect_now}}]}\n")
			addr := status(t, e, "db").Addr
			mark := lastSeq(e)
			_, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, nil))
			if mode == rules.ClientAuthNone {
				wantSQLState(t, err, "57P03")
				waitFor(t, "startup fault event", func() bool { return len(since(e, "db", events.KindFault, mark)) == 1 })
				return
			}
			wantPlaintextRefused(t, err)
			// The only error event is the refusal: snag's own 28000 never
			// gets the channel binding explanation, which needs the server's.
			ev := oneError(t, e, mark)
			if ev.Detail != plaintextRefusedDetail || ev.TLS != nil {
				t.Fatalf("error event %+v tls %+v", ev, ev.TLS)
			}
			// A cancel packet with a 3-byte key: one error event, no dial.
			mark = lastSeq(e)
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := c.Write([]byte{0, 0, 0, 15, 0x04, 0xd2, 0x16, 0x2e, 0, 0, 0, 7, 1, 2, 3}); err != nil {
				t.Fatal(err)
			}
			if ev := oneError(t, e, mark); ev.Detail != "pg: invalid cancel request" {
				t.Fatalf("cancel: error event %q", ev.Detail)
			}
			if accepted.Load() != 0 {
				t.Fatalf("%d upstream connections", accepted.Load())
			}
		})
	}
}

// TestPGClientCertModes: none, optional and require on a pg proxy, over
// TLS 1.2 and 1.3, with a raw Go TLS client and with pgx, with no
// certificate, a valid one, one from another CA, one with only the
// serverAuth usage and an expired one. A refusal is one error event with
// the class; a served session's events carry the verified certificate.
func TestPGClientCertModes(t *testing.T) {
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	pcfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	upstream := net.JoinHostPort(pcfg.Host, strconv.Itoa(int(pcfg.Port)))
	ca, other := newClientPKI(t, "client CA"), newClientPKI(t, "other CA")
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, ca.pem)
	valid := ca.client(t)
	certs := []struct {
		name string
		cert *tls.Certificate
	}{
		{"no certificate", nil},
		{"valid", valid},
		{"another CA", other.client(t)},
		{"serverAuth only", ca.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, time.Now().Add(time.Hour))},
		{"expired", ca.issue(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, time.Now().Add(-time.Hour))},
	}
	const required, untrusted = "client certificate required", "client certificate not trusted"
	outcome := map[string][]string{
		rules.ClientAuthNone:     {"", "", "", "", ""},
		rules.ClientAuthOptional: {"", "", untrusted, untrusted, untrusted},
		rules.ClientAuthRequire:  {required, "", untrusted, untrusted, untrusted},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	for _, mode := range []string{rules.ClientAuthNone, rules.ClientAuthOptional, rules.ClientAuthRequire} {
		t.Run(mode, func(t *testing.T) {
			f := file
			if mode == rules.ClientAuthNone {
				f = ""
			}
			e, root := pgMTLSEngine(t, upstream, mode, f,
				"  - {name: mtls-fault, proxy: db, match: {statement: snag_mtls_fault}, actions: [{pg_error: {preset: serialization_failure}}]}\n")
			addr := status(t, e, "db").Addr
			if st := status(t, e, "db"); st.TLS == nil || st.TLS.ClientAuth != mode {
				t.Fatalf("status.tls %+v", st.TLS)
			}
			for i, c := range certs {
				for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
					t.Run(fmt.Sprintf("%s/%x", c.name, v), func(t *testing.T) {
						class := outcome[mode][i]
						if class != "" {
							mark := lastSeq(e)
							if err := pgRawTLS(addr, clientTLS(root, c.cert, "postgresql", v, nil), pcfg.User); err == nil {
								t.Fatal("raw client not refused")
							}
							if ev := oneError(t, e, mark); ev.Detail != "client TLS handshake failed: "+class+" (sni=localhost)" {
								t.Fatalf("raw client: error event %q", ev.Detail)
							}
							mark = lastSeq(e)
							if conn, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, clientTLS(root, c.cert, "postgresql", v, nil))); err == nil {
								_ = conn.Close(ctx)
								t.Fatal("pgx not refused")
							}
							if ev := oneError(t, e, mark); ev.Detail != "client TLS handshake failed: "+class+" (sni=localhost)" {
								t.Fatalf("pgx: error event %q", ev.Detail)
							}
							return
						}
						fp := ""
						if mode != rules.ClientAuthNone && c.cert == valid {
							fp = fingerprint(valid)
						}
						mark := lastSeq(e)
						if err := pgRawTLS(addr, clientTLS(root, c.cert, "postgresql", v, nil), pcfg.User); err != nil {
							t.Fatalf("raw client not served: %v", err)
						}
						// Match by connection: the previous subtest's session may close after mark.
						waitFor(t, "raw client closed", func() bool {
							opens := since(e, "db", events.KindConnOpen, mark)
							if len(opens) != 1 {
								return false
							}
							for _, ev := range since(e, "db", events.KindConnClose, mark) {
								if ev.ConnID == opens[0].ConnID {
									return true
								}
							}
							return false
						})
						conn, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, clientTLS(root, c.cert, "postgresql", v, nil)))
						if err != nil {
							t.Fatalf("not served: %v", err)
						}
						defer conn.Close(ctx)
						if _, err := conn.Exec(ctx, "SELECT 1 AS snag_mtls_pass"); err != nil {
							t.Fatal(err)
						}
						_, err = conn.Exec(ctx, "SELECT 1 AS snag_mtls_fault")
						wantSQLState(t, err, "40001")
						waitFor(t, "two terminal events", func() bool { return len(terminalSince(e, "db", mark)) == 2 })
						for _, ev := range terminalSince(e, "db", mark) {
							if ev.TLS == nil || ev.TLS.ClientCert != fp {
								t.Fatalf("%s event tls %+v, want client_cert %q", ev.Kind, ev.TLS, fp)
							}
						}
						if errs := since(e, "db", events.KindError, mark); len(errs) != 0 {
							t.Fatalf("error events %+v", errs)
						}
					})
				}
			}
		})
	}
}

// TestPGClientCertOnEvents: on a session with a verified client
// certificate the statement pass and fault, startup fault and error
// events all carry its fingerprint.
func TestPGClientCertOnEvents(t *testing.T) {
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	pcfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ca := newClientPKI(t, "client CA")
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, ca.pem)
	cert := ca.client(t)
	fp := fingerprint(cert)
	e, root := pgMTLSEngine(t, net.JoinHostPort(pcfg.Host, strconv.Itoa(int(pcfg.Port))), rules.ClientAuthRequire, file,
		"  - {name: mtls-fault, proxy: db, match: {statement: snag_mtls_fault}, actions: [{pg_error: {preset: serialization_failure}}]}\n")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tlsCfg := clientTLS(root, cert, "postgresql", 0, nil)
	addr := status(t, e, "db").Addr
	hasCert := func(ev events.Event) {
		t.Helper()
		if ev.TLS == nil || ev.TLS.ClientCert != fp {
			t.Fatalf("%s event %q tls %+v, want client_cert %s", ev.Kind, ev.Detail, ev.TLS, fp)
		}
	}

	mark := lastSeq(e)
	conn, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, tlsCfg))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT 1 AS snag_mtls_pass"); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, "SELECT 1 AS snag_mtls_fault")
	wantSQLState(t, err, "40001")
	_ = conn.Close(ctx)
	waitFor(t, "statement events", func() bool { return len(terminalSince(e, "db", mark)) == 2 })
	for _, ev := range terminalSince(e, "db", mark) {
		hasCert(ev)
	}

	// Startup fault.
	if _, err := e.Apply(setRule(rules.Rule{Name: "boot", Proxy: "db", Enabled: true,
		Actions: []rules.Action{{PGError: &rules.PGErrorAction{Preset: "cannot_connect_now"}}}})); err != nil {
		t.Fatal(err)
	}
	mark = lastSeq(e)
	if _, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, tlsCfg)); err == nil {
		t.Fatal("connected despite a startup fault")
	}
	waitFor(t, "startup fault", func() bool { return len(since(e, "db", events.KindFault, mark)) == 1 })
	hasCert(since(e, "db", events.KindFault, mark)[0])

	// Error event: the upstream is gone.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = c.Rules[:1]
		c.Proxies[0].Upstream = freePort(t)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	addr = status(t, e, "db").Addr
	mark = lastSeq(e)
	if _, err := pgx.ConnectConfig(ctx, pgConfig(t, addr, tlsCfg)); err == nil {
		t.Fatal("connected to a closed upstream")
	}
	ev := oneError(t, e, mark)
	if !strings.Contains(ev.Detail, "upstream unavailable") {
		t.Fatalf("error event %q", ev.Detail)
	}
	hasCert(ev)
}

// TestPGClientCAFileReapply: replacing client_ca_file on a pg proxy by a
// rename over it changes nothing until the config is applied again; then
// a certificate from the old CA is refused and one from the new CA is
// served.
func TestPGClientCAFileReapply(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("%x", v), func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "client-ca.pem")
			oldCA, newCA := newClientPKI(t, "old client CA"), newClientPKI(t, "the new client CA")
			writeFile(t, file, oldCA.pem)
			up, accepted := fakePG(t)
			e, root := pgMTLSEngine(t, up, rules.ClientAuthRequire, file, "")
			oldCert, newCert := oldCA.client(t), newCA.client(t)
			addr := status(t, e, "db").Addr
			served := func(cert *tls.Certificate) {
				t.Helper()
				n := accepted.Load()
				if err := pgRawTLS(addr, clientTLS(root, cert, "postgresql", v, nil), "snag"); err != nil || accepted.Load() != n+1 {
					t.Fatalf("not served: %v", err)
				}
			}
			refused := func(cert *tls.Certificate) {
				t.Helper()
				mark := lastSeq(e)
				if err := pgRawTLS(addr, clientTLS(root, cert, "postgresql", v, nil), "snag"); err == nil {
					t.Fatal("not refused")
				}
				if ev := oneError(t, e, mark); ev.Detail != "client TLS handshake failed: client certificate not trusted (sni=localhost)" {
					t.Fatalf("error event %q", ev.Detail)
				}
			}
			served(oldCert)

			writeFile(t, filepath.Join(dir, "next.pem"), newCA.pem)
			if err := os.Rename(filepath.Join(dir, "next.pem"), file); err != nil {
				t.Fatal(err)
			}
			served(oldCert)
			refused(newCert)

			if _, err := e.Apply(func(*rules.Config) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(lastConfig(e), "started db") {
				t.Fatalf("config event %q", lastConfig(e))
			}
			addr = status(t, e, "db").Addr
			refused(oldCert)
			served(newCert)
		})
	}
}

// TestPGClientCertDirect: a pgx client with sslnegotiation=direct gets the
// same client certificate check as one that sends an SSLRequest. Under
// require it is served with a valid certificate and its events carry it,
// and without one it gets one classified error event; under optional it
// is served without a certificate.
func TestPGClientCertDirect(t *testing.T) {
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	pcfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	upstream := net.JoinHostPort(pcfg.Host, strconv.Itoa(int(pcfg.Port)))
	ca := newClientPKI(t, "client CA")
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	writeFile(t, file, ca.pem)
	valid := ca.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, c := range []struct {
		mode string
		cert *tls.Certificate
		fail string
	}{
		{rules.ClientAuthRequire, valid, ""},
		{rules.ClientAuthRequire, nil, "client TLS handshake failed: client certificate required (sni=localhost)"},
		{rules.ClientAuthOptional, nil, ""},
	} {
		t.Run(fmt.Sprintf("%s/%v", c.mode, c.cert != nil), func(t *testing.T) {
			e, root := pgMTLSEngine(t, upstream, c.mode, file, "")
			cfg := pgConfig(t, status(t, e, "db").Addr, clientTLS(root, c.cert, "postgresql", 0, nil))
			cfg.SSLNegotiation = "direct"
			mark := lastSeq(e)
			conn, err := pgx.ConnectConfig(ctx, cfg)
			if c.fail != "" {
				if err == nil {
					_ = conn.Close(ctx)
					t.Fatal("served without a certificate")
				}
				if ev := oneError(t, e, mark); ev.Detail != c.fail {
					t.Fatalf("error event %q", ev.Detail)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(ctx)
			if cs := conn.PgConn().Conn().(*tls.Conn).ConnectionState(); cs.NegotiatedProtocol != "postgresql" {
				t.Fatalf("ALPN %q", cs.NegotiatedProtocol)
			}
			if _, err := conn.Exec(ctx, "SELECT 1 AS snag_direct_mtls"); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "pass event", func() bool { return len(terminalSince(e, "db", mark)) == 1 })
			if ev := terminalSince(e, "db", mark)[0]; ev.TLS == nil || ev.TLS.ClientCert != fingerprint(c.cert) || ev.TLS.ALPN != "postgresql" {
				t.Fatalf("%s event tls %+v, want client_cert %q", ev.Kind, ev.TLS, fingerprint(c.cert))
			}
		})
	}
}
