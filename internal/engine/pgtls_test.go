package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// TestPGHandlerClientTLSFailsClosed: a terminating pg proxy needs a client
// TLS config, and one that does not terminate refuses it.
func TestPGHandlerClientTLSFailsClosed(t *testing.T) {
	env := func(clientTLS string, cfg *tls.Config) *adapter.Env {
		return &adapter.Env{
			Spec:      rules.ProxySpec{Name: "db", Protocol: rules.ProtocolPG, PG: &rules.PGOptions{ClientTLS: clientTLS}},
			RuleSet:   func() *rules.RuleSet { return nil },
			Emit:      func(events.Event) {},
			Dial:      func(context.Context) (net.Conn, error) { return nil, errors.New("no") },
			NextReqID: func() uint64 { return 1 },
			ClientTLS: cfg,
		}
	}
	if _, err := newPGHandler(env(rules.ClientTLSTerminate, nil)); err == nil || !strings.Contains(err.Error(), "needs a server TLS config") {
		t.Errorf("terminate without a config: %v", err)
	}
	for _, mode := range []string{"", rules.ClientTLSDeny, rules.ClientTLSPassthrough} {
		if _, err := newPGHandler(env(mode, &tls.Config{})); err == nil || !strings.Contains(err.Error(), "cannot terminate client TLS") {
			t.Errorf("%q with a config: %v", mode, err)
		}
	}
	if _, err := newPGHandler(env(rules.ClientTLSTerminate, &tls.Config{})); err != nil {
		t.Errorf("terminate with a config: %v", err)
	}
}

// TestPGClientTLSUpstreamTLSWarning: a terminating pg proxy with
// tls.upstream logs the channel binding warning once when it is built.
func TestPGClientTLSUpstreamTLSWarning(t *testing.T) {
	const want = "proxy db: clients that connect with TLS cannot use SCRAM channel binding through snag; set channel_binding=disable on the client, or connect snag to the server without TLS"
	for _, c := range []struct {
		name     string
		mode     string
		upstream bool
		warn     bool
	}{
		{"terminate with upstream TLS", rules.ClientTLSTerminate, true, true},
		{"terminate", rules.ClientTLSTerminate, false, false},
		{"deny with upstream TLS", rules.ClientTLSDeny, true, false},
	} {
		var buf strings.Builder
		env := &adapter.Env{
			Spec:      rules.ProxySpec{Name: "db", Protocol: rules.ProtocolPG, PG: &rules.PGOptions{ClientTLS: c.mode}},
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
		if _, err := newPGHandler(env); err != nil {
			t.Fatal(err)
		}
		n := strings.Count(buf.String(), "level=WARN")
		if c.warn != (n == 1) || n > 1 || c.warn && !strings.Contains(buf.String(), strconv.Quote(want)) {
			t.Errorf("%s: logged %q", c.name, buf.String())
		}
	}
}

// pgTLSEngine starts an engine with a pg proxy that terminates client TLS
// in front of SNAG_TEST_PG_DSN, and returns it with a pool holding the
// root of its CA.
func pgTLSEngine(t *testing.T, ruleYAML string, grace time.Duration) (*Engine, *x509.CertPool) {
	t.Helper()
	return pgTLSEngineWith(t, "", ruleYAML, grace)
}

// pgTLSEngineWith is pgTLSEngine with extra fields for the proxy's tls block.
func pgTLSEngineWith(t *testing.T, tlsExtra, ruleYAML string, grace time.Duration) (*Engine, *x509.CertPool) {
	t.Helper()
	dsn := os.Getenv("SNAG_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`
seed: 9
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:0", upstream: %q, pg: {client_tls: terminate}, tls: {cert_names: [localhost, 127.0.0.1]%s}}
`, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), tlsExtra)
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

// pgTLSConnect connects to the db proxy of e, over TLS verified against
// pool for serverName when pool is not nil, else in plaintext.
func pgTLSConnect(t *testing.T, ctx context.Context, e *Engine, pool *x509.CertPool, serverName string) (*pgx.Conn, error) {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(status(t, e, "db").Addr)
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks = host, uint16(p), nil
	cfg.TLSConfig = nil
	if pool != nil {
		cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: serverName}
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Close(context.Background()) })
	}
	return c, err
}

// dbEvents returns the events of kind on proxy db.
func dbEvents(e *Engine, kind string) []events.Event {
	return e.Bus().Recent(events.Query{Proxy: "db", Kind: kind, Limit: 10000})
}

// TestPGClientTLSThroughEngine terminates client TLS on a pg proxy with a
// CA: TLS and plaintext sessions on the same proxy, event.tls on the
// statement, startup fault and error events of a TLS session and on none
// of a plaintext one, status.tls, a statement and a startup fault over
// TLS, one classified event for a client that does not trust the CA and
// none for a probe or for a handshake an L4 fault ended.
func TestPGClientTLSThroughEngine(t *testing.T) {
	checkGoroutines(t)
	e, pool := pgTLSEngine(t, `
  - {name: tls-fault, proxy: db, match: {statement: snag_tls_fault}, actions: [{pg_error: {preset: serialization_failure}}]}
`, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if st := status(t, e, "db"); st.TLS == nil || st.TLS.Mode != "terminate" || st.TLS.ClientAuth != "none" || len(st.TLS.CertNames) != 2 {
		t.Fatalf("status.tls %+v", st.TLS)
	}

	c, err := pgTLSConnect(t, ctx, e, pool, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SELECT 1 AS snag_tls_pass"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "SELECT 1 AS snag_tls_fault")
	wantSQLState(t, err, "40001")
	waitFor(t, "TLS events", func() bool { return len(dbEvents(e, events.KindPass)) == 1 && len(dbEvents(e, events.KindFault)) == 1 })
	for _, ev := range append(dbEvents(e, events.KindPass), dbEvents(e, events.KindFault)...) {
		if ev.TLS == nil || ev.TLS.Version != "1.3" || ev.TLS.SNI != "localhost" || ev.TLS.ALPN != "" {
			t.Fatalf("%s event of a TLS session: tls %+v", ev.Kind, ev.TLS)
		}
	}

	p, err := pgTLSConnect(t, ctx, e, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, "SELECT 2 AS snag_plain"); err != nil {
		t.Fatal(err)
	}
	_, err = p.Exec(ctx, "SELECT 2 AS snag_tls_fault")
	wantSQLState(t, err, "40001")
	waitFor(t, "plaintext events", func() bool { return len(dbEvents(e, events.KindPass)) == 2 && len(dbEvents(e, events.KindFault)) == 2 })
	plainConn := newestConn(t, e)
	for _, ev := range append(dbEvents(e, events.KindPass), dbEvents(e, events.KindFault)...) {
		if (ev.ConnID == plainConn) != (ev.TLS == nil) {
			t.Fatalf("event %+v of conn %d (plaintext conn %d): tls %+v", ev.Kind, ev.ConnID, plainConn, ev.TLS)
		}
	}

	// A startup fault over TLS carries event.tls.
	if _, err := e.Apply(setRule(rules.Rule{Name: "boot", Proxy: "db", Enabled: true,
		Actions: []rules.Action{{PGError: &rules.PGErrorAction{Preset: "cannot_connect_now"}}}})); err != nil {
		t.Fatal(err)
	}
	if _, err := pgTLSConnect(t, ctx, e, pool, "localhost"); err == nil {
		t.Fatal("connected despite a startup fault")
	}
	waitFor(t, "startup fault", func() bool { return len(dbEvents(e, events.KindFault)) == 3 })
	if f := dbEvents(e, events.KindFault)[2]; f.Rule != "boot" || f.TLS == nil || f.TLS.Version == "" {
		t.Fatalf("startup fault event %+v tls %+v", f, f.TLS)
	}
	if _, err := e.Apply(func(c *rules.Config) error { c.Rules = c.Rules[:1]; return nil }); err != nil {
		t.Fatal(err)
	}

	// A client that does not trust the CA: one classified error event.
	if _, err := pgTLSConnect(t, ctx, e, x509.NewCertPool(), "localhost"); err == nil {
		t.Fatal("connected without trusting the CA")
	}
	waitFor(t, "handshake error", func() bool { return len(dbEvents(e, events.KindError)) == 1 })
	if ev := dbEvents(e, events.KindError)[0]; ev.Detail != "client TLS handshake failed: client rejected the certificate (does it trust the snag CA?) (sni=localhost)" || ev.ConnID == 0 || ev.ReqID != 0 {
		t.Fatalf("handshake error event %+v", ev)
	}

	// A probe (SSLRequest, 'S', close) gives no event.
	closes := len(dbEvents(e, events.KindConnClose))
	probe := dial(t, status(t, e, "db").Addr)
	if _, err := probe.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(io.LimitReader(probe, 1)); err != nil || string(b) != "S" {
		t.Fatalf("probe got %q %v", b, err)
	}
	probe.Close()
	waitFor(t, "probe closed", func() bool { return len(dbEvents(e, events.KindConnClose)) >= closes+1 })

	// An L4 reset during the handshake is the manager's event only.
	if _, err := e.Apply(setRule(rules.Rule{Name: "rst", Proxy: "db", Enabled: true,
		Actions: []rules.Action{{ResetPeer: &rules.ResetPeerAction{AfterMS: 200}}}})); err != nil {
		t.Fatal(err)
	}
	half := dial(t, status(t, e, "db").Addr)
	if _, err := half.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(io.LimitReader(half, 1)); err != nil || string(b) != "S" {
		t.Fatalf("got %q %v", b, err)
	}
	// The start of a ClientHello record, then nothing.
	if _, err := half.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(half)
	waitFor(t, "reset closed", func() bool { return len(dbEvents(e, events.KindConnClose)) >= closes+2 })
	if fs := dbEvents(e, events.KindFault); fs[len(fs)-1].Action != "reset_peer" {
		t.Fatalf("no reset_peer fault: %+v", fs[len(fs)-1])
	}
	if errs := dbEvents(e, events.KindError); len(errs) != 1 {
		t.Fatalf("error events %+v", errs)
	}

	// An error event of a TLS session carries event.tls.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules = c.Rules[:1]
		c.Proxies[0].Upstream = freePort(t)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pgTLSConnect(t, ctx, e, pool, "127.0.0.1"); err == nil {
		t.Fatal("connected to a closed upstream")
	}
	waitFor(t, "upstream error", func() bool { return len(dbEvents(e, events.KindError)) == 2 })
	if ev := dbEvents(e, events.KindError)[1]; !strings.Contains(ev.Detail, "upstream unavailable") || ev.TLS == nil || ev.TLS.SNI != "" {
		t.Fatalf("upstream error event %+v tls %+v", ev, ev.TLS)
	}
}

// newestConn returns the connection ID of the newest pass event of db.
func newestConn(t *testing.T, e *Engine) uint64 {
	t.Helper()
	evs := dbEvents(e, events.KindPass)
	if len(evs) == 0 {
		t.Fatal("no pass events")
	}
	newest := evs[0]
	for _, ev := range evs {
		if ev.Seq > newest.Seq {
			newest = ev
		}
	}
	return newest.ConnID
}

// TestPGStalledHandshakeShutdown: closing the engine does not wait out
// the shutdown grace for a client that got 'S' and never sends its
// ClientHello.
func TestPGStalledHandshakeShutdown(t *testing.T) {
	checkGoroutines(t)
	e, _ := pgTLSEngine(t, "", 5*time.Second)
	c := dial(t, status(t, e, "db").Addr)
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(io.LimitReader(c, 1)); err != nil || string(b) != "S" {
		t.Fatalf("got %q %v", b, err)
	}
	waitFor(t, "conn open", func() bool { return status(t, e, "db").ActiveConns == 1 })
	start := time.Now()
	e.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %s with a stalled handshake", d)
	}
	if errs := dbEvents(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestPGPassthroughShutdownGrace: a passthrough session, which never shows
// the relay a StartupMessage, still gets the shutdown grace.
func TestPGPassthroughShutdownGrace(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, fmt.Sprintf(`
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:0", upstream: %q, pg: {client_tls: passthrough}}
`, echoServer(t)), Options{ShutdownGrace: 500 * time.Millisecond})
	c := dial(t, status(t, e, "db").Addr)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(io.LimitReader(c, 4)); err != nil || string(b) != "ping" {
		t.Fatalf("echo %q %v", b, err)
	}
	start := time.Now()
	e.Close()
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Fatalf("passthrough session cut after %s, before the grace", d)
	}
}

// TestPGStartupShutdownGrace: on a deny proxy and on a terminating one, a
// client that has not sent its StartupMessage yet, and is not in a TLS
// handshake, still gets the shutdown grace.
func TestPGStartupShutdownGrace(t *testing.T) {
	for mode, extra := range map[string]string{"deny": "", "terminate": ", tls: {cert_names: [localhost]}"} {
		t.Run(mode, func(t *testing.T) {
			checkGoroutines(t)
			e := newEngine(t, fmt.Sprintf(`
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:0", upstream: %q, pg: {client_tls: %s}%s}
`, echoServer(t), mode, extra), Options{CA: ephemeralCA(t), ShutdownGrace: 500 * time.Millisecond})
			c := dial(t, status(t, e, "db").Addr)
			// The 'N' to a GSSENCRequest proves the handler holds the conn.
			if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 48}); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(io.LimitReader(c, 1)); err != nil || string(b) != "N" {
				t.Fatalf("GSSENCRequest answer %q %v", b, err)
			}
			start := time.Now()
			e.Close()
			if d := time.Since(start); d < 400*time.Millisecond {
				t.Fatalf("connection cut after %s, before the grace", d)
			}
		})
	}
}

// clientHelloBytes returns the first record of a TLS client that offers
// ALPN postgresql for localhost: its ClientHello.
func clientHelloBytes(t *testing.T) []byte {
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

// TestPGClientTLSDirectThroughEngine: a client that starts TLS without an
// SSLRequest (direct TLS) gets a session when it offers ALPN postgresql:
// pgx with sslnegotiation=direct runs statements, a statement fault and a
// cancel through it, and so does a plain crypto/tls client; their events
// carry event.tls with ALPN postgresql.
// A client that offers no ALPN, or only h2, gets one classified error
// event; a probe gets none.
func TestPGClientTLSDirectThroughEngine(t *testing.T) {
	checkGoroutines(t)
	e, pool := pgTLSEngine(t, `
  - {name: tls-fault, proxy: db, match: {statement: snag_direct_fault}, actions: [{pg_error: {preset: serialization_failure}}]}
`, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	info, _ := e.CAInfo()
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, []byte(info.RootPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	up, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword(up.User, up.Password), Host: status(t, e, "db").Addr, Path: "/" + up.Database,
		RawQuery: url.Values{"sslnegotiation": {"direct"}, "sslmode": {"verify-full"}, "sslrootcert": {root}}.Encode()}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	// verify-full against 127.0.0.1 sends no SNI; name the server instead.
	cfg.TLSConfig.ServerName = "localhost"
	cfg.Fallbacks = nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if cs := c.PgConn().Conn().(*tls.Conn).ConnectionState(); cs.NegotiatedProtocol != "postgresql" {
		t.Fatalf("ALPN %q", cs.NegotiatedProtocol)
	}
	if _, err := c.Exec(ctx, "SELECT 1 AS snag_direct_pass"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "SELECT 1 AS snag_direct_fault")
	wantSQLState(t, err, "40001")
	// pgx sends its CancelRequest over direct TLS too; only a delivered
	// one yields 57014.
	time.AfterFunc(300*time.Millisecond, func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_ = c.PgConn().CancelRequest(cctx)
	})
	_, err = c.Exec(ctx, "SELECT pg_sleep(10)")
	wantSQLState(t, err, "57014")
	// A plain crypto/tls client conn, handshaken by hand, under pgx.
	rc, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	rc.Fallbacks, rc.TLSConfig = nil, nil
	rc.DialFunc = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, network, status(t, e, "db").Addr)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"postgresql"}})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return tc, nil
	}
	raw, err := pgx.ConnectConfig(ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close(context.Background())
	if _, err := raw.Exec(ctx, "SELECT 2 AS snag_direct_raw"); err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(ctx, "SELECT 2 AS snag_direct_fault")
	wantSQLState(t, err, "40001")
	waitFor(t, "statement events", func() bool { return len(dbEvents(e, events.KindPass)) == 3 && len(dbEvents(e, events.KindFault)) == 2 })
	for _, ev := range append(dbEvents(e, events.KindPass), dbEvents(e, events.KindFault)...) {
		if ev.TLS == nil || ev.TLS.Version != "1.3" || ev.TLS.ALPN != "postgresql" || ev.TLS.SNI != "localhost" {
			t.Fatalf("%s event: tls %+v", ev.Kind, ev.TLS)
		}
	}

	const want = "client TLS handshake failed: no common application protocol (ALPN) (sni=localhost)"
	for i, alpn := range [][]string{nil, {"h2"}} {
		raw := dial(t, status(t, e, "db").Addr)
		tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: alpn})
		err := tc.Handshake()
		if alpn == nil {
			if err != nil {
				t.Fatalf("no ALPN: %v", err)
			}
			if b, err := io.ReadAll(tc); len(b) != 0 || err != nil {
				t.Fatalf("no ALPN: read %q %v after the handshake", b, err)
			}
		} else if err == nil {
			t.Fatal("h2 only: handshake succeeded")
		}
		waitFor(t, "ALPN error", func() bool { return len(dbEvents(e, events.KindError)) == i+1 })
		if ev := dbEvents(e, events.KindError)[i]; ev.Detail != want || ev.ConnID == 0 || ev.TLS != nil {
			t.Fatalf("ALPN %q: event %+v", alpn, ev)
		}
	}

	// Every session handled, then a probe: its conn_close comes after any
	// event of its handler.
	c.Close(ctx)
	raw.Close(ctx)
	settled := func() bool { return len(dbEvents(e, events.KindConnOpen)) == len(dbEvents(e, events.KindConnClose)) }
	waitFor(t, "sessions closed", settled)
	opens := len(dbEvents(e, events.KindConnOpen))
	dial(t, status(t, e, "db").Addr).Close()
	waitFor(t, "probe closed", func() bool { return len(dbEvents(e, events.KindConnOpen)) > opens && settled() })
	if errs := dbEvents(e, events.KindError); len(errs) != 2 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestPGStalledDirectHandshakeShutdown: closing the engine does not wait
// out the shutdown grace for a direct TLS client that stalls after its
// ClientHello.
func TestPGStalledDirectHandshakeShutdown(t *testing.T) {
	checkGoroutines(t)
	e, _ := pgTLSEngine(t, "", 5*time.Second)
	c := dial(t, status(t, e, "db").Addr)
	if _, err := c.Write(clientHelloBytes(t)); err != nil {
		t.Fatal(err)
	}
	// The ServerHello shows the handshake is running.
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %s with a stalled direct handshake", d)
	}
	if errs := dbEvents(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// upstreamOffersTLS reports whether the server at addr answers an
// SSLRequest with 'S' (scripts/pg-test-server.sh with SNAG_PG_TLS=1).
func upstreamOffersTLS(t *testing.T, addr string) bool {
	t.Helper()
	c := dial(t, addr)
	defer c.Close()
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	return b[0] == 'S'
}

// TestPGSCRAMBindingEvent: with tls.upstream, a TLS client that binds SCRAM
// to snag's certificate is rejected by the server with 28000, and snag
// explains it in one error event carrying event.tls. A wrong password
// (28P01), channel_binding=disable and a plaintext client leg get none.
func TestPGSCRAMBindingEvent(t *testing.T) {
	checkGoroutines(t)
	if os.Getenv("SNAG_TEST_PG_DSN") == "" {
		t.Skip("SNAG_TEST_PG_DSN not set (scripts/pg-test-server.sh start)")
	}
	up, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	if !upstreamOffersTLS(t, net.JoinHostPort(up.Host, strconv.Itoa(int(up.Port)))) {
		t.Skip("the test server does not offer TLS (SNAG_PG_TLS=1 scripts/pg-test-server.sh start)")
	}
	e, pool := pgTLSEngineWith(t, ", upstream: true, insecure_skip_verify: true", "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const hint = "authentication failed; the server offers SCRAM-SHA-256-PLUS, whose channel binding cannot pass TLS termination (client: channel_binding=disable)"
	connect := func(tlsLeg bool, cb, password string) error {
		cfg, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		host, port, _ := net.SplitHostPort(status(t, e, "db").Addr)
		p, _ := strconv.Atoi(port)
		cfg.Host, cfg.Port, cfg.Fallbacks, cfg.TLSConfig, cfg.ChannelBinding = host, uint16(p), nil, nil, cb
		if tlsLeg {
			cfg.TLSConfig = &tls.Config{RootCAs: pool, ServerName: "localhost"}
		}
		if password != "" {
			cfg.Password = password
		}
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err == nil {
			_, err = c.Exec(ctx, "SELECT 1")
			_ = c.Close(ctx)
		}
		return err
	}
	for i, cb := range []string{"prefer", "require"} {
		err := connect(true, cb, "")
		wantSQLState(t, err, "28000")
		if !strings.Contains(err.Error(), "SCRAM channel binding check failed") {
			t.Fatalf("channel_binding=%s: %v", cb, err)
		}
		waitFor(t, "binding event", func() bool { return len(dbEvents(e, events.KindError)) == i+1 })
		ev := dbEvents(e, events.KindError)[i]
		if ev.Detail != hint || ev.ConnID == 0 || ev.TLS == nil || ev.TLS.Version != "1.3" || ev.TLS.SNI != "localhost" {
			t.Fatalf("channel_binding=%s: event %+v tls %+v", cb, ev, ev.TLS)
		}
	}
	if err := connect(true, "disable", ""); err != nil {
		t.Fatalf("channel_binding=disable: %v", err)
	}
	wantSQLState(t, connect(true, "disable", "snag-wrong-password"), "28P01")
	for _, cb := range []string{"disable", "prefer"} {
		if err := connect(false, cb, ""); err != nil {
			t.Fatalf("plaintext client, channel_binding=%s: %v", cb, err)
		}
	}
	if err := connect(false, "require", ""); err == nil || !strings.Contains(err.Error(), "channel binding required but channel binding data is not available") {
		t.Fatalf("plaintext client, channel_binding=require: %v", err)
	}
	waitFor(t, "sessions closed", func() bool {
		return len(dbEvents(e, events.KindConnOpen)) == len(dbEvents(e, events.KindConnClose))
	})
	if errs := dbEvents(e, events.KindError); len(errs) != 2 {
		t.Fatalf("error events %+v", errs)
	}
}
