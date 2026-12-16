package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// TestApplyLateBuildFailureKeepsProxy covers a changed proxy that keeps
// its port: its listener can only be bound once the old one stopped, but
// everything else that can fail (protocol adapter, upstream TLS settings)
// must be checked before the old proxy is touched. A failed Apply then
// leaves the old proxy and its open connections alone.
func TestApplyLateBuildFailureKeepsProxy(t *testing.T) {
	checkGoroutines(t)
	up := echoServer(t)
	fixed := freePort(t)
	e := newEngine(t, fmt.Sprintf(`
seed: 3
proxies:
  - {name: a, protocol: tcp, listen: %q, upstream: %q}
`, fixed, up), Options{})
	c := dial(t, fixed)
	rtt(t, c)
	v := e.Version()

	muts := map[string]func(c *rules.Config) error{
		"bad ca_file": func(c *rules.Config) error {
			c.Proxies[0].TLS = &rules.TLSSpec{Upstream: true, CAFile: filepath.Join(t.TempDir(), "missing.pem")}
			return nil
		},
		"no adapter": func(c *rules.Config) error {
			c.Proxies[0].Protocol = rules.ProtocolHTTP
			return nil
		},
	}
	for name, mut := range muts {
		if _, err := e.Apply(mut); err == nil {
			t.Fatalf("%s: Apply succeeded", name)
		}
		if e.Version() != v || e.Config().Proxies[0].TLS != nil || e.Config().Proxies[0].Protocol != rules.ProtocolTCP {
			t.Fatalf("%s: failed Apply changed the config", name)
		}
		st := status(t, e, "a")
		if !st.Listening || st.Addr != fixed || st.Error != "" {
			t.Fatalf("%s: proxy disturbed: %+v", name, st)
		}
		if d := rtt(t, c); d > time.Second {
			t.Fatalf("%s: open conn rtt %v", name, d)
		}
	}
	if n := len(recent(e, events.KindConnClose)); n != 0 {
		t.Fatalf("%d conn_close events: the open connection was dropped", n)
	}
}

// TestApplyEquivalentSpecKeepsProxy checks that a spec that differs only
// in representation (an empty tls block instead of none) counts as
// unchanged: the listener and its open connections are kept.
func TestApplyEquivalentSpecKeepsProxy(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, twoProxies(echoServer(t)), Options{})
	addr := status(t, e, "a").Addr
	c := dial(t, addr)
	rtt(t, c)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].TLS = &rules.TLSSpec{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e, "a"); st.Addr != addr || !st.Listening {
		t.Fatalf("proxy restarted: %+v", st)
	}
	if d := rtt(t, c); d > time.Second {
		t.Fatalf("open conn rtt %v", d)
	}
	if n := len(recent(e, events.KindConnClose)); n != 0 {
		t.Fatalf("%d conn_close events: the open connection was dropped", n)
	}
}

// TestPGClientHangupIsNotAnError checks that a client that connects to a
// pg proxy and leaves before sending a startup packet (a port probe, a
// pool shrinking) produces conn_open/conn_close but no error event.
func TestPGClientHangupIsNotAnError(t *testing.T) {
	checkGoroutines(t)
	e := newEngine(t, fmt.Sprintf(`
seed: 5
proxies:
  - {name: db, protocol: pg, listen: "127.0.0.1:0", upstream: %q}
`, freePort(t)), Options{})
	c := dial(t, status(t, e, "db").Addr)
	waitFor(t, "conn_open", func() bool { return len(recent(e, events.KindConnOpen)) == 1 })
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events for a client hang-up: %+v", errs)
	}
}

// TestPGPresetAndRedaction runs a pg_error preset through the engine and
// checks the event redaction rules (README "Security model") on every recorded event: with
// log.pg_statements off no statement text (or its literals) is recorded,
// and the password never is, on a plaintext proxy and on one that
// terminates client TLS.
func TestPGPresetAndRedaction(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", tlsOn), func(t *testing.T) { testPGPresetAndRedaction(t, tlsOn) })
	}
}

func testPGPresetAndRedaction(t *testing.T, tlsOn bool) {
	checkGoroutines(t)
	const rule = `
  - {name: ser, proxy: db, match: {statement: "preset_marker"}, actions: [{pg_error: {preset: serialization_failure}}]}
`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var e *Engine
	var c *pgx.Conn
	var err error
	if tlsOn {
		var pool *x509.CertPool
		e, pool = pgTLSEngine(t, rule, 0)
		c, err = pgTLSConnect(t, ctx, e, pool, "localhost")
	} else {
		e = pgEngine(t, rule, false)
		c, err = pgConnect(t, ctx, e, pgx.QueryExecModeSimpleProtocol)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "SELECT 'secret_literal_value' AS preset_marker", pgx.QueryExecModeSimpleProtocol)
	wantSQLState(t, err, "40001")
	var s string
	if err := c.QueryRow(ctx, "SELECT 'other_literal_value'", pgx.QueryExecModeSimpleProtocol).Scan(&s); err != nil {
		t.Fatal(err)
	}
	_ = c.Close(ctx)
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) >= 1 })

	cfg, err := pgx.ParseConfig(os.Getenv("SNAG_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	var faults, passes int
	for _, ev := range e.Bus().Recent(events.Query{Limit: 10000}) {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		js := string(b)
		for _, bad := range []string{"preset_marker", "secret_literal_value", "other_literal_value"} {
			if strings.Contains(js, bad) {
				t.Fatalf("event records statement text %q with pg_statements off: %s", bad, js)
			}
		}
		if cfg.Password != "" && strings.Contains(js, cfg.Password) {
			t.Fatalf("event records the password: %s", js)
		}
		if ev.Kind == events.KindFault {
			faults++
			if ev.Rule != "ser" || ev.Action != "pg_error" || ev.SQLState != "40001" || ev.ReqID == 0 {
				t.Fatalf("preset fault event %+v", ev)
			}
		}
		if ev.Kind == events.KindPass {
			passes++
		}
		if (ev.Kind == events.KindFault || ev.Kind == events.KindPass) && (ev.TLS != nil) != tlsOn {
			t.Fatalf("%s event tls %+v", ev.Kind, ev.TLS)
		}
		if ev.Kind == events.KindError {
			t.Fatalf("unexpected error event %+v", ev)
		}
	}
	if faults != 1 || passes == 0 {
		t.Fatalf("%d fault events, want 1; %d pass events", faults, passes)
	}
}

// TestApplyChangedProxyOnFixedPort covers the usual edit of a proxy on a
// fixed port: the new listener reuses the port, so it is bound only after
// the old proxy stopped. The Apply succeeds, the old connection is closed
// after the grace and the proxy serves on the same address with the new
// spec.
func TestApplyChangedProxyOnFixedPort(t *testing.T) {
	checkGoroutines(t)
	up1, up2 := echoServer(t), echoServer(t)
	fixed := freePort(t)
	e := newEngine(t, fmt.Sprintf(`
seed: 3
proxies:
  - {name: a, protocol: tcp, listen: %q, upstream: %q}
`, fixed, up1), Options{})
	c := dial(t, fixed)
	rtt(t, c)
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Proxies[0].Upstream = up2
		c.Proxies[0].MaxConns = 5
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	st := status(t, e, "a")
	if !st.Listening || st.Addr != fixed || st.Error != "" {
		t.Fatalf("status after the edit: %+v", st)
	}
	rtt(t, dial(t, fixed))
	if p := e.Config().Proxies[0]; p.Upstream != up2 || p.MaxConns != 5 {
		t.Fatalf("config not updated: %+v", p)
	}
	cfgs := recent(e, events.KindConfig)
	if len(cfgs) != 1 || !strings.Contains(cfgs[0].Detail, "stopped a") || !strings.Contains(cfgs[0].Detail, "started a") {
		t.Fatalf("config events %+v", cfgs)
	}
}
