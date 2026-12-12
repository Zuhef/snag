package client_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// TestMySQLRuleRoundTrip: mysql rules written through the client and read
// back keep every field, an absent rollback stays absent next to an
// explicit false, and writing them (or the whole config) back changes
// nothing.
func TestMySQLRuleRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	if _, err := h.c.AddProxy(ctx, client.ProxySpec{Name: "db2", Protocol: client.ProtocolMySQL, Enabled: true,
		Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", MySQL: &client.MySQLOptions{ClientTLS: "deny"}}); err != nil {
		t.Fatal(err)
	}
	no, yes := false, true
	sent := []client.Rule{
		{Name: "dl", Proxy: "db2", Match: client.Match{Statement: `^\s*update`},
			Actions: []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock"}}}},
		{Name: "explicit", Proxy: "db2",
			Actions: []client.Action{{MySQLError: &client.MySQLErrorAction{Errno: 1205, SQLState: "HY000", Message: "wait",
				Phase: "statement", Rollback: &no, Close: &yes}}}},
		{Name: "lag", Proxy: "db2", Actions: []client.Action{
			{MySQLDelay: &client.MySQLDelayAction{MS: 20, JitterMS: 5}}, {MySQLTerminate: &client.Empty{}}}},
		// A startup error refuses explicit rollback and close, so a write-back
		// that filled them in would fail.
		{Name: "full", Proxy: "db2", Actions: []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: "mysql_too_many_connections"}}}},
	}
	check := func(step string) {
		t.Helper()
		for _, r := range sent {
			got, err := h.c.Rule(ctx, r.Name)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Match, r.Match) || !reflect.DeepEqual(got.Actions, r.Actions) {
				t.Fatalf("%s: rule %s read back as %+v %+v", step, r.Name, got.Match, got.Actions)
			}
		}
		// The raw config keeps rollback and close absent on the preset rule.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.base+"/v1/rules/dl", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"mysql_error":{"preset":"mysql_deadlock"}`) {
			t.Fatalf("%s: GET /v1/rules/dl %d %s %v", step, resp.StatusCode, body, err)
		}
	}
	for _, r := range sent {
		if _, err := h.c.AddRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	check("AddRule")
	for _, r := range sent {
		got, err := h.c.Rule(ctx, r.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.c.PutRule(ctx, r.Name, *got); err != nil {
			t.Fatal(err)
		}
	}
	check("PutRule")
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var p *client.ProxySpec
	for i := range cfg.Proxies {
		if cfg.Proxies[i].Name == "db2" {
			p = &cfg.Proxies[i]
		}
	}
	if p == nil || p.MySQL == nil || *p.MySQL != (client.MySQLOptions{ClientTLS: "deny"}) {
		t.Fatalf("mysql proxy options %+v", p)
	}
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	check("PutConfig")
	cat, err := h.c.Presets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var mp client.MySQLPreset = cat.MySQL[0]
	if mp.Name != "mysql_deadlock" || mp.Errno != 1213 || mp.SQLState != "40001" || !mp.Rollback {
		t.Fatalf("first mysql preset %+v", mp)
	}
}

// TestMySQLEventDecode: the client types decode an event's mysql field.
func TestMySQLEventDecode(t *testing.T) {
	var e client.Event
	if err := json.Unmarshal([]byte(`{"seq":1,"kind":"fault","proxy":"db","protocol":"mysql","sqlstate":"40001",`+
		`"mysql":{"command":"query","errno":1213,"rollback":true,"skipped":"long_data"}}`), &e); err != nil {
		t.Fatal(err)
	}
	if e.Protocol != string(client.ProtocolMySQL) || e.MySQL == nil || e.SQLState != "40001" ||
		*e.MySQL != (client.MySQLInfo{Command: "query", Errno: 1213, Rollback: true, Skipped: "long_data"}) {
		t.Fatalf("event %+v %+v", e, e.MySQL)
	}
}

// Make every UPDATE through the mysql proxy "db" fail as a deadlock
// (errno 1213, SQLSTATE 40001; the open transaction is rolled back first)
// for at most a minute.
func ExampleAddFault_mysql() {
	ctx := context.Background()
	c, stop := exampleClient()
	defer stop()

	f, err := client.AddFault(ctx, c, client.Rule{
		Name:    "deadlock",
		Proxy:   "db",
		TTL:     client.TTL(time.Minute),
		Match:   client.Match{Statement: `^\s*update`},
		Actions: []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock"}}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer f.Remove()

	r, err := c.Rule(ctx, "deadlock")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(r.Name, r.Proxy, r.Actions[0].Kind(), r.Actions[0].MySQLError.Preset)
	// Output: deadlock db mysql_error mysql_deadlock
}

// exampleClient starts an engine with one mysql proxy "db" and an API
// server, and returns a client for it and a function that stops both.
func exampleClient() (*client.Client, func()) {
	cfg, err := rules.Load([]byte(`version: 1
proxies:
  - name: db
    protocol: mysql
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:3306
`))
	if err != nil {
		log.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	eng, err := engine.New(cfg, engine.Options{Logger: logger, ShutdownGrace: 100 * time.Millisecond})
	if err != nil {
		log.Fatal(err)
	}
	if err := eng.Start(ctx); err != nil {
		log.Fatal(err)
	}
	srv, err := api.New(eng, api.Options{Listen: "127.0.0.1:0", Token: testToken, Logger: logger})
	if err != nil {
		log.Fatal(err)
	}
	addr, err := srv.Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.New("http://"+addr, srv.Token())
	if err != nil {
		log.Fatal(err)
	}
	return c, func() {
		c.Close()
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
		eng.Close()
		cancel()
	}
}
