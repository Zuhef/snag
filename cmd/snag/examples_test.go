package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/redact"
	"github.com/zuhef/snag/internal/rules"
)

func TestExamplesValidate(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 2 {
		t.Fatalf("expected the example configs, found %v", files)
	}
	root := filepath.Join("..", "..", "examples", "snag-files")
	for _, want := range []string{"mock-api.yaml", "partial-mock.yaml", "llm-stream-mock.yaml", "capture.yaml", "otel.yaml"} {
		if _, err := os.Stat(filepath.Join("..", "..", "examples", want)); err != nil {
			t.Errorf("example %s: %v", want, err)
		}
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := rules.Load(data)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if _, err := rules.Compile(cfg, 1); err != nil {
				t.Fatalf("compile: %v", err)
			}
			if filepath.Base(f) == "otel.yaml" && cfg.OTel == nil {
				t.Error("otel.yaml has no otel block")
			}
			// A redact name an example adds must not be hidden already.
			for _, c := range cfg.Captures {
				for _, h := range c.Redact.Headers {
					if redact.IsSensitiveHARHeader(h) {
						t.Errorf("capture %s: header %s is always hidden", c.Name, h)
					}
				}
				for _, p := range c.Redact.Params {
					if redact.IsSensitiveParam(p) {
						t.Errorf("capture %s: parameter %s is always hidden", c.Name, p)
					}
				}
			}
			r := runCLI(t, "validate", "-c", f, "--files-root", root)
			if r.code != 0 || !strings.Contains(r.stdout, ": ok (") {
				t.Fatalf("snag validate: exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
			// The fixtures must really be read: an empty root fails.
			if len(rules.MockFileRefs(cfg)) > 0 {
				r := runCLI(t, "validate", "-c", f, "--files-root", t.TempDir())
				if r.code != 1 || !strings.Contains(r.stdout, "body_file: cannot read") {
					t.Fatalf("snag validate with an empty files root: exit %d\n%s%s", r.code, r.stdout, r.stderr)
				}
			}
		})
	}
}

func TestExampleSnagYAMLCoversProtocols(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "snag.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[rules.Protocol]bool{}
	for _, p := range cfg.Proxies {
		seen[p.Protocol] = true
	}
	for _, p := range rules.Protocols {
		if !seen[p] {
			t.Errorf("examples/snag.yaml has no %s proxy", p)
		}
	}
}

// TestExampleRedisProxyStarts runs examples/snag.yaml with the adapters
// snag ships, on free ports: its redis proxy starts and relays a command
// as Redis.
func TestExampleRedisProxyStarts(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "snag.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	echo := startEcho(t)
	redisProxies := 0
	for i := range cfg.Proxies {
		cfg.Proxies[i].Listen = "127.0.0.1:0"
		if cfg.Proxies[i].Protocol == rules.ProtocolRedis {
			cfg.Proxies[i].Upstream = echo
			redisProxies++
		}
	}
	if redisProxies == 0 {
		t.Fatal("examples/snag.yaml has no redis proxy")
	}
	e, err := engine.New(cfg, engine.Options{Factories: factories(), ShutdownGrace: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, st := range e.Status() {
		i := slices.IndexFunc(cfg.Proxies, func(p rules.ProxySpec) bool { return p.Name == st.Name })
		if cfg.Proxies[i].Protocol != rules.ProtocolRedis {
			continue
		}
		if !st.Listening || st.Error != "" {
			t.Fatalf("%s: %+v", st.Name, st)
		}
		c, err := net.Dial("tcp", st.Addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		// The echo upstream answers PING with the command itself, a valid
		// array reply.
		const ping = "*1\r\n$4\r\nPING\r\n"
		if _, err := io.WriteString(c, ping); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(ping))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != ping {
			t.Fatalf("%s: got %q, %v", st.Name, got, err)
		}
		c.Close()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		evs := e.Bus().Recent(events.Query{Kind: events.KindPass, Limit: 100})
		if len(evs) == redisProxies && evs[0].Protocol == "redis" && evs[0].Method == "ping" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pass events %+v", evs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestExampleMySQLProxyStarts runs examples/snag.yaml with the adapters
// snag ships, on free ports: its mysql proxy starts, relays a login and a
// query to a fake MySQL server, and reports the query.
func TestExampleMySQLProxyStarts(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "snag.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	srv := &mysqltest.Server{Users: map[string]mysqltest.User{"u": {Password: "p"}}, Respond: func([]byte) []byte {
		return mysqltest.Packets(1, mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0))
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	mysqlProxies := 0
	for i := range cfg.Proxies {
		cfg.Proxies[i].Listen = "127.0.0.1:0"
		if cfg.Proxies[i].Protocol == rules.ProtocolMySQL {
			cfg.Proxies[i].Upstream = srv.Addr()
			mysqlProxies++
		}
	}
	if mysqlProxies == 0 {
		t.Fatal("examples/snag.yaml has no mysql proxy")
	}
	e, err := engine.New(cfg, engine.Options{Factories: factories(), ShutdownGrace: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, st := range e.Status() {
		i := slices.IndexFunc(cfg.Proxies, func(p rules.ProxySpec) bool { return p.Name == st.Name })
		if cfg.Proxies[i].Protocol != rules.ProtocolMySQL {
			continue
		}
		if !st.Listening || st.Error != "" {
			t.Fatalf("%s: %+v", st.Name, st)
		}
		c, err := mysqltest.Dial(st.Addr, mysqltest.Config{User: "u", Password: "p"})
		if err != nil {
			t.Fatalf("%s: login: %v", st.Name, err)
		}
		if _, err := c.Query("SELECT 1"); err != nil {
			t.Fatalf("%s: query: %v", st.Name, err)
		}
		c.Close()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		evs := e.Bus().Recent(events.Query{Kind: events.KindPass, Limit: 100})
		if len(evs) == mysqlProxies && evs[0].Protocol == "mysql" && evs[0].MySQL != nil && evs[0].MySQL.Command == "query" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pass events %+v", evs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := srv.Err(); err != nil {
		t.Fatal(err)
	}
}
