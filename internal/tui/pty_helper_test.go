package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// The test binary doubles as a manual/pty harness. With
// SNAG_TUI_PTY_HELPER=1 it does not run tests: it starts a real engine
// (a tcp and an http proxy with live traffic) and the control API on
// 127.0.0.1:0, splices hostile strings into what the UI receives, and runs
// the real program on the process's own terminal (stdin/stdout). The
// outcome and the server's final state go to SNAG_TUI_PTY_RESULT. Build it
// with "go test -c" and drive it from a pseudo-terminal.
//
// Without the variable, TestMain runs the tests as usual.
func TestMain(m *testing.M) {
	if os.Getenv("SNAG_TUI_PTY_HELPER") == "1" {
		os.Exit(ptyHelper())
	}
	os.Exit(m.Run())
}

// ptyHostile is spliced into names, errors and events by the helper.
const ptyHostile = "evil\x1b]52;c;cHduZWQ=\x07\x1b]0;PWNED-TITLE\x07\x1b[5;7;9m" +
	"\x1b]8;;http://evil.example/\x07link\x1b]8;;\x07\x1b[2J\u202eDESREVER\u2066" +
	"日本語テキスト🔥💥\u009b31m"

func ptyHelper() int {
	resPath := os.Getenv("SNAG_TUI_PTY_RESULT")
	result := func(format string, a ...any) {
		if resPath == "" {
			return
		}
		f, err := os.OpenFile(resPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		fmt.Fprintf(f, format+"\n", a...)
		f.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()

	// Deferred first, so it runs last: after the listeners below close.
	var wg sync.WaitGroup
	defer wg.Wait()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	defer echo.Close()
	wg.Go(func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer c.Close(); _, _ = io.Copy(c, c) })
		}
	})
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	webSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	})}
	defer webSrv.Close()
	wg.Go(func() { _ = webSrv.Serve(web) })

	doc := `version: 1
seed: 7
proxies:
  - name: db
    protocol: tcp
    listen: 127.0.0.1:0
    upstream: ` + echo.Addr().String() + `
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: ` + web.Addr().String() + `
rules:
  - name: slow
    proxy: db
    actions:
      - latency: { ms: 100 }
  - name: sometimes
    proxy: db
    trigger: { percent: 10 }
    actions:
      - reset_peer: { after_ms: 50 }
  - name: flaky-api
    proxy: web
    trigger: { every_nth: 3 }
    actions:
      - abort: { status: 503 }
`
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	logger := slog.New(slog.DiscardHandler)
	eng, err := engine.New(cfg, engine.Options{Logger: logger,
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	defer eng.Close()
	if err := eng.Start(ctx); err != nil {
		result("setup: %v", err)
		return 2
	}
	srv, err := api.New(eng, api.Options{Listen: "127.0.0.1:0", Token: integrationToken, Logger: logger})
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	addr, err := srv.Start(ctx)
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	c, err := client.New("http://"+addr, integrationToken)
	if err != nil {
		result("setup: %v", err)
		return 2
	}
	defer c.Close()

	// Live traffic through both proxies.
	tctx, tstop := context.WithCancel(ctx)
	defer tstop()
	wg.Go(func() { ptyTraffic(tctx, eng) })

	runErr := run(ctx, c, runOptions{filter: ptyInject()})
	tstop()
	result("run: %v", runErr)

	fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.State(fctx)
	if err != nil {
		result("state: %v", err)
		return 1
	}
	result("panic: %v", st.Panic)
	for _, r := range st.Rules {
		result("rule %s proxy=%s enabled=%v trigger=%s actions=%s", r.Name, r.Proxy, r.Enabled, triggerSummary(r.Trigger), actionsSummary(r.Actions))
		for _, a := range r.Actions {
			if a.Latency != nil {
				result("rule %s latency.ms=%v jitter_ms=%v", r.Name, a.Latency.MS, a.Latency.JitterMS)
			}
		}
	}
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		return 1
	}
	return 0
}

// ptyTraffic sends a request through each proxy every 150 ms.
func ptyTraffic(ctx context.Context, eng *engine.Engine) {
	hc := &http.Client{Timeout: 2 * time.Second}
	defer hc.CloseIdleConnections()
	t := time.NewTicker(150 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, st := range eng.Status() {
			switch st.Name {
			case "db":
				if c, err := net.DialTimeout("tcp", st.Addr, time.Second); err == nil {
					_ = c.SetDeadline(time.Now().Add(time.Second))
					_, _ = c.Write([]byte("ping"))
					_, _ = io.ReadFull(c, make([]byte, 4))
					c.Close()
				}
			case "web":
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+st.Addr+"/v1/orders?id=1", nil)
				if resp, err := hc.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}
	}
}

// ptyInject returns a program filter that splices hostile strings into
// every state the UI fetches and into the first events it receives.
func ptyInject() func(tea.Model, tea.Msg) tea.Msg {
	injected := 0
	flood := strings.Repeat("W", 10000)
	return func(_ tea.Model, msg tea.Msg) tea.Msg {
		switch msg := msg.(type) {
		case stateMsg:
			if msg.st != nil {
				msg.st.Proxies = append(msg.st.Proxies, client.ProxyView{
					ProxySpec: client.ProxySpec{Name: "x" + ptyHostile + flood, Protocol: client.ProtocolTCP,
						Listen: ptyHostile, Upstream: ptyHostile, Enabled: true},
					Status: client.ProxyStatus{Error: ptyHostile},
				})
				msg.st.Rules = append(msg.st.Rules, client.Rule{Name: "z" + ptyHostile + flood, Proxy: "db", Enabled: true,
					Trigger: client.Trigger{Header: strp(ptyHostile)},
					Actions: []client.Action{{Profile: &client.ProfileAction{Name: ptyHostile}}}})
			}
			return msg
		case batchMsg:
			if injected < 3 && len(msg.events) > 0 {
				injected++
				msg.events = append(msg.events, client.Event{Time: time.Now(), Kind: client.KindFault, Proxy: "db",
					Rule: ptyHostile, Action: ptyHostile, Method: "GET", Path: "/v1/\x1b[2J" + ptyHostile,
					Detail: "SELECT '" + ptyHostile + "' FROM users", Status: 503})
			}
			return msg
		}
		return msg
	}
}
