package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// TestLogFollowNoGap checks that log --follow loses no event published
// between reading the backlog and the start of the live stream: a proxy in
// front of the API publishes a marker event right after it has served the
// backlog (GET /v1/log), and the follower must print it.
func TestLogFollowNoGap(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	target, err := url.Parse(in.baseURL())
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Request.URL.Path == "/v1/log" {
				once.Do(func() {
					in.eng.Bus().Publish(events.Event{Kind: events.KindConfig, Detail: "gap-marker"})
				})
			}
			return nil
		},
	}
	front := httptest.NewUnstartedServer(rp)
	front.Config.ReadHeaderTimeout = 5 * time.Second
	front.Start()
	defer front.Close()
	t.Setenv(client.EnvAPI, front.URL)

	var out, errb syncBuffer
	done := make(chan int, 1)
	runCtx, stop := context.WithCancel(t.Context())
	go func() {
		done <- execute(runCtx, []string{"log", "-f", "--limit", "5"}, strings.NewReader(""), &out, &errb)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "gap-marker") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d stderr %q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("log --follow did not stop on cancel")
	}
	if !strings.Contains(out.String(), "gap-marker") {
		t.Fatalf("event published after the backlog was lost; output:\n%s\nstderr %q", out.String(), errb.String())
	}
	if n := strings.Count(out.String(), "gap-marker"); n != 1 {
		t.Fatalf("marker printed %d times:\n%s", n, out.String())
	}
}

// TestLogLimitZero checks that --limit 0, which means "no backlog", is a
// usage error without --follow instead of silently printing the server's
// default number of events.
func TestLogLimitZero(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	for i := 0; i < 3; i++ {
		if _, err := in.eng.Apply(func(c *rules.Config) error { c.Rules[0].Enabled = !c.Rules[0].Enabled; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	r := runCLI(t, "log", "--limit", "0")
	if r.code != codeUsage || r.stdout != "" || !strings.Contains(r.stderr, "--follow") {
		t.Fatalf("log --limit 0: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	if out := mustCLI(t, "log", "--limit", "2"); strings.Count(out, "\n") != 2 {
		t.Fatalf("log --limit 2:\n%s", out)
	}
	r = runCLI(t, "log", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "0 prints no backlog") {
		t.Fatalf("log --help: %q", r.stdout)
	}
}

func TestFormatEventAppliedOmitted(t *testing.T) {
	e := &client.Event{Kind: "fault", Proxy: "p", ReqID: 1,
		Applied:        []client.Applied{{Rule: "r", Action: "abort"}},
		AppliedOmitted: 7}
	if got := formatEvent(e); !strings.Contains(got, "[r/abort +7 more]") {
		t.Fatalf("formatEvent = %q", got)
	}
}
