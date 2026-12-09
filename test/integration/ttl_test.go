//go:build integration

package integration

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// waitStatus polls url until it answers want and returns how long that
// took; it fails the test after limit.
func waitStatus(t *testing.T, url string, want int, limit time.Duration) time.Duration {
	t.Helper()
	hc := httpClient(t)
	start := time.Now()
	for {
		st, _, _, err := get(t, hc, url, nil)
		if err == nil && st == want {
			return time.Since(start)
		}
		if time.Since(start) > limit {
			t.Fatalf("status %d (err %v) after %v, want %d", st, err, limit, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestHTTPRuleTTL runs the real binary: a rule with a ttl in the config
// faults until its deadline and is then deleted by the server, a rule
// whose expires_at passed before start is dropped, a rule added with
// --ttl does the same at runtime, and timed panic mode ends by itself.
func TestHTTPRuleTTL(t *testing.T) {
	up := startHTTPUpstream(t)
	started := time.Now()
	snag := startSnag(t, httpProxyConfig(9, up.Addr(), `
  - name: boot-503
    proxy: web
    ttl: 2s
    actions:
      - abort: { status: 503 }
  - name: stale
    proxy: web
    expires_at: "2001-01-01T00:00:00Z"
    actions:
      - abort: { status: 500 }
`))
	if !strings.Contains(snag.Stderr(), "rule expired before start; dropped") || !strings.Contains(snag.Stderr(), "stale") {
		t.Errorf("no warning for the rule that expired before start:\n%s", snag.Stderr())
	}
	ctx := ctxFor(t, time.Minute)
	rs, err := snag.Client.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Name != "boot-503" || rs[0].ExpiresAt == nil || rs[0].TTL != nil {
		t.Fatalf("rules at start: %+v", rs)
	}
	url := "http://" + snag.Addr("web") + "/p"
	hc := httpClient(t)
	if st, _, _, err := get(t, hc, url, nil); err != nil || st != 503 {
		t.Fatalf("before the deadline: %d %v", st, err)
	}
	waitStatus(t, url, 200, 10*time.Second)
	if took := time.Since(started); took < 2*time.Second {
		t.Errorf("the 2s rule ended after %v", took)
	}
	if out := snag.CLI("rule", "ls"); strings.Contains(out, "boot-503") {
		t.Errorf("expired rule still listed:\n%s", out)
	}

	// At runtime, from the CLI.
	out := snag.CLI("rule", "add", "--name", "later", "--proxy", "web", "--action", "abort.status=502", "--ttl", "1500ms")
	if !strings.Contains(out, ", expires ") {
		t.Errorf("rule add --ttl printed %q", out)
	}
	if st, _, _, err := get(t, hc, url, nil); err != nil || st != 502 {
		t.Fatalf("runtime rule: %d %v", st, err)
	}
	if took := waitStatus(t, url, 200, 10*time.Second); took < time.Second {
		t.Errorf("the 1500ms rule ended after %v", took)
	}
	evs, err := snag.Client.Log(ctx, client.LogQuery{Kind: "config", Rule: "later", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var expired bool
	for _, e := range evs {
		if e.Action == "expire" && slices.ContainsFunc(e.Applied, func(a client.Applied) bool { return a.Rule == "later" && a.Action == "expire" }) &&
			strings.Contains(e.Detail, "deleted later (ttl reached)") {
			expired = true
		}
	}
	if !expired {
		t.Errorf("no expire event for rule later: %+v", evs)
	}

	// Timed panic mode: faults are back once it ends.
	snag.CLI("rule", "add", "--name", "always-503", "--proxy", "web", "--action", "abort.status=503")
	if out := snag.CLI("panic", "on", "--ttl", "1500ms"); out != "panic: on (auto-off in 2s)\n" {
		t.Errorf("panic on --ttl printed %q", out)
	}
	if st, _, _, err := get(t, hc, url, nil); err != nil || st != 200 {
		t.Fatalf("during timed panic: %d %v", st, err)
	}
	waitStatus(t, url, 503, 10*time.Second)
	if out := snag.CLI("panic"); out != "panic: off\n" {
		t.Errorf("panic after the ttl: %q", out)
	}
}
