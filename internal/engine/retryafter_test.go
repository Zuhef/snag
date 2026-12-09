package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// TestRetryAfterTableLifecycle: the Retry-After table carries over
// rules-only commits, a failed Apply leaves it untouched, and Reset starts
// it empty.
func TestRetryAfterTableLifecycle(t *testing.T) {
	doc := "version: 1\nproxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:0', upstream: '127.0.0.1:9', enabled: false}\n" +
		"rules:\n  - {name: r, proxy: web, actions: [{abort: {status: 429, retry_after_s: 5}}]}\n" +
		"retry_after: {max_keys: 2}\n"
	e := newEngine(t, doc, Options{})
	tr := e.RuleSet().RetryAfter("web")
	if tr == nil {
		t.Fatal("no tracker")
	}
	now := time.Now()
	for k := uint64(1); k <= 2; k++ {
		tr.Arm(k, rules.RetryArm{ArmedAt: now, Deadline: now.Add(time.Minute), Status: 429, ReqID: k})
	}
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules[0].Enabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := e.RuleSet().RetryAfter("web").Len(); n != 2 {
		t.Fatalf("after a rules-only commit: %d keys", n)
	}
	// A failed Apply that would shrink max_keys changes nothing.
	if _, err := e.Apply(func(c *rules.Config) error {
		c.RetryAfter.MaxKeys = 1
		c.Rules[0].Proxy = "nope"
		return nil
	}); err == nil {
		t.Fatal("invalid apply succeeded")
	}
	if n := e.RuleSet().RetryAfter("web").Len(); n != 2 {
		t.Fatalf("after a failed apply: %d keys", n)
	}
	if got := e.Config().RetryAfter; got == nil || got.MaxKeys != 2 || len(got.Statuses) != 2 {
		t.Fatalf("config retry_after %+v", got)
	}
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	if n := e.RuleSet().RetryAfter("web").Len(); n != 0 {
		t.Fatalf("after reset: %d keys", n)
	}
	// Panic mode keeps the tracker (detection and arming continue).
	e.SetPanic(true)
	if e.RuleSet().RetryAfter("web") == nil {
		t.Fatal("panic dropped the tracker")
	}
	// Deleting a proxy the block names is refused.
	_, err := e.Apply(func(c *rules.Config) error {
		c.RetryAfter.Proxies = []string{"web"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Apply(func(c *rules.Config) error {
		c.Rules = nil
		c.Proxies = nil
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "retry_after.proxies[0]") {
		t.Fatalf("dangling retry_after proxy: %v", err)
	}
}
