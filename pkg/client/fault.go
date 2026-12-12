package client

import (
	"context"
	"sync"
	"time"
)

// cleanupTimeout bounds the DeleteRule call of a fault's cleanup.
const cleanupTimeout = 10 * time.Second

// WithFault adds rule (enabled, whatever its Enabled field says) and
// returns a function that removes it again. It is meant for integration
// tests:
//
//	remove, err := client.WithFault(ctx, c, client.Rule{
//		Name:    "slow-db",
//		Proxy:   "pg-main",
//		TTL:     client.TTL(time.Minute),
//		Actions: []client.Action{{PGDelay: &client.PGDelayAction{MS: 500}}},
//	})
//	if err != nil {
//		t.Fatal(err)
//	}
//	defer remove()
//
// A Redis fault is written the same way; this one answers every GET on
// proxy "cache" as if its keys did not exist:
//
//	remove, err := client.WithFault(ctx, c, client.Rule{
//		Name:    "cold",
//		Proxy:   "cache",
//		TTL:     client.TTL(time.Minute),
//		Match:   client.Match{RedisCommand: "get"},
//		Actions: []client.Action{{RedisMiss: &client.Empty{}}},
//	})
//
// So is a MySQL fault; this one fails every UPDATE on proxy "db" as a
// deadlock:
//
//	remove, err := client.WithFault(ctx, c, client.Rule{
//		Name:    "deadlock",
//		Proxy:   "db",
//		TTL:     client.TTL(time.Minute),
//		Match:   client.Match{Statement: `^\s*update`},
//		Actions: []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock"}}},
//	})
//
// The returned function is idempotent and does not depend on ctx being
// alive: it uses its own short timeout, so it works from t.Cleanup after
// the test's context is canceled. A rule that is already gone counts as
// removed. Use AddFault and (*Fault).Remove when the removal's error
// must be checked.
//
// Set a TTL as shown: if the test process dies before it removes the
// rule, the server still deletes it once the TTL ends.
func WithFault(ctx context.Context, c *Client, rule Rule) (func(), error) {
	f, err := AddFault(ctx, c, rule)
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Remove() }, nil
}

// Fault is a rule added by AddFault.
type Fault struct {
	c    *Client
	ctx  context.Context
	name string
	once sync.Once
	err  error
	// Rule is the rule as the server stored it.
	Rule Rule
}

// AddFault adds rule, enabled, and returns a handle whose Remove deletes
// it. See WithFault; give the rule a TTL (TTL: client.TTL(time.Minute)) so
// it cannot outlive a crashed test. Remove treats a rule that already
// expired as removed.
func AddFault(ctx context.Context, c *Client, rule Rule) (*Fault, error) {
	rule.Enabled = true
	stored, err := c.AddRule(ctx, rule)
	if err != nil {
		return nil, err
	}
	return &Fault{c: c, ctx: context.WithoutCancel(ctx), name: stored.Name, Rule: *stored}, nil
}

// Remove deletes the fault's rule. It runs once; later calls return the
// first result. A rule that no longer exists is not an error.
func (f *Fault) Remove() error {
	f.once.Do(func() {
		ctx, cancel := context.WithTimeout(f.ctx, cleanupTimeout)
		defer cancel()
		if err := f.c.DeleteRule(ctx, f.name); err != nil && !IsNotFound(err) {
			f.err = err
		}
	})
	return f.err
}

// TB is the subset of testing.TB that MustFault needs.
type TB interface {
	Helper()
	Cleanup(func())
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// MustFault adds rule (enabled) for the rest of the test: it fails the
// test if the rule cannot be added and removes it in t.Cleanup, reporting
// a failed removal with t.Errorf. It returns the rule as stored. Set a
// TTL longer than the test (TTL: client.TTL(time.Minute)) so the rule is
// deleted even when the test binary is killed before its cleanup runs.
func MustFault(t TB, c *Client, rule Rule) Rule {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	f, err := AddFault(ctx, c, rule)
	if err != nil {
		t.Fatalf("snag: adding fault %q: %v", rule.Name, err)
		return Rule{}
	}
	t.Cleanup(func() {
		if err := f.Remove(); err != nil {
			t.Errorf("snag: removing fault %q: %v", f.name, err)
		}
	})
	return f.Rule
}
