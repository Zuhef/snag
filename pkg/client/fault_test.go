package client_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

func TestWithFault(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	r := latencyRule("tmp", "db", 2)
	r.Enabled = false // WithFault enables it anyway
	remove, err := client.WithFault(ctx, h.c, r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.c.Rule(ctx, "tmp")
	if err != nil || !got.Enabled {
		t.Fatalf("fault rule %+v %v", got, err)
	}
	remove()
	remove() // idempotent
	if _, err := h.c.Rule(ctx, "tmp"); !client.IsNotFound(err) {
		t.Fatalf("after remove: %v", err)
	}

	// Removing a rule that is already gone is not an error.
	f, err := client.AddFault(ctx, h.c, latencyRule("tmp2", "db", 2))
	if err != nil {
		t.Fatal(err)
	}
	if f.Rule.Name != "tmp2" || !f.Rule.Enabled {
		t.Fatalf("fault %+v", f.Rule)
	}
	if err := h.c.DeleteRule(ctx, "tmp2"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(); err != nil {
		t.Fatalf("Remove of a deleted rule: %v", err)
	}

	// A failing add returns the API error and no remover.
	remove, err = client.WithFault(ctx, h.c, latencyRule("slow", "db", 2))
	if !client.IsConflict(err) || remove != nil {
		t.Fatalf("duplicate fault: %v", err)
	}
}

// fakeTB records MustFault's calls.
type fakeTB struct {
	cleanups []func()
	errors   []string
	fatals   []string
}

func (f *fakeTB) Helper()           {}
func (f *fakeTB) Cleanup(fn func()) { f.cleanups = append(f.cleanups, fn) }
func (f *fakeTB) Errorf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.fatals = append(f.fatals, fmt.Sprintf(format, args...))
}

func TestMustFault(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	tb := &fakeTB{}
	ru := client.MustFault(tb, h.c, latencyRule("must", "db", 3))
	if ru.Name != "must" || len(tb.fatals) != 0 || len(tb.cleanups) != 1 {
		t.Fatalf("MustFault %+v %+v", ru, tb)
	}
	if _, err := h.c.Rule(ctx, "must"); err != nil {
		t.Fatal(err)
	}
	tb.cleanups[0]()
	if len(tb.errors) != 0 {
		t.Fatalf("cleanup errors %v", tb.errors)
	}
	if _, err := h.c.Rule(ctx, "must"); !client.IsNotFound(err) {
		t.Fatalf("after cleanup: %v", err)
	}

	tb2 := &fakeTB{}
	client.MustFault(tb2, h.c, latencyRule("bad", "missing", 3))
	if len(tb2.fatals) != 1 || len(tb2.cleanups) != 0 {
		t.Fatalf("MustFault failure %+v", tb2)
	}
}

// Removal must work after the context the fault was added with is
// canceled (the usual case in t.Cleanup or a deferred remove).
func TestFaultRemoveAfterCancel(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	f, err := client.AddFault(ctx, h.c, latencyRule("gone", "db", 2))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	remove, err := client.WithFault(ctx, h.c, latencyRule("gone2", "db", 2))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if err := f.Remove(); err != nil {
		t.Fatalf("Remove after cancel: %v", err)
	}
	remove()
	check := testCtx(t)
	for _, name := range []string{"gone", "gone2"} {
		if _, err := h.c.Rule(check, name); !client.IsNotFound(err) {
			t.Fatalf("%s after removal: %v", name, err)
		}
	}
}
