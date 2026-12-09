package client_test

import (
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

func TestRuleTTLHelpers(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	r := latencyRule("t", "db", 1)
	r.TTL = client.TTL(time.Minute)
	before := time.Now()
	got, err := h.c.AddRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.TTL != nil || got.ExpiresAt == nil {
		t.Fatalf("stored rule ttl=%v expires_at=%v", got.TTL, got.ExpiresAt)
	}
	if exp := got.ExpiresAt.Time(); exp.Before(before.Add(time.Minute).Truncate(time.Millisecond)) || exp.After(time.Now().Add(time.Minute+time.Millisecond)) {
		t.Fatalf("expires_at %v not about a minute from now", exp)
	}
	first := *got.ExpiresAt

	// PutRule without a deadline keeps it.
	r2 := latencyRule("t", "db", 2)
	got, err = h.c.PutRule(ctx, "t", r2)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Time().Equal(first.Time()) {
		t.Fatalf("PutRule dropped the deadline: %v", got.ExpiresAt)
	}

	// SetRuleTTL renews it; 0 removes it.
	got, err = h.c.SetRuleTTL(ctx, "t", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == nil || got.ExpiresAt.Time().Sub(first.Time()) < 50*time.Minute {
		t.Fatalf("SetRuleTTL: %v", got.ExpiresAt)
	}
	got, err = h.c.SetRuleTTL(ctx, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt != nil {
		t.Fatalf("SetRuleTTL(0) kept %v", got.ExpiresAt)
	}

	// State reports the server's time.
	st, err := h.c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Now.IsZero() || st.Now.Before(before.Add(-time.Second)) || st.PanicExpiresAt != nil {
		t.Fatalf("state now=%v panic_expires_at=%v", st.Now, st.PanicExpiresAt)
	}
}

func TestSetPanicFor(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	ps, err := h.c.SetPanicFor(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !ps.Panic || ps.ExpiresAt == nil || time.Until(*ps.ExpiresAt) < 50*time.Second {
		t.Fatalf("SetPanicFor: %+v", ps)
	}
	st, err := h.c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Panic || st.PanicExpiresAt == nil || !st.PanicExpiresAt.Equal(*ps.ExpiresAt) {
		t.Fatalf("state panic=%v until %v", st.Panic, st.PanicExpiresAt)
	}
	ps, err = h.c.SetPanic(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if ps.ExpiresAt != nil {
		t.Fatal("indefinite panic reported a deadline")
	}
	if _, err := h.c.SetPanicFor(ctx, time.Millisecond); err == nil {
		t.Fatal("SetPanicFor accepted a ttl below the minimum")
	}
}

func TestPutConfigResultExpired(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	past := client.Timestamp(time.Now().Add(-time.Hour))
	old := latencyRule("old", "db", 1)
	old.ExpiresAt = &past
	cfg.Rules = append(cfg.Rules, old)
	res, err := h.c.PutConfigResult(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version == 0 || len(res.Expired) != 1 || res.Expired[0] != "old" {
		t.Fatalf("result %+v", res)
	}
	doc, err := h.c.ConfigYAML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err = h.c.PutConfigYAMLResult(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version == 0 || len(res.Expired) != 0 {
		t.Fatalf("yaml result %+v", res)
	}
	// The plain variants keep their signatures.
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}
