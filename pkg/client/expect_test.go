package client_test

import (
	"reflect"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// TestConfigExpectRoundTrip: a config written through the client keeps
// its expect block, and the statistics carry the reset count.
func TestConfigExpectRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	zero, samples, rate := uint64(0), uint64(50), 0.01
	cfg.Expect = &client.Expect{
		FailUnfired:  true,
		Inconclusive: "pass",
		Rules:        []client.RuleExpect{{Name: "db-lat", Action: client.ActionKind("latency"), MinFired: &zero}},
		Proxies: []client.ProxyExpect{{
			Name: "api", MinSamples: &samples, MaxErrorRate: &rate,
			MaxLatency: []client.LatencyExpect{{Quantile: 0.99, MaxMS: 250}},
		}},
	}
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Expect, cfg.Expect) {
		t.Fatalf("expect = %+v, want %+v", got.Expect, cfg.Expect)
	}
	if _, err := h.c.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := h.c.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Resets != 1 {
		t.Fatalf("resets %d", st.Resets)
	}
}
