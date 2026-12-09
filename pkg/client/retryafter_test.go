package client_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// TestConfigRetryAfterRoundTrip: a config written through the client keeps
// its retry_after block, with the server's defaults filled in, and a
// config read back and written again is unchanged.
func TestConfigRetryAfterRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RetryAfter = &client.RetryAfterConfig{Source: "injected", Refault: true, KeyHeaders: []string{"Authorization"}, ToleranceMS: 100}
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := *cfg.RetryAfter
	want.Statuses, want.MaxKeys = []int{429, 503}, 4096
	if !reflect.DeepEqual(*got.RetryAfter, want) {
		t.Fatalf("retry_after = %+v, want %+v", got.RetryAfter, want)
	}
	if _, err := h.c.PutConfig(ctx, got); err != nil {
		t.Fatal(err)
	}
	again, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.RetryAfter, got.RetryAfter) {
		t.Fatalf("second write changed retry_after: %+v", again.RetryAfter)
	}
}

// TestRetryAfterEventAndStatsDecode: the client types decode the
// retry_after fields of events and statistics.
func TestRetryAfterEventAndStatsDecode(t *testing.T) {
	var e client.Event
	if err := json.Unmarshal([]byte(`{"seq":1,"kind":"fault","proxy":"web","retry_after":{"violation":true,"early_ms":1200,"armed_req_id":3,"refaulted":true}}`), &e); err != nil {
		t.Fatal(err)
	}
	if e.RetryAfter == nil || *e.RetryAfter != (client.RetryAfterInfo{Violation: true, EarlyMS: 1200, ArmedReqID: 3, Refaulted: true}) {
		t.Fatalf("event %+v", e.RetryAfter)
	}
	var ps client.ProxyStats
	if err := json.Unmarshal([]byte(`{"requests":2,"retry_after":{"armed":1,"honored":2,"violations":3,"refaulted":4}}`), &ps); err != nil {
		t.Fatal(err)
	}
	if ps.RetryAfter != (client.RetryAfterStats{Armed: 1, Honored: 2, Violations: 3, Refaulted: 4}) {
		t.Fatalf("stats %+v", ps.RetryAfter)
	}
}
