package client_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// TestSSERuleRoundTrip: a rule with every sse_* action, written through
// the client and read back, keeps every field, after_events 0 included,
// and writing it back again changes nothing.
func TestSSERuleRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	if _, err := h.c.AddProxy(ctx, client.ProxySpec{Name: "web", Protocol: client.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	zero, nth := 0, int64(3)
	pct := 12.5
	rule := client.Rule{Name: "stream", Proxy: "web", Actions: []client.Action{
		{SSETruncate: &client.SSETruncateAction{AfterEvents: &zero, End: client.SSEEndClean}},
		{SSEDisconnect: &client.SSEDisconnectAction{AfterMS: 50, End: client.SSEEndAbort}},
		{SSEDelay: &client.SSEDelayAction{FirstMS: 10, EachMS: 2, JitterMS: 1, Dist: client.DistNormal}},
		{SSEDrop: &client.SSEDropAction{Percent: &pct}},
		{SSEDuplicate: &client.SSEDuplicateAction{EveryNth: &nth}},
		{SSEStripDone: &client.SSEStripDoneAction{Markers: []string{"done", "message_stop"}}},
		{SSEError: &client.SSEErrorAction{Provider: "anthropic", AfterEvents: 2, Type: "api_error", Message: "boom"}},
	}}
	if _, err := h.c.AddRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	got, err := h.c.Rule(ctx, "stream")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Actions) != 7 || got.Actions[0].SSETruncate == nil || got.Actions[0].SSETruncate.AfterEvents == nil ||
		*got.Actions[0].SSETruncate.AfterEvents != 0 || got.Actions[6].SSEError.Message != "boom" ||
		!reflect.DeepEqual(got.Actions[5].SSEStripDone.Markers, []string{"done", "message_stop"}) {
		t.Fatalf("rule read back as %+v", got.Actions)
	}
	if _, err := h.c.PutRule(ctx, "stream", *got); err != nil {
		t.Fatal(err)
	}
	again, err := h.c.Rule(ctx, "stream")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Actions, got.Actions) {
		t.Fatalf("second write changed the actions:\n%+v\n%+v", again.Actions, got.Actions)
	}
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	after, err := h.c.Rule(ctx, "stream")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.Actions, got.Actions) {
		t.Fatalf("config round trip changed the actions: %+v", after.Actions)
	}
}

// TestSSEEventDecode: the client types decode an event's sse field.
func TestSSEEventDecode(t *testing.T) {
	var e client.Event
	if err := json.Unmarshal([]byte(`{"seq":1,"kind":"fault","proxy":"web","sse":{"events_in":12,"events_out":9,"dropped":3,"cut":"events","end":"abort"}}`), &e); err != nil {
		t.Fatal(err)
	}
	if e.SSE == nil || *e.SSE != (client.SSEInfo{EventsIn: 12, EventsOut: 9, Dropped: 3, Cut: "events", End: "abort"}) {
		t.Fatalf("event %+v", e.SSE)
	}
}

// TestSSEStripDoneEmptyMarkersRejected: an explicitly empty markers list
// reaches the server and is rejected, whichever way the rule is written;
// it is never stored as the default markers.
func TestSSEStripDoneEmptyMarkersRejected(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	if _, err := h.c.AddProxy(ctx, client.ProxySpec{Name: "web", Protocol: client.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	const want = "sse_strip_done.markers"
	rule := client.Rule{Name: "strip", Proxy: "web", Actions: []client.Action{{SSEStripDone: &client.SSEStripDoneAction{Markers: []string{}}}}}
	if _, err := h.c.AddRule(ctx, rule); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("AddRule with empty markers: %v", err)
	}
	rule.Actions[0].SSEStripDone.Markers = nil
	if _, err := h.c.AddRule(ctx, rule); err != nil {
		t.Fatalf("AddRule without markers: %v", err)
	}
	rule.Actions[0].SSEStripDone.Markers = []string{}
	if _, err := h.c.PutRule(ctx, "strip", rule); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("PutRule with empty markers: %v", err)
	}
	if _, err := h.c.PutRuleYAML(ctx, "strip", []byte("proxy: web\nactions:\n  - sse_strip_done: {markers: []}\n")); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("PutRuleYAML with empty markers: %v", err)
	}
	got, err := h.c.Rule(ctx, "strip")
	if err != nil {
		t.Fatal(err)
	}
	if m := got.Actions[0].SSEStripDone.Markers; m != nil {
		t.Fatalf("stored markers %#v", m)
	}
}
