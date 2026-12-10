package tui

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

func TestEventLineSSE(t *testing.T) {
	for _, tc := range []struct {
		info *client.SSEInfo
		want string
	}{
		{&client.SSEInfo{EventsIn: 12, EventsOut: 9, Dropped: 3, Cut: "events", End: "abort"}, "sse 12→9 events, 3 dropped, cut by events (abort)"},
		{&client.SSEInfo{Passthrough: "encoded"}, "sse 0→0 events, passed through: encoded"},
		{&client.SSEInfo{EventsIn: 3, EventsOut: 5, Duplicated: 1, Stripped: 1, DelayedMS: 250, ErrorInjected: "openai/server_error", Cut: "error", End: "clean"},
			"sse 3→5 events, 1 duplicated, 1 stripped, delayed 250ms, error openai/server_error, cut by error (clean)"},
	} {
		line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "web", ReqID: 4, Status: 200, SSE: tc.info, Detail: "tail"})
		if !strings.Contains(line, "  "+tc.want+"  tail") {
			t.Errorf("eventLine(%+v) = %q, want %q", tc.info, line, tc.want)
		}
	}
	if line := eventLine(&client.Event{Kind: client.KindPass, Proxy: "web", ReqID: 4}); strings.Contains(line, "sse") {
		t.Fatalf("no field: %q", line)
	}
}

func TestSSEKnobsAndSummaries(t *testing.T) {
	zero, nth := 0, int64(4)
	pct := 2.5
	acts := []client.Action{
		{SSETruncate: &client.SSETruncateAction{AfterEvents: &zero}},
		{SSETruncate: &client.SSETruncateAction{}}, // decoded before validation: nil count
		{SSEDisconnect: &client.SSEDisconnectAction{AfterMS: 1}},
		{SSEDelay: &client.SSEDelayAction{FirstMS: 100, EachMS: 10}},
		{SSEDrop: &client.SSEDropAction{Percent: &pct}},
		{SSEDuplicate: &client.SSEDuplicateAction{EveryNth: &nth}},
		{SSEStripDone: &client.SSEStripDoneAction{Markers: []string{"done"}}},
		{SSEError: &client.SSEErrorAction{Provider: "anthropic", AfterEvents: 3}},
	}
	r := &client.Rule{Name: "x", Actions: acts}
	labels := map[string]knob{}
	for _, k := range knobsFor(r) {
		labels[k.label] = k
	}
	for _, l := range []string{"sse_truncate.after_events", "sse_disconnect.after_ms", "sse_delay.first_ms", "sse_delay.each_ms"} {
		if _, ok := labels[l]; !ok {
			t.Errorf("no knob %s", l)
		}
	}
	// The nil count reads as 0 and is set by the knob.
	k := actionKnobs(1, acts[1])[0]
	if v := k.value(r); v != 0 {
		t.Fatalf("nil after_events reads %v", v)
	}
	k.set(r, k.adjust(0, 1))
	if n := r.Actions[1].SSETruncate.AfterEvents; n == nil || *n != 1 {
		t.Fatalf("after_events = %v", n)
	}
	// after_ms never goes below 1, which the server requires.
	d := labels["sse_disconnect.after_ms"]
	if v := d.adjust(1, -1000); v != 1 {
		t.Fatalf("after_ms went to %v", v)
	}
	want := []string{"sse_truncate after 0 events", "sse_truncate, ", "sse_disconnect after 1ms", "sse_delay 100ms first, 10ms each",
		"sse_drop 2.5%", "sse_duplicate every 4", "sse_strip_done done", "sse_error anthropic after 3 events"}
	acts[1].SSETruncate.AfterEvents = nil
	s := actionsSummary(acts)
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("summary %q lacks %q", s, w)
		}
	}
}
