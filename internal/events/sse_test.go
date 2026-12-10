package events

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSSEEventJSON(t *testing.T) {
	js, _ := json.Marshal(Event{Kind: KindPass})
	if strings.Contains(string(js), "sse") {
		t.Fatalf("absent sse field encoded: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindPass, SSE: &SSEInfo{}})
	if !strings.Contains(string(js), `"sse":{"events_in":0,"events_out":0}`) {
		t.Fatalf("empty sse info: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindFault, SSE: &SSEInfo{EventsIn: 5, EventsOut: 4, Dropped: 1, Cut: "events", End: "abort"}})
	if !strings.Contains(string(js), `"sse":{"events_in":5,"events_out":4,"dropped":1,"cut":"events","end":"abort"}`) {
		t.Fatalf("sse info: %s", js)
	}
}

func TestSSEFaultsCountByAction(t *testing.T) {
	b := newTestBus(t, Options{})
	info := &SSEInfo{EventsIn: 3, EventsOut: 2, Dropped: 1}
	b.Publish(Event{Kind: KindFault, Proxy: "web", Protocol: "http", ReqID: 1, Rule: "r", Action: "sse_drop",
		Applied: []Applied{{Rule: "r", Action: "sse_drop"}}, SSE: info})
	if got := b.Stats().Proxies["web"].FaultsByAction["sse_drop"]; got != 1 {
		t.Fatalf("faults_by_action[sse_drop] = %d", got)
	}
	if ev := b.Recent(Query{Limit: 1}); len(ev) != 1 || ev[0].SSE != info {
		t.Fatal("sse info not kept on the event")
	}
}
