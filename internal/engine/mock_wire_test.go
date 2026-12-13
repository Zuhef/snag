package engine_test

import (
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// TestAPIMockWireClient: the client decodes the mock keys of events and
// statistics from the control API, over GET /v1/log, GET /v1/stats and
// the event stream (event and stats frames).
func TestAPIMockWireClient(t *testing.T) {
	h := newAPIHarness(t)
	c, err := client.New(h.base, apiToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := c.Events(t.Context(), client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", ReqID: 1, Status: 503, Mock: "a"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", ReqID: 2, Status: 404, MockMiss: true})

	log, err := c.Log(t.Context(), client.LogQuery{Proxy: "web"})
	if err != nil || len(log) != 2 || log[0].Mock != "a" || !log[1].MockMiss {
		t.Fatalf("log: %v %+v", err, log)
	}
	st, err := c.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ps := st.Proxies["web"]; ps.Mocked != 1 || ps.MockMisses != 1 || ps.MockRoutes["a"] != 1 {
		t.Fatalf("stats: %+v", ps)
	}

	var sawEvent, sawStats bool
	timeout := time.After(10 * time.Second)
	for !sawEvent || !sawStats {
		select {
		case f, ok := <-s.Frames():
			if !ok {
				t.Fatalf("stream ended: %v", s.Err())
			}
			switch {
			case f.Type == client.FrameEvent && f.Event.Mock == "a":
				sawEvent = true
			case f.Type == client.FrameStats && f.Stats.Proxies["web"].Mocked == 1:
				sawStats = true
			}
		case <-timeout:
			t.Fatalf("event frame %v, stats frame %v", sawEvent, sawStats)
		}
	}
}
