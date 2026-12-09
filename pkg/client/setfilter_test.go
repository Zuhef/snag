package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Concurrent SetFilter calls must leave the stream's local filter equal to
// the filter the server applies last. Otherwise the local filter discards
// what the server sends and the stream silently shows nothing.
func TestSetFilterConcurrentConsistent(t *testing.T) {
	leakCheck(t)
	msgs := make(chan string, 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		data, _ := json.Marshal(map[string]any{"type": "state", "version": 1})
		if c.Write(r.Context(), websocket.MessageText, data) != nil {
			return
		}
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			select {
			case msgs <- string(data):
			case <-r.Context().Done():
				return
			}
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := c.Events(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	filters := []Filter{{Proxy: "a"}, {Proxy: "b"}, {Rule: "c"}, {Kind: KindFault}}
	const rounds = 300
	for round := range rounds {
		var wg sync.WaitGroup
		for _, f := range filters {
			wg.Go(func() {
				if err := s.SetFilter(ctx, f); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		var last string
		for range filters {
			select {
			case last = <-msgs:
			case <-ctx.Done():
				t.Fatal("filter messages not received")
			}
		}
		local := s.Filter()
		want, _ := json.Marshal(filterMessage{Type: "filter", Proxy: local.Proxy, Rule: local.Rule, Kind: local.Kind})
		if last != string(want) {
			t.Fatalf("round %d: server applies %s last, local filter is %+v", round, last, local)
		}
	}
}
