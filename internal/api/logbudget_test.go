package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// publishBodies publishes n fault events on proxy "db" whose captured
// bodies are side bytes of '<' on each side (6 bytes each once JSON
// escapes them) and returns their seqs, oldest first.
func publishBodies(h *harness, n, side int) []uint64 {
	h.t.Helper()
	bus := h.eng.Bus()
	body := strings.Repeat("<", side)
	// An event first, so that since_seq can name the one before ours
	// (since_seq=0 means no since_seq).
	bus.Publish(events.Event{Kind: events.KindError, Proxy: "other"})
	for range n {
		bus.Publish(events.Event{
			Kind: events.KindFault, Proxy: "db", Protocol: "http", Rule: "cb", Action: "truncate",
			Path: "/lt", Body: &events.BodyDiff{Before: body, After: body},
		})
	}
	evs := bus.Recent(events.Query{Proxy: "db", Kind: events.KindFault, Limit: n})
	if len(evs) != n {
		h.t.Fatalf("ring holds %d events, want %d", len(evs), n)
	}
	seqs := make([]uint64, n)
	for i := range evs {
		seqs[i] = evs[i].Seq
	}
	return seqs
}

// checkLogBounded checks the shared properties of a budgeted /v1/log
// answer: within the client's limit, seqs consecutive, bodies either
// whole or the placeholder, and the whole bodies the newest ones.
func checkLogBounded(t *testing.T, r resp, side int) []events.Event {
	t.Helper()
	expect(t, r, http.StatusOK)
	if len(r.body) > client.DefaultMaxResponseBytes {
		t.Fatalf("response is %d bytes, over the client limit %d", len(r.body), client.DefaultMaxResponseBytes)
	}
	if len(r.body) > MaxLogResponseBytes {
		t.Fatalf("response is %d bytes, over MaxLogResponseBytes %d", len(r.body), MaxLogResponseBytes)
	}
	var v LogView
	r.json(t, &v)
	if len(v.Events) == 0 {
		t.Fatal("no events")
	}
	whole := strings.Repeat("<", side)
	seenWhole := false
	for i, e := range v.Events {
		if i > 0 && e.Seq != v.Events[i-1].Seq+1 {
			t.Fatalf("seq gap: %d after %d", e.Seq, v.Events[i-1].Seq)
		}
		if e.Body == nil {
			t.Fatalf("event %d lost its body field", e.Seq)
		}
		switch {
		case e.Body.Before == whole && e.Body.After == whole:
			seenWhole = true
		case *e.Body == events.BodyDiff{Truncated: true}:
			if seenWhole {
				t.Fatalf("event %d has a placeholder although an older event kept its body", e.Seq)
			}
		default:
			t.Fatalf("event %d: body neither whole nor the placeholder (before %d bytes)", e.Seq, len(e.Body.Before))
		}
	}
	if !seenWhole {
		t.Fatal("the newest body was not kept")
	}
	return v.Events
}

// TestLogResponseBounded: captured bodies of '<' cost 6x once JSON
// escapes them, so 16 events of 512 KiB per side encode to about 96 MiB.
// GET /v1/log must stay within MaxLogResponseBytes (and the Go client's
// limit) by replacing the oldest bodies with the placeholder, without
// dropping events or changing what the ring holds.
func TestLogResponseBounded(t *testing.T) {
	h := newHarness(t)
	const n, side = 16, 512 << 10
	seqs := publishBodies(h, n, side)

	r := h.do(http.MethodGet, "/v1/log?proxy=db&kind=fault&limit=10000", nil)
	evs := checkLogBounded(t, r, side)
	if len(evs) != n || evs[0].Seq != seqs[0] || evs[n-1].Seq != seqs[n-1] {
		t.Fatalf("got %d events (%d..%d), want all %d (%d..%d)", len(evs), evs[0].Seq, evs[len(evs)-1].Seq, n, seqs[0], seqs[n-1])
	}
	if evs[0].Body.Before != "" {
		t.Fatal("the oldest body survived a response over budget")
	}

	// Paging forward from before the first event: the page starts at the
	// first event, so a poller never skips one.
	r = h.do(http.MethodGet, "/v1/log?proxy=db&kind=fault&limit=10000&since_seq="+strconv.FormatUint(seqs[0]-1, 10), nil)
	evs = checkLogBounded(t, r, side)
	if seqs[0] < 2 || evs[0].Seq != seqs[0] {
		t.Fatalf("since_seq page starts at %d, want %d", evs[0].Seq, seqs[0])
	}

	// The ring still holds every body.
	for _, e := range h.eng.Bus().Recent(events.Query{Proxy: "db", Kind: events.KindFault, Limit: n}) {
		if e.Body == nil || len(e.Body.Before) != side || len(e.Body.After) != side {
			t.Fatalf("ring event %d lost its body", e.Seq)
		}
	}

	// snag log and the TUI backlog read the log through the Go client.
	c, err := client.New(h.base, testToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.Log(t.Context(), client.LogQuery{Limit: 10000, Proxy: "db", Kind: events.KindFault})
	if err != nil {
		t.Fatalf("client Log: %v", err)
	}
	if len(got) != n {
		t.Fatalf("client got %d events, want %d", len(got), n)
	}
}

// TestLogResponseDropsEventsOverBudget: when even the events without
// their bodies do not fit, the oldest are left out of a newest-first
// answer and the newest out of a since_seq page, so pollers see no gap.
func TestLogResponseDropsEventsOverBudget(t *testing.T) {
	h := newHarness(t)
	bus := h.eng.Bus()
	// A path of '<' encodes to 6 bytes per byte: about 12 KiB per event.
	path := "/" + strings.Repeat("<", events.MaxPathBytes-1)
	const n = 4000 // about 48 MiB without bodies
	// An event first, as in publishBodies.
	bus.Publish(events.Event{Kind: events.KindError, Proxy: "other"})
	for range n {
		bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", Protocol: "http", Path: path})
	}
	all := bus.Recent(events.Query{Kind: events.KindPass, Limit: n})
	if len(all) != n {
		t.Fatalf("ring holds %d events", len(all))
	}
	check := func(q string) []events.Event {
		t.Helper()
		r := h.do(http.MethodGet, "/v1/log?kind=pass&limit=10000"+q, nil)
		expect(t, r, http.StatusOK)
		if len(r.body) > MaxLogResponseBytes {
			t.Fatalf("response is %d bytes, over %d", len(r.body), MaxLogResponseBytes)
		}
		var v LogView
		r.json(t, &v)
		if len(v.Events) == 0 || len(v.Events) >= n {
			t.Fatalf("got %d of %d events", len(v.Events), n)
		}
		for i := 1; i < len(v.Events); i++ {
			if v.Events[i].Seq != v.Events[i-1].Seq+1 {
				t.Fatalf("seq gap: %d after %d", v.Events[i].Seq, v.Events[i-1].Seq)
			}
		}
		return v.Events
	}
	if evs := check(""); evs[len(evs)-1].Seq != all[n-1].Seq {
		t.Fatalf("newest-first answer ends at %d, want the newest %d", evs[len(evs)-1].Seq, all[n-1].Seq)
	}
	if evs := check("&since_seq=" + strconv.FormatUint(all[0].Seq-1, 10)); all[0].Seq < 2 || evs[0].Seq != all[0].Seq {
		t.Fatalf("since_seq page starts at %d, want %d", evs[0].Seq, all[0].Seq)
	}
}

// TestLogResponseUnchangedWithinBudget: a log that fits is encoded exactly
// as before (one JSON document with HTML-significant characters escaped,
// ending in a newline).
func TestLogResponseUnchangedWithinBudget(t *testing.T) {
	h := newHarness(t)
	bus := h.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindFault, Proxy: "db", Protocol: "http", Path: "/a<b>&c",
		Body: &events.BodyDiff{Before: "<p>&amp;</p> ", After: "<p>", Truncated: true}})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "db", Protocol: "tcp", Detail: "x\"y"})
	for q, query := range map[string]events.Query{
		"":              {Limit: events.DefaultRecentLimit},
		"?limit=1":      {Limit: 1},
		"?kind=nothing": {Limit: events.DefaultRecentLimit, Kind: "nothing"},
		"?since_seq=1":  {Limit: events.DefaultRecentLimit, SinceSeq: 1},
	} {
		r := h.do(http.MethodGet, "/v1/log"+q, nil)
		expect(t, r, http.StatusOK)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(true)
		if err := enc.Encode(LogView{Events: bus.Recent(query)}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(r.body, buf.Bytes()) {
			t.Fatalf("%q: body\n%s\nwant\n%s", q, r.body, buf.Bytes())
		}
		if ct := r.header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("Content-Type %q", ct)
		}
	}
}
