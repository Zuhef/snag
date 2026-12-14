package otel_test

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// One request through an engine with an otel block: the span the receiver
// gets, the terminal event and the upstream's traceparent name the same
// trace, span and parent.
func TestEngineExportsRequestSpan(t *testing.T) {
	const trace, parent = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
	bodies := make(chan []byte, 4)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- b
	}))
	defer recv.Close()
	upTP := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upTP <- r.Header.Get("Traceparent")
	}))
	defer up.Close()

	cfg, err := rules.Load([]byte(`
version: 1
seed: 7
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:0", upstream: "` + up.Listener.Addr().String() + `"}
rules:
  - {name: tag, proxy: web, actions: [{set_headers: {response: {X-Tag: "1"}}}]}
otel: {endpoint: "` + recv.URL + `", batch_timeout: 60s}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(cfg, engine.Options{ShutdownGrace: 200 * time.Millisecond,
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://"+e.Status()[0].Addr+"/a?q=secret", nil)
	req.Header.Set("Traceparent", "00-"+trace+"-"+parent+"-01")
	req.Close = true
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tp := <-upTP

	var ev events.Event
	for deadline := time.Now().Add(10 * time.Second); ev.SpanID == ""; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no terminal event")
		}
		for _, x := range e.Bus().Recent(events.Query{Kind: events.KindFault, Limit: 10}) {
			ev = x
		}
	}
	if err := e.Close(); err != nil { // flushes the queued span
		t.Fatal(err)
	}
	var b []byte
	select {
	case b = <-bodies:
	default:
		t.Fatal("the receiver got no request")
	}
	r, err := otel.DecodeRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Spans) != 1 {
		t.Fatalf("%d spans", len(r.Spans))
	}
	s := r.Spans[0]
	got := [3]string{hex.EncodeToString(s.TraceID[:]), hex.EncodeToString(s.SpanID[:]), hex.EncodeToString(s.ParentSpanID[:])}
	if got != [3]string{ev.TraceID, ev.SpanID, ev.ParentSpanID} || got[0] != trace || got[2] != parent {
		t.Fatalf("span %v, event %s/%s/%s", got, ev.TraceID, ev.SpanID, ev.ParentSpanID)
	}
	if want := "00-" + got[0] + "-" + got[1] + "-01"; tp != want {
		t.Fatalf("upstream traceparent %q, want %q", tp, want)
	}
	var rule, path string
	for _, kv := range s.Attributes {
		switch kv.Key {
		case "snag.rule":
			rule = kv.Value.Str
		case "url.path":
			path = kv.Value.Str
		}
	}
	if s.Name != "GET" || rule != "tag" || path != "/a" {
		t.Fatalf("span %q, snag.rule %q, url.path %q", s.Name, rule, path)
	}
}
