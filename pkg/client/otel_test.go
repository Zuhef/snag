package client

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestOTelRoundTrip(t *testing.T) {
	var calls []string
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/v1/otel":
			w.Write([]byte(`{"config":{"endpoint":"http://127.0.0.1:4318","propagate":true},"status":{"state":"ok","queue_spans":1,` +
				`"queue_capacity":2048,"queued":5,"exported":4,"rejected":0,"dropped":{"queue_full":1},"exports":2,"export_errors":0,"retries":0}}`))
		case "/v1/otel/test":
			if r.ContentLength > 0 {
				t.Errorf("test request has a body")
			}
			w.Write([]byte(`{"ok":false,"status_code":503,"error":"http 503","trace_id":"0af7651916cd43dd8448eb211c80319c","duration_ms":1.5}`))
		}
	})
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := c.OTel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Config == nil || v.Config.Endpoint != "http://127.0.0.1:4318" || *v.Config.Propagate != true ||
		v.Status.State != "ok" || v.Status.Queued != 5 || v.Status.Dropped["queue_full"] != 1 || v.Status.QueueCap != 2048 {
		t.Fatalf("view %+v %+v", v.Config, v.Status)
	}
	res, err := c.TestOTel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := (OTelTestResult{StatusCode: 503, Error: "http 503", TraceID: "0af7651916cd43dd8448eb211c80319c", DurationMS: 1.5}); *res != want {
		t.Fatalf("result %+v", res)
	}
	if len(calls) != 2 || calls[0] != "GET /v1/otel" || calls[1] != "POST /v1/otel/test" {
		t.Fatalf("calls %q", calls)
	}
}
