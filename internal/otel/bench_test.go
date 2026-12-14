package otel

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// benchEvent is a sampled http fault span with one applied rule, as a
// typical request publishes it.
func benchEvent() events.Event {
	e := baseEvent("http", events.KindFault)
	e.Method, e.Path, e.Status, e.Bytes = "GET", "/api/v1/users/42", 503, 585
	e.Rule, e.Action = "flaky-api", "abort"
	e.Applied = []events.Applied{{Rule: "flaky-api", Action: "abort"}}
	e.ParentSpanID = "b7ad6b7169203331"
	return e
}

// benchExporter is a started exporter that posts to a receiver discarding
// every request.
func benchExporter(b *testing.B, maxQueue int) *Exporter {
	b.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	x := NewExporter(ExporterOptions{})
	b.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		x.Shutdown(ctx)
		srv.Close()
	})
	x.Reconfigure(&Settings{Endpoint: srv.URL, ServiceName: "snag", BatchTimeout: time.Second, MaxQueueSpans: maxQueue, Seed: 1})
	return x
}

// Encoding batches of 512 spans: the worker's CPU cost per span.
func BenchmarkEncodeBatch(b *testing.B) {
	evs := make([]events.Event, maxBatchSpans)
	for i := range evs {
		evs[i] = benchEvent()
		evs[i].ReqID = uint64(i + 1)
	}
	var spans []Span
	var buf []byte
	b.ReportAllocs()
	for b.Loop() {
		spans = spans[:0]
		for i := range evs {
			spans = append(spans, toSpan(&evs[i]))
		}
		r := newRequest(&Resource{ServiceName: "snag", Version: "dev", InstanceID: instanceID, Seed: 1}, spans)
		buf = AppendRequest(buf[:0], &r)
	}
	b.SetBytes(int64(len(buf)))
	b.ReportMetric(float64(maxBatchSpans*b.N)/b.Elapsed().Seconds(), "spans/s")
}

// Publish on one goroutine with no tap, with the exporter as the tap but
// no otel block, and with a block whose worker drains to a discarding
// receiver.
func BenchmarkPublishTap(b *testing.B) {
	for _, tc := range []struct {
		name string
		tap  func(b *testing.B) *Exporter
	}{
		{"no-tap", nil},
		{"tap-no-block", func(*testing.B) *Exporter { return NewExporter(ExporterOptions{}) }},
		{"tap-block", func(b *testing.B) *Exporter { x := benchExporter(b, 16384); x.Start(); return x }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			bus, err := events.NewBus(events.Options{})
			if err != nil {
				b.Fatal(err)
			}
			defer bus.Close()
			var x *Exporter
			if tc.tap != nil {
				x = tc.tap(b)
				if err := bus.SetTap(x); err != nil {
					b.Fatal(err)
				}
			}
			e := benchEvent()
			b.ReportAllocs()
			for b.Loop() {
				bus.Publish(e)
			}
			if x != nil {
				st := x.Stats()
				b.ReportMetric(float64(st.Dropped[events.OTelDropQueueFull])/float64(b.N), "dropped/op")
			}
		})
	}
}

// Offer from 16 goroutines into a full queue: the cost of the drop path
// under contention for the exporter's lock.
func BenchmarkOfferFullQueue(b *testing.B) {
	x := benchExporter(b, rules.MinOTelMaxQueueSpans)
	e := benchEvent()
	for range rules.MinOTelMaxQueueSpans {
		x.Offer(&e)
	}
	b.SetParallelism(publishers())
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		e := benchEvent()
		for pb.Next() {
			x.Offer(&e)
		}
	})
	if st := x.Stats(); st.QueueSpans != rules.MinOTelMaxQueueSpans {
		b.Fatalf("queue holds %d spans", st.QueueSpans)
	}
}

// publishers returns the parallelism that runs 16 goroutines.
func publishers() int { return (16 + runtime.GOMAXPROCS(0) - 1) / runtime.GOMAXPROCS(0) }

// Publish latency from 16 goroutines without a tap, and with the
// exporter as the tap while its worker spends 50 ms encoding every batch.
// The worker holds no lock while it encodes, so the tap adds only Offer's
// arithmetic to the bus lock: p99 stays close to the baseline.
func BenchmarkPublishWhileEncoding(b *testing.B) {
	for _, tap := range []bool{false, true} {
		name := "no-tap"
		if tap {
			name = "tap-slow-encode"
		}
		b.Run(name, func(b *testing.B) {
			bus, err := events.NewBus(events.Options{})
			if err != nil {
				b.Fatal(err)
			}
			defer bus.Close()
			var x *Exporter
			if tap {
				x = benchExporter(b, 2048)
				x.onEnc = func() { time.Sleep(50 * time.Millisecond) }
				x.Start()
				if err := bus.SetTap(x); err != nil {
					b.Fatal(err)
				}
			}
			var mu sync.Mutex
			var all []time.Duration
			b.SetParallelism(publishers())
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				e := benchEvent()
				lat := make([]time.Duration, 0, 1<<16)
				for pb.Next() {
					t0 := time.Now()
					bus.Publish(e)
					lat = append(lat, time.Since(t0))
				}
				mu.Lock()
				all = append(all, lat...)
				mu.Unlock()
			})
			b.StopTimer()
			slices.Sort(all)
			b.ReportMetric(float64(all[len(all)*50/100]), "p50-ns")
			b.ReportMetric(float64(all[len(all)*99/100]), "p99-ns")
			b.ReportMetric(float64(all[len(all)-1]), "max-ns")
			if x != nil {
				st := x.Stats()
				if st.Queued == 0 {
					b.Fatal("the exporter queued nothing")
				}
				b.ReportMetric(float64(st.Dropped[events.OTelDropQueueFull])/float64(len(all)), "dropped/op")
			}
		})
	}
}
