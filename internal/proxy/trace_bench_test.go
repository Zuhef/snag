package proxy_test

// Per-request cost of trace export, end to end through the real engine:
// one client sends requests one after another through an http or grpc
// proxy, with no rule or with one rule that fires on every request
// (set_headers on the response), without an otel block ("off") and with
// one exporting every span to a loopback receiver that discards it ("on").
// Requests carry no traceparent, so every request is a sampled root span.
//
//	go test -run '^$' -bench 'Tracing' -benchtime 3s ./internal/proxy/

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/grpcx"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

// traceVariants are the rule and export combinations of the tracing
// benchmarks.
var traceVariants = []struct{ name, rules string }{
	{"norule", "rules: []\n"},
	{"onerule", "rules:\n  - {name: tag, proxy: p, actions: [{set_headers: {response: {x-tag: \"1\"}}}]}\n"},
}

// startTraceEngine starts an engine with one proxy "p" of protocol in front
// of upstream, with ruleYAML and, when export is true, an otel block that
// sends to a discarding receiver. It returns the proxy's address.
func startTraceEngine(b *testing.B, protocol, upstream, ruleYAML string, export bool) string {
	b.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 1\nproxies:\n  - {name: p, protocol: %s, listen: \"127.0.0.1:0\", upstream: %q}\n%s", protocol, upstream, ruleYAML)
	if export {
		sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
		}))
		b.Cleanup(sink.Close)
		doc += fmt.Sprintf("otel: {endpoint: %q}\n", sink.URL)
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		b.Fatal(err)
	}
	var eng *engine.Engine
	labeled("snag", func() {
		eng, err = engine.New(cfg, engine.Options{Factories: map[rules.Protocol]adapter.Factory{
			rules.ProtocolHTTP: httpx.New, rules.ProtocolGRPC: grpcx.New}})
		if err == nil {
			err = eng.Start(context.Background())
		}
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { eng.Close() })
	return eng.Status()[0].Addr
}

func exportName(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func BenchmarkTracingHTTP(b *testing.B) {
	up, _ := startProfHTTPUpstream(b)
	for _, v := range traceVariants {
		for _, export := range []bool{false, true} {
			b.Run(v.name+"/"+exportName(export), func(b *testing.B) {
				addr := startTraceEngine(b, "http", up, v.rules, export)
				tr := &http.Transport{Proxy: nil, DisableCompression: true}
				defer tr.CloseIdleConnections()
				hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
				url := "http://" + addr + "/bench"
				b.ReportAllocs()
				for b.Loop() {
					resp, err := hc.Get(url)
					if err != nil {
						b.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			})
		}
	}
}

func BenchmarkTracingGRPC(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := grpc.NewServer()
	grpc_health_v1.RegisterHealthServer(srv, health.NewServer())
	labeled("upstream", func() { go srv.Serve(ln) })
	b.Cleanup(srv.Stop)
	for _, v := range traceVariants {
		for _, export := range []bool{false, true} {
			b.Run(v.name+"/"+exportName(export), func(b *testing.B) {
				addr := startTraceEngine(b, "grpc", ln.Addr().String(), v.rules, export)
				cc, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
				if err != nil {
					b.Fatal(err)
				}
				defer cc.Close()
				hc := grpc_health_v1.NewHealthClient(cc)
				ctx := context.Background()
				b.ReportAllocs()
				for b.Loop() {
					if _, err := hc.Check(ctx, &grpc_health_v1.HealthCheckRequest{}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
