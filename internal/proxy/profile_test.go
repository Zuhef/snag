package proxy_test

// Profiling harness for the data-path overhead of snag with no rules.
//
// The benchmarks run the real engine (events bus, proxy manager, HTTP
// adapter) in-process together with an upstream and a load generator, so
// that the standard profiling flags of go test apply to the proxy:
//
//	go test -run '^$' -bench 'Overhead' -benchtime 5s \
//	  -cpuprofile cpu.out -memprofile mem.out \
//	  -mutexprofile mutex.out -blockprofile block.out ./internal/proxy/
//
// Every goroutine of the proxy carries the pprof label side=snag and every
// upstream goroutine side=upstream (the load generator is unlabeled), so
// the proxy's share can be isolated with
//
//	go tool pprof -tagfocus side=snag -top cpu.out
//
// BenchmarkOverheadHTTP mirrors scenario (b) of scripts/bench.sh: 16
// keep-alive workers, GET of a 585-byte JSON body, no rules.
// The upstream-conns metric of BenchmarkOverheadHTTP counts the
// connections the upstream accepted during a run.
// BenchmarkOverheadTCP mirrors scenario (d): one-way download through a
// tcp proxy with no rules, over 1 and 4 streams.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

// profJSON is the upstream body, the same size as the integration
// benchmark's (585 bytes).
var profJSON = []byte(`{"data":"` + strings.Repeat("x", 585-11) + `"}`)

// labeled runs f with the pprof label side=name, so that goroutines it
// starts inherit the label.
func labeled(name string, f func()) {
	pprof.Do(context.Background(), pprof.Labels("side", name), func(context.Context) { f() })
}

// startProfEngine starts an engine like `snag up` does (events bus, http
// adapter) with the given proxies and no rules, and returns the bound
// address of each proxy by name.
func startProfEngine(tb testing.TB, proxies ...rules.ProxySpec) map[string]string {
	tb.Helper()
	cfg := &rules.Config{Version: 1, Seed: 1, Proxies: proxies}
	var eng *engine.Engine
	var err error
	labeled("snag", func() {
		eng, err = engine.New(cfg, engine.Options{
			Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New},
		})
		if err == nil {
			err = eng.Start(context.Background())
		}
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { eng.Close() })
	addrs := map[string]string{}
	for _, st := range eng.Status() {
		if !st.Listening {
			tb.Fatalf("proxy %s not listening: %s", st.Name, st.Error)
		}
		addrs[st.Name] = st.Addr
	}
	return addrs
}

// startProfHTTPUpstream starts the upstream HTTP server. conns counts the
// connections it accepted, which shows whether the proxy reuses its
// upstream connections.
func startProfHTTPUpstream(tb testing.TB) (addr string, conns *atomic.Int64) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	conns = new(atomic.Int64)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(profJSON)
	}), ReadHeaderTimeout: 10 * time.Second, ConnState: func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}}
	labeled("upstream", func() { go srv.Serve(ln) })
	tb.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), conns
}

func startProfTCPSource(tb testing.TB) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	var wg sync.WaitGroup
	tb.Cleanup(func() { ln.Close(); wg.Wait() })
	labeled("upstream", func() {
		wg.Go(func() {
			buf := make([]byte, 256<<10)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Go(func() {
					defer c.Close()
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				})
			}
		})
	})
	return ln.Addr().String()
}

// BenchmarkOverheadHTTP measures GET requests through an http proxy with
// no rules (sub-benchmark via) and directly to the upstream (direct), with
// 16 keep-alive workers.
func BenchmarkOverheadHTTP(b *testing.B) {
	up, upConns := startProfHTTPUpstream(b)
	addrs := startProfEngine(b, rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: up, Enabled: true})
	for _, tc := range []struct{ name, addr string }{{"direct", up}, {"via", addrs["web"]}} {
		b.Run(tc.name, func(b *testing.B) {
			const conc = 16
			tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: conc, MaxConnsPerHost: conc, DisableCompression: true}
			defer tr.CloseIdleConnections()
			hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
			url := "http://" + tc.addr + "/bench"
			var errs atomic.Int64
			b.SetParallelism((conc + 3) / 4)
			conns0 := upConns.Load()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					resp, err := hc.Get(url)
					if err != nil {
						errs.Add(1)
						continue
					}
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if err != nil || resp.StatusCode != 200 {
						errs.Add(1)
					}
				}
			})
			if n := errs.Load(); n > 0 {
				b.Fatalf("%d errors", n)
			}
			// Connections the upstream accepted during the run: about conc
			// when keep-alive works on both hops, about b.N with churn.
			b.ReportMetric(float64(upConns.Load()-conns0), "upstream-conns")
		})
	}
}

// BenchmarkOverheadTCP measures one-way download throughput through a tcp
// proxy with no rules, and directly, over 1 and 4 streams. One iteration
// is 256 KiB read by the client.
func BenchmarkOverheadTCP(b *testing.B) {
	src := startProfTCPSource(b)
	addrs := startProfEngine(b, rules.ProxySpec{Name: "raw", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: src, Enabled: true})
	const chunk = 256 << 10
	for _, streams := range []int{1, 4} {
		for _, tc := range []struct{ name, addr string }{{"direct", src}, {"via", addrs["raw"]}} {
			b.Run(fmt.Sprintf("%s/streams=%d", tc.name, streams), func(b *testing.B) {
				b.SetBytes(chunk)
				conns := make([]net.Conn, streams)
				for i := range conns {
					c, err := net.Dial("tcp", tc.addr)
					if err != nil {
						b.Fatal(err)
					}
					defer c.Close()
					conns[i] = c
				}
				var left atomic.Int64
				left.Store(int64(b.N) * chunk)
				b.ResetTimer()
				var wg sync.WaitGroup
				for _, c := range conns {
					wg.Go(func() {
						buf := make([]byte, chunk)
						for left.Load() > 0 {
							n, err := c.Read(buf)
							left.Add(-int64(n))
							if err != nil {
								b.Error(err)
								return
							}
						}
					})
				}
				wg.Wait()
			})
		}
	}
}

func startProfTCPEcho(tb testing.TB) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	var wg sync.WaitGroup
	tb.Cleanup(func() { ln.Close(); wg.Wait() })
	labeled("upstream", func() {
		wg.Go(func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Go(func() {
					defer c.Close()
					buf := make([]byte, 512)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if _, err := c.Write(buf[:n]); err != nil {
							return
						}
					}
				})
			}
		})
	})
	return ln.Addr().String()
}

// BenchmarkOverheadTCPEcho measures the round trip of a 1-byte message
// through a tcp proxy with no rules, and directly. One iteration is one
// round trip on one connection.
func BenchmarkOverheadTCPEcho(b *testing.B) {
	echo := startProfTCPEcho(b)
	addrs := startProfEngine(b, rules.ProxySpec{Name: "raw", Protocol: rules.ProtocolTCP, Listen: "127.0.0.1:0", Upstream: echo, Enabled: true})
	for _, tc := range []struct{ name, addr string }{{"direct", echo}, {"via", addrs["raw"]}} {
		b.Run(tc.name, func(b *testing.B) {
			c, err := net.Dial("tcp", tc.addr)
			if err != nil {
				b.Fatal(err)
			}
			defer c.Close()
			msg := []byte{'x'}
			buf := make([]byte, 1)
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(msg); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
