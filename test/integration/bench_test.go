//go:build integration

package integration

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// benchResult is one row of the overhead benchmark.
type benchResult struct {
	Name     string
	Requests int
	Errors   int
	RPS      float64
	P50, P99 time.Duration
}

func (r benchResult) String() string {
	return fmt.Sprintf("| %-40s | %9.0f | %8.3f | %8.3f | %8d | %d |", r.Name, r.RPS,
		float64(r.P50.Microseconds())/1000, float64(r.P99.Microseconds())/1000, r.Requests, r.Errors)
}

// loadHTTP drives url with conc closed-loop workers over keep-alive
// connections for d (after a 1s warmup) and returns throughput and latency
// percentiles.
func loadHTTP(name, url string, conc int, d time.Duration) benchResult {
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: conc, MaxConnsPerHost: conc, DisableCompression: true}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	run := func(d time.Duration) ([][]time.Duration, []int) {
		lat := make([][]time.Duration, conc)
		errs := make([]int, conc)
		deadline := time.Now().Add(d)
		var wg sync.WaitGroup
		for w := 0; w < conc; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				l := make([]time.Duration, 0, 1<<16)
				for time.Now().Before(deadline) {
					start := time.Now()
					resp, err := hc.Get(url)
					if err != nil {
						errs[w]++
						continue
					}
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if err != nil || resp.StatusCode != 200 {
						errs[w]++
						continue
					}
					l = append(l, time.Since(start))
				}
				lat[w] = l
			}(w)
		}
		wg.Wait()
		return lat, errs
	}
	run(time.Second) // warmup: connections, JIT-free but caches and pools
	lat, errs := run(d)
	var all []time.Duration
	nerr := 0
	for w := range lat {
		all = append(all, lat[w]...)
		nerr += errs[w]
	}
	slices.Sort(all)
	pct := func(p float64) time.Duration {
		if len(all) == 0 {
			return 0
		}
		return all[min(len(all)-1, int(p*float64(len(all))))]
	}
	return benchResult{Name: name, Requests: len(all), Errors: nerr, RPS: float64(len(all)) / d.Seconds(), P50: pct(0.50), P99: pct(0.99)}
}

// tcpSource is an upstream that writes zeros to every connection until the
// client closes it.
func startTCPSource(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 256<<10)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// tcpThroughput reads from streams connections to addr for d and returns
// MB/s (10^6 bytes per second) summed over all streams.
func tcpThroughput(t testing.TB, addr string, streams int, d time.Duration) float64 {
	t.Helper()
	var mu sync.Mutex
	var total int64
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), d+500*time.Millisecond)
	defer cancel()
	start := time.Now()
	for s := 0; s < streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			buf := make([]byte, 256<<10)
			var n int64
			deadline := start.Add(d)
			for time.Now().Before(deadline) {
				m, err := c.Read(buf)
				n += int64(m)
				if err != nil {
					break
				}
			}
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	return float64(total) / time.Since(start).Seconds() / 1e6
}

// TestBenchOverhead measures what snag adds on top of a direct connection.
// It runs only with SNAG_BENCH=1 (see scripts/bench.sh); run it without
// -race. SNAG_BENCH_DURATION (default 10s) is the measuring time per
// scenario and SNAG_BENCH_CONC (default 16) the number of HTTP workers.
func TestBenchOverhead(t *testing.T) {
	if os.Getenv("SNAG_BENCH") != "1" {
		t.Skip("set SNAG_BENCH=1 to run the overhead benchmark (scripts/bench.sh)")
	}
	d := 10 * time.Second
	if v := os.Getenv("SNAG_BENCH_DURATION"); v != "" {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			t.Fatal(err)
		}
	}
	conc := 16
	if v := os.Getenv("SNAG_BENCH_CONC"); v != "" {
		conc, _ = strconv.Atoi(v)
	}
	up := startHTTPUpstream(t)
	src := startTCPSource(t)
	snag := startSnag(t, yamlf(`version: 1
seed: 1
proxies:
  - { name: web-norule, protocol: http, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: web-rule,   protocol: http, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: web-fire,   protocol: http, listen: "127.0.0.1:0", upstream: "%[1]s" }
  - { name: raw,        protocol: tcp,  listen: "127.0.0.1:0", upstream: "%[2]s" }
rules:
  - name: never-fires
    proxy: web-rule
    match: { method: POST, path: "/never/*" }
    trigger: { percent: 50 }
    actions:
      - abort: { status: 503 }
  - name: always-fires
    proxy: web-fire
    actions:
      - set_headers: { response: { x-snag: "1" } }
`, up.Addr(), src))

	var rows []benchResult
	add := func(r benchResult) {
		rows = append(rows, r)
		t.Logf("%s", r)
		if r.Errors != 0 {
			t.Errorf("%s: %d errors", r.Name, r.Errors)
		}
	}
	path := "/bench"
	add(loadHTTP("(a) HTTP direct to upstream", "http://"+up.Addr()+path, conc, d))
	add(loadHTTP("(b) HTTP via snag, no rules", "http://"+snag.Addr("web-norule")+path, conc, d))
	add(loadHTTP("(c) HTTP via snag, non-firing rule", "http://"+snag.Addr("web-rule")+path, conc, d))
	add(loadHTTP("(extra) HTTP via snag, set_headers every req", "http://"+snag.Addr("web-fire")+path, conc, d))

	var tcp []string
	for _, streams := range []int{1, 4} {
		direct := tcpThroughput(t, src, streams, d)
		via := tcpThroughput(t, snag.Addr("raw"), streams, d)
		line := fmt.Sprintf("| (d) TCP %d stream(s) | %8.0f | %8.0f | %5.1f%% |", streams, direct, via, 100*via/direct)
		tcp = append(tcp, line)
		t.Log(line)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "HTTP: %d closed-loop workers, keep-alive, %s per scenario after 1s warmup, %d-byte JSON response\n\n", conc, d, len(jsonBody))
	b.WriteString("| scenario | req/s | p50 ms | p99 ms | requests | errors |\n|---|---:|---:|---:|---:|---:|\n")
	for _, r := range rows {
		b.WriteString(r.String() + "\n")
	}
	fmt.Fprintf(&b, "\nTCP: one-way download from a source upstream, 256 KiB reads, %s per scenario\n\n", d)
	b.WriteString("| scenario | direct MB/s | via snag MB/s | via/direct |\n|---|---:|---:|---:|\n")
	for _, l := range tcp {
		b.WriteString(l + "\n")
	}
	t.Logf("\n%s", b.String())
	if out := os.Getenv("SNAG_BENCH_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
			t.Error(err)
		}
	}
}
