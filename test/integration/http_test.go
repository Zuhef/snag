//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// jsonBody is what the HTTP upstream answers by default. The padding makes
// it large enough that a corrupted byte cannot hide.
var jsonBody = []byte(`{"user":{"name":"alice","email":"alice@example.com","id":7},"items":[1,2,3],"pad":"` +
	strings.Repeat("0123456789", 50) + `"}`)

// httpUpstream is an HTTP/1.1 upstream that counts connections and
// requests and remembers the headers of the last request.
type httpUpstream struct {
	srv   *httptest.Server
	conns atomic.Int64
	hits  atomic.Int64
	mu    sync.Mutex
	last  http.Header
}

func startHTTPUpstream(t testing.TB) *httpUpstream {
	t.Helper()
	u := &httpUpstream{}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(u.serve))
	u.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			u.conns.Add(1)
		}
	}
	u.srv.Start()
	t.Cleanup(u.srv.Close)
	return u
}

func (u *httpUpstream) serve(w http.ResponseWriter, r *http.Request) {
	u.hits.Add(1)
	u.mu.Lock()
	u.last = r.Header.Clone()
	u.mu.Unlock()
	switch {
	case r.URL.Path == "/big":
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		_, _ = w.Write(bytes.Repeat([]byte{'a'}, n))
	case r.URL.Path == "/upload":
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "got %d", n)
	default:
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(jsonBody)))
		_, _ = w.Write(jsonBody)
	}
}

// Addr returns host:port of the upstream.
func (u *httpUpstream) Addr() string { return strings.TrimPrefix(u.srv.URL, "http://") }

// lastHeaders returns the headers of the most recent request.
func (u *httpUpstream) lastHeaders() http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

// httpClient returns a client with its own connection pool.
func httpClient(t testing.TB) *http.Client {
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 16, DisableCompression: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// get performs a GET and returns status, body and elapsed time.
func get(t testing.TB, hc *http.Client, url string, hdr map[string]string) (int, []byte, time.Duration, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, time.Since(start), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, time.Since(start), err
}

// httpProxyConfig is a config with one HTTP proxy "web" in front of
// upstream, plus the given rules (YAML list items, already indented).
func httpProxyConfig(seed int, upstream, rules string) string {
	return yamlf(`version: 1
seed: %d
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
rules:
%s`, seed, upstream, rules)
}

func TestHTTPEveryFourthDelay(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(42, up.Addr(), `
  - name: every4
    proxy: web
    trigger: { every_nth: 4 }
    actions:
      - delay: { ms: 250 }
`))
	url := "http://" + snag.Addr("web") + "/orders"
	hc := httpClient(t)
	const n = 12
	var delayed []int
	for i := 1; i <= n; i++ {
		st, body, d, err := get(t, hc, url, nil)
		if err != nil || st != 200 || !bytes.Equal(body, jsonBody) {
			t.Fatalf("request %d: status %d err %v", i, st, err)
		}
		if d >= 240*time.Millisecond {
			delayed = append(delayed, i)
		}
		if i%4 == 0 && d > 2*time.Second {
			t.Errorf("request %d took %s, want about 250ms", i, d)
		}
	}
	if fmt.Sprint(delayed) != "[4 8 12]" {
		t.Errorf("delayed requests = %v, want [4 8 12]", delayed)
	}
	// The decision log agrees, in request order.
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "web", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range evs {
		if e.Kind == client.KindFault || e.Kind == client.KindPass {
			kinds = append(kinds, e.Kind)
		}
	}
	want := strings.Repeat("pass pass pass fault ", 3)
	if got := strings.Join(kinds, " ") + " "; got != want {
		t.Errorf("decision sequence = %q, want %q", got, want)
	}
}

// TestHTTPEveryFourthConcurrent checks the acceptance criterion that
// "every 4th" counts correctly under concurrency: with scope rule, exactly
// one request in four is faulted whatever the interleaving.
func TestHTTPEveryFourthConcurrent(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(42, up.Addr(), `
  - name: every4
    proxy: web
    trigger: { every_nth: 4 }
    scope: rule
    actions:
      - abort: { status: 503 }
`))
	url := "http://" + snag.Addr("web") + "/c"
	hc := httpClient(t)
	const workers, each = 8, 25 // 200 requests
	var aborted, ok, bad atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				req, _ := http.NewRequest(http.MethodGet, url, nil)
				resp, err := hc.Do(req)
				if err != nil {
					bad.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				switch resp.StatusCode {
				case 503:
					aborted.Add(1)
				case 200:
					ok.Add(1)
				default:
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 || aborted.Load() != workers*each/4 || ok.Load() != workers*each*3/4 {
		t.Errorf("aborted %d ok %d bad %d of %d concurrent requests, want exactly %d aborted",
			aborted.Load(), ok.Load(), bad.Load(), workers*each, workers*each/4)
	}
	if got := up.hits.Load(); got != ok.Load() {
		t.Errorf("upstream saw %d requests, want %d", got, ok.Load())
	}
}

func TestHTTPPercentAbort(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(7, up.Addr(), `
  - name: abort30
    proxy: web
    trigger: { percent: 30 }
    actions:
      - abort: { status: 503, body: "chaos" }
`))
	url := "http://" + snag.Addr("web") + "/x"
	hc := httpClient(t)
	const n = 400
	aborted := 0
	for i := 0; i < n; i++ {
		st, body, _, err := get(t, hc, url, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		switch {
		case st == 503 && string(body) == "chaos":
			aborted++
		case st == 200:
		default:
			t.Fatalf("request %d: unexpected status %d body %q", i, st, body)
		}
	}
	// Binomial(400, 0.3): mean 120, sd 9.17. Allow +/- 4.5 sd.
	mean, sd := 120.0, math.Sqrt(n*0.3*0.7)
	if f := float64(aborted); f < mean-4.5*sd || f > mean+4.5*sd {
		t.Errorf("aborted %d of %d, want about %v", aborted, n, mean)
	}
	if got := up.hits.Load(); got != int64(n-aborted) {
		t.Errorf("upstream saw %d requests, want %d (aborted ones must not reach it)", got, n-aborted)
	}
	st, err := snag.Client.Stats(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Rules["abort30"].Fired; got != uint64(aborted) {
		t.Errorf("stats: abort30 fired %d, client saw %d aborts", got, aborted)
	}
	t.Logf("aborted %d of %d (%.1f%%)", aborted, n, 100*float64(aborted)/n)
}

func TestHTTPProfile3G(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(1, up.Addr(), `
  - name: mobile
    proxy: web
    actions:
      - profile: { name: 3g }
`))
	base := "http://" + snag.Addr("web")

	// 3g: RTT 150ms (75ms each way), 1600 kbps down, 768 kbps up.
	t.Run("rtt", func(t *testing.T) {
		hc := httpClient(t)
		// The first request warms up the connection; measure the next ones.
		if _, _, _, err := get(t, hc, base+"/small", nil); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			st, _, d, err := get(t, hc, base+"/small", nil)
			if err != nil || st != 200 {
				t.Fatalf("status %d err %v", st, err)
			}
			within(t, "small request on a warm 3g connection", d, 140*time.Millisecond, 1500*time.Millisecond)
		}
	})
	t.Run("download", func(t *testing.T) {
		hc := httpClient(t)
		const n = 100_000 // 0.5s at 200000 B/s
		st, body, d, err := get(t, hc, base+"/big?n="+strconv.Itoa(n), nil)
		if err != nil || st != 200 || len(body) != n {
			t.Fatalf("status %d len %d err %v", st, len(body), err)
		}
		within(t, "100 kB download over 3g", d, 550*time.Millisecond, 3*time.Second)
		t.Logf("100 kB download took %s (ideal 0.65s incl. RTT)", d.Round(time.Millisecond))
	})
	t.Run("upload", func(t *testing.T) {
		hc := httpClient(t)
		const n = 48_000 // 0.5s at 96000 B/s
		start := time.Now()
		resp, err := hc.Post(base+"/upload", "application/octet-stream", bytes.NewReader(make([]byte, n)))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		d := time.Since(start)
		if string(body) != "got 48000" {
			t.Fatalf("upload answer %q", body)
		}
		within(t, "48 kB upload over 3g", d, 550*time.Millisecond, 3*time.Second)
		t.Logf("48 kB upload took %s (ideal 0.65s incl. RTT)", d.Round(time.Millisecond))
	})
}

func TestHTTPBodyFaults(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(3, up.Addr(), `
  - name: trunc-fixed
    proxy: web
    match: { path: "/trunc-fixed*" }
    actions:
      - truncate: { fraction: 0.5, fix_length: true }
  - name: trunc-raw
    proxy: web
    match: { path: "/trunc-raw*" }
    actions:
      - truncate: { bytes: 20 }
  - name: corrupt
    proxy: web
    match: { path: "/corrupt*" }
    actions:
      - corrupt_body: { percent_bytes: 10 }
  - name: mutate
    proxy: web
    match: { path: "/mutate*" }
    actions:
      - json_mutate: { set: { "user.name": "mallory", "items[1]": "two" }, delete: ["user.email"] }
`))
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	t.Run("truncate fix_length", func(t *testing.T) {
		st, body, _, err := get(t, hc, base+"/trunc-fixed", nil)
		if err != nil || st != 200 {
			t.Fatalf("status %d err %v", st, err)
		}
		if want := len(jsonBody) / 2; len(body) < want-1 || len(body) > want+1 {
			t.Errorf("body length %d, want about %d", len(body), want)
		}
		if !bytes.HasPrefix(jsonBody, body) {
			t.Errorf("truncated body is not a prefix of the original")
		}
		if json.Valid(body) {
			t.Errorf("half a JSON document should not be valid JSON")
		}
	})
	t.Run("truncate keeps Content-Length", func(t *testing.T) {
		// Without fix_length the client was promised the full length and
		// sees the body end early.
		_, body, _, err := get(t, hc, base+"/trunc-raw", nil)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("err = %v, want unexpected EOF", err)
		}
		if len(body) != 20 || !bytes.Equal(body, jsonBody[:20]) {
			t.Errorf("got %d bytes %q, want the first 20", len(body), body)
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		st, body, _, err := get(t, hc, base+"/corrupt", nil)
		if err != nil || st != 200 {
			t.Fatalf("status %d err %v", st, err)
		}
		if len(body) != len(jsonBody) {
			t.Fatalf("corrupted body has length %d, want %d", len(body), len(jsonBody))
		}
		diff := 0
		for i := range body {
			if body[i] != jsonBody[i] {
				diff++
			}
		}
		// 10% of ~560 bytes.
		if diff < 10 || diff > 150 {
			t.Errorf("%d bytes differ, want about %d", diff, len(jsonBody)/10)
		}
	})
	t.Run("json_mutate", func(t *testing.T) {
		st, body, _, err := get(t, hc, base+"/mutate", nil)
		if err != nil || st != 200 {
			t.Fatalf("status %d err %v", st, err)
		}
		var v struct {
			User  map[string]any `json:"user"`
			Items []any          `json:"items"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("mutated body is not JSON: %v: %s", err, body)
		}
		if v.User["name"] != "mallory" {
			t.Errorf("user.name = %v, want mallory", v.User["name"])
		}
		if _, ok := v.User["email"]; ok {
			t.Errorf("user.email still present")
		}
		if v.User["id"] != float64(7) {
			t.Errorf("user.id = %v, want 7 (untouched)", v.User["id"])
		}
		if len(v.Items) != 3 || v.Items[1] != "two" {
			t.Errorf("items = %v, want [1 two 3]", v.Items)
		}
	})
	t.Run("untouched path", func(t *testing.T) {
		st, body, _, err := get(t, hc, base+"/plain", nil)
		if err != nil || st != 200 || !bytes.Equal(body, jsonBody) {
			t.Errorf("status %d err %v, body changed: %v", st, err, !bytes.Equal(body, jsonBody))
		}
	})
}

func TestHTTPHeaderTrigger(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(3, up.Addr(), `
  - name: opt-in-abort
    proxy: web
    match: { path: "/a*" }
    trigger: { header: x-snag-fault }
    actions:
      - abort: { status: 500, body: "opt-in" }
  - name: opt-in-delay
    proxy: web
    trigger: { header: x-snag-delay }
    actions:
      - delay: { ms: 10 }
`))
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	st, _, _, err := get(t, hc, base+"/a", nil)
	if err != nil || st != 200 {
		t.Fatalf("without header: status %d err %v", st, err)
	}
	hits := up.hits.Load()
	st, body, _, err := get(t, hc, base+"/a", map[string]string{"X-Snag-Fault": "yes"})
	if err != nil || st != 500 || string(body) != "opt-in" {
		t.Errorf("with header: status %d body %q err %v, want 500 opt-in", st, body, err)
	}
	st, _, _, err = get(t, hc, base+"/a", map[string]string{"X-Snag-Fault": "abort=503"})
	if err != nil || st != 503 {
		t.Errorf("with abort=503: status %d err %v, want 503", st, err)
	}
	if got := up.hits.Load(); got != hits {
		t.Errorf("aborted requests reached the upstream (%d new hits)", got-hits)
	}
	st, _, d, err := get(t, hc, base+"/a", map[string]string{"X-Snag-Delay": "delay=300"})
	if err != nil || st != 200 {
		t.Fatalf("with delay=300: status %d err %v", st, err)
	}
	within(t, "request with x-snag-delay: delay=300", d, 290*time.Millisecond, 3*time.Second)
	if _, ok := up.lastHeaders()["X-Snag-Delay"]; ok {
		t.Errorf("trigger header X-Snag-Delay was forwarded upstream")
	}
	// A request that carries x-snag-fault but does not match the abort
	// rule's path is forwarded, and the trigger header is stripped from it
	// too; an unrelated header is kept.
	st, body, _, err = get(t, hc, base+"/other", map[string]string{"X-Snag-Fault": "abort=503", "X-Keep-Me": "1"})
	if err != nil || st != 200 || !bytes.Equal(body, jsonBody) {
		t.Fatalf("non-matching path with x-snag-fault: status %d err %v", st, err)
	}
	h := up.lastHeaders()
	if _, ok := h["X-Snag-Fault"]; ok {
		t.Errorf("trigger header X-Snag-Fault was forwarded upstream")
	}
	if h.Get("X-Keep-Me") != "1" {
		t.Errorf("unrelated header X-Keep-Me was not forwarded (headers %v)", h)
	}
}

// rawHTTP is one client connection on which requests are written by hand,
// so a test can prove that several requests share one TCP connection.
type rawHTTP struct {
	c  net.Conn
	br *bufio.Reader
}

func dialRaw(t testing.TB, addr string) *rawHTTP {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &rawHTTP{c: c, br: bufio.NewReader(c)}
}

// do sends GET path on the connection and returns status and duration.
func (r *rawHTTP) do(t testing.TB, path string) (int, time.Duration) {
	t.Helper()
	_ = r.c.SetDeadline(time.Now().Add(20 * time.Second))
	start := time.Now()
	if _, err := fmt.Fprintf(r.c, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path); err != nil {
		t.Fatalf("write on keep-alive connection: %v", err)
	}
	resp, err := http.ReadResponse(r.br, nil)
	if err != nil {
		t.Fatalf("read on keep-alive connection: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.Close {
		t.Fatalf("proxy asked to close the keep-alive connection")
	}
	return resp.StatusCode, time.Since(start)
}

func TestHTTPHotSwapKeepsConnection(t *testing.T) {
	// The injected delays are far apart from the time an undelayed request
	// takes, and which request was delayed is read from the decision log,
	// so the test does not depend on tight wall-clock bounds.
	const (
		first    = 300 * time.Millisecond // delay before the slider moves
		second   = 900 * time.Millisecond // delay after the slider moves
		always   = 400 * time.Millisecond // delay with trigger.always
		passMax  = 250 * time.Millisecond // an undelayed request on loopback
		slack    = 10 * time.Millisecond
		tooSlowF = 3 * time.Second
	)
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(5, up.Addr(), yamlf(`
  - name: slow4
    proxy: web
    trigger: { every_nth: 4 }
    actions:
      - delay: { ms: %d }
`, first.Milliseconds())))
	addr := snag.Addr("web")
	conn := dialRaw(t, addr)
	var durs []time.Duration
	do := func(i int) time.Duration {
		t.Helper()
		st, d := conn.do(t, "/r")
		if st != 200 {
			t.Fatalf("request %d: status %d", i, st)
		}
		durs = append(durs, d)
		return d
	}

	// Requests 1..3 pass, 4 is delayed.
	for i := 1; i <= 4; i++ {
		do(i)
	}
	within(t, "request 4 (every 4th, delay 300ms)", durs[3], first-slack, tooSlowF)

	// Move the slider: requests 5..7 pass and request 8 (the every-4th
	// counter carries over) waits for the new delay.
	snag.CLI("rule", "set", "slow4", fmt.Sprintf("actions[0].delay.ms=%d", second.Milliseconds()))
	for i := 5; i <= 8; i++ {
		do(i)
	}
	within(t, "request 8 (delay changed live to 900ms)", durs[7], second-slack, tooSlowF+second)

	// Switch it to always and then off, still on the same connection.
	snag.CLI("rule", "set", "slow4", "trigger.always=true", fmt.Sprintf("actions[0].delay.ms=%d", always.Milliseconds()))
	within(t, "request 9 (trigger.always, delay 400ms)", do(9), always-slack, tooSlowF)
	snag.CLI("rule", "off", "slow4")
	do(10)
	for i, d := range durs {
		if n := i + 1; n != 4 && n != 8 && n != 9 && d > passMax {
			t.Errorf("request %d was not meant to be delayed but took %s", n, d.Round(time.Millisecond))
		}
	}

	// The decision log is the authoritative record of which request was
	// delayed and by how much (dur_ms is measured by snag itself).
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "web", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	var faultDur []float64
	for _, e := range evs {
		switch e.Kind {
		case client.KindFault:
			faultDur = append(faultDur, e.DurMS)
			fallthrough
		case client.KindPass:
			kinds = append(kinds, e.Kind)
		}
	}
	want := "pass pass pass fault pass pass pass fault fault pass"
	if got := strings.Join(kinds, " "); got != want {
		t.Errorf("decision sequence = %q, want %q", got, want)
	}
	if len(faultDur) == 3 {
		for i, lo := range []time.Duration{first, second, always} {
			if faultDur[i] < float64(lo.Milliseconds())-1 {
				t.Errorf("fault %d: snag logged dur_ms %.1f, want >= %d", i+1, faultDur[i], lo.Milliseconds())
			}
		}
	}

	if got := snag.Addr("web"); got != addr {
		t.Errorf("proxy address changed from %s to %s: the listener restarted", addr, got)
	}
	if got := up.conns.Load(); got != 1 {
		t.Errorf("upstream saw %d connections, want 1", got)
	}
	evs, err = snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "web", Kind: client.KindConnOpen, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 {
		t.Errorf("proxy logged %d conn_open events, want 1", len(evs))
	}
	closes, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "web", Kind: client.KindConnClose, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(closes) != 0 {
		t.Errorf("proxy logged %d conn_close events while the client kept its connection", len(closes))
	}
}

func TestHTTPPanicMode(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(5, up.Addr(), `
  - name: always-503
    proxy: web
    actions:
      - abort: { status: 503 }
`))
	url := "http://" + snag.Addr("web") + "/p"
	hc := httpClient(t)
	check := func(want int) {
		t.Helper()
		st, _, _, err := get(t, hc, url, nil)
		if err != nil || st != want {
			t.Errorf("status %d err %v, want %d", st, err, want)
		}
	}
	check(503)
	if out := snag.CLI("panic", "on"); !strings.Contains(out, "on") {
		t.Errorf("snag panic on printed %q", out)
	}
	check(200)
	check(200)
	if out := snag.CLI("panic"); !strings.Contains(out, "panic: on") {
		t.Errorf("snag panic printed %q", out)
	}
	snag.CLI("panic", "off")
	check(503)
}
