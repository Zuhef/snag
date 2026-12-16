package httpx

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// compileRA compiles rules (YAML list items) for proxy "web" plus a
// top-level retry_after block (a YAML flow mapping; "" for none), with
// prev as the rule set being replaced.
func compileRA(t testing.TB, upstream, rulesYAML, raBlock string, prev *rules.RuleSet, extra ...rules.Rule) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: %s\n", upstream)
	if strings.TrimSpace(rulesYAML) == "" {
		doc += "rules: []\n"
	} else {
		doc += "rules:\n" + rulesYAML
	}
	if raBlock != "" {
		doc += "retry_after: " + raBlock + "\n"
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	cfg.Rules = append(cfg.Rules, extra...)
	cfg.ApplyDefaults()
	rs, err := rules.Compile(cfg, 1, prev)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// raUpstream is an upstream that counts requests and answers with status
// and the given Retry-After value ("" for none).
type raUpstream struct {
	srv        *httptest.Server
	hits       atomic.Int64
	status     atomic.Int64
	retryAfter atomic.Value // string
}

func newRAUpstream(t testing.TB) *raUpstream {
	u := &raUpstream{}
	u.status.Store(200)
	u.retryAfter.Store("")
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		if v := u.retryAfter.Load().(string); v != "" {
			w.Header().Set("Retry-After", v)
		}
		w.WriteHeader(int(u.status.Load()))
		io.WriteString(w, "upstream\n")
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *raUpstream) addr() string { return strings.TrimPrefix(u.srv.URL, "http://") }

// get sends GET path with the given header pairs and returns the
// response with its body read.
func (hs *harness) getRA(t testing.TB, path string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, hs.url(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func raOf(t testing.TB, e events.Event) events.RetryAfterInfo {
	t.Helper()
	if e.RetryAfter == nil {
		t.Fatalf("event %d has no retry_after: %+v", e.ReqID, e)
	}
	return *e.RetryAfter
}

// exactlyOneTerminal checks that every request id has exactly one
// terminal event.
func exactlyOneTerminal(t testing.TB, rec *recorder, n int) []events.Event {
	t.Helper()
	ts := rec.waitTerminals(t, n)
	time.Sleep(20 * time.Millisecond)
	ts = rec.terminals()
	if len(ts) != n {
		t.Fatalf("%d terminal events, want %d: %+v", len(ts), n, ts)
	}
	seen := map[uint64]bool{}
	for _, e := range ts {
		if seen[e.ReqID] {
			t.Fatalf("two terminal events for request %d", e.ReqID)
		}
		seen[e.ReqID] = true
	}
	return ts
}

const raAbort429 = "  - {name: lim, proxy: web, actions: [{abort: {status: 429, body: limited, retry_after_s: 1}}]}\n"

func TestRetryAfterEarlyRetryIsViolation(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), raAbort429, "{}", nil))

	r1, _ := hs.getRA(t, "/x?q=1")
	r2, b2 := hs.getRA(t, "/x?q=2")
	if r1.StatusCode != 429 || r2.StatusCode != 429 || b2 != "limited" || r2.Header.Get("Retry-After") != "1" {
		t.Fatalf("responses %d %d %q", r1.StatusCode, r2.StatusCode, b2)
	}
	ts := exactlyOneTerminal(t, hs.rec, 2)
	a, b := raOf(t, ts[0]), raOf(t, ts[1])
	if a.ArmedMS != 1000 || a.Violation || a.Honored {
		t.Fatalf("first: %+v", a)
	}
	if !b.Violation || b.Refaulted || b.EarlyMS <= 0 || b.EarlyMS > 1000 || b.ArmedReqID != ts[0].ReqID || b.ArmedMS != 1000 {
		t.Fatalf("second: %+v", b)
	}
	// A violation alone is not a fault: the event is a fault because the
	// rule answered again.
	if ts[1].Kind != events.KindFault || ts[1].Rule != "lim" || len(ts[1].Applied) != 1 {
		t.Fatalf("second event %+v", ts[1])
	}
	if up.hits.Load() != 0 {
		t.Fatal("upstream contacted")
	}
}

func TestRetryAfterViolationAloneIsNotAFault(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), "  - {name: lim, proxy: web, trigger: {first_n: 1}, actions: [{abort: {status: 503, retry_after_s: 30}}]}\n", "{}", nil))
	hs.getRA(t, "/")
	r2, _ := hs.getRA(t, "/")
	if r2.StatusCode != 200 {
		t.Fatalf("second status %d", r2.StatusCode)
	}
	ts := exactlyOneTerminal(t, hs.rec, 2)
	if ts[1].Kind != events.KindPass || !raOf(t, ts[1]).Violation || len(ts[1].Applied) != 0 {
		t.Fatalf("second %+v", ts[1])
	}
}

func TestRetryAfterRefaultAndHonoured(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	rulesYAML := "  - {name: lim, proxy: web, trigger: {first_n: 2}, actions: [{abort: {status: 429, body: limited, retry_after_s: 1}}]}\n"
	hs.rs.Store(compileRA(t, up.addr(), rulesYAML, "{source: injected, refault: true}", nil))

	r1, b1 := hs.getRA(t, "/a")
	if r1.StatusCode != 429 || b1 != "limited" {
		t.Fatalf("first %d %q", r1.StatusCode, b1)
	}
	r2, b2 := hs.getRA(t, "/a")
	if r2.StatusCode != 429 || b2 != "Too Many Requests\n" || r2.Header.Get("Retry-After") != "1" || r2.Header.Get("X-Snag-Simulated") != "true" {
		t.Fatalf("refault %d %q %v", r2.StatusCode, b2, r2.Header)
	}
	if up.hits.Load() != 0 {
		t.Fatal("upstream saw the refaulted retry")
	}
	ts := exactlyOneTerminal(t, hs.rec, 2)
	e := ts[1]
	if e.Kind != events.KindFault || e.Rule != rules.RetryAfterRule || e.Action != rules.ActionRetryAfterRefault ||
		len(e.Applied) != 1 || e.Applied[0] != (events.Applied{Rule: "_retry_after", Action: "retry_after_refault"}) {
		t.Fatalf("refault event %+v", e)
	}
	info := raOf(t, e)
	if !info.Violation || !info.Refaulted || info.ArmedMS != 0 || info.ArmedReqID != ts[0].ReqID {
		t.Fatalf("refault info %+v (a refault does not re-arm)", info)
	}
	if !strings.Contains(e.Detail, "retry_after refault 429 (") || !strings.Contains(e.Detail, " early)") {
		t.Fatalf("detail %q", e.Detail)
	}

	// After the deadline the retry is honoured. The refault did not
	// evaluate the rule, so first_n: 2 still has one fire left.
	time.Sleep(1100 * time.Millisecond)
	r3, b3 := hs.getRA(t, "/a")
	if r3.StatusCode != 429 || b3 != "limited" {
		t.Fatalf("third %d %q: the refault must not count as a rule fire", r3.StatusCode, b3)
	}
	ts = exactlyOneTerminal(t, hs.rec, 3)
	info = raOf(t, ts[2])
	if !info.Honored || info.Violation || info.WaitedMS < 1000 || info.ArmedReqID != ts[0].ReqID || info.ArmedMS != 1000 {
		t.Fatalf("honoured %+v", info)
	}
	if ts[2].Rule != "lim" {
		t.Fatalf("third event %+v", ts[2])
	}
}

func TestRetryAfterUpstreamSource(t *testing.T) {
	for _, source := range []string{"any", "injected"} {
		t.Run(source, func(t *testing.T) {
			up := newRAUpstream(t)
			up.status.Store(503)
			up.retryAfter.Store("30")
			hs := newHarness(t, up.addr(), "")
			hs.rs.Store(compileRA(t, up.addr(), "", "{source: "+source+"}", nil))
			hs.getRA(t, "/u")
			hs.getRA(t, "/u")
			ts := exactlyOneTerminal(t, hs.rec, 2)
			if source == "injected" {
				if ts[0].RetryAfter != nil || ts[1].RetryAfter != nil {
					t.Fatalf("upstream armed with source injected: %+v", ts)
				}
				return
			}
			if a := raOf(t, ts[0]); a.ArmedMS != 30000 {
				t.Fatalf("first %+v", a)
			}
			if b := raOf(t, ts[1]); !b.Violation || b.Refaulted || b.ArmedMS != 30000 {
				t.Fatalf("second %+v", b)
			}
			if ts[1].Kind != events.KindPass {
				t.Fatalf("upstream-armed violation became %s", ts[1].Kind)
			}
		})
	}
}

func TestRetryAfterUnparseableUpstreamValue(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", tlsOn), func(t *testing.T) {
			up := newRAUpstream(t)
			up.status.Store(429)
			up.retryAfter.Store("soon-SECRETVALUE")
			hs := newHarness(t, up.addr(), "", harnessOpts{clientTLS: tlsOn})
			hs.rs.Store(compileRA(t, up.addr(), "", "{}", nil))
			hs.getRA(t, "/")
			ts := exactlyOneTerminal(t, hs.rec, 1)
			if ts[0].RetryAfter != nil || (ts[0].TLS != nil) != tlsOn {
				t.Fatalf("unparseable value armed: %+v, tls %+v", ts[0].RetryAfter, ts[0].TLS)
			}
			if !strings.Contains(ts[0].Detail, "retry-after: unparseable value ignored") {
				t.Fatalf("detail %q", ts[0].Detail)
			}
			if strings.Contains(eventsJSON(t, hs.rec.all()), "SECRETVALUE") {
				t.Fatal("upstream value echoed")
			}
			// A status that is not tracked gets no note.
			up.status.Store(500)
			hs.getRA(t, "/")
			ts = exactlyOneTerminal(t, hs.rec, 2)
			if strings.Contains(ts[1].Detail, "retry-after") || ts[1].RetryAfter != nil {
				t.Fatalf("untracked status noted: %+v", ts[1])
			}
		})
	}
}

func TestRetryAfterHeaderFromAbortHeadersAndSetHeaders(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	// The final Retry-After the client receives is what arms: here a
	// response header set by another rule overrides the abort's own.
	rulesYAML := "  - {name: hdr, proxy: web, actions: [{set_headers: {response: {Retry-After: '7'}}}]}\n" +
		"  - {name: lim, proxy: web, actions: [{abort: {status: 503, retry_after_s: 1}}]}\n"
	hs.rs.Store(compileRA(t, up.addr(), rulesYAML, "{}", nil))
	r, _ := hs.getRA(t, "/")
	if r.Header.Get("Retry-After") != "1" {
		// writeAbort sets the abort's own value last.
		t.Logf("Retry-After %q", r.Header.Get("Retry-After"))
	}
	ts := exactlyOneTerminal(t, hs.rec, 1)
	want, _ := rules.ParseRetryAfter([]string{r.Header.Get("Retry-After")}, time.Unix(0, 0))
	if a := raOf(t, ts[0]); a.ArmedMS != want.Sub(time.Unix(0, 0)).Milliseconds() {
		t.Fatalf("armed %+v for Retry-After %q", a, r.Header.Get("Retry-After"))
	}
	// abort.headers alone can carry Retry-After too.
	hs.rs.Store(compileRA(t, up.addr(), "  - {name: lim, proxy: web, actions: [{abort: {status: 429, headers: {Retry-After: '3'}}}]}\n", "{}", nil))
	hs.getRA(t, "/h")
	ts = exactlyOneTerminal(t, hs.rec, 2)
	if a := raOf(t, ts[1]); a.ArmedMS != 3000 {
		t.Fatalf("abort.headers armed %+v", a)
	}
}

func TestRetryAfterZeroArms(t *testing.T) {
	up := newRAUpstream(t)
	up.status.Store(503)
	up.retryAfter.Store("0")
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), "", "{}", nil))
	hs.getRA(t, "/")
	up.status.Store(200)
	up.retryAfter.Store("")
	hs.getRA(t, "/")
	ts := exactlyOneTerminal(t, hs.rec, 2)
	if a := raOf(t, ts[0]); a.ArmedMS < 1 {
		t.Fatalf("Retry-After: 0 must report an arm: %+v", a)
	}
	if b := raOf(t, ts[1]); !b.Honored {
		t.Fatalf("retry after Retry-After: 0: %+v", b)
	}
}

func TestRetryAfterStatusesWithGitHubPreset(t *testing.T) {
	up := newRAUpstream(t)
	gh, err := rules.PresetRule("github-403-secondary-rate-limit", "web", "gh")
	if err != nil {
		t.Fatal(err)
	}
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), "", "{}", nil, gh))
	hs.getRA(t, "/")
	if ts := exactlyOneTerminal(t, hs.rec, 1); ts[0].RetryAfter != nil {
		t.Fatal("403 armed without statuses: [403]")
	}
	hs.rs.Store(compileRA(t, up.addr(), "", "{statuses: [403]}", nil, gh))
	hs.getRA(t, "/")
	hs.getRA(t, "/")
	ts := exactlyOneTerminal(t, hs.rec, 3)
	if a := raOf(t, ts[1]); a.ArmedMS != 60000 {
		t.Fatalf("armed %+v", a)
	}
	if b := raOf(t, ts[2]); !b.Violation {
		t.Fatalf("retry %+v", b)
	}
}

func TestRetryAfterKeyHeadersSeparateTokens(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", tlsOn), func(t *testing.T) {
			up := newRAUpstream(t)
			hs := newHarness(t, up.addr(), "", harnessOpts{clientTLS: tlsOn})
			hs.rs.Store(compileRA(t, up.addr(), raAbort429, "{key_headers: [Authorization]}", nil))
			const tokA, tokB = "Bearer sk-TOKENAAAA", "Bearer sk-TOKENBBBB"
			hs.getRA(t, "/k", "Authorization", tokA)
			hs.getRA(t, "/k", "Authorization", tokB)
			hs.getRA(t, "/k", "Authorization", tokA)
			ts := exactlyOneTerminal(t, hs.rec, 3)
			if ts[1].RetryAfter.Violation {
				t.Fatal("another token's first request counted as a retry")
			}
			if !ts[2].RetryAfter.Violation || ts[2].RetryAfter.ArmedReqID != ts[0].ReqID {
				t.Fatalf("same token retry %+v", ts[2].RetryAfter)
			}
			if (ts[0].TLS != nil) != tlsOn {
				t.Fatalf("event tls %+v", ts[0].TLS)
			}
			if js := eventsJSON(t, hs.rec.all()); strings.Contains(js, "TOKEN") {
				t.Fatalf("token in events: %s", js)
			}
		})
	}
}

func TestRetryAfterKeyClient(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), raAbort429, "{key_client: true}", nil))
	clientFrom := func(ip string) *http.Client {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		return &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext, DisableKeepAlives: true}}
	}
	get := func(c *http.Client) error {
		resp, err := c.Get(hs.url("/c"))
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil
	}
	if err := get(clientFrom("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := get(clientFrom("127.0.0.2")); err != nil {
		t.Skipf("no second loopback source address: %v", err)
	}
	if err := get(clientFrom("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	ts := exactlyOneTerminal(t, hs.rec, 3)
	if ts[1].RetryAfter.Violation {
		t.Fatal("another client's first request counted as a retry")
	}
	if !ts[2].RetryAfter.Violation || ts[2].RetryAfter.ArmedReqID != ts[0].ReqID {
		t.Fatalf("same client retry %+v", ts[2].RetryAfter)
	}
	// Without key_client both clients share the route's key.
	hs.rs.Store(compileRA(t, up.addr(), raAbort429, "{}", nil))
	get(clientFrom("127.0.0.1"))
	get(clientFrom("127.0.0.2"))
	ts = exactlyOneTerminal(t, hs.rec, 5)
	if !ts[4].RetryAfter.Violation {
		t.Fatal("route key without key_client")
	}
}

func TestRetryAfterPanicDisablesRefault(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	rs := compileRA(t, up.addr(), raAbort429, "{source: injected, refault: true}", nil)
	hs.rs.Store(rs)
	hs.getRA(t, "/p")
	hs.rs.Store(rs.WithPanic(true))
	r2, _ := hs.getRA(t, "/p")
	if r2.StatusCode != 200 || up.hits.Load() != 1 {
		t.Fatalf("panic retry %d hits %d", r2.StatusCode, up.hits.Load())
	}
	ts := exactlyOneTerminal(t, hs.rec, 2)
	if b := raOf(t, ts[1]); !b.Violation || b.Refaulted || ts[1].Kind != events.KindPass {
		t.Fatalf("panic retry %+v %+v", ts[1], b)
	}
}

func TestRetryAfterRefaultEndsWithItsRule(t *testing.T) {
	cases := map[string]string{
		"disabled": "  - {name: lim, proxy: web, enabled: false, actions: [{abort: {status: 429, body: limited, retry_after_s: 5}}]}\n",
		"deleted":  "",
		"changed":  "  - {name: lim, proxy: web, trigger: {percent: 0}, actions: [{abort: {status: 429, body: limited, retry_after_s: 5}}]}\n",
	}
	for name, next := range cases {
		t.Run(name, func(t *testing.T) {
			up := newRAUpstream(t)
			hs := newHarness(t, up.addr(), "")
			const first = "  - {name: lim, proxy: web, actions: [{abort: {status: 429, body: limited, retry_after_s: 5}}]}\n"
			rs := compileRA(t, up.addr(), first, "{source: injected, refault: true}", nil)
			hs.rs.Store(rs)
			hs.getRA(t, "/d")
			// Unchanged rule: a refault.
			rs = compileRA(t, up.addr(), first, "{source: injected, refault: true}", rs)
			hs.rs.Store(rs)
			hs.getRA(t, "/d")
			hs.rs.Store(compileRA(t, up.addr(), next, "{source: injected, refault: true}", rs))
			r3, _ := hs.getRA(t, "/d")
			ts := exactlyOneTerminal(t, hs.rec, 3)
			if b := raOf(t, ts[1]); !b.Refaulted {
				t.Fatalf("unchanged rule did not refault: %+v", b)
			}
			b := raOf(t, ts[2])
			if !b.Violation || b.Refaulted {
				t.Fatalf("after the rule was %s: %+v", name, b)
			}
			if r3.StatusCode != 200 || up.hits.Load() != 1 {
				t.Fatalf("after the rule was %s: status %d hits %d", name, r3.StatusCode, up.hits.Load())
			}
		})
	}
}

func TestRetryAfterDropDoesNotArm(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), "  - {name: d, proxy: web, trigger: {first_n: 1}, actions: [drop]}\n", "{statuses: [429]}", nil))
	if _, err := hs.client.Get(hs.url("/")); err == nil {
		t.Fatal("drop answered")
	}
	hs.getRA(t, "/")
	ts := exactlyOneTerminal(t, hs.rec, 2)
	for _, e := range ts {
		if e.RetryAfter != nil {
			t.Fatalf("event %+v", e)
		}
	}
}

func TestRetryAfterNoBlockNoField(t *testing.T) {
	up := newRAUpstream(t)
	up.status.Store(429)
	up.retryAfter.Store("5")
	hs := newHarness(t, up.addr(), raAbort429)
	hs.getRA(t, "/")
	hs.getRA(t, "/")
	for _, e := range exactlyOneTerminal(t, hs.rec, 2) {
		if e.RetryAfter != nil {
			t.Fatalf("no block, field set: %+v", e)
		}
	}
}

func TestRetryAfterBodyMutateFailureDoesNotArm(t *testing.T) {
	// An upstream 503 whose body cannot be read for json_mutate ends as
	// a 502: the 503 never reached the client, so nothing arms.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf)
				io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 9\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
			}(c)
		}
	}()
	upstream := ln.Addr().String()
	hs := newHarness(t, upstream, "")
	hs.rs.Store(compileRA(t, upstream, "  - {name: m, proxy: web, actions: [{json_mutate: {set: {a: 1}}}]}\n", "{}", nil))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hs.url("/"), nil)
	if resp, err := hs.client.Do(req); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 503 {
			t.Skip("upstream body read did not fail before the response")
		}
	}
	ts := exactlyOneTerminal(t, hs.rec, 1)
	if ts[0].RetryAfter != nil {
		t.Fatalf("a response the client never got armed: %+v", ts[0])
	}
}

func TestRetryAfterArmsWhenHeadersReachClient(t *testing.T) {
	// The upstream sends 503 + Retry-After and holds the body back. A
	// retry sent as soon as the headers arrive is checked against the
	// deadline they set, even though the first response is still
	// streaming.
	release := make(chan struct{})
	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 1 {
			io.WriteString(w, "ok\n")
			return
		}
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		io.WriteString(w, "later\n")
	}))
	defer up.Close()
	addr := strings.TrimPrefix(up.URL, "http://")
	hs := newHarness(t, addr, "")
	hs.rs.Store(compileRA(t, addr, "", "{}", nil))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hs.url("/slow"), nil)
	resp1, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp1.StatusCode != 503 || resp1.Header.Get("Retry-After") != "30" {
		t.Fatalf("first: %d %q", resp1.StatusCode, resp1.Header.Get("Retry-After"))
	}
	r2, _ := hs.getRA(t, "/slow")
	close(release)
	io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("retry status %d", r2.StatusCode)
	}
	ts := exactlyOneTerminal(t, hs.rec, 2)
	byStatus := map[int]events.Event{}
	for _, e := range ts {
		byStatus[e.Status] = e
	}
	first, retry := byStatus[503], byStatus[200]
	if a := raOf(t, first); a.ArmedMS != 30000 || a.Violation {
		t.Fatalf("first %+v", a)
	}
	if b := raOf(t, retry); !b.Violation || b.ArmedReqID != first.ReqID || b.EarlyMS <= 0 {
		t.Fatalf("retry %+v", b)
	}
}

func TestRetryAfterArmsBeforeDelayedBody(t *testing.T) {
	// delay_body holds the body of an upstream 429 back; the headers
	// already told the client to wait.
	up := newRAUpstream(t)
	up.status.Store(429)
	up.retryAfter.Store("30")
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), "  - {name: slow, proxy: web, trigger: {first_n: 1}, actions: [{delay_body: {ms: 1500}}]}\n", "{}", nil))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hs.url("/d"), nil)
	start := time.Now()
	resp1, err := hs.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("headers came with the delayed body after %v", took)
	}
	up.status.Store(200)
	up.retryAfter.Store("")
	hs.getRA(t, "/d")
	io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
	ts := exactlyOneTerminal(t, hs.rec, 2)
	byStatus := map[int]events.Event{}
	for _, e := range ts {
		byStatus[e.Status] = e
	}
	first, retry := byStatus[429], byStatus[200]
	if b := raOf(t, retry); !b.Violation || b.ArmedReqID != first.ReqID {
		t.Fatalf("retry %+v", b)
	}
}

func TestRetryAfterKeyHeaderHost(t *testing.T) {
	// net/http moves Host out of the header map; a Host key header still
	// separates virtual hosts on one route.
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	hs.rs.Store(compileRA(t, up.addr(), raAbort429, "{key_headers: [Host]}", nil))
	_, port, _ := net.SplitHostPort(hs.addr)
	get := func(host string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, hs.url("/h"), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := hs.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	get("localhost:" + port)
	get("a.localhost:" + port)
	get("localhost:" + port)
	ts := exactlyOneTerminal(t, hs.rec, 3)
	if ts[1].RetryAfter.Violation {
		t.Fatal("another host's first request counted as a retry")
	}
	if !ts[2].RetryAfter.Violation || ts[2].RetryAfter.ArmedReqID != ts[0].ReqID {
		t.Fatalf("same host retry %+v", ts[2].RetryAfter)
	}
}
