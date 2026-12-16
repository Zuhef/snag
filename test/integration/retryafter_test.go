//go:build integration

package integration

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// TestHTTPRetryAfterChecker runs the real binary: an early retry is
// refaulted while its rule lives, the Authorization header that keys the
// table never shows up in events, /v1/log or the JSONL file, snag log
// prints the tokens, statistics and metrics count, and a rule's TTL
// expiry ends refaults while detection continues.
func TestHTTPRetryAfterChecker(t *testing.T) { testHTTPRetryAfterChecker(t, false) }

// TestHTTPRetryAfterCheckerTLS is TestHTTPRetryAfterChecker on a proxy that
// terminates client TLS: the token stays out of the same places.
func TestHTTPRetryAfterCheckerTLS(t *testing.T) { testHTTPRetryAfterChecker(t, true) }

func testHTTPRetryAfterChecker(t *testing.T, tlsOn bool) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	logFile := filepath.Join(dir, "events.jsonl")
	cfg := httpProxyConfig(11, up.Addr(), `
  - name: limit
    proxy: web
    ttl: 3s
    match: { path: /api }
    actions:
      - abort: { status: 429, body: "slow down", retry_after_s: 30 }
`) + `retry_after:
  source: injected
  key_headers: [Authorization]
  refault: true
log:
  file: ` + logFile + "\n"
	var args []string
	scheme := "http://"
	if tlsOn {
		upLine := "    upstream: " + up.Addr() + "\n"
		cfg = strings.Replace(cfg, upLine, upLine+"    tls: {client: terminate, cert_names: [127.0.0.1]}\n", 1)
		args, scheme = []string{"--ephemeral-ca"}, "https://"
	}
	snag := startSnag(t, cfg, args...)
	base := scheme + snag.Addr("web")
	hc := httpClient(t)
	if tlsOn {
		hc.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: snagCAPool(t, snag)}
	}
	const token = "Bearer sk-INTEGTOKEN"
	auth := map[string]string{"Authorization": token}

	st, body, _, err := get(t, hc, base+"/api", auth)
	if err != nil || st != 429 || string(body) != "slow down" {
		t.Fatalf("first: %d %q %v", st, body, err)
	}
	hits := up.hits.Load()
	st, body, _, err = get(t, hc, base+"/api", auth)
	if err != nil || st != 429 || string(body) != "Too Many Requests\n" {
		t.Fatalf("refault: %d %q %v", st, body, err)
	}
	if up.hits.Load() != hits {
		t.Fatal("refaulted retry reached the upstream")
	}
	// Another token has its own key: its first request is not a retry.
	st, _, _, _ = get(t, hc, base+"/api", map[string]string{"Authorization": "Bearer other"})
	if st != 429 {
		t.Fatalf("other token: %d", st)
	}

	ctx := ctxFor(t, time.Minute)
	// A request's event is published after its response is written, so
	// wait for the events to arrive before checking them.
	var terms []client.Event
	waitFor(t, "three terminal events", func() bool {
		evs, err := snag.Client.Log(ctx, client.LogQuery{Limit: 50, Proxy: "web"})
		if err != nil {
			t.Fatal(err)
		}
		terms = terms[:0]
		for _, e := range evs {
			if e.Kind == "pass" || e.Kind == "fault" {
				terms = append(terms, e)
			}
		}
		return len(terms) >= 3
	})
	if len(terms) != 3 || (terms[0].TLS != nil) != tlsOn {
		t.Fatalf("terminal events %+v", terms)
	}
	if ra := terms[1].RetryAfter; ra == nil || !ra.Violation || !ra.Refaulted || ra.ArmedReqID != terms[0].ReqID {
		t.Fatalf("refault event %+v", terms[1])
	}
	if terms[1].Rule != "_retry_after" || terms[1].Action != "retry_after_refault" {
		t.Fatalf("refault applied %+v", terms[1])
	}
	if ra := terms[2].RetryAfter; ra == nil || ra.Violation || ra.ArmedMS != 30000 {
		t.Fatalf("other token %+v", terms[2])
	}

	out := snag.CLI("log", "--limit", "20")
	if !strings.Contains(out, "retry_after=early:") || !strings.Contains(out, ",refaulted") || !strings.Contains(out, "retry_after=armed:30s") {
		t.Fatalf("snag log:\n%s", out)
	}

	stats, err := snag.Client.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ra := stats.Proxies["web"].RetryAfter; ra.Armed != 2 || ra.Violations != 1 || ra.Refaulted != 1 {
		t.Fatalf("stats %+v", ra)
	}
	if stats.Proxies["web"].FaultsByAction["retry_after_refault"] != 1 || stats.Rules["_retry_after"].Fired != 1 {
		t.Fatalf("refault counters %+v %+v", stats.Proxies["web"].FaultsByAction, stats.Rules["_retry_after"])
	}

	// The rule expires: refaults end, detection continues.
	waitFor(t, "a pass on another path", func() bool {
		st, _, _, err := get(t, hc, base+"/elsewhere", nil)
		return err == nil && st == 200
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		rs, err := snag.Client.Rules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rule did not expire: %+v", rs)
		}
		time.Sleep(50 * time.Millisecond)
	}
	hits = up.hits.Load()
	st, _, _, _ = get(t, hc, base+"/api", auth)
	if st != 200 || up.hits.Load() != hits+1 {
		t.Fatalf("after expiry: %d", st)
	}
	// Before expiry every /api request was faulted, so this is the only
	// /api pass event.
	var after []client.Event
	waitFor(t, "the event of the request after expiry", func() bool {
		evs, err := snag.Client.Log(ctx, client.LogQuery{Limit: 5, Proxy: "web", Kind: "pass"})
		if err != nil {
			t.Fatal(err)
		}
		after = after[:0]
		for _, e := range evs {
			if e.Path == "/api" {
				after = append(after, e)
			}
		}
		return len(after) > 0
	})
	if len(after) != 1 || after[0].RetryAfter == nil || !after[0].RetryAfter.Violation || after[0].RetryAfter.Refaulted {
		t.Fatalf("after expiry %+v", after)
	}

	// The token is never stored or logged.
	raw, _, err := snag.TryCLI("log", "--json", "--limit", "100")
	if err != nil {
		t.Fatal(err)
	}
	snag.Stop()
	file, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	for what, s := range map[string]string{"snag log --json": raw, "JSONL file": string(file), "stderr": snag.Stderr()} {
		if strings.Contains(s, "INTEGTOKEN") {
			t.Errorf("token in %s", what)
		}
	}
	if !strings.Contains(string(file), `"retry_after":{"violation":true`) {
		t.Errorf("JSONL file lacks the retry_after field:\n%s", file)
	}
}

// TestRunRetryAfterExpectation runs snag run with a
// max_retry_after_violations check against a child that retries at once.
func TestRunRetryAfterExpectation(t *testing.T) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, limit string) string {
		cfg := yamlf(`version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: first-429
    proxy: web
    trigger: { first_n: 1 }
    actions:
      - abort: { status: 429, retry_after_s: 30 }
retry_after: {}
expect:
  proxies:
    - { name: web, max_retry_after_violations: %s }
`, up.Addr(), limit)
		p := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name, limit string
		requests    int
		want        int
		verdict     string
	}{
		{"fail", "0", 3, 122, "FAIL"},
		{"pass", "2", 3, 0, "PASS"},
		{"inconclusive", "0", 1, 121, "INCONCLUSIVE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := filepath.Join(dir, tc.name+".json")
			env := append(baseEnv(dir), childEnv+"=http-traffic",
				"SNAG_INTEG_REQUESTS="+strconv.Itoa(tc.requests), "SNAG_INTEG_EXIT=0")
			code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", write(tc.name, tc.limit), "--report", report, "--", self, "-test.run=^$")
			if code != tc.want {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.want, out)
			}
			b, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			var rep struct {
				Proxies map[string]struct {
					RetryAfter struct {
						Violations uint64 `json:"violations"`
					} `json:"retry_after"`
				} `json:"proxies"`
				Rules []struct {
					Name string `json:"name"`
				} `json:"rules"`
				Expectations struct {
					Verdict string `json:"verdict"`
					Checks  []struct {
						ID, Kind, Verdict string
					} `json:"checks"`
				} `json:"expectations"`
			}
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Expectations.Verdict != tc.verdict || len(rep.Expectations.Checks) != 1 ||
				rep.Expectations.Checks[0].ID != "proxy:web:max_retry_after_violations" || rep.Expectations.Checks[0].Kind != "retry_after_violations" {
				t.Fatalf("expectations %+v", rep.Expectations)
			}
			if got, want := rep.Proxies["web"].RetryAfter.Violations, uint64(max(tc.requests-1, 0)); got != want {
				t.Fatalf("violations %d, want %d", got, want)
			}
			for _, r := range rep.Rules {
				if strings.HasPrefix(r.Name, "_") {
					t.Fatalf("report rules list %s", r.Name)
				}
			}
		})
	}
}

// TestValidateRetryAfterReference: snag run refuses (125) an expectation
// on a proxy the retry_after block does not cover.
func TestValidateRetryAfterReference(t *testing.T) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	cfg := httpProxyConfig(1, up.Addr(), "  []\n") + "expect:\n  proxies: [{name: web, max_retry_after_violations: 0}]\n"
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runSnagOnce(t, 30*time.Second, baseEnv(dir), "run", "-c", p, "--", "true")
	if code != 125 || !strings.Contains(out, "not covered by retry_after") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}
