//go:build integration

package integration

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// mockConfig is a config with one http proxy "web" carrying mock (YAML
// indented for the mock: key), in front of upstream ("" for none), plus
// rules (YAML list items, already indented) and extra top-level YAML.
func mockConfig(upstream, mock, rules, extra string) string {
	up := ""
	if upstream != "" {
		up = "\n    upstream: " + upstream
	}
	return yamlf(`version: 1
seed: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0%s
    mock:
%s
rules:
%s%s`, up, mock, rules, extra)
}

// writeFixtures writes files (path relative to dir) and returns dir.
func writeFixtures(t testing.TB, dir string, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// startMock starts snag up with cfg and a files root holding files.
func startMock(t testing.TB, cfg string, files map[string]string, args ...string) (*snagProc, string) {
	t.Helper()
	root := writeFixtures(t, t.TempDir(), files)
	return startSnag(t, cfg, append([]string{"--files-root", root}, args...)...), root
}

// terminals returns the pass and fault events of proxy web, oldest first.
func terminals(t testing.TB, snag *snagProc) []client.Event {
	t.Helper()
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Limit: 200, Proxy: "web"})
	if err != nil {
		t.Fatal(err)
	}
	var out []client.Event
	for _, e := range evs {
		if e.Kind == client.KindPass || e.Kind == client.KindFault {
			out = append(out, e)
		}
	}
	return out
}

// getResp performs a GET and returns the response with its body read.
func getResp(t testing.TB, hc *http.Client, url string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: body: %v", url, err)
	}
	return resp, string(b)
}

// TestMockUpstreamless runs a proxy with no upstream: a 503, 503, 200
// sequence whose last answer repeats, a templated reply, a body_file
// served byte for byte and the default unmatched reply, with events,
// statistics and snag log recording each.
func TestMockUpstreamless(t *testing.T) {
	fixture := "\x00\xff{\"id\":1}\n"
	snag, _ := startMock(t, mockConfig("", `      routes:
        - name: flaky
          match: { path: /flaky }
          responses:
            - { status: 503, times: 2 }
            - { status: 200, body: ok }
        - name: echo
          match: { method: GET, path: "/users/*" }
          responses:
            - status: 200
              content_type: application/json
              template: true
              body: '{"path":"{{request.path}}","trace":"{{request.header.x-trace-id}}","hit":{{mock.hit}}}'
        - name: file
          match: { path: /file }
          responses:
            - { content_type: application/octet-stream, body_file: users/1.bin }`, "  []\n", ""),
		map[string]string{"users/1.bin": fixture})
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	for i, want := range []int{503, 503, 200, 200} {
		resp, body := getResp(t, hc, base+"/flaky", nil)
		if resp.StatusCode != want || (want == 200 && body != "ok") {
			t.Fatalf("flaky #%d: %d %q, want %d", i+1, resp.StatusCode, body, want)
		}
	}
	resp, body := getResp(t, hc, base+"/users/42?x=1", map[string]string{"X-Trace-Id": `a"<b`})
	if want := `{"path":"/users/42","trace":"a\u0022\u003cb","hit":1}`; resp.StatusCode != 200 || body != want ||
		resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("template: %d %v %q, want %q", resp.StatusCode, resp.Header, body, want)
	}
	resp, body = getResp(t, hc, base+"/file", nil)
	if resp.StatusCode != 200 || body != fixture || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("body_file: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	resp, body = getResp(t, hc, base+"/nope", nil)
	if resp.StatusCode != 404 || body != "snag: no mock route matched\n" || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("unmatched: %d %v %q", resp.StatusCode, resp.Header, body)
	}

	terms := terminals(t, snag)
	if len(terms) != 7 {
		t.Fatalf("terminal events %+v", terms)
	}
	for i, want := range []struct{ mock, detail string }{
		{"flaky", "mock flaky #1"}, {"flaky", "mock flaky #1"}, {"flaky", "mock flaky #2"}, {"flaky", "mock flaky #2"},
		{"echo", "mock echo #1"}, {"file", "mock file #1"},
	} {
		if e := terms[i]; e.Kind != client.KindPass || e.Mock != want.mock || e.MockMiss || e.Detail != want.detail || e.UpstreamError {
			t.Fatalf("event %d %+v, want mock %s detail %q", i, e, want.mock, want.detail)
		}
	}
	if e := terms[6]; e.Kind != client.KindPass || e.Mock != "" || !e.MockMiss || e.Detail != "mock: no route matched" || e.UpstreamError || e.Status != 404 {
		t.Fatalf("miss event %+v", e)
	}
	stats, err := snag.Client.Stats(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ps := stats.Proxies["web"]
	if ps.Mocked != 6 || ps.MockMisses != 1 || len(ps.MockRoutes) != 3 || ps.MockRoutes["flaky"] != 4 ||
		ps.MockRoutes["echo"] != 1 || ps.MockRoutes["file"] != 1 || ps.RequestsWithErrors != 0 || ps.Faults != 0 {
		t.Fatalf("stats %+v", ps)
	}
	out := snag.CLI("log", "--proxy", "web", "--limit", "50")
	for _, want := range []string{" mock=flaky GET /flaky", " mock=echo GET /users/42", " mock=file GET /file", " mock_miss GET /nope"} {
		if !strings.Contains(out, want) {
			t.Fatalf("snag log lacks %q:\n%s", want, out)
		}
	}
}

// TestMockPartial puts a mock in front of a real upstream without
// blocking: a matched route never reaches the upstream, everything else
// does, and no request counts as a miss.
func TestMockPartial(t *testing.T) {
	up := startHTTPUpstream(t)
	snag, _ := startMock(t, mockConfig(up.Addr(), `      block_unmatched: false
      routes:
        - name: canned
          match: { path: /mocked }
          responses:
            - { status: 201, body: canned }`, "  []\n", ""), nil)
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	hits := up.hits.Load()
	resp, body := getResp(t, hc, base+"/mocked", nil)
	if resp.StatusCode != 201 || body != "canned" || up.hits.Load() != hits {
		t.Fatalf("mocked: %d %q, upstream hits %d -> %d", resp.StatusCode, body, hits, up.hits.Load())
	}
	resp, body = getResp(t, hc, base+"/other", nil)
	if resp.StatusCode != 200 || body != string(jsonBody) || up.hits.Load() != hits+1 {
		t.Fatalf("forwarded: %d %q, upstream hits %d -> %d", resp.StatusCode, body, hits, up.hits.Load())
	}
	terms := terminals(t, snag)
	if len(terms) != 2 || terms[0].Mock != "canned" || terms[1].Mock != "" || terms[1].MockMiss || terms[1].Status != 200 {
		t.Fatalf("events %+v", terms)
	}
	stats, err := snag.Client.Stats(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if ps := stats.Proxies["web"]; ps.Mocked != 1 || ps.MockMisses != 0 || ps.Requests != 2 {
		t.Fatalf("stats %+v", ps)
	}
}

// TestMockSSE serves a recorded event stream from a body_file and runs
// the stream actions on it: sse_truncate cuts after 3 events, sse_error
// injects the Anthropic error event after 2.
func TestMockSSE(t *testing.T) {
	stream := events(0, 6) + "data: [DONE]\n\n"
	snag, _ := startMock(t, mockConfig("", `      routes:
        - name: recorded
          match: { path: "/s/*" }
          responses:
            - { content_type: text/event-stream, body_file: stream.txt }`, `
  - name: cut
    proxy: web
    match: { path: /s/trunc }
    actions:
      - sse_truncate: { after_events: 3 }
  - name: err
    proxy: web
    match: { path: /s/err }
    actions:
      - sse_error: { provider: anthropic, after_events: 2 }
`, ""), map[string]string{"stream.txt": stream})
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)

	resp, body, err := streamEvents(t, hc, base+"/s/plain")
	if err != nil || body != stream {
		t.Fatalf("untouched stream: %v %q", err, body)
	}
	resp, body, err = streamEvents(t, hc, base+"/s/trunc")
	if !errors.Is(err, io.ErrUnexpectedEOF) || body != events(0, 3) || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("truncated: %v %v %q", err, resp.Header, body)
	}
	ev := nthTerminal(t, snag, 2)
	if ev.Kind != client.KindFault || ev.Mock != "recorded" || ev.SSE == nil ||
		*ev.SSE != (client.SSEInfo{EventsIn: 3, EventsOut: 3, Cut: "events", End: "abort"}) {
		t.Fatalf("truncate event %+v sse %+v", ev, ev.SSE)
	}
	resp, body, err = streamEvents(t, hc, base+"/s/err")
	want := events(0, 2) + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
	if err != nil || body != want || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("error injected: %v %v\n%q\nwant %q", err, resp.Header, body, want)
	}
	ev = nthTerminal(t, snag, 3)
	if ev.Kind != client.KindFault || ev.Mock != "recorded" || ev.SSE == nil ||
		*ev.SSE != (client.SSEInfo{EventsIn: 2, EventsOut: 3, ErrorInjected: "anthropic/overloaded_error", Cut: "error", End: "clean"}) {
		t.Fatalf("error event %+v sse %+v", ev, ev.SSE)
	}
}

// TestMockRetryAfter: a mocked 503 with Retry-After arms the checker when
// any response may arm it, so an immediate retry is a violation; with
// source injected it arms nothing and the retry is never refaulted.
func TestMockRetryAfter(t *testing.T) {
	routes := `      routes:
        - name: busy
          match: { path: /ra }
          responses:
            - { status: 503, headers: { Retry-After: "30" } }
            - { status: 200, body: ok }`
	for _, tc := range []struct {
		name, block string
		armed       bool
	}{
		{"any", "retry_after: { source: any }\n", true},
		{"injected", "retry_after: { source: injected, refault: true }\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snag, _ := startMock(t, mockConfig("", routes, "  []\n", tc.block), nil)
			base := "http://" + snag.Addr("web")
			hc := httpClient(t)
			// Back to back: the retry lands well inside the 30 s window.
			first, _ := getResp(t, hc, base+"/ra", nil)
			second, body := getResp(t, hc, base+"/ra", nil)
			if first.StatusCode != 503 || first.Header.Get("Retry-After") != "30" || second.StatusCode != 200 || body != "ok" {
				t.Fatalf("statuses %d (%q) then %d %q", first.StatusCode, first.Header.Get("Retry-After"), second.StatusCode, body)
			}
			terms := terminals(t, snag)
			if len(terms) != 2 || terms[0].Mock != "busy" || terms[1].Mock != "busy" || terms[1].Detail != "mock busy #2" {
				t.Fatalf("events %+v", terms)
			}
			ra0, ra1 := terms[0].RetryAfter, terms[1].RetryAfter
			if tc.armed {
				if ra0 == nil || ra0.ArmedMS != 30000 || ra1 == nil || !ra1.Violation || ra1.Refaulted || ra1.ArmedReqID != terms[0].ReqID {
					t.Fatalf("retry_after %+v then %+v", ra0, ra1)
				}
			} else if ra0 != nil || ra1 != nil {
				t.Fatalf("armed from a mock with source injected: %+v then %+v", ra0, ra1)
			}
			stats, err := snag.Client.Stats(ctxFor(t, 10*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			ra := stats.Proxies["web"].RetryAfter
			if want := map[bool]uint64{true: 1}[tc.armed]; ra.Armed != want || ra.Violations != want || ra.Refaulted != 0 {
				t.Fatalf("retry_after stats %+v", ra)
			}
		})
	}
}

// TestMockDeterminism: two processes with --seed 7 corrupt a mocked body
// the same way and serve the same response of the sequence to each
// request.
func TestMockDeterminism(t *testing.T) {
	fixtures := map[string]string{
		"a.txt": strings.Repeat("abcdefghij", 60),
		"b.txt": strings.Repeat("ABCDEFGHIJ", 60),
	}
	cfg := mockConfig("", `      routes:
        - name: c
          match: { path: /c }
          responses:
            - { times: 2, body_file: a.txt }
            - { body_file: b.txt }`, `
  - name: corrupt
    proxy: web
    actions:
      - corrupt_body: { percent_bytes: 10 }
`, "")
	idx := regexp.MustCompile(`^mock c #(\d+)`)
	run := func() (bodies, indexes []string) {
		snag, _ := startMock(t, cfg, fixtures, "--seed", "7")
		defer snag.Stop()
		hc := httpClient(t)
		for range 5 {
			_, body := getResp(t, hc, "http://"+snag.Addr("web")+"/c", nil)
			bodies = append(bodies, body)
		}
		for _, e := range terminals(t, snag) {
			m := idx.FindStringSubmatch(e.Detail)
			if m == nil || e.Kind != client.KindFault {
				t.Fatalf("event %+v", e)
			}
			indexes = append(indexes, m[1])
		}
		return bodies, indexes
	}
	bodiesA, indexesA := run()
	bodiesB, indexesB := run()
	if got := strings.Join(indexesA, ","); got != "1,1,2,2,2" || got != strings.Join(indexesB, ",") {
		t.Fatalf("response indexes %v and %v", indexesA, indexesB)
	}
	for k := range bodiesA {
		orig := fixtures["a.txt"]
		if k >= 2 {
			orig = fixtures["b.txt"]
		}
		if bodiesA[k] != bodiesB[k] {
			t.Fatalf("request %d: same seed, different bodies:\n%q\n%q", k, bodiesA[k], bodiesB[k])
		}
		if bodiesA[k] == orig || len(bodiesA[k]) != len(orig) {
			t.Fatalf("request %d: body not corrupted in place: %q", k, bodiesA[k])
		}
	}
}

// TestMockFilesSecurity: a config whose body_file escapes the files root,
// follows a symlink out of it, names a HAR file or is absolute is refused
// with 422 at the field, without leaking the target, and the previous
// config keeps serving with its sequence position. A files root that is
// the home directory stops snag up (exit 1) and snag run (125) before the
// command starts.
func TestMockFilesSecurity(t *testing.T) {
	const secret = "TOPSECRET-7d1f"
	outside := writeFixtures(t, t.TempDir(), map[string]string{"secret.txt": secret})
	snag, root := startMock(t, mockConfig("", `      routes:
        - name: f
          match: { path: /f }
          responses:
            - { status: 200, body_file: good.txt }
            - { status: 201, body_file: good.txt }`, "  []\n", ""),
		map[string]string{"good.txt": "good", "other.txt": "other", "x.har": "{}"})
	writeFixtures(t, filepath.Dir(root), map[string]string{"secret": secret})
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)
	if resp, body := getResp(t, hc, base+"/f", nil); resp.StatusCode != 200 || body != "good" {
		t.Fatalf("before: %d %q", resp.StatusCode, body)
	}
	ctx := ctxFor(t, 30*time.Second)
	put := func(file string) (int, string) {
		cfg, err := snag.Client.Config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Proxies[0].Mock.Routes[0].Responses[0].BodyFile = file
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		st, _, body := apiRequest(t, snag, http.MethodPut, "/v1/config",
			map[string]string{"Authorization": "Bearer " + snag.Token, "Content-Type": "application/json"}, string(b))
		return st, body
	}
	const field = "proxies[0].mock.routes[0].responses[0].body_file"
	for _, tc := range []struct{ file, msg, also string }{
		{"../secret", "must be a relative path inside the files root", ""},
		{"link.txt", "cannot read: ", "path escapes"},
		{"x.har", "HAR files are never served", ""},
		{filepath.Join(outside, "secret.txt"), "must be a relative path inside the files root", ""},
	} {
		bad := tc.file
		st, body := put(bad)
		if st != 422 || !strings.Contains(body, `{"field":"`+field+`","error":"`+tc.msg) || !strings.Contains(body, tc.also) ||
			strings.Contains(body, secret) || strings.Contains(body, outside) {
			t.Fatalf("body_file %q: %d %s", bad, st, body)
		}
		cfg, err := snag.Client.Config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Proxies[0].Mock.Routes[0].Responses[0].BodyFile; got != "good.txt" {
			t.Fatalf("after %q the config holds %q", bad, got)
		}
	}
	if resp, body := getResp(t, hc, base+"/f", nil); resp.StatusCode != 201 || body != "good" {
		t.Fatalf("previous config after refusals: %d %q", resp.StatusCode, body)
	}
	if st, body := put("other.txt"); st != 200 {
		t.Fatalf("valid body_file: %d %s", st, body)
	}
	if resp, body := getResp(t, hc, base+"/f", nil); resp.StatusCode != 200 || body != "other" {
		t.Fatalf("after a valid apply: %d %q", resp.StatusCode, body)
	}

	home := t.TempDir()
	cfgPath := filepath.Join(home, "snag.yaml")
	writeFixtures(t, home, map[string]string{"snag.yaml": mockConfig("", `      routes:
        - name: f
          responses: [{ status: 204 }]`, "  []\n", "")})
	const refusal = "must not be the home directory or contain it"
	code, out := runSnagOnce(t, 30*time.Second, baseEnv(home), "up", "-c", cfgPath, "--api", "127.0.0.1:0", "--no-ui", "--files-root", home)
	if code != 1 || !strings.Contains(out, refusal) {
		t.Fatalf("snag up with the home directory as files root: exit %d\n%s", code, out)
	}
	marker := filepath.Join(home, "ran")
	code, out = runSnagOnce(t, 30*time.Second, baseEnv(home), "run", "-c", cfgPath, "--files-root", home, "--", "touch", marker)
	if code != 125 || !strings.Contains(out, refusal) {
		t.Fatalf("snag run with the home directory as files root: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the command ran: %v", err)
	}
}

// TestMockValidateFiles: snag validate -c reads every body_file and fails
// on a missing one; --no-files checks the file alone.
func TestMockValidateFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "snag-files"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "snag.yaml")
	writeFixtures(t, dir, map[string]string{"snag.yaml": mockConfig("", `      routes:
        - name: f
          responses: [{ body_file: missing.json }]`, "  []\n", "")})
	code, out := runSnagOnce(t, 30*time.Second, baseEnv(dir), "validate", "-c", cfgPath)
	if code != 1 || !strings.Contains(out, "proxies[0].mock.routes[0].responses[0].body_file: cannot read") {
		t.Fatalf("missing fixture: exit %d\n%s", code, out)
	}
	code, out = runSnagOnce(t, 30*time.Second, baseEnv(dir), "validate", "-c", cfgPath, "--no-files")
	if code != 0 {
		t.Fatalf("--no-files: exit %d\n%s", code, out)
	}
}

// TestMockRunMisses runs snag run with max_mock_misses: 0 against a child
// whose one request no route matches: exit 122, and the report counts the
// miss.
func TestMockRunMisses(t *testing.T) {
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "snag.yaml")
	writeFixtures(t, dir, map[string]string{"snag.yaml": mockConfig("", `      routes:
        - name: other
          match: { path: /other }
          responses: [{ status: 200 }]`, "  []\n", "expect:\n  proxies:\n    - { name: web, max_mock_misses: 0 }\n")})
	report := filepath.Join(dir, "report.json")
	env := append(baseEnv(dir), childEnv+"=http-traffic", "SNAG_INTEG_REQUESTS=1", "SNAG_INTEG_EXIT=0")
	code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", cfgPath, "--report", report, "--", self, "-test.run=^$")
	if code != 122 {
		t.Fatalf("exit %d, want 122:\n%s", code, out)
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Proxies map[string]struct {
			Requests   uint64 `json:"requests"`
			Mocked     uint64 `json:"mocked"`
			MockMisses uint64 `json:"mock_misses"`
		} `json:"proxies"`
		Expectations struct {
			Verdict string `json:"verdict"`
			Checks  []struct {
				ID, Kind, Verdict string
				Observed          json.Number
			} `json:"checks"`
		} `json:"expectations"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if p := rep.Proxies["web"]; p.Requests != 1 || p.Mocked != 0 || p.MockMisses != 1 {
		t.Fatalf("report proxies %+v", rep.Proxies)
	}
	c := rep.Expectations.Checks
	if rep.Expectations.Verdict != "FAIL" || len(c) != 1 || c[0].ID != "proxy:web:max_mock_misses" ||
		c[0].Kind != "mock_misses" || c[0].Verdict != "FAIL" || c[0].Observed.String() != "1" {
		t.Fatalf("expectations %+v", rep.Expectations)
	}
}

// TestMockAPIRoute adds a route answering from a body_file over the mock
// API: it is served at once; a body_file that escapes the files root (a
// link to a file that exists included) is a 422 at the field that shows
// none of it, and the routes in force keep answering; the state
// summarizes the block and names the files root.
func TestMockAPIRoute(t *testing.T) {
	snag, root := startMock(t, mockConfig("", `      routes:
        - { name: a, match: { path: /a }, responses: [{ body: A }] }`, "  []\n", ""),
		map[string]string{"b.json": `{"b":1}`})
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + snag.Token, "Content-Type": "application/json"}
	post := func(name, file string) (int, string) {
		st, _, body := apiRequest(t, snag, http.MethodPost, "/v1/proxies/web/mock/routes?before=a", hdr,
			`{"name":"`+name+`","match":{"path":"/`+name+`"},"responses":[{"content_type":"application/json","body_file":"`+file+`"}]}`)
		return st, body
	}
	if st, body := post("b", "b.json"); st != 201 || !strings.Contains(body, `"body_file":"b.json"`) {
		t.Fatalf("add b: %d %s", st, body)
	}
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)
	for _, bad := range []string{"../x.json", "link.txt", "c.har", "/etc/passwd"} {
		if st, body := post("c", bad); st != 422 || !strings.Contains(body, `"field":"responses[0].body_file"`) || strings.Contains(body, "TOPSECRET") {
			t.Fatalf("body_file %q: %d %s", bad, st, body)
		}
	}
	// The link's target exists: only confinement refuses it.
	if st, body := post("c", "link.txt"); !strings.Contains(body, "escapes") {
		t.Fatalf("body_file link.txt: %d %s", st, body)
	}
	if resp, body := getResp(t, hc, base+"/c", nil); resp.StatusCode != 404 || strings.Contains(body, "TOPSECRET") {
		t.Fatalf("/c: %d %q", resp.StatusCode, body)
	}
	if resp, body := getResp(t, hc, base+"/b", nil); resp.StatusCode != 200 || body != `{"b":1}` {
		t.Fatalf("/b: %d %q", resp.StatusCode, body)
	}
	if resp, body := getResp(t, hc, base+"/a", nil); resp.StatusCode != 200 || body != "A" {
		t.Fatalf("/a: %d %q", resp.StatusCode, body)
	}
	st, _, body := apiRequest(t, snag, http.MethodGet, "/v1/state", hdr, "")
	var state struct {
		FilesRoot string `json:"files_root"`
		Proxies   []struct {
			Mock   json.RawMessage `json:"mock"`
			Status struct {
				Mock json.RawMessage `json:"mock"`
			} `json:"status"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(body), &state); st != 200 || err != nil {
		t.Fatalf("state: %d %v %s", st, err, body)
	}
	if state.FilesRoot == "" || filepath.Base(state.FilesRoot) != filepath.Base(root) || state.Proxies[0].Mock != nil ||
		string(state.Proxies[0].Status.Mock) != `{"routes":2,"enabled_routes":2,"block_unmatched":true,"upstream_less":true}` {
		t.Fatalf("state: %s", body)
	}
}

// TestMockAPIClient drives the mock endpoints through the Go client
// against the built binary: a route added over the API serves at once; a
// PATCH restarts its sequence; a disabled route misses and keeps its hits;
// a reset restarts the sequence without a new version; a reload serves a
// rewritten fixture under a new version; a body_file outside the root is
// a 422 at its field while the earlier routes keep serving.
func TestMockAPIClient(t *testing.T) {
	snag, root := startMock(t, mockConfig("", `      routes:
        - { name: a, match: { path: /a }, responses: [{ body: A1 }, { body: A2 }] }`, "  []\n", ""),
		map[string]string{"f.json": `{"v":1}`})
	if err := os.WriteFile(filepath.Join(filepath.Dir(root), "secret"), []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(t, 30*time.Second)
	c := snag.Client
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)
	expect := func(path string, code int, want string) {
		t.Helper()
		if resp, body := getResp(t, hc, base+path, nil); resp.StatusCode != code || body != want {
			t.Fatalf("%s: %d %q, want %d %q", path, resp.StatusCode, body, code, want)
		}
	}
	version := func() uint64 {
		t.Helper()
		st, err := c.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.Version
	}

	f := client.MockRoute{Name: "f", Enabled: true, Match: client.Match{Path: "/f"}, Responses: []client.MockResponse{{BodyFile: "f.json"}}}
	if _, err := c.AddMockRoute(ctx, "web", f); err != nil {
		t.Fatal(err)
	}
	expect("/f", 200, `{"v":1}`)
	expect("/a", 200, "A1")
	expect("/a", 200, "A2")
	if _, err := c.PatchMockRoute(ctx, "web", "a", map[string]any{"responses": []any{map[string]any{"body": "P1"}, map[string]any{"body": "P2"}}}); err != nil {
		t.Fatal(err)
	}
	expect("/a", 200, "P1")
	if _, err := c.DisableMockRoute(ctx, "web", "a"); err != nil {
		t.Fatal(err)
	}
	expect("/a", 404, "snag: no mock route matched\n")
	if _, err := c.EnableMockRoute(ctx, "web", "a"); err != nil {
		t.Fatal(err)
	}
	expect("/a", 200, "P2")

	ver := version()
	if got, err := c.ResetMock(ctx, "web"); err != nil || got != ver || version() != ver {
		t.Fatalf("reset: %d %v, version %d before", got, err, ver)
	}
	expect("/a", 200, "P1")

	if err := os.WriteFile(filepath.Join(root, "f.json"), []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("/f", 200, `{"v":1}`)
	if got, err := c.ReloadMock(ctx, "web"); err != nil || got != ver+1 || version() != ver+1 {
		t.Fatalf("reload: %d %v, version %d before", got, err, ver)
	}
	expect("/f", 200, `{"v":2}`)

	bad := client.MockRoute{Name: "x", Enabled: true, Match: client.Match{Path: "/x"}, Responses: []client.MockResponse{{BodyFile: "../secret"}}}
	_, err := c.AddMockRoute(ctx, "web", bad)
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity || ae.Field != "responses[0].body_file" || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("body_file ../secret: %v", err)
	}
	if version() != ver+1 {
		t.Fatal("a refused route changed the version")
	}
	expect("/f", 200, `{"v":2}`)
	expect("/a", 200, "P2")
	expect("/x", 404, "snag: no mock route matched\n")
}

// TestMockCLI drives snag mock through the built binary: add (flags and a
// file), ls, off/on, set, reset, reload, export, import and rm, checking
// what the proxy serves after each step.
func TestMockCLI(t *testing.T) {
	snag, root := startMock(t, mockConfig("", `      routes:
        - { name: a, match: { path: /a }, responses: [{ body: A1 }, { body: A2 }] }`, "  []\n", ""),
		map[string]string{"f.json": `{"v":1}`})
	base := "http://" + snag.Addr("web")
	hc := httpClient(t)
	expect := func(path string, code int, want string) {
		t.Helper()
		if resp, body := getResp(t, hc, base+path, nil); resp.StatusCode != code || body != want {
			t.Fatalf("%s: %d %q, want %d %q", path, resp.StatusCode, body, code, want)
		}
	}
	mock := func(args ...string) string {
		t.Helper()
		return snag.CLI(append([]string{"mock", args[0], "--proxy", "web"}, args[1:]...)...)
	}

	if out := mock("add", "--name", "f", "--path", "/f", "--body-file", "f.json", "--content-type", "application/json", "--before", "a"); !strings.Contains(out, "added mock route f on web: on") {
		t.Fatalf("add: %q", out)
	}
	expect("/f", 200, `{"v":1}`)
	expect("/a", 200, "A1")
	ls := mock("ls")
	if !regexp.MustCompile(`(?m)^f +on +/f +1 +1 +1$`).MatchString(ls) || !regexp.MustCompile(`(?m)^a +on +/a +2 +1 +2$`).MatchString(ls) ||
		!strings.Contains(ls, "files root: "+root) {
		t.Fatalf("ls:\n%s", ls)
	}

	mock("off", "a")
	expect("/a", 404, "snag: no mock route matched\n")
	mock("on", "a")
	expect("/a", 200, "A2")
	mock("set", "a", "responses[1].body=S2", "responses[1].status=201")
	expect("/a", 200, "A1")
	expect("/a", 201, "S2")
	if out := mock("reset"); !strings.HasPrefix(out, "mock web: sequences restarted (version ") {
		t.Fatalf("reset: %q", out)
	}
	expect("/a", 200, "A1")

	if err := os.WriteFile(filepath.Join(root, "f.json"), []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("/f", 200, `{"v":1}`)
	mock("reload")
	expect("/f", 200, `{"v":2}`)

	file := filepath.Join(t.TempDir(), "web.yaml")
	mock("export", "-o", file)
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), "body_file: f.json") || strings.Contains(string(data), "hits") {
		t.Fatalf("export: %v\n%s", err, data)
	}
	mock("rm", "f", "a")
	expect("/a", 404, "snag: no mock route matched\n")
	if out := mock("import", "-f", file); !strings.Contains(out, "(2 routes)") {
		t.Fatalf("import: %q", out)
	}
	expect("/f", 200, `{"v":2}`)
	expect("/a", 200, "A1")
	if _, errOut, err := snag.TryCLI("mock", "rm", "--proxy", "web", "nope"); exitCode(err) != 1 || !strings.Contains(errOut, "mock route nope") {
		t.Fatalf("rm nope: %v %q", err, errOut)
	}
}
