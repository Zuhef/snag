package main

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// TestEvaluateMockMisses: the count is exact, so FAIL and PASS need no
// sample floor and no traffic is a PASS; requests forwarded upstream are
// not misses; overflowed statistics, a non-http proxy and a proxy in
// neither config are INCONCLUSIVE, unless that proxy counted misses over
// the limit (a proxy the command added and removed).
func TestEvaluateMockMisses(t *testing.T) {
	life := events.Snapshot{Proxies: map[string]events.ProxyStats{
		"clean":   {Requests: 3, Mocked: 3},
		"missed":  {Requests: 4, Mocked: 1, MockMisses: 3},
		"edge":    {Requests: 2, MockMisses: 2},
		"rpc":     {Requests: 9},
		"partial": {Requests: 5, Mocked: 1},
		"gone":    {Requests: 3, MockMisses: 3},
	}}
	exp := &rules.Expect{MinSamples: u64(1000), Proxies: []rules.ProxyExpect{
		{Name: "clean", MaxMockMisses: u64(0)},
		{Name: "missed", MaxMockMisses: u64(2)},
		{Name: "edge", MaxMockMisses: u64(2)},
		{Name: "silent", MaxMockMisses: u64(0)},
		{Name: "rpc", MaxMockMisses: u64(0)},
		{Name: "partial", MaxMockMisses: u64(0)},
		{Name: "typo", MaxMockMisses: u64(0)},
		{Name: "gone", MaxMockMisses: u64(0)},
	}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: life, protocols: map[string]rules.Protocol{
		"clean": rules.ProtocolHTTP, "missed": rules.ProtocolHTTP, "edge": rules.ProtocolHTTP,
		"silent": rules.ProtocolHTTP, "rpc": rules.ProtocolGRPC, "partial": rules.ProtocolHTTP,
	}})
	for _, tc := range []struct {
		id, verdict string
		observed    any
	}{
		{"proxy:clean:max_mock_misses", verdictPass, uint64(0)},
		{"proxy:missed:max_mock_misses", verdictFail, uint64(3)},
		{"proxy:edge:max_mock_misses", verdictPass, uint64(2)},
		{"proxy:silent:max_mock_misses", verdictPass, uint64(0)},
		{"proxy:rpc:max_mock_misses", verdictInconclusive, nil},
		{"proxy:partial:max_mock_misses", verdictPass, uint64(0)},
		{"proxy:typo:max_mock_misses", verdictInconclusive, nil},
		{"proxy:gone:max_mock_misses", verdictFail, uint64(3)},
	} {
		c := checkByID(t, res, tc.id)
		if c.Verdict != tc.verdict || c.Observed != tc.observed || c.Kind != "mock_misses" || c.Target == "" {
			t.Errorf("%s: %+v, want %s observed %v", tc.id, c, tc.verdict, tc.observed)
		}
	}
	c := checkByID(t, res, "proxy:missed:max_mock_misses")
	if c.Limit != uint64(2) || c.Threshold != "mock misses <= 2" || !strings.Contains(c.Detail, "3 mock misses") {
		t.Fatalf("fail check %+v", c)
	}
	if c := checkByID(t, res, "proxy:rpc:max_mock_misses"); !strings.Contains(c.Detail, "not measured for grpc proxies (only http)") {
		t.Fatalf("grpc %+v", c)
	}
	if c := checkByID(t, res, "proxy:typo:max_mock_misses"); !strings.Contains(c.Detail, "protocol unknown") {
		t.Fatalf("typo %+v", c)
	}
	if res.Verdict != verdictFail || runExitCode(0, res) != codeExpectFailed {
		t.Fatalf("verdict %s, exit %d", res.Verdict, runExitCode(0, res))
	}

	// Stats overflow: unknown traffic is INCONCLUSIVE, even with an
	// http protocol.
	over := events.Snapshot{Proxies: map[string]events.ProxyStats{events.OtherKey: {Requests: 1, MockMisses: 1}}}
	res = evaluateExpect(expectInput{expect: &rules.Expect{Proxies: []rules.ProxyExpect{{Name: "gone", MaxMockMisses: u64(5)}}},
		lifetime: over, protocols: map[string]rules.Protocol{"gone": rules.ProtocolHTTP}})
	if c := checkByID(t, res, "proxy:gone:max_mock_misses"); c.Verdict != verdictInconclusive || c.Observed != nil || !strings.Contains(c.Detail, "overflowed") {
		t.Fatalf("overflow %+v", c)
	}
	if runExitCode(0, res) != codeExpectInconclusive {
		t.Fatalf("overflow exit %d", runExitCode(0, res))
	}
}

// TestReportMockMisses: the check is a JUnit case named after its id in
// snag.expect, failing with type expectation.
func TestReportMockMisses(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	st := events.Snapshot{Proxies: map[string]events.ProxyStats{"web": {Requests: 2, Mocked: 1, MockMisses: 1, MockRoutes: map[string]uint64{"a": 1}}}}
	exp := &rules.Expect{Proxies: []rules.ProxyExpect{{Name: "web", MaxMockMisses: u64(0)}}}
	res := evaluateExpect(expectInput{expect: exp, lifetime: st, protocols: map[string]rules.Protocol{"web": rules.ProtocolHTTP}})
	rep := buildReport(reportInput{started: start, finished: start, command: []string{"x"}, exitCode: runExitCode(0, res),
		commandExit: intp(0), snapshot: st, lifetime: st, config: &rules.Config{}, expectations: res})
	x, err := rep.marshalJUnit()
	if err != nil {
		t.Fatal(err)
	}
	var j junitFull
	if err := xml.Unmarshal(x, &j); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range j.Cases {
		if c.Classname == "snag.expect" && c.Name == "proxy:web:max_mock_misses" {
			found = c.Failure != nil && c.Failure.Type == "expectation"
		}
	}
	if !found || rep.ExitCode != codeExpectFailed {
		t.Fatalf("exit %d, junit:\n%s", rep.ExitCode, x)
	}
}

// mockRunConfig is a snag run config with an upstream-less proxy api whose
// route hit answers /hit from hit.json in the files root.
const mockRunConfig = `version: 1
seed: 3
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    mock:
      routes: [{name: hit, match: {path: /hit}, responses: [{body_file: hit.json}]}]
expect:
  proxies: [{name: api, max_mock_misses: 0}]
`

// writeMockConfig writes doc as ci.yaml into a new directory with a
// snag-files directory next to it holding hit.json, and returns the
// config path.
func writeMockConfig(t *testing.T, doc string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "snag-files"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snag-files", "hit.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestRunMockMisses runs snag run on a mocked proxy whose fixture comes
// from the snag-files directory next to the config: answered requests
// pass max_mock_misses (and --fail-unfired, since mock routes are not
// rules); one miss fails it with exit 122.
func TestRunMockMisses(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	cfg := writeMockConfig(t, mockRunConfig)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(requests string) (result, map[string]any, junitFull, string) {
		t.Helper()
		dir := t.TempDir()
		childOut, report, junit := filepath.Join(dir, "child.txt"), filepath.Join(dir, "report.json"), filepath.Join(dir, "junit.xml")
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, childOut)
		t.Setenv(envChildExit, "0")
		t.Setenv(envChildHTTP, requests)
		r := runCLI(t, "run", "-c", cfg, "--fail-unfired", "--report", report, "--junit", junit, "--", self, "-test.run=^$")
		child, _ := os.ReadFile(childOut)
		var rep map[string]any
		if b, err := os.ReadFile(report); err == nil {
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatal(err)
			}
		}
		var j junitFull
		if b, err := os.ReadFile(junit); err == nil {
			if err := xml.Unmarshal(b, &j); err != nil {
				t.Fatal(err)
			}
		}
		return r, rep, j, string(child)
	}
	checks := func(rep map[string]any) []map[string]any {
		ex, _ := rep["expectations"].(map[string]any)
		cs, _ := ex["checks"].([]any)
		var out []map[string]any
		for _, c := range cs {
			out = append(out, c.(map[string]any))
		}
		return out
	}

	r, rep, _, child := run("api:2:/hit")
	if r.code != 0 || !strings.Contains(child, "http=map[200:2]") {
		t.Fatalf("answered: exit %d child %q\n%s", r.code, child, r.stderr)
	}
	cs := checks(rep)
	if len(cs) != 1 || cs[0]["id"] != "proxy:api:max_mock_misses" || cs[0]["verdict"] != verdictPass || cs[0]["observed"] != float64(0) {
		t.Fatalf("checks (no unfired check for mock routes): %v", cs)
	}
	if p, _ := rep["proxies"].(map[string]any)["api"].(map[string]any); p["mocked"] != float64(2) {
		t.Fatalf("proxies.api %v", p)
	}

	r, rep, j, child := run("api:1:/nope")
	if r.code != codeExpectFailed || !strings.Contains(child, "http=map[404:1]") || !strings.Contains(r.stderr, "FAIL proxy:api:max_mock_misses: mock misses <= 0, observed 1") {
		t.Fatalf("missed: exit %d child %q\n%s", r.code, child, r.stderr)
	}
	if cs := checks(rep); len(cs) != 1 || cs[0]["verdict"] != verdictFail || cs[0]["observed"] != float64(1) {
		t.Fatalf("checks %v", cs)
	}
	found := false
	for _, c := range j.Cases {
		found = found || c.Classname == "snag.expect" && c.Name == "proxy:api:max_mock_misses" && c.Failure != nil && c.Failure.Type == "expectation"
	}
	if !found {
		t.Fatalf("junit cases %+v", j.Cases)
	}
}

// TestRunMockExpectRefs: max_mock_misses on a proxy of the file without
// a mock block stops snag run before the command (125), like snag validate.
func TestRunMockExpectRefs(t *testing.T) {
	isolateHome(t)
	cfg := writeMockConfig(t, `version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    mock: {routes: [{name: hit, match: {path: /hit}, responses: [{body: ok}]}]}
  - {name: plain, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
expect:
  proxies: [{name: plain, max_mock_misses: 0}, {name: api, max_mock_misses: 0}]
`)
	const want = "expect.proxies[0].max_mock_misses: proxy has no mock block"
	childOut := filepath.Join(t.TempDir(), "child.txt")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	t.Setenv(envChildExit, "0")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "run", "-c", cfg, "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, want) {
		t.Fatalf("run: exit %d %q", r.code, r.stderr)
	}
	if _, err := os.Stat(childOut); !os.IsNotExist(err) {
		t.Fatalf("the command ran: %v", err)
	}
	if r := runCLI(t, "validate", "-c", cfg); r.code != 1 || !strings.Contains(r.stdout, want) || strings.Contains(r.stdout, "expect.proxies[1]") {
		t.Fatalf("validate: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	// --no-expect skips the block.
	if r := runCLI(t, "run", "-c", cfg, "--no-expect", "--", self, "-test.run=^$"); r.code != 0 {
		t.Fatalf("--no-expect: exit %d %q", r.code, r.stderr)
	}
}
