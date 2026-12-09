//go:build integration

package integration

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// expectReport is the subset of snag run's JSON report the expectation
// tests read.
type expectReport struct {
	ExitCode        int  `json:"exit_code"`
	CommandExitCode *int `json:"command_exit_code"`
	Lifetime        struct {
		Resets uint64 `json:"resets"`
		Rules  map[string]struct {
			Fired uint64 `json:"fired"`
		} `json:"rules"`
	} `json:"lifetime"`
	Expectations *struct {
		Verdict      string `json:"verdict"`
		Inconclusive string `json:"inconclusive"`
		Checks       []struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Verdict string `json:"verdict"`
		} `json:"checks"`
	} `json:"expectations"`
}

// TestRunExpectations runs the real binary with an expect block and checks
// the exit status, the stderr summary and both reports.
func TestRunExpectations(t *testing.T) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	writeCfg := func(name, expect string) string {
		t.Helper()
		cfg := yamlf(`version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: every-other-503
    proxy: web
    trigger: { every_nth: 2 }
    actions:
      - abort: { status: 503 }
  - name: never-fires
    proxy: web
    match: { path: "/nothing-goes-here" }
    actions:
      - delay: { ms: 1 }
`, up.Addr()) + expect
		p := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	passing := writeCfg("pass", `expect:
  rules:
    - { name: every-other-503, action: abort, min_fired: 5, max_fired: 20 }
  proxies:
    - name: web
      min_requests: 20
      max_error_rate: 0
      min_fault_rate: 0.4
      max_fault_rate: 0.6
      max_latency: [{ quantile: 0.99, max_ms: 5000 }]
`)
	failing := writeCfg("fail", `expect:
  rules:
    - { name: every-other-503, min_fired: 1 }
    - { name: never-fires, min_fired: 1 }
`)
	inconclusive := writeCfg("inconclusive", `expect:
  proxies:
    - { name: web, max_error_rate: 0.01 }
`)

	for _, tc := range []struct {
		name      string
		cfg       string
		flags     []string
		requests  int
		childExit int
		want      int
		verdict   string
		stderr    string
	}{
		{name: "pass", cfg: passing, requests: 30, want: 0, verdict: "PASS"},
		{name: "fail", cfg: failing, requests: 10, want: 122, verdict: "FAIL",
			stderr: "FAIL rule:never-fires:fired: fired >= 1, observed 0; rule never fired"},
		{name: "fail-unfired", cfg: writeCfg("plain", ""), flags: []string{"--fail-unfired"}, requests: 10, want: 122, verdict: "FAIL",
			stderr: "FAIL unfired:never-fires"},
		{name: "no-expect", cfg: failing, flags: []string{"--no-expect"}, requests: 10, want: 0},
		{name: "inconclusive", cfg: inconclusive, requests: 5, want: 121, verdict: "INCONCLUSIVE",
			stderr: "snag: expectations INCONCLUSIVE"},
		{name: "inconclusive-pass", cfg: inconclusive, flags: []string{"--inconclusive", "pass"}, requests: 5, want: 0, verdict: "INCONCLUSIVE",
			stderr: "INCONCLUSIVE proxy:web:max_error_rate"},
		{name: "command status wins", cfg: failing, requests: 10, childExit: 7, want: 7, verdict: "FAIL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := filepath.Join(dir, tc.name+".json")
			junit := filepath.Join(dir, tc.name+".xml")
			env := append(baseEnv(dir), childEnv+"=http-traffic",
				"SNAG_INTEG_REQUESTS="+strconv.Itoa(tc.requests), "SNAG_INTEG_EXIT="+strconv.Itoa(tc.childExit))
			args := append([]string{"run", "-c", tc.cfg, "--report", report, "--junit", junit}, tc.flags...)
			args = append(args, "--", self, "-test.run=^$")
			code, out := runSnagOnce(t, 60*time.Second, env, args...)
			if code != tc.want {
				t.Fatalf("snag run exit code %d, want %d; output:\n%s", code, tc.want, out)
			}
			if tc.stderr != "" && !strings.Contains(out, tc.stderr) {
				t.Errorf("output lacks %q:\n%s", tc.stderr, out)
			}
			if (tc.verdict == "" || tc.verdict == "PASS") && strings.Contains(out, "snag: expectations") {
				t.Errorf("a run without failed or inconclusive checks printed a summary:\n%s", out)
			}

			var rep expectReport
			b, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatalf("report is not JSON: %v\n%s", err, b)
			}
			if rep.ExitCode != tc.want {
				t.Errorf("report exit_code %d, want %d", rep.ExitCode, tc.want)
			}
			if rep.CommandExitCode == nil || *rep.CommandExitCode != tc.childExit {
				t.Errorf("report command_exit_code = %v, want %d", rep.CommandExitCode, tc.childExit)
			}
			if rep.Lifetime.Rules["every-other-503"].Fired != uint64(tc.requests/2) {
				t.Errorf("lifetime rules = %+v", rep.Lifetime.Rules)
			}
			if tc.verdict == "" {
				if rep.Expectations != nil {
					t.Errorf("report has expectations without an expect block: %+v", rep.Expectations)
				}
			} else if rep.Expectations == nil || rep.Expectations.Verdict != tc.verdict {
				t.Errorf("report expectations = %+v, want verdict %s", rep.Expectations, tc.verdict)
			}

			var ju struct {
				XMLName xml.Name `xml:"testsuite"`
				Props   []struct {
					Name  string `xml:"name,attr"`
					Value string `xml:"value,attr"`
				} `xml:"properties>property"`
			}
			b, err = os.ReadFile(junit)
			if err != nil {
				t.Fatal(err)
			}
			if err := xml.Unmarshal(b, &ju); err != nil {
				t.Fatalf("JUnit report is not XML: %v\n%s", err, b)
			}
			prop := ""
			for _, p := range ju.Props {
				if p.Name == "expectations" {
					prop = p.Value
				}
			}
			if prop != tc.verdict {
				t.Errorf("JUnit expectations property = %q, want %q", prop, tc.verdict)
			}
		})
	}
}
