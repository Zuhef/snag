//go:build integration

package integration

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scenarioCanary is a header value in a phase's set: that neither report
// may contain.
const scenarioCanary = "CANARY-SECRET-123"

// scenarioRunReport is the scenarios section of snag run's JSON report.
type scenarioRunReport struct {
	Scenarios []struct {
		Name    string   `json:"name"`
		Run     uint64   `json:"run"`
		Result  string   `json:"result"`
		EndedAt string   `json:"ended_at"`
		Managed []string `json:"managed"`
		Phases  []struct {
			Name  string `json:"name"`
			Stats *struct {
				Requests uint64            `json:"requests"`
				Faults   uint64            `json:"faults"`
				Rules    map[string]uint64 `json:"rules"`
			} `json:"stats"`
		} `json:"phases"`
	} `json:"scenarios"`
}

// readScenarioReports reads the JSON and JUnit reports in dir written for
// name, checks that neither holds scenarioCanary and that the only test
// case of class snag.scenarios is scenario want, neither failed nor
// skipped, and returns the JSON scenarios.
func readScenarioReports(t *testing.T, dir, name, want string) scenarioRunReport {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	x, err := os.ReadFile(filepath.Join(dir, name+".xml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b)+string(x), scenarioCanary) {
		t.Fatalf("a report holds a header value:\n%s\n%s", b, x)
	}
	var rep scenarioRunReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, b)
	}
	var ju junitSuite
	if err := xml.Unmarshal(x, &ju); err != nil {
		t.Fatalf("JUnit report is not XML: %v\n%s", err, x)
	}
	var got []string
	for _, c := range ju.Cases {
		if c.Classname == "snag.scenarios" {
			if c.Failure != nil || c.Skipped != nil || !strings.Contains(c.SystemOut, "; phases: storm") {
				t.Fatalf("scenario case %+v\n%s", c, x)
			}
			got = append(got, c.Name)
		}
	}
	if strings.Join(got, ",") != want {
		t.Fatalf("scenario cases %v, want %s\n%s", got, want, x)
	}
	return rep
}

// TestRunScenario runs the snag binary with --scenario: the command's
// traffic sees the phase from its first request, a run still active when
// the command exits ends with command_exited, and a run that ended before
// leaves no summary line but its phase-only rule counts for
// --fail-unfired. Both reports list every run with its result, also when a
// later --scenario failed to start, and hold no header value of a set:.
func TestRunScenario(t *testing.T) {
	up := startHTTPUpstream(t)
	cfg := yamlf(`version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: %s}
rules:
  - {name: outage, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: quiet, proxy: web, enabled: false, match: {path: /never}, actions: [{abort: {status: 500}}]}
scenarios:
  - name: down
    phases:
      - name: storm
        enable: [outage]
        set:
          outage: {actions: [{abort: {status: 503, headers: {x-canary: %[2]s}}}, {set_headers: {response: {x-canary: %[2]s}}}]}
          quiet: {match: {path: /never, headers: {x-canary: %[2]s}}}
  - name: blip
    phases:
      - {name: storm, duration: 1s, enable: [outage]}
`, up.Addr(), scenarioCanary)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reports := func(name string) []string {
		return []string{"--report", filepath.Join(dir, name+".json"), "--junit", filepath.Join(dir, name+".xml")}
	}

	t.Run("the command exits while the run is active", func(t *testing.T) {
		env := append(baseEnv(dir), childEnv+"=http-traffic", "SNAG_INTEG_REQUESTS=4", "SNAG_INTEG_EXIT=0")
		args := append(append([]string{"run", "-c", cfgPath}, reports("active")...), "--fail-unfired", "--scenario", "down", "--", self, "-test.run=^$")
		code, out := runSnagOnce(t, 60*time.Second, env, args...)
		if code != 0 || !strings.Contains(out, "child statuses: 200=0 503=4") || !strings.Contains(out, "snag: scenario down ended (command_exited) after ") {
			t.Fatalf("exit %d; output:\n%s", code, out)
		}
		rep := readScenarioReports(t, dir, "active", "down")
		if len(rep.Scenarios) != 1 {
			t.Fatalf("scenarios %+v", rep.Scenarios)
		}
		s := rep.Scenarios[0]
		// The last phase of a run ended by command_exited has its stats.
		if s.Name != "down" || s.Run == 0 || s.Result != "command_exited" || s.EndedAt == "" || strings.Join(s.Managed, ",") != "outage,quiet" ||
			len(s.Phases) != 1 || s.Phases[0].Name != "storm" || s.Phases[0].Stats == nil ||
			s.Phases[0].Stats.Requests != 4 || s.Phases[0].Stats.Faults != 4 || s.Phases[0].Stats.Rules["outage"] != 4 {
			t.Fatalf("scenario %+v", s)
		}
	})

	t.Run("the command outlives the run", func(t *testing.T) {
		args := append(append([]string{"run", "-c", cfgPath}, reports("outlived")...), "--fail-unfired", "--scenario", "blip", "--", "sleep", "2")
		code, out := runSnagOnce(t, 60*time.Second, baseEnv(dir), args...)
		if code != 122 || strings.Contains(out, "scenario blip") || !strings.Contains(out, "unfired:outage") {
			t.Fatalf("exit %d; output:\n%s", code, out)
		}
		rep := readScenarioReports(t, dir, "outlived", "blip")
		if len(rep.Scenarios) != 1 || rep.Scenarios[0].Result != "completed" || rep.Scenarios[0].Phases[0].Stats == nil {
			t.Fatalf("scenarios %+v", rep.Scenarios)
		}
	})

	t.Run("a scenario that cannot start", func(t *testing.T) {
		args := append(append([]string{"run", "-c", cfgPath}, reports("refused")...), "--scenario", "down,blip", "--", "true")
		code, out := runSnagOnce(t, 60*time.Second, baseEnv(dir), args...)
		if code != 125 || !strings.Contains(out, "--scenario blip: ") {
			t.Fatalf("exit %d; output:\n%s", code, out)
		}
		rep := readScenarioReports(t, dir, "refused", "down")
		if len(rep.Scenarios) != 1 || rep.Scenarios[0].Name != "down" || rep.Scenarios[0].Result != "command_exited" {
			t.Fatalf("scenarios %+v", rep.Scenarios)
		}
	})
}
