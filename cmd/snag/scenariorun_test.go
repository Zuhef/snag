package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
	"github.com/zuhef/snag/pkg/client"
)

// Scenario steps of the child helper, run after the other steps.
const (
	envChildScenarios = "SNAG_TEST_CHILD_SCENARIOS" // non-empty: record "scenario=NAME:STATE:PHASE" of every scenario
	envChildPanic     = "SNAG_TEST_CHILD_PANIC"     // non-empty: turn panic mode on
	envChildStart     = "SNAG_TEST_CHILD_START"     // "a,-a,b": start a, stop a, start b through the API
)

// childScenarioSteps runs the scenario steps of the helper and records
// their outcome in b.
func childScenarioSteps(ctx context.Context, c *client.Client, b *strings.Builder) {
	for name := range strings.SplitSeq(os.Getenv(envChildStart), ",") {
		var err error
		switch {
		case name == "":
			continue
		case strings.HasPrefix(name, "-"):
			_, err = c.StopScenario(ctx, name[1:])
		default:
			_, err = c.StartScenario(ctx, name, client.StartScenarioOptions{})
		}
		if err != nil {
			fmt.Fprintf(b, "error=%v\n", err)
			return
		}
	}
	if os.Getenv(envChildScenarios) != "" {
		st, err := c.State(ctx)
		if err != nil {
			fmt.Fprintf(b, "error=%v\n", err)
			return
		}
		for _, s := range st.Scenarios {
			fmt.Fprintf(b, "scenario=%s:%s:%s\n", s.Name, s.State, s.Phase)
		}
	}
	if os.Getenv(envChildPanic) != "" {
		if _, err := c.SetPanic(ctx, true); err != nil {
			fmt.Fprintf(b, "error=%v\n", err)
		} else {
			b.WriteString("panic=ok\n")
		}
	}
}

// scenarioCanary is a header value in a phase's set: that neither report
// may contain.
const scenarioCanary = "CANARY-SECRET-123"

// scenarioRunConfig has one rule that only a scenario phase enables, one
// enabled rule that every phase of the same scenario turns off (its set:
// carries scenarioCanary in match, abort and set_headers headers), and a
// second scenario that uses the same rule (it cannot run alongside).
const scenarioRunConfig = expectProxies + `rules:
  - {name: phase-only, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: masked, proxy: api, match: {path: /never}, actions: [{abort: {status: 500}}]}
scenarios:
  - name: brownout
    phases:
      - name: storm
        enable: [phase-only]
        set:
          masked:
            match: {path: /never, headers: {x-canary: ` + scenarioCanary + `}}
            trigger: {percent: 50}
            actions: [{abort: {status: 500, headers: {x-canary: ` + scenarioCanary + `}}}, {set_headers: {response: {x-canary: ` + scenarioCanary + `}}}]
  - name: rival
    phases:
      - {name: only, enable: [phase-only]}
`

// scenarioResults returns the scenarios of the JSON report and the JUnit
// cases of class snag.scenarios, after checking that both reports were
// written, hold no header value of the config and order the scenario cases
// after the rule cases and before the expectation cases.
func scenarioResults(t *testing.T, r expectRun) ([]map[string]any, []junitTestCase) {
	t.Helper()
	if r.report == nil || len(r.junit.Cases) == 0 {
		t.Fatalf("reports not written\nstderr %s", r.stderr)
	}
	if strings.Contains(r.raw, scenarioCanary) {
		t.Fatalf("a report holds a header value:\n%s", r.raw)
	}
	list, ok := r.report["scenarios"].([]any)
	if !ok {
		t.Fatalf("report scenarios = %#v", r.report["scenarios"])
	}
	entries := make([]map[string]any, len(list))
	for i, e := range list {
		entries[i] = e.(map[string]any)
	}
	var cases []junitTestCase
	order := ""
	for _, c := range r.junit.Cases {
		switch c.Classname {
		case "snag.scenarios":
			cases = append(cases, c)
			if c.Failure != nil || c.Skipped != nil {
				t.Fatalf("scenario case %s failed or skipped", c.Name)
			}
			order += "s"
		case "snag.rules":
			order += "r"
		case "snag.expect":
			order += "e"
		}
	}
	if !regexp.MustCompile(`^r*s*e*$`).MatchString(order) {
		t.Fatalf("JUnit case order %s", order)
	}
	return entries, cases
}

// checkScenarioEntry checks the report entry and the JUnit case of one
// run that entered the phases named, in order, and returns the stats of
// its last phase.
func checkScenarioEntry(t *testing.T, e map[string]any, c junitTestCase, name, result string, managed []string, phases ...string) map[string]any {
	t.Helper()
	run, _ := e["run"].(float64)
	if e["name"] != name || e["result"] != result || run < 1 || e["started_at"] == nil || e["ended_at"] == nil || e["duration_ms"] == nil ||
		fmt.Sprint(e["managed"]) != fmt.Sprint(managed) {
		t.Fatalf("entry %v, want %s %s managed %v", e, name, result, managed)
	}
	for _, k := range []string{"scenario", "status", "effective_rules", "set", "phase"} {
		if _, ok := e[k]; ok {
			t.Fatalf("entry has %s: %v", k, e)
		}
	}
	ps, _ := e["phases"].([]any)
	if len(ps) != len(phases) {
		t.Fatalf("phases %v, want %v", ps, phases)
	}
	var stats map[string]any
	for i, p := range ps {
		pm := p.(map[string]any)
		if pm["name"] != phases[i] || pm["index"] != float64(i) || pm["started_at"] == nil {
			t.Fatalf("phase %d = %v", i, pm)
		}
		stats, _ = pm["stats"].(map[string]any)
	}
	if stats == nil {
		t.Fatalf("no stats for the last phase: %v", e)
	}
	want := fmt.Sprintf("run %d: %s after ", int(run), result)
	if c.Name != name || !strings.HasPrefix(c.SystemOut, want) || !strings.HasSuffix(c.SystemOut, "; phases: "+strings.Join(phases, ", ")) ||
		!regexp.MustCompile(`^\d+\.\d{3}$`).MatchString(c.Time) {
		t.Fatalf("JUnit case %+v, want %q", c, want)
	}
	return stats
}

// TestRunScenario covers snag run --scenario: the run is in force before
// the command starts, a rule only a phase enables counts for
// --fail-unfired, a rule every phase turns off does not (not even through
// the rollback when the command exits), and a run still active at exit
// ends with command_exited before the reports. Both reports list every run
// with its result, also when a later --scenario failed to start, and
// neither holds a header value of a phase's set:.
func TestRunScenario(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	up := startHTTPUpstream(t)
	t.Setenv(envChildPanic, "")
	t.Setenv(envChildScenarios, "1")
	t.Setenv(envChildStart, "")

	t.Run("phase-only rule that never fired fails", func(t *testing.T) {
		r := runWithExpect(t, up, scenarioRunConfig, []string{"--fail-unfired", "--scenario", "brownout"}, nil)
		if r.code != codeExpectFailed {
			t.Fatalf("exit %d, want %d\nstderr %s\nreport %v", r.code, codeExpectFailed, r.stderr, r.report)
		}
		if c := r.check("unfired:phase-only"); c == nil || c["verdict"] != "FAIL" {
			t.Fatalf("unfired:phase-only = %v\nreport %v", c, r.report)
		}
		if c := r.check("unfired:masked"); c != nil {
			t.Fatalf("a rule every phase turned off was tracked: %v", c)
		}
		if !strings.Contains(r.child, "scenario=brownout:running:storm\n") {
			t.Fatalf("the command did not start in the first phase:\n%s", r.child)
		}
		if !strings.Contains(r.stderr, "snag: scenario brownout ended (command_exited) after ") ||
			!strings.Contains(r.stderr, "; 2 rules restored") {
			t.Fatalf("no summary line:\n%s", r.stderr)
		}
		entries, cases := scenarioResults(t, r)
		if len(entries) != 1 || len(cases) != 1 {
			t.Fatalf("scenarios %v\ncases %+v", entries, cases)
		}
		checkScenarioEntry(t, entries[0], cases[0], "brownout", "command_exited", []string{"masked", "phase-only"}, "storm")
	})

	t.Run("phase-only rule that fired passes", func(t *testing.T) {
		r := runWithExpect(t, up, scenarioRunConfig, []string{"--fail-unfired", "--scenario", "brownout"}, map[string]string{envChildHTTP: "api:2:/x"})
		if r.code != 0 || !strings.Contains(r.child, "http=map[503:2]") {
			t.Fatalf("exit %d\nchild %s\nstderr %s", r.code, r.child, r.stderr)
		}
		// The run ended by command_exited has the stats of its last phase.
		entries, cases := scenarioResults(t, r)
		if len(entries) != 1 || len(cases) != 1 {
			t.Fatalf("scenarios %v\ncases %+v", entries, cases)
		}
		st := checkScenarioEntry(t, entries[0], cases[0], "brownout", "command_exited", []string{"masked", "phase-only"}, "storm")
		rules, _ := st["rules"].(map[string]any)
		if st["requests"] != 2.0 || st["faults"] != 2.0 || rules["phase-only"] != 2.0 || rules["masked"] != 0.0 {
			t.Fatalf("last phase stats %v", st)
		}
	})

	t.Run("start failures exit 125 before the command", func(t *testing.T) {
		for _, tc := range []struct{ flag, want string }{
			{"nope", "--scenario nope: unknown scenario"},
			{"brownout,rival", `--scenario rival: scenario "rival" manages rule "phase-only", which running scenario "brownout" manages`},
			{"brownout,brownout", "--scenario brownout: scenario is running"},
		} {
			r := runWithExpect(t, up, scenarioRunConfig, []string{"--scenario", tc.flag}, nil)
			if r.code != codeRunFailure || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("%s: exit %d\nstderr %s", tc.flag, r.code, r.stderr)
			}
			if r.child != "" {
				t.Fatalf("%s: the command ran:\n%s", tc.flag, r.child)
			}
			// The run that did start was ended before the engine closed,
			// and both reports list it.
			entries, cases := scenarioResults(t, r)
			if !strings.HasPrefix(tc.flag, "brownout,") {
				if len(entries) != 0 || len(cases) != 0 {
					t.Fatalf("%s: scenarios %v", tc.flag, entries)
				}
				continue
			}
			if !strings.Contains(r.stderr, "snag: scenario brownout ended (command_exited)") {
				t.Fatalf("%s: first run not ended:\n%s", tc.flag, r.stderr)
			}
			if len(entries) != 1 || len(cases) != 1 {
				t.Fatalf("%s: scenarios %v\ncases %+v", tc.flag, entries, cases)
			}
			checkScenarioEntry(t, entries[0], cases[0], "brownout", "command_exited", []string{"masked", "phase-only"}, "storm")
		}
		for _, flag := range []string{"", "brownout,,rival", " brownout"} {
			if r := runCLI(t, "run", "--scenario", flag, "--", "true"); r.code != codeRunFailure || !strings.Contains(r.stderr, "--scenario: empty or padded scenario name") {
				t.Fatalf("--scenario %q: exit %d %q", flag, r.code, r.stderr)
			}
		}
		if r := runCLI(t, "run", "--scenario", strings.TrimSuffix(strings.Repeat("a,", maxRunScenarios+1), ","), "--", "true"); r.code != codeRunFailure || !strings.Contains(r.stderr, "at most 16") {
			t.Fatalf("17 scenarios: exit %d %q", r.code, r.stderr)
		}
	})

	t.Run("a run that ended before the command has no summary line", func(t *testing.T) {
		cfg := strings.Replace(scenarioRunConfig, "{name: only, enable: [phase-only]}", "{name: only, duration: 1s, enable: [phase-only]}", 1)
		r := runWithExpect(t, up, cfg, []string{"--scenario", "rival"}, map[string]string{envChildSleep: "2s"})
		if r.code != 0 || strings.Contains(r.stderr, "scenario rival") {
			t.Fatalf("exit %d\nstderr %s", r.code, r.stderr)
		}
		// The reports still list it, with the result it ended with.
		entries, cases := scenarioResults(t, r)
		if len(entries) != 1 || len(cases) != 1 {
			t.Fatalf("scenarios %v\ncases %+v", entries, cases)
		}
		checkScenarioEntry(t, entries[0], cases[0], "rival", "completed", []string{"phase-only"}, "only")
	})

	t.Run("runs the command started are listed in config order", func(t *testing.T) {
		cfg := expectProxies + `rules:
  - {name: rz, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: ra, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: rn, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
scenarios:
  - {name: zfirst, phases: [{name: z, enable: [rz]}]}
  - {name: asecond, phases: [{name: a, enable: [ra]}]}
  - {name: never, phases: [{name: n, enable: [rn]}]}
`
		t.Setenv(envChildStart, "asecond,zfirst,-zfirst,zfirst")
		r := runWithExpect(t, up, cfg, []string{"--scenario", "never"}, nil)
		if r.code != 0 {
			t.Fatalf("exit %d\nchild %s\nstderr %s", r.code, r.child, r.stderr)
		}
		entries, cases := scenarioResults(t, r)
		if len(entries) != 3 || len(cases) != 3 {
			t.Fatalf("scenarios %v\ncases %+v", entries, cases)
		}
		for i, w := range []struct {
			name, rule, phase string
			run               float64
		}{{"zfirst", "rz", "z", 4}, {"asecond", "ra", "a", 2}, {"never", "rn", "n", 1}} {
			checkScenarioEntry(t, entries[i], cases[i], w.name, "command_exited", []string{w.rule}, w.phase)
			if entries[i]["run"] != w.run {
				t.Fatalf("%s: run %v, want %v", w.name, entries[i]["run"], w.run)
			}
		}
	})

	t.Run("a run ended by panic mode does not change the exit status", func(t *testing.T) {
		t.Setenv(envChildPanic, "1")
		for _, exit := range []string{"0", "4"} {
			r := runWithExpect(t, up, scenarioRunConfig, []string{"--scenario", "brownout"}, map[string]string{envChildExit: exit})
			if fmt.Sprint(r.code) != exit || !strings.Contains(r.child, "panic=ok") {
				t.Fatalf("exit %d, want %s\nchild %s\nstderr %s", r.code, exit, r.child, r.stderr)
			}
			if strings.Contains(r.stderr, "command_exited") {
				t.Fatalf("a run panic mode ended was ended again:\n%s", r.stderr)
			}
			entries, cases := scenarioResults(t, r)
			if len(entries) != 1 || len(cases) != 1 {
				t.Fatalf("scenarios %v\ncases %+v", entries, cases)
			}
			checkScenarioEntry(t, entries[0], cases[0], "brownout", "panic", []string{"masked", "phase-only"}, "storm")
		}
	})
}

// TestWriteScenarioSummary pins the summary line of each result snag run
// can see, error included (no command can force that one), and that it is
// cleaned for the terminal.
func TestWriteScenarioSummary(t *testing.T) {
	start := rules.NewTimestamp(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	end := rules.NewTimestamp(start.Time().Add(3*time.Minute + 41*time.Second))
	v := func(name string, r scenario.Result) scenario.View {
		return scenario.View{Scenario: rules.Scenario{Name: name}, Managed: []string{"a", "b", "c"},
			Status: scenario.Status{State: scenario.StateEnded, Result: r, StartedAt: &start, EndedAt: &end}}
	}
	var b strings.Builder
	writeScenarioSummary(&b, []scenario.View{v("s1", scenario.ResultCommandExited), v("s2", scenario.ResultError), v("s3\u202e\x1b[31m", scenario.ResultStopped)})
	want := "snag: scenario s1 ended (command_exited) after 3m41s; 3 rules restored\n" +
		"snag: scenario s2 ended (error) after 3m41s; 3 rules restored\n" +
		"snag: scenario s3??[31m stopped after 3m41s; 3 rules restored\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}

// TestEnabledSetArmed checks that addNames records only while armed and
// skips snag's own rules.
func TestEnabledSetArmed(t *testing.T) {
	s := newEnabledSet()
	s.addNames([]string{"before"})
	s.arm(true)
	s.addNames([]string{"a", "_own", "b", "a"})
	s.arm(false)
	s.addNames([]string{"after"})
	if got, overflow := s.list(); strings.Join(got, ",") != "a,b" || overflow {
		t.Fatalf("list %v %v", got, overflow)
	}
}

// TestExampleScenario loads examples/scenario.yaml: it has a scenario, no
// ramp, and snag validate counts it.
func TestExampleScenario(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "scenario.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Scenarios) != 1 || cfg.Scenarios[0].Name != "db-brownout" || len(cfg.Scenarios[0].Phases) != 4 {
		t.Fatalf("scenarios %+v", cfg.Scenarios)
	}
	if out := mustCLI(t, "validate", "-c", path); !strings.Contains(out, "ok (2 proxies, 3 rules, 1 scenario)") {
		t.Fatalf("validate: %q", out)
	}
	// The CI example has a scenario as well.
	ci := filepath.Join("..", "..", "examples", "ci.yaml")
	if out := mustCLI(t, "validate", "-c", ci); !strings.Contains(out, ", 1 scenario)") {
		t.Fatalf("validate %s: %q", ci, out)
	}
}

// TestRunDisarmsAtCommandExit: a phase that begins after the command
// exited, while the API is still shutting down, does not make its rules
// count as enabled for --fail-unfired.
func TestRunDisarmsAtCommandExit(t *testing.T) {
	isolateHome(t)
	up := startHTTPUpstream(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	cfg := expectProxies + `rules:
  - {name: late, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
scenarios:
  - name: s
    phases:
      - {name: a, duration: 1s}
      - {name: b, enable: [late]}
`
	path := filepath.Join(t.TempDir(), "ci.yaml")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(cfg, up)), 0o600); err != nil {
		t.Fatal(err)
	}
	// A request whose body never comes keeps the API's shutdown waiting
	// past the start of phase b.
	conns := make(chan net.Conn, 1)
	go func() {
		for range 500 {
			if c, err := net.Dial("tcp", addr); err == nil {
				fmt.Fprintf(c, "POST /v1/rules HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", addr)
				conns <- c
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		close(conns)
	}()
	// sleep, not the test binary: it exits well before phase b.
	r := runCLI(t, "run", "-c", path, "--api", addr, "--fail-unfired", "--scenario", "s", "--", "sleep", "0.3")
	if c, ok := <-conns; ok {
		_ = c.Close()
	} else {
		t.Fatal("never reached the API")
	}
	// The run lasted past the start of phase b, which began after the command exited.
	if r.code != 0 || !regexp.MustCompile(`scenario s ended \(command_exited\) after [12]s`).MatchString(r.stderr) {
		t.Fatalf("exit %d\nstderr %s", r.code, r.stderr)
	}
}
