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
)

// childScenarioSteps runs the scenario steps of the helper and records
// their outcome in b.
func childScenarioSteps(ctx context.Context, c *client.Client, b *strings.Builder) {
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

// scenarioRunConfig has one rule that only a scenario phase enables, one
// enabled rule that every phase of the same scenario turns off, and a
// second scenario that uses the same rule (it cannot run alongside).
const scenarioRunConfig = expectProxies + `rules:
  - {name: phase-only, proxy: api, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: masked, proxy: api, match: {path: /never}, actions: [{abort: {status: 500}}]}
scenarios:
  - name: brownout
    phases:
      - {name: storm, enable: [phase-only], set: {masked: {trigger: {percent: 50}}}}
  - name: rival
    phases:
      - {name: only, enable: [phase-only]}
`

// TestRunScenario covers snag run --scenario: the run is in force before
// the command starts, a rule only a phase enables counts for
// --fail-unfired, a rule every phase turns off does not (not even through
// the rollback when the command exits), and a run still active at exit
// ends with command_exited before the reports.
func TestRunScenario(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	up := startHTTPUpstream(t)
	t.Setenv(envChildPanic, "")
	t.Setenv(envChildScenarios, "1")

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
	})

	t.Run("phase-only rule that fired passes", func(t *testing.T) {
		r := runWithExpect(t, up, scenarioRunConfig, []string{"--fail-unfired", "--scenario", "brownout"}, map[string]string{envChildHTTP: "api:2:/x"})
		if r.code != 0 || !strings.Contains(r.child, "http=map[503:2]") {
			t.Fatalf("exit %d\nchild %s\nstderr %s", r.code, r.child, r.stderr)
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
			// The run that did start was ended before the engine closed.
			if strings.HasPrefix(tc.flag, "brownout,") && !strings.Contains(r.stderr, "snag: scenario brownout ended (command_exited)") {
				t.Fatalf("%s: first run not ended:\n%s", tc.flag, r.stderr)
			}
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
