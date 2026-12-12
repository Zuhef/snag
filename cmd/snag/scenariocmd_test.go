package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
	"github.com/zuhef/snag/pkg/client"
)

const scenarioConfig = `version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
rules:
  - {name: r503, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}
  - {name: hdr, proxy: web, enabled: false, actions: [{set_headers: {response: {x-a: "1"}}}]}
  - {name: slowr, proxy: web, actions: [{delay: {ms: 10}}]}
scenarios:
  - name: storm
    description: rain then hail
    phases:
      - {name: calm, duration: 1h, set: {hdr: {actions: [{set_headers: {response: {x-secret: keep-me}}}]}}}
      - {name: rain, enable: [r503]}
  - name: fast
    phases:
      - {name: a, duration: 1s, enable: [slowr]}
      - {name: b, duration: 1s}
`

// startScenarioInstance is startInstance with an OnCommit hook.
func startScenarioInstance(t *testing.T, onCommit func(*rules.Config)) *instance {
	t.Helper()
	cfg, err := rules.Load([]byte(scenarioConfig))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := api.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	in, err := boot(context.Background(), bootOptions{cfg: cfg, listen: "127.0.0.1:0", token: tok, onCommit: onCommit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := in.close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	t.Setenv(client.EnvAPI, in.baseURL())
	t.Setenv(client.EnvToken, tok)
	return in
}

func TestScenarioCommands(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, scenarioConfig)

	out := mustCLI(t, "scenario", "ls")
	for _, want := range []string{"NAME", "DESCRIPTION", "storm", "1h, then until stopped", "rain then hail", "fast", "2s", "idle"} {
		if !strings.Contains(out, want) {
			t.Errorf("scenario ls lacks %q:\n%s", want, out)
		}
	}
	var views []client.ScenarioView
	if err := json.Unmarshal([]byte(mustCLI(t, "scenario", "list", "--json")), &views); err != nil || len(views) != 2 {
		t.Fatalf("ls --json: %v %+v", err, views)
	}

	// get prints the definition as the config holds it (header values
	// included), so it can be sent back with replace.
	got := mustCLI(t, "scenario", "get", "storm")
	if !strings.HasPrefix(got, "# idle\n# rules: hdr, r503\nname: storm\n") || !strings.Contains(got, "keep-me") {
		t.Fatalf("scenario get:\n%s", got)
	}
	file := filepath.Join(t.TempDir(), "storm.yaml")
	if err := os.WriteFile(file, []byte(strings.Replace(got, "rain then hail", "hail", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustCLI(t, "scenario", "replace", "storm", "-f", file); out != "replaced scenario storm (2 phases, 2 rules)\n" {
		t.Fatalf("replace: %q", out)
	}
	if b, _ := json.Marshal(in.eng.Config().Scenarios[0]); !strings.Contains(string(b), `"x-secret":"keep-me"`) || !strings.Contains(string(b), `"description":"hail"`) {
		t.Fatalf("after get and replace: %s", b)
	}
	if r := runCLI(t, "scenario", "replace", "fast", "-f", file); r.code != 1 || !strings.Contains(r.stderr, "name") {
		t.Fatalf("replace with another name: exit %d %q", r.code, r.stderr)
	}

	// add from YAML and JSON, rm with its aliases.
	dir := t.TempDir()
	yml, js := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.json")
	if err := os.WriteFile(yml, []byte("name: extra\nphases:\n  - {name: p, enable: [r503]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(js, []byte(`{"name": "extra2", "phases": [{"name": "p", "duration": "1m"}, {"name": "q", "enable": ["hdr"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustCLI(t, "scenario", "add", "-f", yml); out != "added scenario extra (1 phase, 1 rule)\n" {
		t.Fatalf("add yaml: %q", out)
	}
	if out := mustCLI(t, "scenario", "add", "-f", js); out != "added scenario extra2 (2 phases, 1 rule)\n" {
		t.Fatalf("add json: %q", out)
	}
	if r := runCLI(t, "scenario", "add", "-f", yml); r.code != 1 {
		t.Fatalf("duplicate add: exit %d", r.code)
	}
	if r := runCLI(t, "scenario", "add"); r.code != codeUsage {
		t.Fatalf("add without -f: exit %d", r.code)
	}
	if out := mustCLI(t, "scenario", "delete", "extra", "extra2"); out != "removed scenario extra\nremoved scenario extra2\n" {
		t.Fatalf("rm: %q", out)
	}
	if r := runCLI(t, "scenario", "remove", "extra"); r.code != 1 || !strings.Contains(r.stderr, "scenario extra: ") || !strings.Contains(r.stderr, "scenario not found") {
		t.Fatalf("rm unknown: exit %d %q", r.code, r.stderr)
	}

	// A detached run, seen by status, rule ls/get and log, then stopped.
	out = mustCLI(t, "scenario", "start", "storm", "--detach", "--ttl", "10m")
	if out != "scenario storm started (run 1; 2 phases: 1h, then until stopped; expires in 10m)\n" {
		t.Fatalf("start --detach: %q", out)
	}
	if r := runCLI(t, "scenario", "rm", "storm"); r.code != 1 || !strings.Contains(r.stderr, "running") {
		t.Fatalf("rm while running: exit %d %q", r.code, r.stderr)
	}
	out = mustCLI(t, "scenario", "status")
	if !strings.Contains(out, "SCENARIO  STATE") || !strings.Contains(out, "calm (1/2)  10m0s") {
		t.Fatalf("status:\n%s", out)
	}
	var sums []client.ScenarioSummary
	if err := json.Unmarshal([]byte(mustCLI(t, "scenario", "status", "storm", "--json")), &sums); err != nil || len(sums) != 1 || sums[0].State != scenario.StateRunning {
		t.Fatalf("status --json: %v %+v", err, sums)
	}
	if r := runCLI(t, "scenario", "status", "nope"); r.code != 1 || !strings.Contains(r.stderr, "unknown scenario nope") {
		t.Fatalf("status unknown: exit %d %q", r.code, r.stderr)
	}
	out = mustCLI(t, "rule", "ls")
	if !strings.Contains(out, "off*") || !strings.Contains(out, "* hdr: controlled by scenario storm (phase calm) until it ends; overrides: actions\n") ||
		!strings.Contains(out, "* r503: controlled by scenario storm (phase calm) until it ends\n") || strings.Contains(out, "slowr: controlled") {
		t.Fatalf("rule ls:\n%s", out)
	}
	if out := mustCLI(t, "rule", "get", "hdr"); !strings.HasPrefix(out, "# off now: controlled by scenario storm (phase calm) until it ends; overrides: actions;") ||
		!strings.Contains(out, "x-a:") {
		t.Fatalf("rule get:\n%s", out)
	}
	if out := mustCLI(t, "rule", "get", "slowr"); strings.HasPrefix(out, "#") {
		t.Fatalf("rule get of a rule no scenario holds:\n%s", out)
	}
	if out := mustCLI(t, "scenario", "get", "storm"); !strings.HasPrefix(out, "# running (run 1), phase calm (1/2) since ") || !strings.Contains(out, ", expires at ") {
		t.Fatalf("get while running:\n%s", out)
	}
	if out := mustCLI(t, "log", "--scenario", "storm"); !strings.Contains(out, "scenario storm v") || !strings.Contains(out, "run 1 started") {
		t.Fatalf("log --scenario:\n%s", out)
	}
	if out := mustCLI(t, "log", "--scenario", "fast"); out != "" {
		t.Fatalf("log --scenario fast:\n%s", out)
	}
	if out := mustCLI(t, "scenario", "stop", "storm"); !strings.HasPrefix(out, "scenario storm stopped after ") || !strings.HasSuffix(out, "; 2 rules restored\n") {
		t.Fatalf("stop: %q", out)
	}
	if r := runCLI(t, "scenario", "stop", "storm"); r.code != 1 || !strings.Contains(r.stderr, "not running") {
		t.Fatalf("stop again: exit %d %q", r.code, r.stderr)
	}
	var v client.ScenarioView
	if err := json.Unmarshal([]byte(mustCLI(t, "scenario", "start", "storm", "--detach", "--json")), &v); err != nil || v.Status.Run != 2 {
		t.Fatalf("start --detach --json: %v %+v", err, v.Status)
	}
	if r := runCLI(t, "scenario", "start", "storm", "--detach"); r.code != 1 || !strings.Contains(r.stderr, "scenario is running") {
		t.Fatalf("start twice: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "scenario", "start", "storm", "--ttl", "soon"); r.code != codeUsage {
		t.Fatalf("bad --ttl: exit %d", r.code)
	}
	if r := runCLI(t, "scenario", "start", "nope", "--detach"); r.code != 1 || !strings.Contains(r.stderr, "scenario not found") {
		t.Fatalf("start unknown: exit %d %q", r.code, r.stderr)
	}
	if out := mustCLI(t, "scenario", "get", "storm"); !strings.HasPrefix(out, "# running (run 2)") {
		t.Fatalf("get: %q", out)
	}
	mustCLI(t, "scenario", "stop", "storm")
	if out := mustCLI(t, "scenario", "get", "storm"); !strings.HasPrefix(out, "# ended (run 2): stopped at ") {
		t.Fatalf("get after stop: %q", out)
	}
}

// startForeground runs "snag scenario start" args in the background.
func startForeground(t *testing.T, args ...string) (*syncBuffer, *syncBuffer, <-chan int) {
	t.Helper()
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), append([]string{"scenario", "start"}, args...), strings.NewReader(""), &out, &errb)
	}()
	return &out, &errb, done
}

// exitCode waits for a background command to exit.
func exitCode(t *testing.T, done <-chan int, errb *syncBuffer) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(15 * time.Second):
		t.Fatalf("command did not exit; stderr %q", errb.String())
		return 0
	}
}

func TestScenarioStartForeground(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, scenarioConfig)

	t.Run("completed", func(t *testing.T) {
		out, errb, done := startForeground(t, "fast")
		if code := exitCode(t, done, errb); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
		// The offsets come from the real clock: allow a late transition.
		want := regexp.MustCompile(`^scenario fast started \(run 1; 2 phases: 2s\)\n\+00:00  a \(1/2\)  1s  enable slowr\n\+00:0[12]  b \(2/2\)  1s\nscenario fast completed after [23]s; 1 rule restored\n$`)
		if !want.MatchString(out.String()) {
			t.Fatalf("got\n%s\nwant\n%s", out, want)
		}
	})

	t.Run("json", func(t *testing.T) {
		out, errb, done := startForeground(t, "fast", "--json")
		if code := exitCode(t, done, errb); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var last client.ScenarioView
		for _, l := range lines {
			if err := json.Unmarshal([]byte(l), &last); err != nil {
				t.Fatalf("line %q: %v", l, err)
			}
		}
		if len(lines) != 3 || last.Status.Result != scenario.ResultCompleted || len(last.Status.Phases) != 2 {
			t.Fatalf("%d lines, last %+v", len(lines), last.Status)
		}
	})

	t.Run("signal stops the run", func(t *testing.T) {
		send := fakeSignals(t)
		out, errb, done := startForeground(t, "storm", "--ttl", "1m")
		waitFor(t, out, "+00:00  calm (1/2)  1h\n")
		send(syscall.SIGINT)
		if code := exitCode(t, done, errb); code != 130 {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
		if !strings.Contains(out.String(), "scenario storm stopped after ") || in.eng.ScenarioRunning("storm") {
			t.Fatalf("output:\n%s", out)
		}
	})

	t.Run("panic ends the run with exit 1", func(t *testing.T) {
		out, errb, done := startForeground(t, "storm")
		waitFor(t, out, "calm (1/2)")
		in.eng.SetPanic(true)
		defer in.eng.SetPanic(false)
		if code := exitCode(t, done, errb); code != 1 {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
		if !strings.Contains(out.String(), "scenario storm ended (panic) after ") {
			t.Fatalf("output:\n%s", out)
		}
	})

	t.Run("stopped by another client exits 0", func(t *testing.T) {
		out, errb, done := startForeground(t, "storm")
		waitFor(t, out, "calm (1/2)")
		mustCLI(t, "scenario", "stop", "storm")
		if code := exitCode(t, done, errb); code != 0 || !strings.Contains(out.String(), "scenario storm stopped after ") {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
	})

	t.Run("start errors", func(t *testing.T) {
		mustCLI(t, "scenario", "start", "storm", "--detach")
		defer mustCLI(t, "scenario", "stop", "storm")
		_, errb, done := startForeground(t, "storm")
		if code := exitCode(t, done, errb); code != 1 || !strings.Contains(errb.String(), "scenario is running") {
			t.Fatalf("exit %d %q", code, errb)
		}
	})
}

// TestScenarioStartSecondSignal: when the stop a first signal sent is
// still blocked signalGrace after a second signal, the command exits
// 128+N without waiting.
func TestScenarioStartSecondSignal(t *testing.T) {
	isolateHome(t)
	var block atomic.Bool
	release := make(chan struct{})
	startScenarioInstance(t, func(*rules.Config) {
		if block.Load() {
			<-release
		}
	})
	send := fakeSignals(t)
	forced := make(chan int, 2)
	prevExit, prevGrace := forceExit, signalGrace
	forceExit = func(code int) { forced <- code }
	signalGrace = 50 * time.Millisecond
	t.Cleanup(func() { forceExit, signalGrace = prevExit, prevGrace })

	out, errb, done := startForeground(t, "storm")
	waitFor(t, out, "calm (1/2)")
	block.Store(true)
	send(syscall.SIGINT)
	send(syscall.SIGTERM)
	select {
	case code := <-forced:
		if code != 128+int(syscall.SIGTERM) {
			t.Fatalf("forced exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no forced exit after the second signal")
	}
	block.Store(false)
	close(release)
	if code := exitCode(t, done, errb); code != 130 {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
}

// TestScenarioStartShutdown: a foreground start whose snag shuts down
// exits 1 and says the run ends with it.
func TestScenarioStartShutdown(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, scenarioConfig)
	out, errb, done := startForeground(t, "storm")
	waitFor(t, out, "calm (1/2)")
	if err := in.stopAPI(); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(t, done, errb); code != 1 || !strings.Contains(errb.String(), "snag is shutting down; the run ends with it") {
		t.Fatalf("exit %d %q", code, errb)
	}
}

// TestResultOK pins which results a foreground start exits 0 for.
func TestResultOK(t *testing.T) {
	ok := map[scenario.Result]bool{scenario.ResultCompleted: true, scenario.ResultExpired: true, scenario.ResultStopped: true}
	for _, r := range []scenario.Result{scenario.ResultCompleted, scenario.ResultStopped, scenario.ResultExpired, scenario.ResultPanic,
		scenario.ResultReset, scenario.ResultReplaced, scenario.ResultRemoved, scenario.ResultShutdown, scenario.ResultCommandExited, scenario.ResultError} {
		if resultOK(r) != ok[r] {
			t.Errorf("resultOK(%s) = %v", r, !ok[r])
		}
	}
}

// TestScenarioOutputCleaned feeds names, phases, descriptions, rule notes
// and event attributions with escape and bidi characters from a server and
// checks that no command prints them raw.
func TestScenarioOutputCleaned(t *testing.T) {
	isolateHome(t)
	const evil = "x\u202e\x1b[31m"
	now := rules.NewTimestamp(time.Now())
	def := rules.Scenario{Name: "evil", Description: "d" + evil, Phases: []rules.ScenarioPhase{{Name: "p" + evil, Enable: []string{"r" + evil}}}}
	view := scenario.View{Scenario: def, Managed: []string{"r" + evil},
		Status: scenario.Status{State: scenario.StateRunning, Run: 1, StartedAt: &now,
			Phases: []scenario.PhaseStatus{{Name: "p" + evil, StartedAt: now}}}}
	view.Status.Phase = &view.Status.Phases[0]
	state := client.State{Now: now.Time(), Rules: []client.Rule{{Name: "r" + evil, Proxy: "web"}},
		Scenarios:     []client.ScenarioSummary{{Name: "evil", State: scenario.StateRunning, Phase: "p" + evil, Phases: 1}},
		ScenarioRules: map[string]client.ScenarioRuleState{"r" + evil: {Scenario: "s" + evil, ScenarioPhase: "p" + evil, Overrides: []string{"o" + evil}}}}
	ev := client.Event{Kind: "fault", Proxy: "web", Rule: "r", Action: "abort", Scenario: "s" + evil, ScenarioPhase: "p" + evil}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch r.URL.Path {
		case "/v1/scenarios":
			v = []scenario.View{view}
		case "/v1/scenarios/evil":
			v = view
		case "/v1/config":
			v = rules.Config{Version: 1, Scenarios: []rules.Scenario{def}}
		case "/v1/state":
			v = state
		case "/v1/stats":
			v = client.Snapshot{}
		case "/v1/log":
			v = map[string]any{"events": []client.Event{ev}}
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
	for _, args := range [][]string{{"scenario", "ls"}, {"scenario", "get", "evil"}, {"scenario", "status"}, {"rule", "ls"}, {"log"}} {
		out := mustCLI(t, args...)
		if strings.ContainsAny(out, "\u202e\x1b") || !strings.Contains(out, "x??[31m") {
			t.Errorf("snag %s printed %q", strings.Join(args, " "), out)
		}
	}
	for _, line := range []string{startLine(&view), phaseLine(&view, &view.Status.Phases[0]), endLine(&view)} {
		if strings.ContainsAny(line, "\u202e\x1b") {
			t.Errorf("line %q", line)
		}
	}
}

// The help of the scenario commands states the safety advice, the exit
// statuses and the aliases, and every subcommand has an example.
func TestScenarioHelp(t *testing.T) {
	root := newRootCmd()
	sc, _, err := root.Find([]string{"scenario"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range sc.Commands() {
		if c.Example == "" || c.Short == "" {
			t.Errorf("snag scenario %s has no example or short help", c.Name())
		}
	}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"scenario", "--help"}, []string{"ls", "get", "add", "replace", "rm", "start", "stop", "status"}},
		{[]string{"scenario", "rm", "--help"}, []string{"remove, delete"}},
		{[]string{"scenario", "ls", "--help"}, []string{"list", "REDACTED"}},
		{[]string{"scenario", "start", "--help"}, []string{"always give --ttl with --detach", "exits 128+N",
			"A second signal ends the command 2s later", "0 when the run completed, expired or was stopped",
			"1 when it ended otherwise (panic, reset, replaced, removed, shutdown, error)", "connection to snag was lost"}},
		{[]string{"scenario", "get", "--help"}, []string{"snag scenario replace"}},
		{[]string{"run", "--help"}, []string{"--scenario NAME", "a --scenario that could not start", "ends with result command_exited",
			"How a scenario ended never changes the exit status"}},
		{[]string{"log", "--help"}, []string{"--scenario string"}},
	} {
		flat := strings.Join(strings.Fields(mustCLI(t, tc.args...)), " ")
		for _, w := range tc.want {
			if !strings.Contains(flat, w) {
				t.Errorf("snag %s does not mention %q:\n%s", strings.Join(tc.args, " "), w, flat)
			}
		}
	}
}

// TestScenarioGetReplaceRoundTrip: "snag scenario get" prints tabs and
// format characters of a definition escaped (safe on a terminal), and
// replace reads them back unchanged.
func TestScenarioGetReplaceRoundTrip(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, scenarioConfig)
	const body, hdr = "line1\n\tindented\nzw\u200cnj soft\u00adhyphen \u202e", "v\u200cal"
	def := rules.Scenario{Name: "esc", Phases: []rules.ScenarioPhase{{Name: "p", Enable: []string{"r503"},
		Set: map[string]rules.RuleOverride{"r503": {Actions: []rules.Action{{Abort: &rules.AbortAction{Status: 503, Body: body, Headers: map[string]string{"X-K": hdr}}}}}}}}}
	c, err := client.New(in.baseURL(), os.Getenv(client.EnvToken))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.AddScenario(context.Background(), def); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(in.eng.Config().Scenarios[2])
	got := mustCLI(t, "scenario", "get", "esc")
	if strings.ContainsAny(got, "\t\u200c\u00ad\u202e") {
		t.Fatalf("get printed raw characters:\n%q", got)
	}
	file := filepath.Join(t.TempDir(), "esc.yaml")
	if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "scenario", "replace", "esc", "-f", file)
	if after, _ := json.Marshal(in.eng.Config().Scenarios[2]); string(after) != string(want) {
		t.Fatalf("get then replace changed the definition:\n%s\nwant\n%s", after, want)
	}
}

// TestScenarioAddJSONEscapes: a JSON scenario file is sent as JSON, so
// JSON escapes YAML does not know (\/, surrogate pairs) are accepted.
func TestScenarioAddJSONEscapes(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, scenarioConfig)
	js := filepath.Join(t.TempDir(), "esc.json")
	if err := os.WriteFile(js, []byte(`{"name": "j", "description": "a\/b é 😀", "phases": [{"name": "p"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustCLI(t, "scenario", "add", "-f", js); out != "added scenario j (1 phase, 0 rules)\n" {
		t.Fatalf("add: %q", out)
	}
	mustCLI(t, "scenario", "replace", "j", "-f", js)
	if d := in.eng.Config().Scenarios[2].Description; d != "a/b é \U0001F600" {
		t.Fatalf("description %q", d)
	}
}

// TestScenarioStopEveryName: stop goes on after a name that fails, so a
// scenario named later does not stay running.
func TestScenarioStopEveryName(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, scenarioConfig)
	mustCLI(t, "scenario", "start", "storm", "--detach", "--ttl", "1m")
	r := runCLI(t, "scenario", "stop", "fast", "storm")
	if r.code != 1 || !strings.Contains(r.stderr, "scenario fast: ") || !strings.HasPrefix(r.stdout, "scenario storm stopped after ") {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", r.code, r.stdout, r.stderr)
	}
	if in.eng.ScenarioRunning("storm") {
		t.Fatal("storm still runs")
	}
}

// TestScenarioOldServer: against a server without scenarios, the
// scenario commands say so, and log --scenario filters on its own.
func TestScenarioOldServer(t *testing.T) {
	isolateHome(t)
	evs := []client.Event{{Seq: 1, Kind: "config", Detail: "other"}, {Seq: 2, Kind: "config", Scenario: "s1", Detail: "mine"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/log":
			_ = json.NewEncoder(w).Encode(map[string]any{"events": evs})
		case "/v1/state":
			_ = json.NewEncoder(w).Encode(client.State{})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
	if out := mustCLI(t, "log", "--scenario", "s1"); strings.Contains(out, "other") || !strings.Contains(out, "mine") {
		t.Fatalf("log --scenario:\n%s", out)
	}
	for _, args := range [][]string{{"scenario", "ls"}, {"scenario", "status"}, {"scenario", "stop", "s1"}, {"scenario", "start", "s1", "--detach"}} {
		if r := runCLI(t, args...); r.code != 1 || !strings.Contains(r.stderr, "does not support scenarios") {
			t.Errorf("snag %s: exit %d %q", strings.Join(args, " "), r.code, r.stderr)
		}
	}
}
