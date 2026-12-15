package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

func TestReportJUnitEscaping(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cfg := &rules.Config{Rules: []rules.Rule{{Name: "a", Proxy: "p"}, {Name: "b", Proxy: "p"}}}
	snap := events.Snapshot{
		Rules: map[string]events.RuleStats{
			"a":    {Fired: 3, ByAction: map[string]uint64{"latency": 2, "bandwidth": 1}},
			"gone": {Fired: 1, ByAction: map[string]uint64{"drop": 1}},
		},
		SinkDropped: 4,
	}
	rep := buildReport(reportInput{
		seed: 5, started: start, finished: start.Add(1500 * time.Millisecond),
		command:  []string{"sh", "-c", "echo \"<&>\x01\" ']]>' $HOME"},
		exitCode: 2, commandExit: intp(2), snapshot: snap, lifetime: snap, enabled: []string{"a", "b"}, config: cfg,
	})
	if rep.DurationMS != 1500 || rep.EventsDropped != 4 || rep.Seed != 5 || rep.ExitCode != 2 {
		t.Fatalf("report %+v", rep)
	}
	if len(rep.Rules) != 3 || rep.Rules[0].Name != "a" || rep.Rules[1].Name != "b" || rep.Rules[2].Name != "gone" ||
		rep.Rules[1].ByAction == nil || rep.Rules[0].ByAction["latency"] != 2 {
		t.Fatalf("rules %+v", rep.Rules)
	}
	b, err := rep.marshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back runReport
	if err := json.Unmarshal(b, &back); err != nil || back.Command[2] != rep.Command[2] || back.Proxies == nil {
		t.Fatalf("json round trip: %v %+v", err, back)
	}

	x, err := rep.marshalJUnit()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(x), xml.Header) {
		t.Fatalf("no XML header:\n%s", x)
	}
	var j junitDoc
	if err := xml.Unmarshal(x, &j); err != nil {
		t.Fatalf("junit not well-formed: %v\n%s", err, x)
	}
	if j.Tests != 4 || j.Failures != 1 || j.Skipped != 1 {
		t.Fatalf("junit counts:\n%s", x)
	}
	if j.Cases[0].Failure == nil || !strings.Contains(j.Cases[0].Failure.Message, "status 2") {
		t.Fatalf("command case:\n%s", x)
	}
	if j.Cases[2].Name != "b" || j.Cases[2].Skipped == nil {
		t.Fatalf("rule b:\n%s", x)
	}
	// Every byte must be parseable by a strict decoder too.
	dec := xml.NewDecoder(strings.NewReader(string(x)))
	dec.Strict = true
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("strict decode: %v", err)
			}
			break
		}
	}
}

// TestReportScenarios pins the scenarios of the JSON report ([] when none
// ran) and their JUnit cases: after the rule cases, before the expectation
// cases, never failed or skipped, even for a run that ended in error. An
// entry keeps no part of the definition or the effective rules, which can
// hold header values.
func TestReportScenarios(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	in := reportInput{started: start, finished: start.Add(time.Second), command: []string{"true"}, commandExit: intp(0),
		config: &rules.Config{Rules: []rules.Rule{{Name: "a", Proxy: "p"}}}, enabled: []string{"a"}}
	b, err := buildReport(in).marshalJSON()
	if err != nil || !strings.Contains(string(b), `"scenarios": []`) {
		t.Fatalf("no empty scenarios: %v\n%s", err, b)
	}

	const secret = "CANARY-SECRET-123"
	hdr := map[string]string{"x-canary": secret}
	runStart := rules.NewTimestamp(start.Add(100 * time.Millisecond))
	runEnd := rules.NewTimestamp(start.Add(2600 * time.Millisecond)) // after finished
	v := scenario.View{
		Scenario: rules.Scenario{Name: "brownout", Phases: []rules.ScenarioPhase{
			{Name: "storm", Set: map[string]rules.RuleOverride{"a": {
				Match:   &rules.Match{Headers: hdr},
				Actions: []rules.Action{{Abort: &rules.AbortAction{Status: 500, Headers: hdr}}, {SetHeaders: &rules.SetHeadersAction{Response: hdr}}},
			}}},
			{Name: "calm"},
		}},
		Managed: []string{"a", "b"},
		Status: scenario.Status{State: scenario.StateEnded, Run: 3, Result: scenario.ResultError, StartedAt: &runStart, EndedAt: &runEnd,
			Phases: []scenario.PhaseStatus{
				{Name: "storm", Index: 0, StartedAt: runStart, Stats: &scenario.PhaseStats{Requests: 4, Faults: 2, Rules: map[string]uint64{"a": 2, "b": 0}}},
				{Name: "calm", Index: 1, StartedAt: runStart, Stats: &scenario.PhaseStats{Requests: 1}},
			}},
		EffectiveRules: []rules.Rule{{Name: "a", Proxy: "p", Match: rules.Match{Headers: hdr}}},
	}
	in.scenarios = []scenarioReport{newScenarioReport(&v)}
	in.expectations = &expectResult{Verdict: verdictPass, Inconclusive: rules.ExpectInconclusiveFail, Checks: []expectCheck{
		{ID: "proxy:p:min_requests", Kind: "min_requests", Target: "p", Verdict: verdictPass, Threshold: "requests >= 1"},
	}}
	rep := buildReport(in)
	b, err = rep.marshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Scenarios []map[string]any `json:"scenarios"`
	}
	if err := json.Unmarshal(b, &back); err != nil || len(back.Scenarios) != 1 {
		t.Fatalf("scenarios: %v\n%s", err, b)
	}
	keys := make([]string, 0)
	for k := range back.Scenarios[0] {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if strings.Join(keys, ",") != "duration_ms,ended_at,managed,name,phases,result,run,started_at" {
		t.Fatalf("entry fields %v\n%s", keys, b)
	}
	// Pin the nested fields too: a field added to the phase types must
	// not reach uploaded reports unnoticed.
	ph := back.Scenarios[0]["phases"].([]any)[0].(map[string]any)
	if got := strings.Join(slices.Sorted(maps.Keys(ph)), ","); got != "index,name,started_at,stats" {
		t.Fatalf("phase fields %s\n%s", got, b)
	}
	if got := strings.Join(slices.Sorted(maps.Keys(ph["stats"].(map[string]any))), ","); got != "conn_faults,faults,passes,requests,requests_with_errors,rules" {
		t.Fatalf("phase stats fields %s\n%s", got, b)
	}
	e := back.Scenarios[0]
	if e["name"] != "brownout" || e["run"] != 3.0 || e["result"] != "error" || e["duration_ms"] != 2500.0 ||
		e["started_at"] != "2026-01-02T03:04:05.100Z" || e["ended_at"] != "2026-01-02T03:04:07.600Z" {
		t.Fatalf("entry %v", e)
	}
	x, err := rep.marshalJUnit()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b)+string(x), secret) {
		t.Fatalf("a report holds a header value:\n%s\n%s", b, x)
	}
	var j junitFull
	if err := xml.Unmarshal(x, &j); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range j.Cases {
		order = append(order, c.Classname+"/"+c.Name)
	}
	if strings.Join(order, " ") != "snag/command snag.rules/a snag.scenarios/brownout snag.expect/proxy:p:min_requests" {
		t.Fatalf("cases %v", order)
	}
	c := j.Cases[2]
	if c.Failure != nil || c.Skipped != nil || c.Time != "2.500" || c.SystemOut != "run 3: error after 3s; phases: storm, calm" {
		t.Fatalf("scenario case %+v", c)
	}
	// Only rule a, which never fired, is skipped.
	if !strings.Contains(string(x), `tests="4" failures="0" errors="0" skipped="1"`) {
		t.Fatalf("suite counts:\n%s", x)
	}
}

// TestScenarioReportOfRun pins that an entry describes the run, not the
// definition in force at the end: managed comes from the run's phase stats
// (a config import can replace the definition after the run), a run whose
// stats were dropped says so, and a clock step back gives no negative
// duration.
func TestScenarioReportOfRun(t *testing.T) {
	start := rules.NewTimestamp(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	back := rules.NewTimestamp(start.Time().Add(-5 * time.Millisecond))
	v := scenario.View{Scenario: rules.Scenario{Name: "s"}, Managed: []string{"r1", "r2", "r3"},
		Status: scenario.Status{Run: 1, Result: scenario.ResultReplaced, StartedAt: &start, EndedAt: &back,
			Phases: []scenario.PhaseStatus{{Name: "a", StartedAt: start, Stats: &scenario.PhaseStats{Rules: map[string]uint64{"r1": 0}}}}}}
	r := newScenarioReport(&v)
	if fmt.Sprint(r.Managed) != "[r1]" || r.DurationMS != 0 {
		t.Fatalf("report %+v", r)
	}
	if c := r.junitCase(func(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', 3, 64) }); c.Time != "0.000" || c.SystemOut != "run 1: replaced after 0s; phases: a" {
		t.Fatalf("case %+v", c)
	}
	// Without stats the definition's rules are the only ones known.
	v.Status.Phases[0].Stats, v.Status.StatsTruncated = nil, true
	r = newScenarioReport(&v)
	b, _ := json.Marshal(r)
	if fmt.Sprint(r.Managed) != "[r1 r2 r3]" || !strings.Contains(string(b), `"stats_truncated":true`) {
		t.Fatalf("report %s", b)
	}
	v.Managed = nil
	if b, _ := json.Marshal(newScenarioReport(&v)); !strings.Contains(string(b), `"managed":[]`) {
		t.Fatalf("report %s", b)
	}
}

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"go", "test", "./...", "-run", "A B", "it's", ""})
	want := `go test ./... -run 'A B' 'it'\''s' ''`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestChildEnv(t *testing.T) {
	env := childEnv([]string{"A=1", "SNAG_API=old", "SNAG_TOKEN=old", "SNAG_APIX=keep", "SNAG_API_HOST=127.0.0.1:8475", "SNAG_API_HOSTX=keep", "SNAG_CA_CERT=/stale/root.pem"}, "http://x", "tok")
	got := strings.Join(env, ",")
	if got != "A=1,SNAG_APIX=keep,SNAG_API_HOSTX=keep,SNAG_API=http://x,SNAG_TOKEN=tok,SNAG_API_HOST=,SNAG_CA_CERT=" {
		t.Fatalf("env %s", got)
	}
}

func TestWriteFileAtomicKeepsSpecialTargets(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("old contents that are longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writeFileAtomic(link, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new" {
		t.Fatalf("target %q", b)
	}
	if err := writeFileAtomic(dir, []byte("x"), 0o644); err == nil {
		t.Fatal("wrote over a directory")
	}
	plain := filepath.Join(dir, "plain.json")
	if err := writeFileAtomic(plain, []byte("a"), 0o640); err != nil {
		t.Fatal(err)
	}
	// The umask applies to a new file; filemode_unix_test.go checks exact modes.
	if fi, err := os.Stat(plain); err != nil || fi.Mode().Perm()&^0o640 != 0 && runtime.GOOS != "windows" {
		t.Fatalf("plain file: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
