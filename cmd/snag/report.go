package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// runReport is the JSON report of snag run.
type runReport struct {
	// SnagVersion is the version of snag that ran.
	SnagVersion string `json:"snag_version"`
	// Seed is the global seed, so a run can be replayed with --seed.
	Seed uint64 `json:"seed"`
	// StartedAt and FinishedAt bracket the run (snag start to child exit).
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// DurationMS is FinishedAt - StartedAt in milliseconds.
	DurationMS int64 `json:"duration_ms"`
	// Command is the command line that was run.
	Command []string `json:"command"`
	// ExitCode is snag run's exit status: the child's non-zero status,
	// 122 or 121 when the child exited 0 and the expectations failed or
	// were inconclusive, 125 when snag itself failed, else 0.
	ExitCode int `json:"exit_code"`
	// CommandExitCode is the child's own exit status (128+N when killed
	// by signal N); omitted when the child never ran.
	CommandExitCode *int `json:"command_exit_code,omitempty"`
	// Proxies holds the statistics of every proxy that saw traffic since
	// the last statistics reset.
	Proxies map[string]events.ProxyStats `json:"proxies"`
	// Rules lists every rule with its statistics since the last reset:
	// those of the final config in order, then rules that fired but were
	// removed before the end, by name.
	Rules []ruleReport `json:"rules"`
	// EventsDropped counts events the JSONL log file (log.file) lost
	// because its writer could not keep up. Statistics are unaffected.
	EventsDropped uint64 `json:"events_dropped"`
	// Lifetime holds statistics of the whole run, which a statistics
	// reset does not clear.
	Lifetime lifetimeReport `json:"lifetime"`
	// Expectations is the evaluation of the expect block; omitted when
	// there was nothing to check.
	Expectations *expectResult `json:"expectations,omitempty"`

	// Scenarios lists the last run of every scenario of the final config
	// that ran, in config order; empty when none ran.
	Scenarios []scenarioReport `json:"scenarios"`

	// HAR describes the file --har wrote; omitted without --har or when
	// it could not be written.
	HAR *harReport `json:"har,omitempty"`
	// Captures holds the counters of the captures of the final config,
	// keyed by name; omitted when there are none.
	Captures map[string]events.CaptureStats `json:"captures,omitempty"`
}

// harReport describes the HAR file of snag run --har.
type harReport struct {
	File    string `json:"file"`
	Entries int    `json:"entries"`
	// Evicted counts the oldest entries dropped to stay within the
	// recorder's limits; Dropped the entries never stored whole.
	Evicted uint64                `json:"evicted"`
	Dropped events.CaptureDropped `json:"dropped"`
}

// lifetimeReport summarizes the whole run.
type lifetimeReport struct {
	// Resets counts statistics resets during the run.
	Resets uint64 `json:"resets"`
	// Rules holds every rule enabled at some point of the run and every
	// rule that fired, keyed by name.
	Rules map[string]lifetimeRule `json:"rules"`
}

// lifetimeRule is one rule's statistics over the whole run.
type lifetimeRule struct {
	Fired     uint64            `json:"fired"`
	ByAction  map[string]uint64 `json:"by_action"`
	LastFired time.Time         `json:"last_fired,omitzero"`
}

// ruleReport summarizes one rule in the report.
type ruleReport struct {
	Name     string            `json:"name"`
	Proxy    string            `json:"proxy"`
	Fired    uint64            `json:"fired"`
	ByAction map[string]uint64 `json:"by_action"`
}

// reportInput is what buildReport needs.
type reportInput struct {
	seed              uint64
	started, finished time.Time
	command           []string
	exitCode          int
	// commandExit is the child's status, nil when it never ran.
	commandExit *int
	// snapshot is since the last reset, lifetime since the start.
	snapshot events.Snapshot
	lifetime events.Snapshot
	// enabled lists every rule enabled at some point of the run.
	enabled      []string
	config       *rules.Config
	expectations *expectResult

	scenarios []scenarioReport

	har      *harReport
	captures map[string]events.CaptureStats
}

// buildReport assembles the run report.
func buildReport(in reportInput) *runReport {
	rep := &runReport{
		SnagVersion:   version,
		Seed:          in.seed,
		StartedAt:     in.started.UTC(),
		FinishedAt:    in.finished.UTC(),
		DurationMS:    in.finished.Sub(in.started).Milliseconds(),
		Command:       slices.Clone(in.command),
		ExitCode:      in.exitCode,
		Proxies:       in.snapshot.Proxies,
		Rules:         []ruleReport{},
		EventsDropped: in.snapshot.SinkDropped,
		Lifetime:      lifetimeOf(in.lifetime, in.enabled),
		Expectations:  in.expectations,
		Scenarios:     in.scenarios,
		HAR:           in.har,
		Captures:      in.captures,
	}
	if rep.Scenarios == nil {
		rep.Scenarios = []scenarioReport{}
	}
	if in.commandExit != nil {
		c := *in.commandExit
		rep.CommandExitCode = &c
	}
	if rep.Proxies == nil {
		rep.Proxies = map[string]events.ProxyStats{}
	}
	seen := map[string]bool{}
	if in.config != nil {
		for _, r := range in.config.Rules {
			seen[r.Name] = true
			rep.Rules = append(rep.Rules, ruleEntry(r.Name, r.Proxy, in.snapshot.Rules[r.Name]))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(in.snapshot.Rules)) {
		// The Retry-After checker's own refaults are counted per proxy
		// (faults_by_action, retry_after), not as a rule.
		if !seen[name] && name != rules.RetryAfterRule {
			rep.Rules = append(rep.Rules, ruleEntry(name, "", in.snapshot.Rules[name]))
		}
	}
	return rep
}

// lifetimeOf builds the lifetime section: every ever-enabled rule (with
// zero counts when it never fired) and every rule with lifetime fires.
// Names starting with "_" are snag's own (such as the overflow key) and
// left out.
func lifetimeOf(life events.Snapshot, enabled []string) lifetimeReport {
	out := lifetimeReport{Resets: life.Resets, Rules: map[string]lifetimeRule{}}
	add := func(name string, st events.RuleStats) {
		if strings.HasPrefix(name, "_") {
			return
		}
		by := maps.Clone(st.ByAction)
		if by == nil {
			by = map[string]uint64{}
		}
		out.Rules[name] = lifetimeRule{Fired: st.Fired, ByAction: by, LastFired: st.LastFired.UTC()}
	}
	for _, name := range enabled {
		add(name, life.Rules[name])
	}
	for name, st := range life.Rules {
		if st.Fired > 0 {
			add(name, st)
		}
	}
	return out
}

// ruleEntry builds one rule summary.
func ruleEntry(name, proxy string, st events.RuleStats) ruleReport {
	by := maps.Clone(st.ByAction)
	if by == nil {
		by = map[string]uint64{}
	}
	return ruleReport{Name: name, Proxy: proxy, Fired: st.Fired, ByAction: by}
}

// marshalJSON encodes the report. Characters such as "<" and ">" are
// written as they are (thresholds read "fired >= 1").
func (r *runReport) marshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// JUnit XML schema (the subset CI systems read).
type (
	junitSuite struct {
		XMLName    xml.Name        `xml:"testsuite"`
		Name       string          `xml:"name,attr"`
		Tests      int             `xml:"tests,attr"`
		Failures   int             `xml:"failures,attr"`
		Errors     int             `xml:"errors,attr"`
		Skipped    int             `xml:"skipped,attr"`
		Time       string          `xml:"time,attr"`
		Timestamp  string          `xml:"timestamp,attr"`
		Properties []junitProperty `xml:"properties>property"`
		Cases      []junitCase     `xml:"testcase"`
	}
	junitProperty struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	}
	junitCase struct {
		Name      string        `xml:"name,attr"`
		Classname string        `xml:"classname,attr"`
		Time      string        `xml:"time,attr"`
		Failure   *junitFailure `xml:"failure,omitempty"`
		Skipped   *junitSkipped `xml:"skipped,omitempty"`
		SystemOut string        `xml:"system-out,omitempty"`
	}
	junitFailure struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Text    string `xml:",chardata"`
	}
	junitSkipped struct {
		Message string `xml:"message,attr"`
	}
)

// marshalJUnit renders the report as a JUnit XML testsuite: one testcase
// for the command (failed when it exited non-zero or never ran), one per
// rule of the whole run (skipped when it never fired, failed instead when
// fail_unfired required it to fire), one per scenario run (never failed
// or skipped) and one per other expectation check.
func (r *runReport) marshalJUnit() ([]byte, error) {
	secs := func(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', 3, 64) }
	dur := time.Duration(r.DurationMS) * time.Millisecond
	s := junitSuite{
		Name:      "snag",
		Time:      secs(dur),
		Timestamp: r.StartedAt.Format("2006-01-02T15:04:05"),
		Properties: []junitProperty{
			{Name: "snag_version", Value: r.SnagVersion},
			{Name: "seed", Value: strconv.FormatUint(r.Seed, 10)},
		},
	}
	policy := rules.ExpectInconclusiveFail
	if r.Expectations != nil {
		s.Properties = append(s.Properties, junitProperty{Name: "expectations", Value: r.Expectations.Verdict})
		policy = r.Expectations.Inconclusive
	}
	cmdCase := junitCase{
		Name:      "command",
		Classname: "snag",
		Time:      secs(dur),
		SystemOut: shellJoin(r.Command),
	}
	switch {
	case r.CommandExitCode == nil:
		cmdCase.Failure = &junitFailure{Message: "command did not run", Type: "exit_status", Text: shellJoin(r.Command)}
	case *r.CommandExitCode != 0:
		cmdCase.Failure = &junitFailure{
			Message: fmt.Sprintf("command exited with status %d", *r.CommandExitCode),
			Type:    "exit_status",
			Text:    shellJoin(r.Command),
		}
	}
	s.Cases = append(s.Cases, cmdCase)

	// verdictCase marks c failed for a FAIL check, and for an
	// INCONCLUSIVE one failed under the fail policy or skipped under pass.
	verdictCase := func(c *junitCase, ck *expectCheck, failType string) {
		msg := ck.Threshold
		if ck.Observed != nil {
			msg += fmt.Sprintf(", observed %v", ck.Observed)
		}
		switch ck.Verdict {
		case verdictFail:
			c.Failure = &junitFailure{Message: msg, Type: failType, Text: ck.Detail}
		case verdictInconclusive:
			if policy == rules.ExpectInconclusivePass {
				c.Skipped = &junitSkipped{Message: "inconclusive: " + ck.Detail}
			} else {
				c.Failure = &junitFailure{Message: msg, Type: "inconclusive", Text: ck.Detail}
			}
		}
	}
	unfired := map[string]*expectCheck{}
	if r.Expectations != nil {
		for i := range r.Expectations.Checks {
			if ck := &r.Expectations.Checks[i]; ck.Kind == checkUnfired {
				unfired[ck.Target] = ck
			}
		}
	}
	for _, name := range r.lifetimeRuleOrder() {
		rule := r.Lifetime.Rules[name]
		c := junitCase{Name: name, Classname: "snag.rules", Time: "0.000"}
		if ck := unfired[name]; ck != nil && ck.Verdict != verdictPass {
			verdictCase(&c, ck, "unfired")
		} else if rule.Fired == 0 {
			c.Skipped = &junitSkipped{Message: "rule never fired"}
		} else {
			parts := make([]string, 0, len(rule.ByAction))
			for _, k := range slices.Sorted(maps.Keys(rule.ByAction)) {
				parts = append(parts, k+"="+strconv.FormatUint(rule.ByAction[k], 10))
			}
			c.SystemOut = fmt.Sprintf("fired %d time(s): %s", rule.Fired, strings.Join(parts, ", "))
		}
		s.Cases = append(s.Cases, c)
	}
	for i := range r.Scenarios {
		s.Cases = append(s.Cases, r.Scenarios[i].junitCase(secs))
	}
	if r.Expectations != nil {
		for i := range r.Expectations.Checks {
			ck := &r.Expectations.Checks[i]
			if ck.Kind == checkUnfired && ck.Target != "_overflow" {
				continue // reported on the rule's own testcase
			}
			c := junitCase{Name: ck.ID, Classname: "snag.expect", Time: "0.000"}
			verdictCase(&c, ck, "expectation")
			if ck.Verdict == verdictPass {
				c.SystemOut = ck.Threshold
				if ck.Observed != nil {
					c.SystemOut += fmt.Sprintf(", observed %v", ck.Observed)
				}
			}
			s.Cases = append(s.Cases, c)
		}
	}
	for _, c := range s.Cases {
		switch {
		case c.Failure != nil:
			s.Failures++
		case c.Skipped != nil:
			s.Skipped++
		}
	}
	s.Tests = len(s.Cases)
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// lifetimeRuleOrder lists the lifetime rules: those of the final config
// in config order, then the others by name.
func (r *runReport) lifetimeRuleOrder() []string {
	out := make([]string, 0, len(r.Lifetime.Rules))
	seen := map[string]bool{}
	for _, rr := range r.Rules {
		if _, ok := r.Lifetime.Rules[rr.Name]; ok && rr.Proxy != "" && !seen[rr.Name] {
			seen[rr.Name] = true
			out = append(out, rr.Name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.Lifetime.Rules)) {
		if !seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// writeReports writes the JSON and JUnit reports requested (an empty path
// skips that report).
func writeReports(r *runReport, jsonPath, junitPath string) error {
	var errs []error
	if jsonPath != "" {
		b, err := r.marshalJSON()
		if err == nil {
			err = writeFileAtomic(jsonPath, b, 0o644)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("write report: %w", err))
		}
	}
	if junitPath != "" {
		b, err := r.marshalJUnit()
		if err == nil {
			err = writeFileAtomic(junitPath, b, 0o644)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("write JUnit report: %w", err))
		}
	}
	return errors.Join(errs...)
}

// shellJoin renders a command line, single-quoting arguments that a POSIX
// shell would split or expand.
func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		safe := a != ""
		for _, r := range a {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:,+@%", r)) {
				safe = false
				break
			}
		}
		if safe {
			out[i] = a
		} else {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}
