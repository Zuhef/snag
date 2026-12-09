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
	// ExitCode is snag run's exit status: the child's, or 125.
	ExitCode int `json:"exit_code"`
	// Proxies holds the statistics of every proxy that saw traffic.
	Proxies map[string]events.ProxyStats `json:"proxies"`
	// Rules lists every rule: those of the final config in order, then
	// rules that fired but were removed before the end, by name.
	Rules []ruleReport `json:"rules"`
	// EventsDropped counts events the JSONL log file (log.file) lost
	// because its writer could not keep up. Statistics are unaffected.
	EventsDropped uint64 `json:"events_dropped"`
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
	snapshot          events.Snapshot
	config            *rules.Config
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
		if !seen[name] {
			rep.Rules = append(rep.Rules, ruleEntry(name, "", in.snapshot.Rules[name]))
		}
	}
	return rep
}

// ruleEntry builds one rule summary.
func ruleEntry(name, proxy string, st events.RuleStats) ruleReport {
	by := maps.Clone(st.ByAction)
	if by == nil {
		by = map[string]uint64{}
	}
	return ruleReport{Name: name, Proxy: proxy, Fired: st.Fired, ByAction: by}
}

// marshalJSON encodes the report.
func (r *runReport) marshalJSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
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
// for the command (failed when it exited non-zero) and one per rule
// (skipped when the rule never fired).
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
	cmdCase := junitCase{
		Name:      "command",
		Classname: "snag",
		Time:      secs(dur),
		SystemOut: shellJoin(r.Command),
	}
	if r.ExitCode != 0 {
		cmdCase.Failure = &junitFailure{
			Message: fmt.Sprintf("command exited with status %d", r.ExitCode),
			Type:    "exit_status",
			Text:    shellJoin(r.Command),
		}
		s.Failures++
	}
	s.Cases = append(s.Cases, cmdCase)
	for _, rule := range r.Rules {
		c := junitCase{Name: rule.Name, Classname: "snag.rules", Time: "0.000"}
		if rule.Fired == 0 {
			c.Skipped = &junitSkipped{Message: "rule never fired"}
			s.Skipped++
		} else {
			parts := make([]string, 0, len(rule.ByAction))
			for _, k := range slices.Sorted(maps.Keys(rule.ByAction)) {
				parts = append(parts, k+"="+strconv.FormatUint(rule.ByAction[k], 10))
			}
			c.SystemOut = fmt.Sprintf("fired %d time(s): %s", rule.Fired, strings.Join(parts, ", "))
		}
		s.Cases = append(s.Cases, c)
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
