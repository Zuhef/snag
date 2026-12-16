package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// scenarioReport is one scenario run in the report of snag run. It holds
// no rule bodies and no set: entries, which can carry header values: the
// report is often uploaded as a CI artifact.
type scenarioReport struct {
	Name   string          `json:"name"`
	Run    uint64          `json:"run"`
	Result scenario.Result `json:"result"`
	// EndedAt can be later than the report's finished_at: a run still
	// active when the command exited ends after the API stopped.
	StartedAt  *rules.Timestamp `json:"started_at"`
	EndedAt    *rules.Timestamp `json:"ended_at,omitempty"`
	DurationMS int64            `json:"duration_ms"`
	// Managed are the names of the rules the run managed, sorted.
	Managed []string `json:"managed"`
	// Phases are the phases the run entered, with their stats.
	Phases []scenario.PhaseStatus `json:"phases"`

	// StatsTruncated is set when the engine dropped the run's phase stats
	// to bound memory.
	StatsTruncated bool `json:"stats_truncated,omitempty"`
}

// scenarioReports returns the last run of every scenario of the final
// config that ran during snag run, in config order. Call it after
// EndScenarios so that every run has ended.
// Known limit: only the last run of each scenario is reported, a scenario removed before the end is not, and a run whose stats were dropped reports the managed rules of the final definition (the engine keeps no run history), upgrade when a report must list every run.
func scenarioReports(eng *engine.Engine) []scenarioReport {
	out := []scenarioReport{}
	for _, sum := range eng.Scenarios() {
		if sum.Run == 0 {
			continue
		}
		if v, err := eng.Scenario(sum.Name); err == nil {
			out = append(out, newScenarioReport(&v))
		}
	}
	return out
}

// newScenarioReport keeps the reportable part of v. The managed rules
// come from the run's phase stats, which name every rule the run managed:
// v.Managed is the definition in force now, which an import can replace
// after the run.
func newScenarioReport(v *scenario.View) scenarioReport {
	st := &v.Status
	r := scenarioReport{Name: v.Scenario.Name, Run: st.Run, Result: st.Result, StartedAt: st.StartedAt, EndedAt: st.EndedAt,
		Managed: v.Managed, Phases: st.Phases, StatsTruncated: st.StatsTruncated}
	for _, p := range st.Phases {
		if p.Stats != nil {
			r.Managed = slices.Sorted(maps.Keys(p.Stats.Rules))
			break
		}
	}
	if r.Managed == nil {
		r.Managed = []string{}
	}
	if st.StartedAt != nil && st.EndedAt != nil {
		// Wall-clock stamps: a clock step back must not give a negative time.
		r.DurationMS = max(st.EndedAt.Time().Sub(st.StartedAt.Time()).Milliseconds(), 0)
	}
	return r
}

// junitCase is the JUnit test case of the run. How a scenario ended never
// fails snag run, so it is neither failed nor skipped.
func (r *scenarioReport) junitCase(secs func(time.Duration) string) junitCase {
	d := time.Duration(r.DurationMS) * time.Millisecond
	names := make([]string, len(r.Phases))
	for i, p := range r.Phases {
		names[i] = p.Name
	}
	return junitCase{Name: r.Name, Classname: "snag.scenarios", Time: secs(d),
		SystemOut: fmt.Sprintf("run %d: %s after %s; phases: %s", r.Run, r.Result, remaining(d), strings.Join(names, ", "))}
}
