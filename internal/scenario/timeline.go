// Package scenario turns a scenario definition into the timeline of a run:
// segments, each with a fixed rule overlay. It is pure: it reads no clock
// and knows nothing about the engine.
package scenario

import (
	"slices"
	"sort"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// Segment is the stretch [Start, End) of a run, as offsets from the run's
// start, during which one phase is active. End is 0 for an unbounded
// tail (a last phase without a duration).
type Segment struct {
	Start, End time.Duration
	Phase      int // index in the scenario's phases
}

// Timeline is a frozen scenario definition and its segments.
type Timeline struct {
	// Scenario is a deep copy of the definition; it is never modified.
	Scenario rules.Scenario
	// Managed holds the sorted names of the rules the scenario manages:
	// every rule a phase enables or overrides.
	Managed []string
	// Segments are sorted, contiguous and start at 0.
	Segments []Segment
}

// Freeze deep-copies s and flattens it into segments. s must have passed
// Config.Validate as part of its config.
func Freeze(s *rules.Scenario) *Timeline {
	c := (&rules.Config{Scenarios: []rules.Scenario{*s}}).DeepCopy()
	t := &Timeline{Scenario: c.Scenarios[0]}
	managed := map[string]bool{}
	var off time.Duration
	for j, p := range t.Scenario.Phases {
		end := off + p.Duration.D()
		if p.Duration == 0 {
			end = 0
		}
		t.Segments = append(t.Segments, Segment{Start: off, End: end, Phase: j})
		off = end
		for _, name := range p.Enable {
			managed[name] = true
		}
		for name := range p.Set {
			managed[name] = true
		}
	}
	t.Managed = []string{} // a view says "managed": [], not null
	for name := range managed {
		t.Managed = append(t.Managed, name)
	}
	slices.Sort(t.Managed)
	return t
}

// At returns the index of the segment that contains off, or
// len(t.Segments) once a bounded timeline has ended.
func (t *Timeline) At(off time.Duration) int {
	return sort.Search(len(t.Segments), func(i int) bool {
		s := t.Segments[i]
		return s.End == 0 || off < s.End
	})
}
