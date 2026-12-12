//go:build !race

package rules

import (
	"testing"
	"time"
)

// A config at the override limit on one large rule validates in time
// linear in its overrides: each one re-checks only the parts it sets.
// The best of three runs counts, as the gate runs packages in parallel.
func TestValidateScenarioLimitsTime(t *testing.T) {
	for _, shape := range limitShapes {
		c := limitsConfig(t, shape)
		best := time.Hour
		for range 3 {
			start := time.Now()
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		if best > 500*time.Millisecond {
			t.Errorf("%s: Validate took %v; want under 500ms", shape, best)
		}
	}
}
