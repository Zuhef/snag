package scenario

import (
	"slices"

	"github.com/zuhef/snag/internal/rules"
)

// Overlay returns the rule overlay of segment g (0 <= g < len(Segments)):
// every managed rule is enabled exactly when the segment's phase enables
// it, takes the phase's override if it has one, and is owned by this
// scenario and phase. Rules outside Managed are not in it. The caller may
// modify the map; the overrides are shared with t and read-only.
func (t *Timeline) Overlay(g int) rules.Overlay {
	p := &t.Scenario.Phases[t.Segments[g].Phase]
	ov := make(rules.Overlay, len(t.Managed))
	for _, name := range t.Managed {
		r := rules.OverlayRule{
			Enabled:       slices.Contains(p.Enable, name),
			Scenario:      t.Scenario.Name,
			ScenarioPhase: p.Name,
		}
		if o, ok := p.Set[name]; ok {
			r.Override = &o
		}
		ov[name] = r
	}
	return ov
}
