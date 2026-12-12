package events

import "github.com/zuhef/snag/internal/rules"

// MaxScenarioBytes bounds Event.Scenario and Event.ScenarioPhase.
const MaxScenarioBytes = 64

// maxTransitionBytes bounds Event.Transition.
const maxTransitionBytes = 16

// capScenario caps and cleans the scenario fields of e as Publish does
// Method.
func capScenario(e *Event) {
	e.Scenario = truncateClean(e.Scenario, MaxScenarioBytes)
	e.ScenarioPhase = truncateClean(e.ScenarioPhase, MaxScenarioBytes)
	e.Transition = truncateClean(e.Transition, maxTransitionBytes)
}

// AppliedFrom is the Applied entry for action kind of the fired rule f,
// carrying the scenario phase that set the rule.
func AppliedFrom(f rules.Fired, kind rules.ActionKind) Applied {
	return Applied{Rule: f.Rule.Name, Action: string(kind), Scenario: f.Scenario, ScenarioPhase: f.ScenarioPhase}
}
