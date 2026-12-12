package scenario

import "github.com/zuhef/snag/internal/rules"

// State is the state of a scenario.
type State string

// States.
const (
	StateIdle    State = "idle"    // never run in this process
	StateRunning State = "running" // a run is active
	StateEnded   State = "ended"   // the last run ended
)

// Result is how a run ended.
type Result string

// Results.
const (
	ResultCompleted     Result = "completed"      // a bounded timeline reached its end
	ResultStopped       Result = "stopped"        // a stop request
	ResultExpired       Result = "expired"        // max_duration or the start ttl was reached
	ResultPanic         Result = "panic"          // panic mode was turned on
	ResultReset         Result = "reset"          // the engine was reset
	ResultReplaced      Result = "replaced"       // a config replacement changed the definition
	ResultRemoved       Result = "removed"        // a config replacement deleted the definition
	ResultShutdown      Result = "shutdown"       // the process is ending
	ResultCommandExited Result = "command_exited" // the command of snag run exited
	ResultError         Result = "error"          // a recompile failed and the run was rolled back
)

// View is a scenario with its managed rules and the status of its current
// or last run.
type View struct {
	Scenario rules.Scenario `json:"scenario"`
	Managed  []string       `json:"managed"`
	Status   Status         `json:"status"`
	// EffectiveRules are the managed rules as they are in force now,
	// while a run is active.
	EffectiveRules []rules.Rule `json:"effective_rules,omitempty"`
}

// Status is the state of a scenario's current or last run.
type Status struct {
	State     State            `json:"state"`
	Run       uint64           `json:"run,omitempty"`    // engine-wide run counter
	Result    Result           `json:"result,omitempty"` // once ended
	StartedAt *rules.Timestamp `json:"started_at,omitempty"`
	EndsAt    *rules.Timestamp `json:"ends_at,omitempty"`    // natural end of a bounded timeline
	ExpiresAt *rules.Timestamp `json:"expires_at,omitempty"` // earlier of max_duration and the start ttl
	NextAt    *rules.Timestamp `json:"next_at,omitempty"`    // next transition
	EndedAt   *rules.Timestamp `json:"ended_at,omitempty"`
	Phase     *PhaseStatus     `json:"phase,omitempty"` // the active phase
	LateMS    int64            `json:"late_ms"`         // largest lateness of any transition of the run
	Phases    []PhaseStatus    `json:"phases,omitempty"`
	// StatsTruncated is set when the run's phase stats were dropped to
	// bound memory.
	StatsTruncated bool `json:"stats_truncated,omitempty"`
}

// PhaseStatus is one phase of a run.
type PhaseStatus struct {
	Name      string           `json:"name"`
	Index     int              `json:"index"`
	StartedAt rules.Timestamp  `json:"started_at"`
	EndsAt    *rules.Timestamp `json:"ends_at,omitempty"`
	EndedAt   *rules.Timestamp `json:"ended_at,omitempty"`
	Stats     *PhaseStats      `json:"stats,omitempty"`
}

// PhaseStats counts traffic during one phase of a run, over the proxies
// the managed rules name.
type PhaseStats struct {
	Requests           uint64            `json:"requests"`
	Passes             uint64            `json:"passes"`
	Faults             uint64            `json:"faults"`
	ConnFaults         uint64            `json:"conn_faults"`
	RequestsWithErrors uint64            `json:"requests_with_errors"`
	Rules              map[string]uint64 `json:"rules,omitempty"` // fires per managed rule
}

// Summary is the short form of a scenario's status.
type Summary struct {
	Name       string           `json:"name"`
	State      State            `json:"state"`
	Run        uint64           `json:"run,omitempty"`
	Result     Result           `json:"result,omitempty"`
	Phase      string           `json:"phase,omitempty"`
	PhaseIndex int              `json:"phase_index,omitempty"`
	Phases     int              `json:"phases"`
	EndsAt     *rules.Timestamp `json:"ends_at,omitempty"`
	ExpiresAt  *rules.Timestamp `json:"expires_at,omitempty"`
	NextAt     *rules.Timestamp `json:"next_at,omitempty"`
}

// RuleState is how a running scenario holds one of its managed rules.
type RuleState struct {
	Scenario      string   `json:"scenario"`
	ScenarioPhase string   `json:"scenario_phase"`
	Enabled       bool     `json:"enabled"`
	Overrides     []string `json:"overrides,omitempty"` // fields the phase replaces: match, trigger, scope, actions
}
