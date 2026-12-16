package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// Scenario types; see docs/CONFIG.md and docs/API.md.
type (
	// Scenario is a named timeline of phases that switch rules on and off.
	Scenario = rules.Scenario
	// ScenarioPhase is one step of a scenario.
	ScenarioPhase = rules.ScenarioPhase
	// RuleOverride replaces whole fields of a rule while its phase is
	// active.
	RuleOverride = rules.RuleOverride
	// ScenarioView is a scenario with its managed rules and the status of
	// its current or last run. Header values under its overrides and
	// effective rules read "REDACTED": it is not a document to send back
	// (Config returns the definitions as written).
	ScenarioView = scenario.View
	// ScenarioStatus is the state of a scenario's current or last run.
	ScenarioStatus = scenario.Status
	// ScenarioPhaseRun is one phase of a run.
	ScenarioPhaseRun = scenario.PhaseStatus
	// ScenarioSummary is the short status of a scenario (State.Scenarios
	// and FrameScenarios).
	ScenarioSummary = scenario.Summary
	// ScenarioRuleState is how a running scenario holds one of its rules
	// (State.ScenarioRules).
	ScenarioRuleState = scenario.RuleState
	// ScenarioResult is how a run ended: completed, stopped, expired,
	// panic, reset, replaced, removed, shutdown, command_exited or error.
	ScenarioResult = scenario.Result
)

// FrameScenarios is sent right after the first state frame and whenever a
// run starts, changes phase or ends or the definitions change; Scenarios
// is set.
const FrameScenarios = "scenarios"

// ValidateKindScenario is the Validate kind of a document with a top-level
// "phases" key: one scenario, checked in the current config.
const ValidateKindScenario = "scenario"

// defaultScenarioTTL bounds a MustScenario run when no TTL is given.
const defaultScenarioTTL = 10 * time.Minute

// ErrScenarioRunLost is returned by WaitScenario when the run it waited
// for ended and a newer run of the scenario started before its end could
// be read.
var ErrScenarioRunLost = errors.New("snag client: the run ended and a newer run started before its end could be read")

// StartScenarioOptions configures StartScenario.
type StartScenarioOptions struct {
	// TTL ends the run with result expired once it has run this long, if
	// that comes before the scenario's max_duration (0: none;
	// 10ms..168h).
	TTL time.Duration
}

// Scenarios lists every scenario in config order (GET /v1/scenarios),
// without effective rules or phase stats.
func (c *Client) Scenarios(ctx context.Context) ([]ScenarioView, error) {
	var out []ScenarioView
	if err := c.doJSON(ctx, http.MethodGet, "/v1/scenarios", nil, nil, &out); err != nil {
		return nil, scenarioSupport(err)
	}
	return out, nil
}

// Scenario returns one scenario with phase stats and, while it runs, its
// effective rules (GET /v1/scenarios/{name}).
func (c *Client) Scenario(ctx context.Context, name string) (*ScenarioView, error) {
	return c.scenarioCall(ctx, http.MethodGet, name, "", nil)
}

// AddScenario appends a scenario (POST /v1/scenarios). A duplicate name is
// a conflict; an invalid one a validation error with paths relative to
// the scenario.
func (c *Client) AddScenario(ctx context.Context, s Scenario) (*ScenarioView, error) {
	var out ScenarioView
	if err := c.doJSON(ctx, http.MethodPost, "/v1/scenarios", nil, s, &out); err != nil {
		return nil, scenarioSupport(err)
	}
	return &out, nil
}

// PutScenario replaces the scenario called name, keeping its position
// (PUT /v1/scenarios/{name}). s.Name must be empty or equal to name. It is
// a conflict while the scenario runs.
func (c *Client) PutScenario(ctx context.Context, name string, s Scenario) (*ScenarioView, error) {
	return c.scenarioCall(ctx, http.MethodPut, name, "", s)
}

// AddScenarioYAML is AddScenario with a YAML document.
func (c *Client) AddScenarioYAML(ctx context.Context, doc []byte) (*ScenarioView, error) {
	var out ScenarioView
	if err := c.doYAML(ctx, http.MethodPost, "/v1/scenarios", doc, &out); err != nil {
		return nil, scenarioSupport(err)
	}
	return &out, nil
}

// PutScenarioYAML is PutScenario with a YAML document.
func (c *Client) PutScenarioYAML(ctx context.Context, name string, doc []byte) (*ScenarioView, error) {
	path, err := namePath("/v1/scenarios", "scenario", name)
	if err != nil {
		return nil, err
	}
	var out ScenarioView
	if err := c.doYAML(ctx, http.MethodPut, path, doc, &out); err != nil {
		return nil, scenarioSupport(err)
	}
	return &out, nil
}

// DeleteScenario removes a scenario (DELETE /v1/scenarios/{name}). It is
// a conflict while the scenario runs.
func (c *Client) DeleteScenario(ctx context.Context, name string) error {
	path, err := namePath("/v1/scenarios", "scenario", name)
	if err != nil {
		return err
	}
	return scenarioSupport(c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil))
}

// StartScenario starts a run (POST /v1/scenarios/{name}/start): its first
// phase is in force when it returns. It is a conflict while the scenario
// runs, under panic mode, with 16 runs active, or when a running scenario
// manages one of its rules. Give a TTL when nothing else will stop it.
func (c *Client) StartScenario(ctx context.Context, name string, o StartScenarioOptions) (*ScenarioView, error) {
	var body any
	if o.TTL != 0 {
		body = struct {
			TTL string `json:"ttl"`
		}{o.TTL.String()}
	}
	return c.scenarioCall(ctx, http.MethodPost, name, "/start", body)
}

// StopScenario ends the run with result stopped and returns once its
// rules are restored (POST /v1/scenarios/{name}/stop). It is a conflict
// when the scenario is not running.
func (c *Client) StopScenario(ctx context.Context, name string) (*ScenarioView, error) {
	return c.scenarioCall(ctx, http.MethodPost, name, "/stop", nil)
}

func (c *Client) scenarioCall(ctx context.Context, method, name, verb string, body any) (*ScenarioView, error) {
	path, err := namePath("/v1/scenarios", "scenario", name)
	if err != nil {
		return nil, err
	}
	var out ScenarioView
	if err := c.doJSON(ctx, method, path+verb, nil, body, &out); err != nil {
		return nil, scenarioSupport(err)
	}
	return &out, nil
}

// scenarioSupport explains the answers of a server that predates
// scenarios: a plain 404 for their routes and a 400 for the scenario
// filter. It keeps err, so IsNotFound and the like still apply.
func scenarioSupport(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && (ae.Status == http.StatusNotFound && ae.Message == "not found" ||
		ae.Status == http.StatusBadRequest && strings.HasPrefix(ae.Message, "unknown query parameter")) {
		return fmt.Errorf("snag client: this snag server does not support scenarios (upgrade it): %w", err)
	}
	return err
}

// WaitScenario waits for the run of the named scenario that is active
// when it is called to end and returns its final view. A scenario that is
// not running is returned at once. It follows the event stream and polls
// every second as well, so a lost stream only slows it down. It returns
// ErrScenarioRunLost when a newer run started before the end of the run
// it waited for could be read, a not-found error when the scenario was
// deleted, and ctx's error when ctx ends first.
func (c *Client) WaitScenario(ctx context.Context, name string) (*ScenarioView, error) {
	if _, err := namePath("/v1/scenarios", "scenario", name); err != nil {
		return nil, err
	}
	var frames <-chan Frame
	// Open the stream before the first read, so no change after it is missed.
	if s, err := c.Events(ctx, Filter{Kind: "config", Scenario: name}); err == nil {
		defer s.Close()
		frames = s.Frames()
	}
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	var run uint64
	for {
		v, err := c.Scenario(ctx, name)
		switch {
		case err != nil:
			return nil, err
		case run != 0 && v.Status.Run != run:
			return nil, fmt.Errorf("%w (scenario %s, run %d)", ErrScenarioRunLost, name, run)
		case v.Status.State != scenario.StateRunning:
			return v, nil
		}
		run = v.Status.Run
		// Wait for a change: a scenarios frame, an event of this
		// scenario, or the next poll.
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-poll.C:
				wait = false
			case f, ok := <-frames:
				if !ok {
					frames = nil // the stream ended: poll only
				}
				wait = ok && f.Type != FrameScenarios && f.Type != FrameEvent
			}
		}
	}
}

// MustScenario starts a run of the named scenario for the rest of the
// test: it fails the test if the run cannot start and stops it in
// t.Cleanup (a run that already ended counts as stopped), reporting a
// failed stop with t.Errorf. Without a TTL in opts the run gets one, so a
// test binary killed before its cleanup cannot leave it running: 10
// minutes, or the time to t's deadline when that is sooner (at least 1s).
func MustScenario(t TB, c *Client, name string, opts ...StartScenarioOptions) *ScenarioView {
	t.Helper()
	var o StartScenarioOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.TTL == 0 {
		o.TTL = defaultScenarioTTL
		if d, ok := t.(interface{ Deadline() (time.Time, bool) }); ok {
			if dl, ok := d.Deadline(); ok {
				o.TTL = max(min(o.TTL, time.Until(dl)), time.Second)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	v, err := c.StartScenario(ctx, name, o)
	if err != nil {
		t.Fatalf("snag: starting scenario %q: %v", name, err)
		return nil
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		// Leave a newer run that another client started alone.
		// Known limit: a run can still end and restart between this read and the stop; closing that needs a run precondition on the stop endpoint.
		if now, err := c.Scenario(ctx, name); err == nil && (now.Status.Run != v.Status.Run || now.Status.State != scenario.StateRunning) {
			return
		}
		if _, err := c.StopScenario(ctx, name); err != nil && !IsConflict(err) && !IsNotFound(err) {
			t.Errorf("snag: stopping scenario %q: %v", name, err)
		}
	})
	return v
}
