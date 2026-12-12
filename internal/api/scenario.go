package api

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// ValidateKindScenario is the /v1/validate kind of a document with a
// top-level "phases" key (and no "actions"): one scenario, checked inside
// a copy of the current config.
const ValidateKindScenario = "scenario"

// redacted replaces every header value in a scenario view: a phase may set
// credentials, which only GET /v1/config and exports carry.
const redacted = "REDACTED"

// ScenariosFrame is sent right after the first state frame of /v1/events
// and whenever a run starts, changes phase or ends or the definitions
// change: {"type":"scenarios","scenarios":[...]}, the summaries of
// /v1/state.
type ScenariosFrame struct {
	Type      string             `json:"type"`
	Scenarios []scenario.Summary `json:"scenarios"`
}

func (s *Server) scenariosFrame() ScenariosFrame {
	return ScenariosFrame{Type: "scenarios", Scenarios: s.eng.Scenarios()}
}

// writeScenarioMetrics appends snag_scenario_running, one sample per
// defined scenario, so a deleted scenario's series is gone at the next
// scrape. Scenario names are [a-z0-9-], so they need no escaping.
func writeScenarioMetrics(b *bytes.Buffer, sums []scenario.Summary) {
	if len(sums) == 0 {
		return
	}
	b.WriteString("# HELP snag_scenario_running Whether the scenario is running (1) or not (0).\n# TYPE snag_scenario_running gauge\n")
	for _, s := range sums {
		v := "0"
		if s.State == scenario.StateRunning {
			v = "1"
		}
		b.WriteString(`snag_scenario_running{scenario="` + s.Name + `"} ` + v + "\n")
	}
}

// scenarioErr maps an engine scenario error to its response: unknown is
// 404, a refused start or stop 409, a closed engine 503. Other errors are
// returned as they are (validation errors are 422).
func scenarioErr(err error) error {
	var ce *engine.ScenarioConflictError
	switch {
	case errors.Is(err, engine.ErrScenarioNotFound):
		return errStatus(http.StatusNotFound, "", "scenario not found")
	case errors.Is(err, engine.ErrScenarioRunning), errors.Is(err, engine.ErrScenarioNotRunning),
		errors.Is(err, engine.ErrScenarioPanic), errors.Is(err, engine.ErrScenarioLimit), errors.As(err, &ce):
		return &apiError{status: http.StatusConflict, msg: strings.TrimPrefix(err.Error(), "engine: ")}
	case strings.Contains(err.Error(), "engine: closed"):
		return errStatus(http.StatusServiceUnavailable, "", "engine is shutting down")
	}
	return err
}

// redactView returns v with every header value of its overrides and
// effective rules replaced by redacted, so a view is not a document to
// send back. v must be the caller's own copy, as Engine.Scenario returns.
func redactView(v scenario.View) scenario.View {
	var hdrs []map[string]string
	var acts []rules.Action
	for _, p := range v.Scenario.Phases {
		for _, o := range p.Set {
			if o.Match != nil {
				hdrs = append(hdrs, o.Match.Headers)
			}
			acts = append(acts, o.Actions...)
		}
	}
	for _, r := range v.EffectiveRules {
		hdrs = append(hdrs, r.Match.Headers)
		acts = append(acts, r.Actions...)
	}
	for _, a := range acts {
		if a.Abort != nil {
			hdrs = append(hdrs, a.Abort.Headers)
		}
		if a.SetHeaders != nil {
			hdrs = append(hdrs, a.SetHeaders.Request, a.SetHeaders.Response)
		}
	}
	for _, m := range hdrs {
		for k := range m {
			m[k] = redacted
		}
	}
	return v
}

// writeScenario writes v, or the response err maps to.
func (s *Server) writeScenario(w http.ResponseWriter, r *http.Request, status int, v scenario.View, err error) {
	if err != nil {
		s.writeErr(w, r, scenarioErr(err), "")
		return
	}
	writeJSON(w, status, redactView(v))
}

// idleScenario returns the index of the named scenario in c: 404 when
// there is none, 409 while it runs. It runs inside Apply, under the
// engine's lock, so no run starts before the commit.
func (s *Server) idleScenario(c *rules.Config, name string) (int, error) {
	i := slices.IndexFunc(c.Scenarios, func(x rules.Scenario) bool { return x.Name == name })
	switch {
	case i < 0:
		return 0, scenarioErr(engine.ErrScenarioNotFound)
	case s.eng.ScenarioRunning(name):
		return 0, scenarioErr(engine.ErrScenarioRunning)
	}
	return i, nil
}

// placeScenario replaces the scenario with sc's name in cfg, or appends
// sc, and returns its field path prefix.
func placeScenario(cfg *rules.Config, sc rules.Scenario) string {
	i := slices.IndexFunc(cfg.Scenarios, func(x rules.Scenario) bool { return x.Name == sc.Name })
	if i < 0 {
		i = len(cfg.Scenarios)
		cfg.Scenarios = append(cfg.Scenarios, sc)
	}
	cfg.Scenarios[i] = sc
	return fmt.Sprintf("scenarios[%d]", i)
}

func (s *Server) handleScenarios(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		out := []scenario.View{}
		for _, sum := range s.eng.Scenarios() {
			v, err := s.eng.Scenario(sum.Name)
			if err != nil {
				continue // deleted meanwhile
			}
			v.EffectiveRules = nil
			for i := range v.Status.Phases {
				v.Status.Phases[i].Stats = nil
			}
			out = append(out, redactView(v))
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var sc rules.Scenario
		if _, _, err := readSchemaBody(w, r, &sc); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			if slices.ContainsFunc(c.Scenarios, func(x rules.Scenario) bool { return x.Name == sc.Name }) {
				return errStatus(http.StatusConflict, "name", "scenario already exists")
			}
			prefix = placeScenario(c, sc)
			return nil
		}); !ok {
			return
		}
		w.Header().Set("Location", "/v1/scenarios/"+sc.Name)
		v, err := s.eng.Scenario(sc.Name)
		s.writeScenario(w, r, http.StatusCreated, v, err)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

func (s *Server) handleScenario(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete)
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, scenarioErr(engine.ErrScenarioNotFound), "")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		v, err := s.eng.Scenario(name)
		s.writeScenario(w, r, http.StatusOK, v, err)
	case http.MethodPut:
		var sc rules.Scenario
		if _, _, err := readSchemaBody(w, r, &sc); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		if sc.Name == "" {
			sc.Name = name
		}
		if sc.Name != name {
			writeValidation(w, []rules.FieldError{{Field: "name", Message: "must match the scenario name in the URL"}})
			return
		}
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			if _, err := s.idleScenario(c, name); err != nil {
				return err
			}
			prefix = placeScenario(c, sc)
			return nil
		}); !ok {
			return
		}
		v, err := s.eng.Scenario(name)
		s.writeScenario(w, r, http.StatusOK, v, err)
	case http.MethodDelete:
		if _, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			i, err := s.idleScenario(c, name)
			if err == nil {
				c.Scenarios = slices.Delete(c.Scenarios, i, i+1)
			}
			return err
		}); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// handleScenarioVerb serves POST /v1/scenarios/{name}/start, with an
// optional {"ttl":"15m"}, and POST /v1/scenarios/{name}/stop.
func (s *Server) handleScenarioVerb(w http.ResponseWriter, r *http.Request) {
	verb := r.PathValue("verb")
	if verb != "start" && verb != "stop" {
		notFound(w, r)
		return
	}
	if !allowPost(w, r) {
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, scenarioErr(engine.ErrScenarioNotFound), "")
		return
	}
	data, err := readBody(w, r)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	if verb == "stop" {
		v, err := s.eng.StopScenario(name)
		s.writeScenario(w, r, http.StatusOK, v, err)
		return
	}
	var body struct {
		TTL *string `json:"ttl"`
	}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := decodeStrict(data, &body); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
	}
	var o engine.StartScenarioOptions
	if body.TTL != nil {
		if o.TTL, err = time.ParseDuration(*body.TTL); err != nil {
			writeValidation(w, []rules.FieldError{{Field: "ttl", Message: `must be a duration like "15m"`}})
			return
		}
		if o.TTL == 0 { // the engine reads 0 as no ttl
			writeValidation(w, []rules.FieldError{{Field: "ttl", Message: "must be 10ms..168h"}})
			return
		}
	}
	v, err := s.eng.StartScenario(name, o)
	s.writeScenario(w, r, http.StatusOK, v, err)
}
