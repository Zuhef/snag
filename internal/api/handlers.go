package api

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
)

// MaxLogLimit is the largest limit GET /v1/log honours.
const MaxLogLimit = events.DefaultRingSize

// MaxLogResponseBytes bounds the encoded size of a GET /v1/log answer.
// JSON escaping can make a captured body up to six times longer than the
// bytes the ring budgets (a '<' becomes \u003c), so the answer is
// budgeted on its encoded size: over budget, the oldest events keep
// the body placeholder ({"truncated":true}) instead of their bodies, and
// when even the events without bodies do not fit, events are left out at
// the end a poller does not resume from (the oldest of a newest-first
// answer, the newest of a since_seq page). It is below the Go client's
// DefaultMaxResponseBytes, and well above the largest encoded event an
// http proxy can record (two 1 MiB captures, at most about 12 MiB), so the
// newest body fits unless the events without bodies take most of the
// budget themselves.
const MaxLogResponseBytes = 32 << 20

// maxFilterLen bounds the proxy/rule/kind filter values of /v1/log and the
// WebSocket filter.
const maxFilterLen = 128

// ProxyStatusView is the runtime status of a proxy in API responses.
type ProxyStatusView struct {
	Listening   bool   `json:"listening"`
	Addr        string `json:"addr"`
	ActiveConns int64  `json:"active_conns"`
	Error       string `json:"error"`
	// Mock summarizes the proxy's mock block; nil when it has none.
	Mock *MockStatusSummary `json:"mock,omitempty"`
	// TLS describes the client TLS termination of a running proxy; nil
	// when it does not terminate or is not running.
	TLS *engine.TLSStatus `json:"tls,omitempty"`
}

// MockStatusSummary summarizes the mock block a ProxyView omits.
// BlockUnmatched is the effective value: true also when the proxy has no
// upstream.
type MockStatusSummary struct {
	Routes         int  `json:"routes"`
	EnabledRoutes  int  `json:"enabled_routes"`
	BlockUnmatched bool `json:"block_unmatched"`
	UpstreamLess   bool `json:"upstream_less"`
}

// ProxyView is a proxy in API responses: every ProxySpec field except
// mock (served by /v1/proxies/{name}/mock and /v1/config) plus its
// runtime status under "status".
type ProxyView struct {
	rules.ProxySpec
	Status ProxyStatusView `json:"status"`
}

// UnmarshalJSON decodes a ProxyView: "status" into Status and every other
// member strictly into the ProxySpec (the embedded spec's own decoder
// would otherwise reject "status").
func (v *ProxyView) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	var st ProxyStatusView
	if s, ok := raw["status"]; ok {
		if err := json.Unmarshal(s, &st); err != nil {
			return err
		}
		delete(raw, "status")
	}
	rest, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var spec rules.ProxySpec
	if err := json.Unmarshal(rest, &spec); err != nil {
		return err
	}
	v.ProxySpec, v.Status = spec, st
	return nil
}

// StateView is the body of GET /v1/state. Now is the server's time:
// clients compute countdowns as expires_at - now, never from their own
// clock alone. PanicExpiresAt is set while timed panic mode is on.
type StateView struct {
	Version        uint64           `json:"version"`
	Seed           uint64           `json:"seed"`
	Panic          bool             `json:"panic"`
	Now            rules.Timestamp  `json:"now"`
	PanicExpiresAt *rules.Timestamp `json:"panic_expires_at,omitempty"`
	Proxies        []ProxyView      `json:"proxies"`
	Rules          []rules.Rule     `json:"rules"`

	// Scenarios summarizes every defined scenario; ScenarioRules says how
	// running scenarios hold their managed rules, by rule name.
	Scenarios     []scenario.Summary            `json:"scenarios,omitempty"`
	ScenarioRules map[string]scenario.RuleState `json:"scenario_rules,omitempty"`
	// FilesRoot is the directory body_file paths are read from, "" when
	// there is none.
	FilesRoot string `json:"files_root"`
	// Captures lists every capture of the config with its status.
	Captures []CaptureView `json:"captures"`
	// OTel is the trace exporter's state; nil without an otel block.
	OTel *OTelStateView `json:"otel,omitempty"`
}

// VersionView is the body of responses to whole-config mutations.
type VersionView struct {
	Version uint64 `json:"version"`
}

// ConfigPutView is the body of PUT /v1/config responses. Expired names the
// rules of the new config that were deleted at once because their deadline
// had passed.
type ConfigPutView struct {
	Version uint64   `json:"version"`
	Expired []string `json:"expired,omitempty"`
}

// PanicView is the body of POST /v1/panic responses. ExpiresAt is set
// when panic mode is on with a ttl.
type PanicView struct {
	Panic     bool             `json:"panic"`
	Version   uint64           `json:"version"`
	ExpiresAt *rules.Timestamp `json:"expires_at,omitempty"`
}

// ValidateView is the body of POST /v1/validate responses.
type ValidateView struct {
	OK     bool               `json:"ok"`
	Kind   string             `json:"kind"`
	Errors []rules.FieldError `json:"errors"`
}

// LogView is the body of GET /v1/log.
type LogView struct {
	Events []events.Event `json:"events"`
}

// ----- state -----

func (s *Server) proxyViews(cfg *rules.Config) []ProxyView {
	st := map[string]ProxyStatusView{}
	for _, ps := range s.eng.Status() {
		st[ps.Name] = ProxyStatusView{Listening: ps.Listening, Addr: ps.Addr, ActiveConns: ps.ActiveConns, Error: ps.Error, TLS: ps.TLS}
	}
	out := make([]ProxyView, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		pv := ProxyView{ProxySpec: p, Status: st[p.Name]}
		pv.Status.Mock = mockSummary(&p)
		pv.Mock = nil
		out = append(out, pv)
	}
	return out
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	rs := s.eng.RuleSet()
	cfg := s.eng.Config()
	ruleList := cfg.Rules
	if ruleList == nil {
		ruleList = []rules.Rule{}
	}
	writeJSON(w, http.StatusOK, StateView{
		Version:        rs.Version(),
		Seed:           cfg.Seed,
		Panic:          rs.Panic(),
		Now:            rules.NewTimestamp(s.eng.Now()),
		PanicExpiresAt: s.panicExpiresAt(),
		Proxies:        s.proxyViews(cfg),
		Rules:          ruleList,
		Scenarios:      s.eng.Scenarios(),
		ScenarioRules:  s.eng.ScenarioRules(),
		FilesRoot:      s.eng.FilesRootPath(),
		Captures:       s.captureViews(cfg),
		OTel:           otelState(s.otelStats()),
	})
}

func otelState(st *events.OTelStats) *OTelStateView {
	if st == nil {
		return nil
	}
	return &OTelStateView{State: st.State}
}

// handleCA serves GET /v1/ca: the public certificate and facts of the
// local CA, never key material; source "none" when there is none.
func (s *Server) handleCA(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	info, _ := s.eng.CAInfo()
	writeJSON(w, http.StatusOK, info)
}

// panicExpiresAt returns the end of timed panic mode, or nil.
func (s *Server) panicExpiresAt() *rules.Timestamp {
	t, ok := s.eng.PanicExpiresAt()
	if !ok {
		return nil
	}
	ts := rules.NewTimestamp(t)
	return &ts
}

// allowRead accepts GET and HEAD and answers 405 otherwise.
func allowRead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	methodNotAllowed(w, http.MethodGet, http.MethodHead)
	return false
}

// allowPost accepts POST and answers 405 otherwise.
func allowPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	methodNotAllowed(w, http.MethodPost)
	return false
}

// ----- engine mutations -----

// apply runs mut through Engine.Apply and maps failures: apiErrors keep
// their status, ValidationErrors are 422 (paths relative to *prefix when
// set by mut), a listener that cannot bind is 409, a closed engine 503.
// Mock file reads that could not finish are 503 (409 when the config kept
// changing). mut may run more than once. It reports whether the
// mutation succeeded.
func (s *Server) apply(w http.ResponseWriter, r *http.Request, prefix *string, mut func(c *rules.Config) error) (uint64, bool) {
	res, ok := s.applyReport(w, r, prefix, mut)
	return res.Version, ok
}

// applyReport is apply that also returns what the commit did: its version,
// the rules it deleted because their deadline had passed and a copy of
// the committed config.
func (s *Server) applyReport(w http.ResponseWriter, r *http.Request, prefix *string, mut func(c *rules.Config) error) (engine.ApplyResult, bool) {
	res, err := s.eng.ApplyReport(mut)
	if err == nil {
		return res, true
	}
	s.applyErr(w, r, prefix, err)
	return engine.ApplyResult{}, false
}

// applyErr writes the response of a failed commit, as apply describes.
func (s *Server) applyErr(w http.ResponseWriter, r *http.Request, prefix *string, err error) {
	var ae *apiError
	var ve rules.ValidationErrors
	switch {
	case errors.As(err, &ae), errors.As(err, &ve):
		p := ""
		if prefix != nil {
			p = *prefix
		}
		s.writeErr(w, r, err, p)
	case strings.Contains(err.Error(), "engine: closed"):
		writeError(w, http.StatusServiceUnavailable, "", "engine is shutting down")
	case errors.Is(err, engine.ErrFilesBusy), errors.Is(err, engine.ErrFilesTimeout):
		writeError(w, http.StatusServiceUnavailable, "", strings.TrimPrefix(err.Error(), "engine: "))
	case errors.Is(err, engine.ErrFilesChanged):
		writeError(w, http.StatusConflict, "", strings.TrimPrefix(err.Error(), "engine: "))
	default:
		s.logger.Warn("api: apply failed", "method", r.Method, "path", r.URL.Path, "err", err)
		msg := "apply failed: " + err.Error()
		if errors.Is(err, syscall.EADDRINUSE) {
			msg = "apply failed: listen address already in use: " + err.Error()
		}
		writeError(w, http.StatusConflict, "", msg)
	}
}

// readSchemaBody reads the body of a POST or PUT of one rule or proxy and
// strictly decodes it into v (a *rules.Rule or *rules.ProxySpec). The
// Content-Type picks the format as on PUT /v1/config: a YAML type
// (application/yaml, application/x-yaml, text/yaml, text/x-yaml) means
// YAML, JSON types or no Content-Type mean JSON, anything else is 415.
// Both decoders share the config loader's limits (node count after alias
// expansion, nesting depth) and report unknown fields and wrong types as
// 400 with the field path relative to v.
//
// It returns the body and whether it is YAML, so callers can tell an
// absent member from an explicit null (rules.TopLevelKey).
func readSchemaBody(w http.ResponseWriter, r *http.Request, v any) (data []byte, isYAML bool, err error) {
	mt := mediaType(r.Header.Get("Content-Type"))
	if !isYAMLType(mt) {
		if mt != "" && !isJSONType(mt) {
			return nil, false, errStatus(http.StatusUnsupportedMediaType, "", "Content-Type must be application/json or application/yaml")
		}
		data, err := readJSONBody(w, r)
		if err != nil {
			return nil, false, err
		}
		if err := rules.DecodeJSON(data, v); err != nil {
			return nil, false, decodeError(err)
		}
		return data, false, nil
	}
	data, err = readBody(w, r)
	if err != nil {
		return nil, true, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, true, errStatus(http.StatusBadRequest, "", "request body is empty")
	}
	if err := checkYAMLExpansion(data); err != nil {
		return nil, true, err
	}
	if err := rules.DecodeYAML(data, v); err != nil {
		return nil, true, decodeError(err)
	}
	return data, true, nil
}

func pathName(r *http.Request) (string, bool) {
	name := r.PathValue("name")
	return name, rules.ValidName(name)
}

// ----- proxies -----

func (s *Server) findProxyView(name string) (ProxyView, bool) {
	cfg := s.eng.Config()
	for _, pv := range s.proxyViews(cfg) {
		if pv.Name == name {
			return pv, true
		}
	}
	return ProxyView{}, false
}

func (s *Server) handleProxies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, s.proxyViews(s.eng.Config()))
	case http.MethodPost:
		var spec rules.ProxySpec
		if _, _, err := readSchemaBody(w, r, &spec); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			for _, p := range c.Proxies {
				if p.Name == spec.Name {
					return errStatus(http.StatusConflict, "name", "proxy already exists")
				}
			}
			c.Proxies = append(c.Proxies, spec)
			prefix = fmt.Sprintf("proxies[%d]", len(c.Proxies)-1)
			return nil
		}); !ok {
			return
		}
		s.respondProxy(w, http.StatusCreated, spec)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

// respondProxy writes the committed view of spec.Name, falling back to
// spec when a concurrent change removed it.
func (s *Server) respondProxy(w http.ResponseWriter, status int, spec rules.ProxySpec) {
	if status == http.StatusCreated {
		w.Header().Set("Location", "/v1/proxies/"+spec.Name)
	}
	pv, ok := s.findProxyView(spec.Name)
	if !ok {
		pv = ProxyView{ProxySpec: spec}
		pv.Mock = nil
	}
	writeJSON(w, status, pv)
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	name, valid := pathName(r)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		pv, ok := s.findProxyView(name)
		if !valid || !ok {
			writeError(w, http.StatusNotFound, "", "proxy not found")
			return
		}
		writeJSON(w, http.StatusOK, pv)
	case http.MethodPut:
		if !valid {
			writeError(w, http.StatusNotFound, "", "proxy not found")
			return
		}
		var spec rules.ProxySpec
		data, isYAML, err := readSchemaBody(w, r, &spec)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		if spec.Name == "" {
			spec.Name = name
		}
		if spec.Name != name {
			writeValidation(w, []rules.FieldError{{Field: "name", Message: "must match the proxy name in the URL"}})
			return
		}
		// PUT replaces the proxy, except its mock block: a body without a
		// mock member keeps it (views omit it, so a view sent back must not
		// drop it); mock: null deletes it.
		hasMock, _, err := rules.TopLevelKey(data, isYAML, "mock")
		if err != nil {
			s.writeErr(w, r, decodeError(err), "")
			return
		}
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			for i := range c.Proxies {
				if c.Proxies[i].Name == name {
					next := spec
					if !hasMock {
						next.Mock = c.Proxies[i].Mock
					}
					c.Proxies[i] = next
					prefix = fmt.Sprintf("proxies[%d]", i)
					return nil
				}
			}
			return errStatus(http.StatusNotFound, "", "proxy not found")
		}); !ok {
			return
		}
		s.respondProxy(w, http.StatusOK, spec)
	case http.MethodDelete:
		if !valid {
			writeError(w, http.StatusNotFound, "", "proxy not found")
			return
		}
		if _, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			for i := range c.Proxies {
				if c.Proxies[i].Name == name {
					c.Proxies = append(c.Proxies[:i], c.Proxies[i+1:]...)
					return nil
				}
			}
			return errStatus(http.StatusNotFound, "", "proxy not found")
		}); !ok {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete)
	}
}

// ----- rules -----

func (s *Server) findRule(name string) (rules.Rule, bool) {
	return ruleIn(s.eng.Config(), name)
}

// ruleIn returns the rule called name in cfg.
func ruleIn(cfg *rules.Config, name string) (rules.Rule, bool) {
	if cfg == nil {
		return rules.Rule{}, false
	}
	for _, ru := range cfg.Rules {
		if ru.Name == name {
			return ru, true
		}
	}
	return rules.Rule{}, false
}

// errRuleExpired answers a write to a rule that the same commit deleted
// because its deadline had passed.
func errRuleExpired() *apiError { return errStatus(http.StatusNotFound, "", "rule expired") }

// deadlineError is a 422 about a rule's expires_at.
func deadlineError(msg string) *apiError {
	return &apiError{status: http.StatusUnprocessableEntity, field: "expires_at", msg: msg, own: true}
}

// checkWrittenDeadline checks a deadline a request asks to write: it must
// lie in the future and at most rules.MaxRuleTTL (plus one second) ahead
// of the engine's clock. The engine checks the upper bound again when it
// commits.
func checkWrittenDeadline(exp *rules.Timestamp, now time.Time) *apiError {
	if exp == nil {
		return nil
	}
	if !exp.Time().After(now) {
		return deadlineError("is in the past")
	}
	if exp.Time().Sub(now) > rules.MaxRuleTTL+time.Second {
		return deadlineError("more than 168h ahead")
	}
	return nil
}

// sameDeadline reports whether a written deadline is the rule's current
// one. Sending it back unchanged is not a new deadline, so it is not
// checked again (like any deadline a commit carries over).
func sameDeadline(written, cur *rules.Timestamp) bool {
	return written != nil && cur != nil && written.Time().Equal(cur.Time())
}

// writesDeadline reports whether a rule document asks to set expires_at
// itself: it has a non-null expires_at and no non-null ttl (a ttl always
// replaces expires_at).
func writesDeadline(ru rules.Rule) bool { return ru.TTL == nil && ru.ExpiresAt != nil }

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		list := s.eng.Config().Rules
		if list == nil {
			list = []rules.Rule{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var ru rules.Rule
		if _, _, err := readSchemaBody(w, r, &ru); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
			for _, x := range c.Rules {
				if x.Name == ru.Name {
					return errStatus(http.StatusConflict, "name", "rule already exists")
				}
			}
			if writesDeadline(ru) {
				if err := checkWrittenDeadline(ru.ExpiresAt, s.eng.Now()); err != nil {
					return err
				}
			}
			c.Rules = append(c.Rules, ru)
			prefix = fmt.Sprintf("rules[%d]", len(c.Rules)-1)
			return nil
		})
		if !ok {
			return
		}
		got, found := ruleIn(res.Config, ru.Name)
		if !found {
			// Only the commit's own pruning can remove a rule it added.
			s.writeErr(w, r, deadlineError("is in the past"), "")
			return
		}
		w.Header().Set("Location", "/v1/rules/"+got.Name)
		writeJSON(w, http.StatusCreated, got)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

// replaceRule swaps the rule called name for the result of edit, inside
// one Apply, and writes the committed rule (200). edit receives the
// current rule. When the commit deleted the rule because its deadline had
// passed, the answer is 404 "rule expired".
func (s *Server) replaceRule(w http.ResponseWriter, r *http.Request, name string, edit func(cur rules.Rule) (rules.Rule, error)) {
	var prefix string
	res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
		for i := range c.Rules {
			if c.Rules[i].Name != name {
				continue
			}
			nr, err := edit(c.Rules[i])
			if err != nil {
				return err
			}
			c.Rules[i] = nr
			prefix = fmt.Sprintf("rules[%d]", i)
			return nil
		}
		return errStatus(http.StatusNotFound, "", "rule not found")
	})
	if !ok {
		return
	}
	got, found := ruleIn(res.Config, name)
	if !found {
		s.writeErr(w, r, errRuleExpired(), "")
		return
	}
	writeJSON(w, http.StatusOK, got)
}

func (s *Server) handleRule(w http.ResponseWriter, r *http.Request) {
	name, valid := pathName(r)
	if !valid {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
			writeError(w, http.StatusNotFound, "", "rule not found")
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete)
		}
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		ru, ok := s.findRule(name)
		if !ok {
			writeError(w, http.StatusNotFound, "", "rule not found")
			return
		}
		writeJSON(w, http.StatusOK, ru)
	case http.MethodPut:
		var ru rules.Rule
		data, isYAML, err := readSchemaBody(w, r, &ru)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		if ru.Name == "" {
			ru.Name = name
		}
		if ru.Name != name {
			writeValidation(w, []rules.FieldError{{Field: "name", Message: "must match the rule name in the URL"}})
			return
		}
		// PUT replaces the rule, except its deadline: a body without ttl
		// and without an expires_at member keeps the current one, so a
		// client that does not know about deadlines never makes an
		// expiring rule permanent. expires_at: null clears it.
		hasExp, _, err := rules.TopLevelKey(data, isYAML, "expires_at")
		if err != nil {
			s.writeErr(w, r, decodeError(err), "")
			return
		}
		s.replaceRule(w, r, name, func(cur rules.Rule) (rules.Rule, error) {
			nr := ru.DeepCopy()
			switch {
			case nr.TTL != nil:
			case !hasExp:
				nr.ExpiresAt = cur.DeepCopy().ExpiresAt
			case nr.ExpiresAt != nil && !sameDeadline(nr.ExpiresAt, cur.ExpiresAt):
				if err := checkWrittenDeadline(nr.ExpiresAt, s.eng.Now()); err != nil {
					return rules.Rule{}, err
				}
			}
			return nr, nil
		})
	case http.MethodPatch:
		data, err := readJSONBody(w, r)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		s.replaceRule(w, r, name, func(cur rules.Rule) (rules.Rule, error) {
			return patchRule(cur, data, s.eng.Now())
		})
	case http.MethodDelete:
		if _, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			for i := range c.Rules {
				if c.Rules[i].Name == name {
					c.Rules = append(c.Rules[:i], c.Rules[i+1:]...)
					return nil
				}
			}
			return errStatus(http.StatusNotFound, "", "rule not found")
		}); !ok {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete)
	}
}

// patchRule applies an RFC 7396 merge patch to the JSON form of cur and
// strictly decodes the result. The name cannot be changed. A non-null ttl
// in the patch sets a new deadline (the current expires_at is dropped
// before merging); a non-null expires_at without one must lie ahead of
// now, unless it is the rule's current deadline.
func patchRule(cur rules.Rule, patch []byte, now time.Time) (rules.Rule, error) {
	doc, err := json.Marshal(cur)
	if err != nil {
		return rules.Rule{}, err
	}
	hasTTL, nullTTL, kerr := rules.TopLevelKey(patch, false, "ttl")
	newTTL := kerr == nil && hasTTL && !nullTTL
	hasExp, nullExp, kerr := rules.TopLevelKey(patch, false, "expires_at")
	newExp := kerr == nil && hasExp && !nullExp
	if newTTL {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(doc, &m); err == nil {
			delete(m, "expires_at")
			if b, err := json.Marshal(m); err == nil {
				doc = b
			}
		}
	}
	merged, err := MergePatch(doc, patch)
	if err != nil {
		return rules.Rule{}, errStatus(http.StatusBadRequest, "", "invalid merge patch: %s", strings.TrimPrefix(err.Error(), "patch: "))
	}
	var nr rules.Rule
	if err := rules.DecodeJSON(merged, &nr); err != nil {
		return rules.Rule{}, decodeError(err)
	}
	if nr.Name != cur.Name {
		return rules.Rule{}, errStatus(http.StatusUnprocessableEntity, "name", "cannot be changed")
	}
	if newExp && writesDeadline(nr) && !sameDeadline(nr.ExpiresAt, cur.ExpiresAt) {
		if err := checkWrittenDeadline(nr.ExpiresAt, now); err != nil {
			return rules.Rule{}, err
		}
	}
	return nr, nil
}

func (s *Server) handleRuleToggle(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowPost(w, r) {
			return
		}
		name, valid := pathName(r)
		if !valid {
			writeError(w, http.StatusNotFound, "", "rule not found")
			return
		}
		if _, err := readBody(w, r); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		s.replaceRule(w, r, name, func(cur rules.Rule) (rules.Rule, error) {
			cur.Enabled = on
			return cur, nil
		})
	}
}

// ----- panic, reset -----

func (s *Server) handlePanic(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	data, err := readJSONBody(w, r)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	var body struct {
		On  *bool           `json:"on"`
		TTL json.RawMessage `json:"ttl"`
	}
	if err := decodeStrict(data, &body); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	if body.On == nil {
		writeError(w, http.StatusBadRequest, "on", "required")
		return
	}
	ttl, hasTTL, perr := panicTTL(body.TTL)
	if perr != nil {
		s.writeErr(w, r, perr, "")
		return
	}
	if hasTTL && !*body.On {
		writeError(w, http.StatusBadRequest, "ttl", "only with on: true")
		return
	}
	if hasTTL {
		s.eng.SetPanicTTL(ttl)
	} else {
		s.eng.SetPanic(*body.On)
	}
	// SetPanic is a no-op on a closed engine; report that instead of
	// claiming success. (A concurrent opposite request can also make the
	// value differ; then the latest state is what the client must see.)
	on := s.eng.Panic()
	if on != *body.On {
		if _, err := s.eng.Apply(func(*rules.Config) error { return errEngineProbe }); !errors.Is(err, errEngineProbe) {
			writeError(w, http.StatusServiceUnavailable, "", "engine is shutting down")
			return
		}
	}
	pv := PanicView{Panic: on, Version: s.eng.Version()}
	if on {
		pv.ExpiresAt = s.panicExpiresAt()
	}
	writeJSON(w, http.StatusOK, pv)
}

// panicTTL parses the optional ttl of POST /v1/panic: a Go duration
// string in rules.MinPanicTTL..rules.MaxPanicTTL. Absent and null mean no
// ttl. A malformed value is a 400, one out of range a 422.
func panicTTL(raw json.RawMessage) (time.Duration, bool, *apiError) {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return 0, false, nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err != nil {
		return 0, false, errStatus(http.StatusBadRequest, "ttl", `must be a duration string like "30s"`)
	}
	d, err := time.ParseDuration(str)
	if err != nil {
		return 0, false, errStatus(http.StatusBadRequest, "ttl", `must be a duration string like "30s"`)
	}
	if d < rules.MinPanicTTL || d > rules.MaxPanicTTL {
		return 0, false, errStatus(http.StatusUnprocessableEntity, "ttl", "must be 10ms..24h")
	}
	return d, true, nil
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	if _, err := readBody(w, r); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	v, err := s.eng.Reset()
	if err != nil {
		if strings.Contains(err.Error(), "engine: closed") {
			writeError(w, http.StatusServiceUnavailable, "", "engine is shutting down")
			return
		}
		s.writeErr(w, r, err, "")
		return
	}
	writeJSON(w, http.StatusOK, VersionView{Version: v})
}

// errEngineProbe is returned by a mutator that only checks whether the
// engine still accepts mutations; Apply returns it unchanged when it does.
var errEngineProbe = errors.New("api: engine probe")

// decodeStrict decodes a small non-schema JSON body, rejecting unknown
// fields, wrong types and trailing data with a 400 apiError.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &te):
			return errStatus(http.StatusBadRequest, te.Field, "wrong type: expected %s", te.Type.String())
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			f, uerr := strconv.Unquote(strings.TrimPrefix(err.Error(), "json: unknown field "))
			if uerr != nil {
				f = ""
			}
			if len(f) > 64 { // the name is echoed
				f = f[:64] + "..."
			}
			return errStatus(http.StatusBadRequest, f, "unknown field")
		default:
			return errStatus(http.StatusBadRequest, "", "invalid JSON")
		}
	}
	// dec.More reports false for a stray '}' or ']', so read one more
	// token: anything but a clean end of input is trailing data.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errStatus(http.StatusBadRequest, "", "unexpected data after the JSON value")
	}
	return nil
}

// ----- config -----

// wantsYAML reports whether the Accept header prefers YAML over JSON.
func wantsYAML(accept string) bool {
	bestQ, yamlWins := -1.0, false
	for _, part := range strings.Split(accept, ",") {
		mt := mediaType(part)
		isY, isJ := isYAMLType(mt), mt == "application/json" || mt == "*/*" || mt == "application/*"
		if !isY && !isJ {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(part, ";")[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = f
				}
			}
		}
		if q <= 0 {
			continue
		}
		if q > bestQ {
			bestQ, yamlWins = q, isY
		}
	}
	return yamlWins
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		cfg := s.eng.Config()
		if wantsYAML(r.Header.Get("Accept")) {
			out, err := cfg.MarshalYAML()
			if err != nil {
				s.writeErr(w, r, err, "")
				return
			}
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(out)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		cfg, err := s.readConfigBody(w, r)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		res, ok := s.applyReport(w, r, nil, func(c *rules.Config) error {
			*c = *cfg
			return nil
		})
		if ok {
			writeJSON(w, http.StatusOK, ConfigPutView{Version: res.Version, Expired: res.Expired})
		}
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut)
	}
}

// configFormat picks YAML or JSON from the Content-Type, or, when there
// is none, from the first non-space byte of the body ('{' means JSON).
func configFormat(r *http.Request, data []byte) (yamlDoc bool, err error) {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		t := bytes.TrimSpace(data)
		return len(t) == 0 || t[0] != '{', nil
	}
	mt := mediaType(ct)
	switch {
	case isYAMLType(mt):
		return true, nil
	case mt == "application/json":
		return false, nil
	}
	return false, errStatus(http.StatusUnsupportedMediaType, "", "Content-Type must be application/json or application/yaml")
}

// readConfigBody decodes a whole config (strictly, defaults applied, not
// validated) from a YAML or JSON body.
func (s *Server) readConfigBody(w http.ResponseWriter, r *http.Request) (*rules.Config, error) {
	data, err := readBody(w, r)
	if err != nil {
		return nil, err
	}
	isYAML, err := configFormat(r, data)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errStatus(http.StatusBadRequest, "", "request body is empty")
	}
	var cfg *rules.Config
	if isYAML {
		if err := checkYAMLExpansion(data); err != nil {
			return nil, err
		}
		cfg, err = rules.Parse(data)
	} else {
		cfg, err = rules.ParseJSON(data)
	}
	if err != nil {
		return nil, decodeError(err)
	}
	return cfg, nil
}

// ----- validate -----

// Kinds of document POST /v1/validate recognizes.
const (
	ValidateKindConfig = "config"
	ValidateKindRule   = "rule"
	ValidateKindProxy  = "proxy"
)

// topLevelKeys returns the keys of a top-level JSON or YAML object; ok is
// false when the document is not an object.
func topLevelKeys(data []byte, isYAML bool) (map[string]bool, bool) {
	keys := map[string]bool{}
	if isYAML {
		var n yaml.Node
		if err := yaml.Unmarshal(data, &n); err != nil || n.Kind != yaml.DocumentNode || len(n.Content) != 1 {
			return nil, false
		}
		m := n.Content[0]
		if m.Kind != yaml.MappingNode {
			return nil, false
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			keys[m.Content[i].Value] = true
		}
		return keys, true
	}
	var m map[string]json.RawMessage
	// A JSON null decodes into a nil map with no error; it is not an object.
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return nil, false
	}
	for k := range m {
		keys[k] = true
	}
	return keys, true
}

// validateKind decides what a /v1/validate document without ?kind= is:
// an object with a top-level "actions" key is a rule, one with "phases" a
// scenario, one with "responses" a mock route, one with "protocol",
// "upstream" or "listen" a proxy, anything else a whole config.
func validateKind(keys map[string]bool) string {
	switch {
	case keys["actions"]:
		return ValidateKindRule
	case keys["phases"]:
		return ValidateKindScenario
	case keys["responses"]:
		return ValidateKindMockRoute
	case keys["protocol"], keys["upstream"], keys["listen"]:
		return ValidateKindProxy
	}
	return ValidateKindConfig
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	kind := r.URL.Query().Get("kind")
	switch kind {
	case "", ValidateKindConfig, ValidateKindRule, ValidateKindProxy, ValidateKindScenario, ValidateKindMock, ValidateKindMockRoute, ValidateKindCapture:
	default:
		writeError(w, http.StatusBadRequest, "kind", "unknown kind")
		return
	}
	data, err := readBody(w, r)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	isYAML, err := configFormat(r, data)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	res := ValidateView{Kind: cmp.Or(kind, ValidateKindConfig)}
	fail := func(errs []rules.FieldError) {
		if errs == nil {
			errs = []rules.FieldError{}
		}
		res.Errors = errs
		writeJSON(w, http.StatusOK, res)
	}
	if isYAML {
		if err := checkYAMLExpansion(data); err != nil {
			fail([]rules.FieldError{{Message: err.Error()}})
			return
		}
	}
	keys, ok := topLevelKeys(data, isYAML)
	if !ok {
		fail([]rules.FieldError{{Message: "document must be a JSON or YAML object"}})
		return
	}
	if kind == "" {
		res.Kind = validateKind(keys)
	}
	// ?proxy= checks a mock document in place of that proxy's block or
	// route, as PUT or POST there would.
	target := r.URL.Query().Get("proxy")
	if target != "" && res.Kind != ValidateKindMock && res.Kind != ValidateKindMockRoute {
		writeError(w, http.StatusBadRequest, "proxy", "only for mock and mock_route documents")
		return
	}
	decode := func(v any) error {
		if isYAML {
			return rules.DecodeYAML(data, v)
		}
		return rules.DecodeJSON(data, v)
	}
	var cfg *rules.Config
	var commitErr []rules.FieldError
	prefix := ""
	switch res.Kind {
	case ValidateKindRule:
		var ru rules.Rule
		if err := decode(&ru); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		prefix = placeRule(cfg, ru)
		// A rule is checked as POST would: a deadline it writes must lie
		// ahead. (A config document's past deadlines are not errors: its
		// rules would be deleted on import.)
		if writesDeadline(ru) {
			if ae := checkWrittenDeadline(ru.ExpiresAt, s.eng.Now()); ae != nil {
				commitErr = []rules.FieldError{{Field: ae.field, Message: ae.msg}}
			}
		}
	case ValidateKindScenario:
		var sc rules.Scenario
		if err := decode(&sc); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		prefix = placeScenario(cfg, sc)
	case ValidateKindProxy:
		var p rules.ProxySpec
		if err := decode(&p); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		hasMock, _, _ := rules.TopLevelKey(data, isYAML, "mock")
		prefix = placeProxy(cfg, p, !hasMock)
	case ValidateKindCapture:
		var c rules.CaptureSpec
		if err := decode(&c); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		prefix = placeCapture(cfg, c)
	case ValidateKindMock, ValidateKindMockRoute:
		var m rules.MockSpec
		var rt *rules.MockRoute
		doc := any(&m)
		if res.Kind == ValidateKindMockRoute {
			rt = new(rules.MockRoute)
			doc = rt
		}
		if err := decode(doc); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		if prefix, err = placeMock(cfg, target, &m, rt); err != nil {
			var ae *apiError
			if !errors.As(err, &ae) || ae.status == http.StatusNotFound {
				s.writeErr(w, r, err, "")
			} else {
				fail([]rules.FieldError{{Field: ae.field, Message: ae.msg}})
			}
			return
		}
	default:
		if isYAML {
			cfg, err = rules.Parse(data)
		} else {
			cfg, err = rules.ParseJSON(data)
		}
		if err != nil {
			fail(fieldErrors(err))
			return
		}
	}
	cfg.ApplyDefaults()
	if _, err := rules.Compile(cfg, 0); err != nil {
		var ve rules.ValidationErrors
		if errors.As(err, &ve) {
			fail(append(relativeErrors(ve, prefix), commitErr...))
			return
		}
		fail([]rules.FieldError{{Message: err.Error()}})
		return
	}
	if res.Kind == ValidateKindConfig || res.Kind == ValidateKindCapture {
		// Checked as the commit would be: the captures must leave room for
		// the run recorder, and a deadline the document writes may be at
		// most 168h ahead. Past deadlines are not errors (those rules
		// would be deleted).
		var ve rules.ValidationErrors
		if err := s.eng.CheckCommit(cfg); errors.As(err, &ve) {
			commitErr = relativeErrors(ve, prefix)
		}
	}
	if commitErr != nil {
		fail(commitErr)
		return
	}
	res.OK = true
	res.Errors = []rules.FieldError{}
	writeJSON(w, http.StatusOK, res)
}

// fieldErrors returns the problems of a decode error.
func fieldErrors(err error) []rules.FieldError {
	var ve rules.ValidationErrors
	if errors.As(err, &ve) {
		return []rules.FieldError(ve)
	}
	return []rules.FieldError{{Message: "invalid document"}}
}

// placeRule replaces the rule with ru's name in cfg, or appends ru, and
// returns its field path prefix.
func placeRule(cfg *rules.Config, ru rules.Rule) string {
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == ru.Name {
			cfg.Rules[i] = ru
			return fmt.Sprintf("rules[%d]", i)
		}
	}
	cfg.Rules = append(cfg.Rules, ru)
	return fmt.Sprintf("rules[%d]", len(cfg.Rules)-1)
}

// placeProxy replaces the proxy with p's name in cfg, or appends p, and
// returns its field path prefix. keepMock keeps the mock block of the
// proxy replaced, as PUT does for a document without one.
func placeProxy(cfg *rules.Config, p rules.ProxySpec, keepMock bool) string {
	for i := range cfg.Proxies {
		if cfg.Proxies[i].Name == p.Name {
			if keepMock {
				p.Mock = cfg.Proxies[i].Mock
			}
			cfg.Proxies[i] = p
			return fmt.Sprintf("proxies[%d]", i)
		}
	}
	cfg.Proxies = append(cfg.Proxies, p)
	return fmt.Sprintf("proxies[%d]", len(cfg.Proxies)-1)
}

// ----- read-only endpoints -----

func (s *Server) handlePresets(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, rules.ListPresets())
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.stats())
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	q := r.URL.Query()
	query := events.Query{Limit: events.DefaultRecentLimit}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "limit", "must be a positive integer")
			return
		}
		query.Limit = min(n, MaxLogLimit)
	}
	if v := q.Get("since_seq"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since_seq", "must be a non-negative integer")
			return
		}
		query.SinceSeq = n
	}
	for _, f := range []struct {
		name string
		dst  *string
		max  int
	}{{"proxy", &query.Proxy, maxFilterLen}, {"rule", &query.Rule, maxFilterLen}, {"kind", &query.Kind, maxFilterLen},
		{"scenario", &query.Scenario, events.MaxScenarioBytes}} {
		v := q.Get(f.name)
		if len(v) > f.max {
			writeError(w, http.StatusBadRequest, f.name, "too long")
			return
		}
		*f.dst = v
	}
	if v := q.Get(FilterParamTraceID); v != "" {
		if !events.ValidTraceID(v) {
			writeError(w, http.StatusBadRequest, FilterParamTraceID, errTraceID.Error())
			return
		}
		query.TraceID = v
	}
	writeLog(w, s.eng.Bus().Recent(query), query.SinceSeq > 0)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	var buf bytes.Buffer
	if err := s.eng.Bus().WritePrometheus(&buf); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	writeScenarioMetrics(&buf, s.eng.Scenarios())
	writeCaptureMetrics(&buf, s.eng.Captures())
	writeOTelMetrics(&buf, s.eng.OTelStats())
	writeProcessMetrics(&buf)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
