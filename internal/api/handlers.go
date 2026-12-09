package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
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
}

// ProxyView is a proxy in API responses: every ProxySpec field plus its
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

// StateView is the body of GET /v1/state.
type StateView struct {
	Version uint64       `json:"version"`
	Seed    uint64       `json:"seed"`
	Panic   bool         `json:"panic"`
	Proxies []ProxyView  `json:"proxies"`
	Rules   []rules.Rule `json:"rules"`
}

// VersionView is the body of responses to whole-config mutations.
type VersionView struct {
	Version uint64 `json:"version"`
}

// PanicView is the body of POST /v1/panic responses.
type PanicView struct {
	Panic   bool   `json:"panic"`
	Version uint64 `json:"version"`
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
		st[ps.Name] = ProxyStatusView{Listening: ps.Listening, Addr: ps.Addr, ActiveConns: ps.ActiveConns, Error: ps.Error}
	}
	out := make([]ProxyView, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		out = append(out, ProxyView{ProxySpec: p, Status: st[p.Name]})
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
		Version: rs.Version(),
		Seed:    cfg.Seed,
		Panic:   rs.Panic(),
		Proxies: s.proxyViews(cfg),
		Rules:   ruleList,
	})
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
// It reports whether the mutation succeeded.
func (s *Server) apply(w http.ResponseWriter, r *http.Request, prefix *string, mut func(c *rules.Config) error) (uint64, bool) {
	v, err := s.eng.Apply(mut)
	if err == nil {
		return v, true
	}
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
	default:
		s.logger.Warn("api: apply failed", "method", r.Method, "path", r.URL.Path, "err", err)
		msg := "apply failed: " + err.Error()
		if errors.Is(err, syscall.EADDRINUSE) {
			msg = "apply failed: listen address already in use: " + err.Error()
		}
		writeError(w, http.StatusConflict, "", msg)
	}
	return 0, false
}

// readSchemaBody reads the body of a POST or PUT of one rule or proxy and
// strictly decodes it into v (a *rules.Rule or *rules.ProxySpec). The
// Content-Type picks the format as on PUT /v1/config: a YAML type
// (application/yaml, application/x-yaml, text/yaml, text/x-yaml) means
// YAML, JSON types or no Content-Type mean JSON, anything else is 415.
// Both decoders share the config loader's limits (node count after alias
// expansion, nesting depth) and report unknown fields and wrong types as
// 400 with the field path relative to v.
func readSchemaBody(w http.ResponseWriter, r *http.Request, v any) error {
	mt := mediaType(r.Header.Get("Content-Type"))
	if !isYAMLType(mt) {
		if mt != "" && !isJSONType(mt) {
			return errStatus(http.StatusUnsupportedMediaType, "", "Content-Type must be application/json or application/yaml")
		}
		data, err := readJSONBody(w, r)
		if err != nil {
			return err
		}
		if err := rules.DecodeJSON(data, v); err != nil {
			return decodeError(err)
		}
		return nil
	}
	data, err := readBody(w, r)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return errStatus(http.StatusBadRequest, "", "request body is empty")
	}
	if err := checkYAMLExpansion(data); err != nil {
		return err
	}
	if err := rules.DecodeYAML(data, v); err != nil {
		return decodeError(err)
	}
	return nil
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
		if err := readSchemaBody(w, r, &spec); err != nil {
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
		if err := readSchemaBody(w, r, &spec); err != nil {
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
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			for i := range c.Proxies {
				if c.Proxies[i].Name == name {
					c.Proxies[i] = spec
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
	for _, ru := range s.eng.Config().Rules {
		if ru.Name == name {
			return ru, true
		}
	}
	return rules.Rule{}, false
}

func (s *Server) respondRule(w http.ResponseWriter, status int, ru rules.Rule) {
	if status == http.StatusCreated {
		w.Header().Set("Location", "/v1/rules/"+ru.Name)
	}
	if cur, ok := s.findRule(ru.Name); ok {
		ru = cur
	}
	writeJSON(w, status, ru)
}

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
		if err := readSchemaBody(w, r, &ru); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			for _, x := range c.Rules {
				if x.Name == ru.Name {
					return errStatus(http.StatusConflict, "name", "rule already exists")
				}
			}
			c.Rules = append(c.Rules, ru)
			prefix = fmt.Sprintf("rules[%d]", len(c.Rules)-1)
			return nil
		}); !ok {
			return
		}
		s.respondRule(w, http.StatusCreated, ru)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

// replaceRule swaps the rule called name for the result of edit, inside
// one Apply. edit receives the current rule.
func (s *Server) replaceRule(w http.ResponseWriter, r *http.Request, name string, edit func(cur rules.Rule) (rules.Rule, error)) (rules.Rule, bool) {
	var prefix string
	var out rules.Rule
	_, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
		for i := range c.Rules {
			if c.Rules[i].Name != name {
				continue
			}
			nr, err := edit(c.Rules[i])
			if err != nil {
				return err
			}
			c.Rules[i] = nr
			out = nr
			prefix = fmt.Sprintf("rules[%d]", i)
			return nil
		}
		return errStatus(http.StatusNotFound, "", "rule not found")
	})
	return out, ok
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
		if err := readSchemaBody(w, r, &ru); err != nil {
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
		out, ok := s.replaceRule(w, r, name, func(rules.Rule) (rules.Rule, error) { return ru, nil })
		if ok {
			s.respondRule(w, http.StatusOK, out)
		}
	case http.MethodPatch:
		data, err := readJSONBody(w, r)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		out, ok := s.replaceRule(w, r, name, func(cur rules.Rule) (rules.Rule, error) {
			return patchRule(cur, data)
		})
		if ok {
			s.respondRule(w, http.StatusOK, out)
		}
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
// strictly decodes the result. The name cannot be changed.
func patchRule(cur rules.Rule, patch []byte) (rules.Rule, error) {
	doc, err := json.Marshal(cur)
	if err != nil {
		return rules.Rule{}, err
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
		out, ok := s.replaceRule(w, r, name, func(cur rules.Rule) (rules.Rule, error) {
			cur.Enabled = on
			return cur, nil
		})
		if ok {
			s.respondRule(w, http.StatusOK, out)
		}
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
		On *bool `json:"on"`
	}
	if err := decodeStrict(data, &body); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	if body.On == nil {
		writeError(w, http.StatusBadRequest, "on", "required")
		return
	}
	s.eng.SetPanic(*body.On)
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
	writeJSON(w, http.StatusOK, PanicView{Panic: on, Version: s.eng.Version()})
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
		v, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			*c = *cfg
			return nil
		})
		if ok {
			writeJSON(w, http.StatusOK, VersionView{Version: v})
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
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, false
	}
	for k := range m {
		keys[k] = true
	}
	return keys, true
}

// validateKind decides what a /v1/validate document is: an object with a
// top-level "actions" key is a rule, one with "protocol", "upstream" or
// "listen" a proxy, anything else a whole config.
func validateKind(keys map[string]bool) string {
	switch {
	case keys["actions"]:
		return ValidateKindRule
	case keys["protocol"], keys["upstream"], keys["listen"]:
		return ValidateKindProxy
	}
	return ValidateKindConfig
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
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
	res := ValidateView{Kind: ValidateKindConfig}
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
	res.Kind = validateKind(keys)
	decode := func(v any) error {
		if isYAML {
			return rules.DecodeYAML(data, v)
		}
		return rules.DecodeJSON(data, v)
	}
	var cfg *rules.Config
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
	case ValidateKindProxy:
		var p rules.ProxySpec
		if err := decode(&p); err != nil {
			fail(fieldErrors(err))
			return
		}
		cfg = s.eng.Config()
		prefix = placeProxy(cfg, p)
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
			fail(relativeErrors(ve, prefix))
			return
		}
		fail([]rules.FieldError{{Message: err.Error()}})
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
// returns its field path prefix.
func placeProxy(cfg *rules.Config, p rules.ProxySpec) string {
	for i := range cfg.Proxies {
		if cfg.Proxies[i].Name == p.Name {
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
	writeJSON(w, http.StatusOK, s.eng.Bus().Stats())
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
	}{{"proxy", &query.Proxy}, {"rule", &query.Rule}, {"kind", &query.Kind}} {
		v := q.Get(f.name)
		if len(v) > maxFilterLen {
			writeError(w, http.StatusBadRequest, f.name, "too long")
			return
		}
		*f.dst = v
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
	writeProcessMetrics(&buf)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
