package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// State returns the current version, seed, panic mode, proxies (with
// status) and rules (GET /v1/state).
func (c *Client) State(ctx context.Context) (*State, error) {
	var st State
	if err := c.doJSON(ctx, http.MethodGet, "/v1/state", nil, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// ----- proxies -----

// Proxies lists every proxy with its status (GET /v1/proxies).
func (c *Client) Proxies(ctx context.Context) ([]ProxyView, error) {
	var out []ProxyView
	if err := c.doJSON(ctx, http.MethodGet, "/v1/proxies", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Proxy returns one proxy with its status (GET /v1/proxies/{name}).
func (c *Client) Proxy(ctx context.Context, name string) (*ProxyView, error) {
	path, err := namePath("/v1/proxies", "proxy", name)
	if err != nil {
		return nil, err
	}
	var out ProxyView
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddProxy creates a proxy (POST /v1/proxies) and returns it as stored,
// with its status. A duplicate name is a conflict (IsConflict); an invalid
// spec is a validation error with paths relative to the proxy.
func (c *Client) AddProxy(ctx context.Context, spec ProxySpec) (*ProxyView, error) {
	var out ProxyView
	if err := c.doJSON(ctx, http.MethodPost, "/v1/proxies", nil, spec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutProxy replaces the proxy called name (PUT /v1/proxies/{name}). The
// spec's Name must be empty or equal to name. Only a changed listener is
// restarted.
//
// A spec with a nil Mock keeps the proxy's mock block (views never carry
// it, so writing back an edited Proxy result keeps the block and its
// response sequences). PutProxy cannot delete the block: use DeleteMock.
func (c *Client) PutProxy(ctx context.Context, name string, spec ProxySpec) (*ProxyView, error) {
	path, err := namePath("/v1/proxies", "proxy", name)
	if err != nil {
		return nil, err
	}
	var out ProxyView
	if err := c.doJSON(ctx, http.MethodPut, path, nil, spec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddProxyYAML creates a proxy from a YAML document holding one ProxySpec
// (POST /v1/proxies with Content-Type application/yaml). The server
// decodes it as strictly as a config file: an unknown field is a 400
// APIError whose Field is the path within the proxy.
func (c *Client) AddProxyYAML(ctx context.Context, doc []byte) (*ProxyView, error) {
	var out ProxyView
	if err := c.doYAML(ctx, http.MethodPost, "/v1/proxies", doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutProxyYAML replaces the proxy called name with a YAML document
// (PUT /v1/proxies/{name} with Content-Type application/yaml). The
// document's name must be absent or equal to name.
func (c *Client) PutProxyYAML(ctx context.Context, name string, doc []byte) (*ProxyView, error) {
	path, err := namePath("/v1/proxies", "proxy", name)
	if err != nil {
		return nil, err
	}
	var out ProxyView
	if err := c.doYAML(ctx, http.MethodPut, path, doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteProxy removes a proxy (DELETE /v1/proxies/{name}). It is a
// validation error while a rule, a capture or retry_after.proxies still
// references the proxy.
func (c *Client) DeleteProxy(ctx context.Context, name string) error {
	path, err := namePath("/v1/proxies", "proxy", name)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

// ----- rules -----

// Rules lists every rule in evaluation order (GET /v1/rules).
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	var out []Rule
	if err := c.doJSON(ctx, http.MethodGet, "/v1/rules", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Rule returns one rule (GET /v1/rules/{name}).
func (c *Client) Rule(ctx context.Context, name string) (*Rule, error) {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return nil, err
	}
	var out Rule
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddRule appends a rule (POST /v1/rules) and returns it as stored. Note
// that a Rule literal with Enabled false is created disabled. A duplicate
// name is a conflict; an invalid rule is a validation error with paths
// relative to the rule (for example "actions[0].latency.ms").
//
// Give rules a TTL, so a fault left behind by a crashed test or script
// removes itself: the server deletes the rule once it expires, and the
// stored rule carries the resulting ExpiresAt instead of the TTL.
//
//	c.AddRule(ctx, client.Rule{
//		Name:    "slow-db",
//		Proxy:   "pg-main",
//		Enabled: true,
//		TTL:     client.TTL(time.Minute),
//		Actions: []client.Action{{PGDelay: &client.PGDelayAction{MS: 500}}},
//	})
func (c *Client) AddRule(ctx context.Context, rule Rule) (*Rule, error) {
	var out Rule
	if err := c.doJSON(ctx, http.MethodPost, "/v1/rules", nil, rule, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutRule replaces the rule called name (PUT /v1/rules/{name}), keeping
// its position. The rule's Name must be empty or equal to name.
//
// A rule with neither TTL nor ExpiresAt keeps the deadline the stored rule
// has, so writing back an edited copy never makes an expiring rule
// permanent; a TTL sets a new deadline and an ExpiresAt replaces it. To
// remove a deadline, use SetRuleTTL(ctx, name, 0).
func (c *Client) PutRule(ctx context.Context, name string, rule Rule) (*Rule, error) {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return nil, err
	}
	var out Rule
	if err := c.doJSON(ctx, http.MethodPut, path, nil, rule, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddRuleYAML appends a rule from a YAML document holding one Rule
// (POST /v1/rules with Content-Type application/yaml) and returns it as
// stored. Fields left out take their defaults (enabled: true). The server
// decodes it as strictly as a config file: an unknown field is a 400
// APIError whose Field is the path within the rule.
func (c *Client) AddRuleYAML(ctx context.Context, doc []byte) (*Rule, error) {
	var out Rule
	if err := c.doYAML(ctx, http.MethodPost, "/v1/rules", doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutRuleYAML replaces the rule called name with a YAML document
// (PUT /v1/rules/{name} with Content-Type application/yaml), keeping its
// position. The document's name must be absent or equal to name.
func (c *Client) PutRuleYAML(ctx context.Context, name string, doc []byte) (*Rule, error) {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return nil, err
	}
	var out Rule
	if err := c.doYAML(ctx, http.MethodPut, path, doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// doYAML sends doc as a YAML body and decodes the JSON response into out.
func (c *Client) doYAML(ctx context.Context, method, path string, doc []byte, out any) error {
	if doc == nil {
		doc = []byte{}
	}
	data, err := c.doRaw(ctx, request{method: method, path: path, body: doc, contentType: "application/yaml"})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("snag client: decoding %s %s response: %w", method, path, err)
	}
	return nil
}

// PatchRule applies an RFC 7396 JSON merge patch to the rule called name
// (PATCH /v1/rules/{name}) and returns the result. patch is sent as is
// when it is a []byte, json.RawMessage or string, and JSON-encoded
// otherwise (use a map: encoding a Rule would send every field).
//
// Objects merge and null deletes a member; arrays such as actions are
// replaced whole. To switch trigger kind, null the old one:
//
//	{"trigger": {"every_nth": null, "percent": 5}}
//
// The name cannot be changed (validation error on field "name").
func (c *Client) PatchRule(ctx context.Context, name string, patch any) (*Rule, error) {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return nil, err
	}
	if patch == nil {
		return nil, fmt.Errorf("snag client: nil merge patch")
	}
	body, err := encodeBody(patch)
	if err != nil {
		return nil, err
	}
	data, err := c.doRaw(ctx, request{
		method: http.MethodPatch, path: path, body: body,
		contentType: "application/merge-patch+json",
	})
	if err != nil {
		return nil, err
	}
	var out Rule
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding PATCH %s response: %w", path, err)
	}
	return &out, nil
}

// EnableRule enables a rule (POST /v1/rules/{name}/enable).
func (c *Client) EnableRule(ctx context.Context, name string) (*Rule, error) {
	return c.toggleRule(ctx, name, "enable")
}

// DisableRule disables a rule (POST /v1/rules/{name}/disable).
func (c *Client) DisableRule(ctx context.Context, name string) (*Rule, error) {
	return c.toggleRule(ctx, name, "disable")
}

func (c *Client) toggleRule(ctx context.Context, name, verb string) (*Rule, error) {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return nil, err
	}
	var out Rule
	if err := c.doJSON(ctx, http.MethodPost, path+"/"+verb, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteRule removes a rule (DELETE /v1/rules/{name}).
func (c *Client) DeleteRule(ctx context.Context, name string) error {
	path, err := namePath("/v1/rules", "rule", name)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

// TTL returns a rule TTL for Rule.TTL: the server deletes the rule d after
// it is written (d must be 10ms..168h).
func TTL(d time.Duration) *Duration {
	v := Duration(d)
	return &v
}

// SetRuleTTL gives the rule called name a new deadline, ttl from now
// (PATCH {"ttl": ...}), longer or shorter than the current one. A ttl <= 0
// removes the deadline (PATCH {"expires_at": null}), so the rule stays
// until it is deleted.
func (c *Client) SetRuleTTL(ctx context.Context, name string, ttl time.Duration) (*Rule, error) {
	if ttl <= 0 {
		return c.PatchRule(ctx, name, map[string]any{"expires_at": nil})
	}
	return c.PatchRule(ctx, name, map[string]any{"ttl": Duration(ttl).String()})
}

// ----- panic, reset -----

// SetPanic turns panic mode on or off (POST /v1/panic). While it is on,
// every rule is bypassed.
func (c *Client) SetPanic(ctx context.Context, on bool) (*PanicState, error) {
	var out PanicState
	body := struct {
		On bool `json:"on"`
	}{on}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/panic", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetPanicFor turns panic mode on for ttl (10ms..24h; POST /v1/panic with
// a ttl). When it ends, panic mode turns off by itself and every remaining
// rule applies again, so it is not an emergency stop: use SetPanic(ctx,
// true) for that. A later SetPanic replaces the deadline.
func (c *Client) SetPanicFor(ctx context.Context, ttl time.Duration) (*PanicState, error) {
	var out PanicState
	body := struct {
		On  bool   `json:"on"`
		TTL string `json:"ttl"`
	}{true, ttl.String()}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/panic", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Reset disables every rule and resets statistics, keeping proxies
// (POST /v1/reset). It returns the new rule set version.
func (c *Client) Reset(ctx context.Context) (uint64, error) {
	var out versionView
	if err := c.doJSON(ctx, http.MethodPost, "/v1/reset", nil, nil, &out); err != nil {
		return 0, err
	}
	return out.Version, nil
}

// ----- config -----

// Config returns the whole current configuration (GET /v1/config).
func (c *Client) Config(ctx context.Context) (*Config, error) {
	var out Config
	if err := c.doJSON(ctx, http.MethodGet, "/v1/config", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfigYAML returns the whole current configuration as YAML, suitable for
// snag.yaml (GET /v1/config with Accept: application/yaml).
func (c *Client) ConfigYAML(ctx context.Context) ([]byte, error) {
	return c.doRaw(ctx, request{method: http.MethodGet, path: "/v1/config", accept: "application/yaml"})
}

// PutConfig replaces the whole configuration atomically (PUT /v1/config)
// and returns the new version. A seed of 0 keeps the current seed.
func (c *Client) PutConfig(ctx context.Context, cfg *Config) (uint64, error) {
	if cfg == nil {
		return 0, fmt.Errorf("snag client: nil config")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return 0, fmt.Errorf("snag client: encoding config: %w", err)
	}
	return c.PutConfigJSON(ctx, data)
}

// PutConfigYAML replaces the whole configuration with a YAML document
// (PUT /v1/config) and returns the new version.
func (c *Client) PutConfigYAML(ctx context.Context, doc []byte) (uint64, error) {
	return c.putConfig(ctx, doc, "application/yaml")
}

// PutConfigJSON replaces the whole configuration with a JSON document
// (PUT /v1/config) and returns the new version.
func (c *Client) PutConfigJSON(ctx context.Context, doc []byte) (uint64, error) {
	return c.putConfig(ctx, doc, "application/json")
}

// PutConfigResult is PutConfig that also reports the rules the server
// deleted at once because their expires_at had already passed.
func (c *Client) PutConfigResult(ctx context.Context, cfg *Config) (*ConfigResult, error) {
	if cfg == nil {
		return nil, fmt.Errorf("snag client: nil config")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("snag client: encoding config: %w", err)
	}
	return c.PutConfigJSONResult(ctx, data)
}

// PutConfigYAMLResult is PutConfigYAML that also reports the rules the
// server deleted at once because their expires_at had already passed.
func (c *Client) PutConfigYAMLResult(ctx context.Context, doc []byte) (*ConfigResult, error) {
	return c.putConfigResult(ctx, doc, "application/yaml")
}

// PutConfigJSONResult is PutConfigJSON that also reports the rules the
// server deleted at once because their expires_at had already passed.
func (c *Client) PutConfigJSONResult(ctx context.Context, doc []byte) (*ConfigResult, error) {
	return c.putConfigResult(ctx, doc, "application/json")
}

func (c *Client) putConfig(ctx context.Context, doc []byte, ct string) (uint64, error) {
	res, err := c.putConfigResult(ctx, doc, ct)
	if err != nil {
		return 0, err
	}
	return res.Version, nil
}

func (c *Client) putConfigResult(ctx context.Context, doc []byte, ct string) (*ConfigResult, error) {
	if doc == nil {
		doc = []byte{}
	}
	data, err := c.doRaw(ctx, request{method: http.MethodPut, path: "/v1/config", body: doc, contentType: ct})
	if err != nil {
		return nil, err
	}
	var out ConfigResult
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding PUT /v1/config response: %w", err)
	}
	return &out, nil
}

// Validate checks a config, rule or proxy without applying it
// (POST /v1/validate). A []byte or string doc is sent as is: the server
// reads it as JSON when it starts with '{' and as YAML otherwise. Any
// other value (a Rule, ProxySpec, *Config, map...) is JSON-encoded. The
// server decides the kind by shape: a top-level "actions" key is a rule;
// "phases" a scenario; "responses" a mock route; "protocol", "upstream" or
// "listen" a proxy; anything else a config. A mock block and a capture
// have no such key: check them with ValidateKind.
//
// An invalid document is not an error: check ValidateResult.OK.
func (c *Client) Validate(ctx context.Context, doc any) (*ValidateResult, error) {
	return c.validate(ctx, nil, doc)
}

// ValidateKind is Validate with the kind of doc given instead of guessed
// from its shape (POST /v1/validate?kind=): one of the ValidateKind
// constants, or "" to guess. An unknown kind is a 400 APIError.
func (c *Client) ValidateKind(ctx context.Context, kind string, doc any, opts ...ValidateOption) (*ValidateResult, error) {
	var o validateOptions
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	q := url.Values{}
	if kind != "" {
		q.Set("kind", kind)
	}
	if o.proxy != "" {
		q.Set("proxy", o.proxy)
	}
	return c.validate(ctx, q, doc)
}

// ValidateOption configures ValidateKind.
type ValidateOption func(*validateOptions)

type validateOptions struct {
	proxy string
}

// ForProxy checks a mock block or route in place of proxy's block or
// same-named route, so budgets count it as PUT or AddMockRoute would. An
// unknown proxy is a 404 APIError; any other kind of document a 400.
func ForProxy(proxy string) ValidateOption {
	return func(o *validateOptions) { o.proxy = proxy }
}

func (c *Client) validate(ctx context.Context, query url.Values, doc any) (*ValidateResult, error) {
	if doc == nil {
		return nil, fmt.Errorf("snag client: nil document")
	}
	req := request{method: http.MethodPost, path: "/v1/validate", query: query}
	switch d := doc.(type) {
	case []byte:
		req.body = d
	case string:
		req.body = []byte(d)
	default:
		data, err := encodeBody(doc)
		if err != nil {
			return nil, err
		}
		req.body, req.contentType = data, "application/json"
	}
	data, err := c.doRaw(ctx, req)
	if err != nil {
		return nil, err
	}
	var out ValidateResult
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding POST /v1/validate response: %w", err)
	}
	return &out, nil
}

// ----- read-only -----

// Presets lists every network, HTTP, Postgres, Redis and MySQL preset
// (GET /v1/presets).
func (c *Client) Presets(ctx context.Context) (*PresetCatalog, error) {
	var out PresetCatalog
	if err := c.doJSON(ctx, http.MethodGet, "/v1/presets", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Stats returns per-proxy and per-rule statistics (GET /v1/stats).
func (c *Client) Stats(ctx context.Context) (*Snapshot, error) {
	var out Snapshot
	if err := c.doJSON(ctx, http.MethodGet, "/v1/stats", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Log returns recent events from the server's ring buffer, oldest first
// (GET /v1/log).
func (c *Client) Log(ctx context.Context, q LogQuery) ([]Event, error) {
	v := url.Values{}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Proxy != "" {
		v.Set("proxy", q.Proxy)
	}
	if q.Rule != "" {
		v.Set("rule", q.Rule)
	}
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if q.SinceSeq > 0 {
		v.Set("since_seq", strconv.FormatUint(q.SinceSeq, 10))
	}
	if q.Scenario != "" {
		v.Set("scenario", q.Scenario)
	}
	if q.TraceID != "" {
		v.Set("trace_id", q.TraceID)
	}
	var out logView
	if err := c.doJSON(ctx, http.MethodGet, "/v1/log", v, nil, &out); err != nil {
		return nil, err
	}
	// A server without scenarios or trace IDs ignores those queries.
	if q.Scenario != "" || q.TraceID != "" {
		f := Filter{Scenario: q.Scenario, TraceID: q.TraceID}
		out.Events = slices.DeleteFunc(out.Events, func(e Event) bool { return !matchFilter(f, &e) })
	}
	if out.Events == nil {
		out.Events = []Event{}
	}
	return out.Events, nil
}

// Metrics returns the Prometheus text exposition (format 0.0.4) of
// GET /metrics.
func (c *Client) Metrics(ctx context.Context) ([]byte, error) {
	return c.doRaw(ctx, request{method: http.MethodGet, path: "/metrics", accept: "text/plain"})
}
