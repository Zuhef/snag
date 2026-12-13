package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/zuhef/snag/internal/rules"
)

// Mock types: an http proxy's mock block answers matching requests itself
// instead of forwarding them.
type (
	// MockSpec is a proxy's mock block (ProxySpec.Mock).
	MockSpec = rules.MockSpec
	// MockRoute answers the requests its Match passes with Responses in
	// order. Enabled must be set explicitly in Go literals (the zero value
	// means disabled).
	MockRoute = rules.MockRoute
	// MockResponse is one answer of a MockRoute.
	MockResponse = rules.MockResponse
	// MockUnmatched is the answer to an unmatched request when the block
	// blocks unmatched requests.
	MockUnmatched = rules.MockUnmatched
)

// MockView is a mock block as the API returns it: the block plus its
// runtime status under "status".
type MockView struct {
	MockSpec
	Status MockStatus `json:"status"`
}

// MockStatus is the runtime status of a mock block. Mocked and MockMisses
// are the proxy's statistics since the last statistics reset (Reset);
// ResetMock does not clear them.
type MockStatus struct {
	// BlockUnmatchedEffective is true when unmatched requests get the
	// Unmatched answer: BlockUnmatched is set or the proxy has no
	// upstream.
	BlockUnmatchedEffective bool `json:"block_unmatched_effective"`
	// UpstreamLess reports whether the proxy has no upstream.
	UpstreamLess bool `json:"upstream_less"`
	// Routes lists every route in order.
	Routes     []MockRouteStatus `json:"routes"`
	Mocked     uint64            `json:"mocked"`
	MockMisses uint64            `json:"mock_misses"`
}

// MockRouteStatus is a route's hits since its sequence (re)started and
// the 1-based index of the response its next hit gets.
type MockRouteStatus struct {
	Name         string `json:"name"`
	Hits         uint64 `json:"hits"`
	NextResponse int    `json:"next_response"`
}

// UnmarshalJSON decodes a MockView: "status" into Status and every other
// member into the MockSpec (whose strict decoder would otherwise reject
// "status").
func (v *MockView) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	var st MockStatus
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
	var spec MockSpec
	if err := json.Unmarshal(rest, &spec); err != nil {
		return err
	}
	v.MockSpec, v.Status = spec, st
	return nil
}

// AddOption configures AddMockRoute and AddMockRouteYAML.
type AddOption func(*addOptions)

type addOptions struct {
	before string
}

// Before inserts the new route before the route called name instead of
// appending it. A name the block lacks is a validation error on field
// "before".
func Before(name string) AddOption {
	return func(o *addOptions) { o.before = name }
}

// mockPath returns the path of proxy's mock block.
func mockPath(proxy string) (string, error) {
	path, err := namePath("/v1/proxies", "proxy", proxy)
	return path + "/mock", err
}

// routePath returns the path of proxy's mock route called name.
func routePath(proxy, name string) (string, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return "", err
	}
	return namePath(path+"/routes", "mock route", name)
}

// Mock returns the mock block of proxy with its status
// (GET /v1/proxies/{name}/mock). A proxy without a block is not found.
func (c *Client) Mock(ctx context.Context, proxy string) (*MockView, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return nil, err
	}
	var out MockView
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutMock replaces (or adds) the mock block of an http proxy
// (PUT /v1/proxies/{name}/mock). Validation errors have paths relative to
// the block.
func (c *Client) PutMock(ctx context.Context, proxy string, m MockSpec) (*MockView, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return nil, err
	}
	var out MockView
	if err := c.doJSON(ctx, http.MethodPut, path, nil, m, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutMockYAML is PutMock with a YAML document.
func (c *Client) PutMockYAML(ctx context.Context, proxy string, doc []byte) (*MockView, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return nil, err
	}
	var out MockView
	if err := c.doYAML(ctx, http.MethodPut, path, doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteMock removes the mock block of proxy
// (DELETE /v1/proxies/{name}/mock). It is a validation error on field
// "upstream" when the proxy has no upstream.
func (c *Client) DeleteMock(ctx context.Context, proxy string) error {
	path, err := mockPath(proxy)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

// MockRoutes lists the routes of proxy's mock block in order
// (GET /v1/proxies/{name}/mock/routes).
func (c *Client) MockRoutes(ctx context.Context, proxy string) ([]MockRoute, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return nil, err
	}
	var out []MockRoute
	if err := c.doJSON(ctx, http.MethodGet, path+"/routes", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// MockRoute returns one route of proxy's mock block
// (GET /v1/proxies/{name}/mock/routes/{route}).
func (c *Client) MockRoute(ctx context.Context, proxy, name string) (*MockRoute, error) {
	return c.routeCall(ctx, http.MethodGet, proxy, name, "", nil)
}

// AddMockRoute appends a route to proxy's mock block, or inserts it with
// Before (POST /v1/proxies/{name}/mock/routes), and returns it as stored.
// A proxy without a block gets one. Note that a MockRoute literal with
// Enabled false is created disabled. A duplicate name is a conflict; an
// invalid route a validation error with paths relative to the route.
func (c *Client) AddMockRoute(ctx context.Context, proxy string, r MockRoute, opts ...AddOption) (*MockRoute, error) {
	body, err := encodeBody(r)
	if err != nil {
		return nil, err
	}
	return c.addRoute(ctx, proxy, body, "application/json", opts)
}

// AddMockRouteYAML is AddMockRoute with a YAML document holding one route.
// Fields left out take their defaults (enabled: true).
func (c *Client) AddMockRouteYAML(ctx context.Context, proxy string, doc []byte, opts ...AddOption) (*MockRoute, error) {
	if doc == nil {
		doc = []byte{}
	}
	return c.addRoute(ctx, proxy, doc, "application/yaml", opts)
}

func (c *Client) addRoute(ctx context.Context, proxy string, body []byte, ct string, opts []AddOption) (*MockRoute, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return nil, err
	}
	var o addOptions
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	var q url.Values
	if o.before != "" {
		q = url.Values{"before": {o.before}}
	}
	path += "/routes"
	data, err := c.doRaw(ctx, request{method: http.MethodPost, path: path, query: q, body: body, contentType: ct})
	if err != nil {
		return nil, err
	}
	var out MockRoute
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding POST %s response: %w", path, err)
	}
	return &out, nil
}

// PutMockRoute replaces the route called name, keeping its position
// (PUT /v1/proxies/{name}/mock/routes/{route}). r.Name must be empty or
// equal to name.
func (c *Client) PutMockRoute(ctx context.Context, proxy, name string, r MockRoute) (*MockRoute, error) {
	return c.routeCall(ctx, http.MethodPut, proxy, name, "", r)
}

// PatchMockRoute applies an RFC 7396 JSON merge patch to the route called
// name (PATCH /v1/proxies/{name}/mock/routes/{route}) and returns the
// result. Objects merge and null deletes a member; arrays such as
// responses are replaced whole. The name cannot be changed (validation
// error on field "name").
func (c *Client) PatchMockRoute(ctx context.Context, proxy, name string, patch map[string]any) (*MockRoute, error) {
	path, err := routePath(proxy, name)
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
	var out MockRoute
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding PATCH %s response: %w", path, err)
	}
	return &out, nil
}

// DeleteMockRoute removes a route
// (DELETE /v1/proxies/{name}/mock/routes/{route}).
func (c *Client) DeleteMockRoute(ctx context.Context, proxy, name string) error {
	path, err := routePath(proxy, name)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

// EnableMockRoute enables a route
// (POST /v1/proxies/{name}/mock/routes/{route}/enable).
func (c *Client) EnableMockRoute(ctx context.Context, proxy, name string) (*MockRoute, error) {
	return c.routeCall(ctx, http.MethodPost, proxy, name, "/enable", nil)
}

// DisableMockRoute disables a route
// (POST /v1/proxies/{name}/mock/routes/{route}/disable).
func (c *Client) DisableMockRoute(ctx context.Context, proxy, name string) (*MockRoute, error) {
	return c.routeCall(ctx, http.MethodPost, proxy, name, "/disable", nil)
}

func (c *Client) routeCall(ctx context.Context, method, proxy, name, verb string, in any) (*MockRoute, error) {
	path, err := routePath(proxy, name)
	if err != nil {
		return nil, err
	}
	var out MockRoute
	if err := c.doJSON(ctx, method, path+verb, nil, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetMock restarts the response sequences of proxy's routes
// (POST /v1/proxies/{name}/mock/reset). It returns the rule set version,
// which a reset does not change.
func (c *Client) ResetMock(ctx context.Context, proxy string) (uint64, error) {
	return c.mockVerb(ctx, proxy, "/reset")
}

// ReloadMock reads proxy's body_file fixtures again and serves their
// current content (POST /v1/proxies/{name}/mock/reload). It returns the
// new rule set version. A fixture that cannot be read is a validation
// error with a path relative to the block, and the old bytes keep being
// served.
func (c *Client) ReloadMock(ctx context.Context, proxy string) (uint64, error) {
	return c.mockVerb(ctx, proxy, "/reload")
}

func (c *Client) mockVerb(ctx context.Context, proxy, verb string) (uint64, error) {
	path, err := mockPath(proxy)
	if err != nil {
		return 0, err
	}
	var out versionView
	if err := c.doJSON(ctx, http.MethodPost, path+verb, nil, nil, &out); err != nil {
		return 0, err
	}
	return out.Version, nil
}
