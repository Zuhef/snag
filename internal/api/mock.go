package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

// Kinds of document POST /v1/validate takes for mock blocks and routes.
const (
	ValidateKindMock      = "mock"
	ValidateKindMockRoute = "mock_route"
)

// MockView is the body of GET and PUT /v1/proxies/{name}/mock: the block
// plus its runtime status under "status".
type MockView struct {
	rules.MockSpec
	Status MockStatusView `json:"status"`
}

// MockStatusView is the runtime status of a mock block. Mocked and
// MockMisses are the proxy's statistics since the last statistics reset
// (POST /v1/reset); a mock reset does not clear them.
type MockStatusView struct {
	BlockUnmatchedEffective bool              `json:"block_unmatched_effective"`
	UpstreamLess            bool              `json:"upstream_less"`
	Routes                  []MockRouteStatus `json:"routes"`
	Mocked                  uint64            `json:"mocked"`
	MockMisses              uint64            `json:"mock_misses"`
}

// MockRouteStatus is a route's hits since its sequence (re)started and
// the 1-based index of the response its next hit gets.
type MockRouteStatus struct {
	Name         string `json:"name"`
	Hits         uint64 `json:"hits"`
	NextResponse int    `json:"next_response"`
}

// mockSummary returns the status.mock of p, nil when p has no block.
func mockSummary(p *rules.ProxySpec) *MockStatusSummary {
	if p.Mock == nil {
		return nil
	}
	sum := &MockStatusSummary{
		Routes:         len(p.Mock.Routes),
		BlockUnmatched: p.Upstream == "" || p.Mock.BlockUnmatched,
		UpstreamLess:   p.Upstream == "",
	}
	for _, rt := range p.Mock.Routes {
		if rt.Enabled {
			sum.EnabledRoutes++
		}
	}
	return sum
}

// mockView returns the view of p's mock block, with hits from the rule
// set in force (zero for a route it does not have yet).
func (s *Server) mockView(p *rules.ProxySpec) MockView {
	v := MockView{MockSpec: *p.Mock, Status: MockStatusView{
		BlockUnmatchedEffective: p.Upstream == "" || p.Mock.BlockUnmatched,
		UpstreamLess:            p.Upstream == "",
		Routes:                  make([]MockRouteStatus, 0, len(p.Mock.Routes)),
	}}
	tab := s.eng.RuleSet().Mock(p.Name)
	for _, rt := range p.Mock.Routes {
		hits, next, _ := tab.RouteHits(rt.Name)
		v.Status.Routes = append(v.Status.Routes, MockRouteStatus{Name: rt.Name, Hits: hits, NextResponse: max(next, 1)})
	}
	st := s.eng.Bus().Stats().Proxies[p.Name]
	v.Status.Mocked, v.Status.MockMisses = st.Mocked, st.MockMisses
	return v
}

func errNoProxy() *apiError { return errStatus(http.StatusNotFound, "", "proxy not found") }
func errNoMock() *apiError  { return errStatus(http.StatusNotFound, "", "no mock block") }
func errNoRoute() *apiError { return errStatus(http.StatusNotFound, "", "route not found") }

// mockAt returns the index of the proxy called name in c: 404 when there
// is none, or when it has no mock block unless create is set. With create,
// a missing block is added empty, on http proxies only (422).
func mockAt(c *rules.Config, name string, create bool) (int, error) {
	i := slices.IndexFunc(c.Proxies, func(p rules.ProxySpec) bool { return p.Name == name })
	switch {
	case i < 0:
		return 0, errNoProxy()
	case c.Proxies[i].Mock != nil:
	case !create:
		return 0, errNoMock()
	case c.Proxies[i].Protocol != rules.ProtocolHTTP:
		return 0, errStatus(http.StatusUnprocessableEntity, "", "only http proxies support mock")
	default:
		c.Proxies[i].Mock = &rules.MockSpec{}
	}
	return i, nil
}

// routeAt returns the indexes of the proxy called name and of its mock
// route called route in c, or the 404 of the first one missing.
func routeAt(c *rules.Config, name, route string) (int, int, error) {
	i, err := mockAt(c, name, false)
	if err != nil {
		return 0, 0, err
	}
	j := slices.IndexFunc(c.Proxies[i].Mock.Routes, func(r rules.MockRoute) bool { return r.Name == route })
	if j < 0 {
		return 0, 0, errNoRoute()
	}
	return i, j, nil
}

// mockBodyErr adds a hint to the 413 of a mock document.
func mockBodyErr(err error) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusRequestEntityTooLarge {
		cp := *ae
		cp.msg += "; use body_file for large bodies"
		return &cp
	}
	return err
}

// readMockBody reads a mock document into v. A document that is not an
// object (null included) is refused: decoded, it would be an empty block.
func readMockBody(w http.ResponseWriter, r *http.Request, v any) error {
	data, isYAML, err := readSchemaBody(w, r, v)
	if err != nil {
		return mockBodyErr(err)
	}
	if _, _, err := rules.TopLevelKey(data, isYAML, "routes"); err != nil {
		return decodeError(err)
	}
	return nil
}

// writeRoute writes route of proxy name as committed in cfg.
func (s *Server) writeRoute(w http.ResponseWriter, r *http.Request, status int, cfg *rules.Config, name, route string) {
	i, j, err := routeAt(cfg, name, route)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	writeJSON(w, status, cfg.Proxies[i].Mock.Routes[j])
}

func (s *Server) handleMock(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete)
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoProxy(), "")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		cfg := s.eng.Config()
		i, err := mockAt(cfg, name, false)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		writeJSON(w, http.StatusOK, s.mockView(&cfg.Proxies[i]))
	case http.MethodPut:
		var m rules.MockSpec
		if err := readMockBody(w, r, &m); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
			i, err := mockAt(c, name, true)
			if err != nil {
				return err
			}
			c.Proxies[i].Mock = m.DeepCopy()
			prefix = fmt.Sprintf("proxies[%d].mock", i)
			return nil
		})
		if !ok {
			return
		}
		i, err := mockAt(res.Config, name, false)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		writeJSON(w, http.StatusOK, s.mockView(&res.Config.Proxies[i]))
	case http.MethodDelete:
		var prefix string
		if _, ok := s.apply(w, r, &prefix, func(c *rules.Config) error {
			i, err := mockAt(c, name, false)
			if err != nil {
				return err
			}
			c.Proxies[i].Mock = nil
			prefix = fmt.Sprintf("proxies[%d]", i)
			return nil
		}); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (s *Server) handleMockRoutes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoProxy(), "")
		return
	}
	if r.Method != http.MethodPost {
		cfg := s.eng.Config()
		i, err := mockAt(cfg, name, false)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		list := cfg.Proxies[i].Mock.Routes
		if list == nil {
			list = []rules.MockRoute{}
		}
		writeJSON(w, http.StatusOK, list)
		return
	}
	before := r.URL.Query().Get("before")
	var rt rules.MockRoute
	if err := readMockBody(w, r, &rt); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	var prefix string
	res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
		i, err := mockAt(c, name, true)
		if err != nil {
			return err
		}
		m := c.Proxies[i].Mock
		at := func(n string) int {
			return slices.IndexFunc(m.Routes, func(x rules.MockRoute) bool { return x.Name == n })
		}
		if at(rt.Name) >= 0 {
			return errStatus(http.StatusConflict, "name", "route already exists")
		}
		j := len(m.Routes)
		if before != "" {
			if j = at(before); j < 0 {
				return errStatus(http.StatusUnprocessableEntity, "before", "route not found")
			}
		}
		m.Routes = slices.Insert(m.Routes, j, rt)
		prefix = fmt.Sprintf("proxies[%d].mock.routes[%d]", i, j)
		return nil
	})
	if !ok {
		return
	}
	w.Header().Set("Location", "/v1/proxies/"+name+"/mock/routes/"+rt.Name)
	s.writeRoute(w, r, http.StatusCreated, res.Config, name, rt.Name)
}

// routeNames returns the proxy and route names of a route URL, or writes
// the 404 of the first that cannot exist.
func (s *Server) routeNames(w http.ResponseWriter, r *http.Request) (name, route string, ok bool) {
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoProxy(), "")
		return "", "", false
	}
	route = r.PathValue("route")
	if !rules.ValidName(route) {
		s.writeErr(w, r, errNoRoute(), "")
		return "", "", false
	}
	return name, route, true
}

// replaceRoute swaps the route of proxy name called route for the result
// of edit, which receives the current route, inside one Apply, and writes
// the committed route (200).
func (s *Server) replaceRoute(w http.ResponseWriter, r *http.Request, name, route string, edit func(cur rules.MockRoute) (rules.MockRoute, error)) {
	var prefix string
	res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
		i, j, err := routeAt(c, name, route)
		if err != nil {
			return err
		}
		nr, err := edit(c.Proxies[i].Mock.Routes[j])
		if err != nil {
			return err
		}
		c.Proxies[i].Mock.Routes[j] = nr
		prefix = fmt.Sprintf("proxies[%d].mock.routes[%d]", i, j)
		return nil
	})
	if ok {
		s.writeRoute(w, r, http.StatusOK, res.Config, name, route)
	}
}

func (s *Server) handleMockRoute(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete)
		return
	}
	name, route, ok := s.routeNames(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		cfg := s.eng.Config()
		i, j, err := routeAt(cfg, name, route)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		writeJSON(w, http.StatusOK, cfg.Proxies[i].Mock.Routes[j])
	case http.MethodPut:
		var rt rules.MockRoute
		if err := readMockBody(w, r, &rt); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		if rt.Name == "" {
			rt.Name = route
		}
		if rt.Name != route {
			writeValidation(w, []rules.FieldError{{Field: "name", Message: "must match the route name in the URL"}})
			return
		}
		s.replaceRoute(w, r, name, route, func(rules.MockRoute) (rules.MockRoute, error) { return rt, nil })
	case http.MethodPatch:
		data, err := readJSONBody(w, r)
		if err != nil {
			s.writeErr(w, r, mockBodyErr(err), "")
			return
		}
		s.replaceRoute(w, r, name, route, func(cur rules.MockRoute) (rules.MockRoute, error) {
			return patchRoute(cur, data)
		})
	case http.MethodDelete:
		if _, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			i, j, err := routeAt(c, name, route)
			if err == nil {
				c.Proxies[i].Mock.Routes = slices.Delete(c.Proxies[i].Mock.Routes, j, j+1)
			}
			return err
		}); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// patchRoute applies an RFC 7396 merge patch to the JSON form of cur and
// strictly decodes the result. The name cannot be changed.
func patchRoute(cur rules.MockRoute, patch []byte) (rules.MockRoute, error) {
	doc, err := json.Marshal(cur)
	if err != nil {
		return rules.MockRoute{}, err
	}
	merged, err := MergePatch(doc, patch)
	if err != nil {
		return rules.MockRoute{}, errStatus(http.StatusBadRequest, "", "invalid merge patch: %s", strings.TrimPrefix(err.Error(), "patch: "))
	}
	var nr rules.MockRoute
	if err := rules.DecodeJSON(merged, &nr); err != nil {
		return rules.MockRoute{}, decodeError(err)
	}
	if nr.Name != cur.Name {
		return rules.MockRoute{}, errStatus(http.StatusUnprocessableEntity, "name", "cannot be changed")
	}
	return nr, nil
}

func (s *Server) handleMockRouteToggle(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowPost(w, r) {
			return
		}
		name, route, ok := s.routeNames(w, r)
		if !ok {
			return
		}
		if _, err := readBody(w, r); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		s.replaceRoute(w, r, name, route, func(cur rules.MockRoute) (rules.MockRoute, error) {
			cur.Enabled = on
			return cur, nil
		})
	}
}

// handleMockReset serves POST /v1/proxies/{name}/mock/reset: the response
// sequences of the proxy's routes restart; the version does not change.
func (s *Server) handleMockReset(w http.ResponseWriter, r *http.Request) {
	s.mockVerb(w, r, func(name string) (uint64, error) { return s.eng.ResetMock(name) })
}

// handleMockReload serves POST /v1/proxies/{name}/mock/reload: the
// proxy's body_file fixtures are read again, in a commit.
func (s *Server) handleMockReload(w http.ResponseWriter, r *http.Request) {
	s.mockVerb(w, r, func(name string) (uint64, error) { return s.eng.ReloadMock(name) })
}

func (s *Server) mockVerb(w http.ResponseWriter, r *http.Request, do func(name string) (uint64, error)) {
	if !allowPost(w, r) {
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoProxy(), "")
		return
	}
	if _, err := readBody(w, r); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	// Errors name fields of the whole config; report them relative to
	// the block, as it stands now.
	prefix := ""
	if i := slices.IndexFunc(s.eng.Config().Proxies, func(p rules.ProxySpec) bool { return p.Name == name }); i >= 0 {
		prefix = fmt.Sprintf("proxies[%d].mock", i)
	}
	v, err := do(name)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, VersionView{Version: v})
	case errors.Is(err, engine.ErrProxyNotFound):
		s.writeErr(w, r, errNoProxy(), "")
	case errors.Is(err, engine.ErrNoMock):
		s.writeErr(w, r, errNoMock(), "")
	default:
		s.applyErr(w, r, &prefix, err)
	}
}

// placeMock puts m, or with rt set only rt, into the block of the proxy
// called target in cfg (rt replaces the route of its name or is appended;
// a missing block is created, as mockAt does), and returns the field path
// prefix of the document. With no target it goes into a new upstream-less
// http proxy, under a name no proxy has.
// Known limit: with no target, a config at MaxProxies reports that limit and
// the mock budgets count the document beside any block it would replace;
// pass ?proxy= to check it as it would be committed.
func placeMock(cfg *rules.Config, target string, m *rules.MockSpec, rt *rules.MockRoute) (string, error) {
	i := len(cfg.Proxies)
	if target == "" {
		name := "mock"
		for n := 2; slices.ContainsFunc(cfg.Proxies, func(p rules.ProxySpec) bool { return p.Name == name }); n++ {
			name = fmt.Sprintf("mock-%d", n)
		}
		cfg.Proxies = append(cfg.Proxies, rules.ProxySpec{Name: name, Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Mock: &rules.MockSpec{}})
	} else {
		var err error
		if i, err = mockAt(cfg, target, true); err != nil {
			return "", err
		}
	}
	prefix := fmt.Sprintf("proxies[%d].mock", i)
	if rt == nil {
		cfg.Proxies[i].Mock = m
		return prefix, nil
	}
	b := cfg.Proxies[i].Mock
	j := slices.IndexFunc(b.Routes, func(x rules.MockRoute) bool { return x.Name == rt.Name })
	if j < 0 {
		j = len(b.Routes)
		b.Routes = append(b.Routes, *rt)
	} else {
		b.Routes[j] = *rt
	}
	return fmt.Sprintf("%s.routes[%d]", prefix, j), nil
}
