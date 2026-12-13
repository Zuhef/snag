package rules

import (
	"bytes"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

// MockSpec makes an http proxy answer matching requests itself instead of
// forwarding them. Routes are tried in order; the first enabled match
// answers. An unmatched request goes upstream, or gets Unmatched when
// BlockUnmatched is set or the proxy has no upstream.
type MockSpec struct {
	BlockUnmatched bool           `yaml:"block_unmatched,omitempty" json:"block_unmatched,omitempty"`
	Unmatched      *MockUnmatched `yaml:"unmatched,omitempty" json:"unmatched,omitempty"`
	Routes         []MockRoute    `yaml:"routes,omitempty" json:"routes,omitempty"`
}

// MockUnmatched is the answer to an unmatched request when blocking:
// status 404 and a short text body by default.
type MockUnmatched struct {
	Status      int    `yaml:"status,omitempty" json:"status,omitempty"`
	Body        string `yaml:"body,omitempty" json:"body,omitempty"`
	ContentType string `yaml:"content_type,omitempty" json:"content_type,omitempty"`
}

// MockRoute answers requests that pass Match (method, path, host and
// headers only) with Responses in order, each Times times; the last one
// repeats. Enabled defaults to true when decoded.
type MockRoute struct {
	Name      string         `yaml:"name" json:"name"`
	Enabled   bool           `yaml:"enabled" json:"enabled"`
	Match     Match          `yaml:"match,omitempty" json:"match,omitzero"`
	Responses []MockResponse `yaml:"responses" json:"responses"`
}

// MockResponse is one answer. Status 0 means 200 and Times 0 means 1.
// Body and BodyFile (a path in the files root) are exclusive. Template
// expands placeholders in Body and in X-* header values.
type MockResponse struct {
	Status      int               `yaml:"status,omitempty" json:"status,omitempty"`
	Times       int64             `yaml:"times,omitempty" json:"times,omitempty"`
	Headers     map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	ContentType string            `yaml:"content_type,omitempty" json:"content_type,omitempty"`
	Body        string            `yaml:"body,omitempty" json:"body,omitempty"`
	BodyFile    string            `yaml:"body_file,omitempty" json:"body_file,omitempty"`
	Template    bool              `yaml:"template,omitempty" json:"template,omitempty"`
}

// DeepCopy returns a copy of m that shares no memory with it.
func (m *MockSpec) DeepCopy() *MockSpec {
	if m == nil {
		return nil
	}
	out := *m
	out.Unmatched = clonePtr(m.Unmatched)
	out.Routes = slices.Clone(m.Routes)
	for i := range out.Routes {
		r := &out.Routes[i]
		r.Match.Headers = maps.Clone(r.Match.Headers)
		r.Responses = slices.Clone(r.Responses)
		for j := range r.Responses {
			r.Responses[j].Headers = maps.Clone(r.Responses[j].Headers)
		}
	}
	return &out
}

// MarshalYAML encodes the block as YAML with the encoder of
// Config.MarshalYAML, so the output loads back to m.
func (m *MockSpec) MarshalYAML() ([]byte, error) { return encodeYAML(m) }

// MarshalYAML encodes the route as YAML with the encoder of
// Config.MarshalYAML, so the output loads back to r.
func (r *MockRoute) MarshalYAML() ([]byte, error) { return encodeYAML(r) }

// UnmarshalJSON decodes a MockSpec strictly; an empty route list is nil.
func (m *MockSpec) UnmarshalJSON(b []byte) error {
	type plain MockSpec
	var v plain
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	if len(v.Routes) == 0 {
		v.Routes = nil
	}
	*m = MockSpec(v)
	return nil
}

// UnmarshalJSON decodes a MockRoute strictly. Enabled defaults to true.
func (r *MockRoute) UnmarshalJSON(b []byte) error {
	type plain MockRoute
	v := plain{Enabled: true}
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	if len(v.Match.Headers) == 0 {
		v.Match.Headers = nil
	}
	if len(v.Responses) == 0 {
		v.Responses = nil
	}
	*r = MockRoute(v)
	return nil
}

// UnmarshalYAML decodes a MockRoute with the same strictness as Load.
func (r *MockRoute) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, r) }

// UnmarshalJSON decodes a MockResponse strictly.
func (r *MockResponse) UnmarshalJSON(b []byte) error {
	type plain MockResponse
	var v plain
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	if len(v.Headers) == 0 {
		v.Headers = nil
	}
	*r = MockResponse(v)
	return nil
}

// FileRef is a body_file path and the field of its first reference.
type FileRef struct {
	Path, Field string
}

// MockFileRefs lists the distinct body_file paths of c in config order.
func MockFileRefs(c *Config) []FileRef {
	var out []FileRef
	seen := map[string]bool{}
	for i := range c.Proxies {
		m := c.Proxies[i].Mock
		if m == nil {
			continue
		}
		for j := range m.Routes {
			for k, resp := range m.Routes[j].Responses {
				if resp.BodyFile == "" || seen[resp.BodyFile] {
					continue
				}
				seen[resp.BodyFile] = true
				field := joinIndex(joinIndex(joinIndex("proxies", i)+".mock.routes", j)+".responses", k) + ".body_file"
				out = append(out, FileRef{Path: resp.BodyFile, Field: field})
			}
		}
	}
	return out
}

// MockTables holds the compiled mock block of every proxy that has one.
type MockTables struct {
	byProxy map[string]*MockTable
}

// Mock returns the table of proxy, or nil.
func (mt *MockTables) Mock(proxy string) *MockTable {
	if mt == nil {
		return nil
	}
	return mt.byProxy[proxy]
}

// MockTable is one proxy's compiled mock block. It is immutable except
// for the route hit counters.
type MockTable struct {
	// Block is true when an unmatched request gets Unmatched instead of
	// going upstream (block_unmatched, or no upstream).
	Block     bool
	Unmatched *MockReply

	routes []*MockEntry
	byName map[string]*MockEntry
	src    *MockSpec
	files  map[string][]byte // the body_file contents this table serves
	// nG and nH size the per-Match glob memo, so a glob shared by many
	// routes of the table is matched once per request.
	nG, nH int
}

// MockEntry is a compiled route.
type MockEntry struct {
	Name    string
	enabled bool
	method  string
	path    globRef
	host    globRef
	headers []headerGlob
	replies []*MockReply
	sums    []uint64 // prefix sums of the responses' times
	hits    *atomic.Uint64
	src     *MockRoute
}

// MockReply is a compiled response. Header and Body are shared by every
// request: copy Header and never modify Body.
type MockReply struct {
	Status int
	Header http.Header
	Body   []byte
	body   *MockTemplate            // nil when the body is static
	tmpl   map[string]*MockTemplate // templated header values by canonical name
	// Index is the 1-based position of the response in its route (0 for
	// Unmatched).
	Index int
}

// Templated reports whether the reply expands placeholders per request.
func (r *MockReply) Templated() bool { return r.body != nil || len(r.tmpl) > 0 }

// Render returns the body for in and sets the templated header values in
// h. A static reply returns the shared Body.
func (r *MockReply) Render(in *MockRequest, h http.Header) []byte {
	for k, t := range r.tmpl {
		h[k] = []string{t.render(in)}
	}
	if r.body == nil {
		return r.Body
	}
	return []byte(r.body.render(in))
}

// Match returns the first enabled route that matches f (method, path,
// host and headers; f.Header hides what must not be matched), or nil.
func (t *MockTable) Match(f *Facts) *MockEntry {
	if t == nil {
		return nil
	}
	gm := t.memo()
	for _, e := range t.routes {
		if e.enabled && e.matches(f, &gm) {
			return e
		}
	}
	return nil
}

// memo returns a fresh glob and header memo for one request.
func (t *MockTable) memo() globMemo { return globMemo{nG: t.nG, nH: t.nH} }

func (e *MockEntry) matches(f *Facts, gm *globMemo) bool {
	if e.method != "" && !strings.EqualFold(e.method, f.Method) {
		return false
	}
	if e.path.g != nil && !gm.match(e.path, f.Path) || e.host.g != nil && !gm.match(e.host, f.Host) {
		return false
	}
	for i := range e.headers {
		h := &e.headers[i]
		if f.Header == nil {
			return false
		}
		if v, ok := gm.header(f, h); !ok || !gm.match(h.ref, v) {
			return false
		}
	}
	return true
}

// Next counts a hit and returns its reply and the 1-based hit number. Hit
// n gets the first response whose cumulative times reach n; past the end
// the last response repeats.
func (e *MockEntry) Next() (*MockReply, uint64) {
	n := e.hits.Add(1)
	return e.replies[e.reply(n)], n
}

// reply returns the index of the response that hit n gets.
func (e *MockEntry) reply(n uint64) int {
	k := sort.Search(len(e.sums), func(i int) bool { return e.sums[i] >= n })
	return min(k, len(e.replies)-1)
}

// Hits returns the number of hits so far.
func (e *MockEntry) Hits() uint64 { return e.hits.Load() }

// RouteHits returns the hits of route so far and the 1-based index of the
// response its next hit gets; ok is false when t has no such route.
func (t *MockTable) RouteHits(route string) (hits uint64, next int, ok bool) {
	e := t.route(route)
	if e == nil {
		return 0, 0, false
	}
	hits = e.hits.Load()
	return hits, e.reply(hits+1) + 1, true
}

// ResetHits restarts every route's response sequence.
func (t *MockTable) ResetHits() {
	if t == nil {
		return
	}
	for _, e := range t.routes {
		e.hits.Store(0)
	}
}

// CompileMocks compiles the mock blocks of cfg, which passed Validate.
// files holds the content of every body_file path cfg references; a
// missing one is the only error. A route keeps its hit counter from prev
// when its proxy, name, match and responses are unchanged, and a proxy
// whose block, blocking and files are unchanged keeps its whole table.
func CompileMocks(cfg *Config, files map[string][]byte, prev *MockTables) (*MockTables, error) {
	mt := &MockTables{byProxy: map[string]*MockTable{}}
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		if p.Mock == nil {
			continue
		}
		block := p.Upstream == "" || p.Mock.BlockUnmatched
		old := prev.Mock(p.Name)
		if old != nil && old.Block == block && reflect.DeepEqual(old.src, p.Mock) && old.sameFiles(files) {
			mt.byProxy[p.Name] = old
			continue
		}
		t, err := compileMockTable(joinIndex("proxies", i)+".mock", p.Mock.DeepCopy(), block, files, old)
		if err != nil {
			return nil, err
		}
		mt.byProxy[p.Name] = t
	}
	return mt, nil
}

func (t *MockTable) sameFiles(files map[string][]byte) bool {
	for path, b := range t.files {
		if nb, ok := files[path]; !ok || !bytes.Equal(nb, b) {
			return false
		}
	}
	return true
}

func compileMockTable(path string, m *MockSpec, block bool, files map[string][]byte, old *MockTable) (*MockTable, error) {
	t := &MockTable{Block: block, src: m, byName: make(map[string]*MockEntry, len(m.Routes)), files: map[string][]byte{}}
	u := MockUnmatched{}
	if m.Unmatched != nil {
		u = *m.Unmatched
	}
	if u.Status == 0 {
		u.Status = http.StatusNotFound
	}
	if u.Body == "" && !noBodyStatus(u.Status) {
		u.Body = "snag: no mock route matched\n"
	}
	t.Unmatched = &MockReply{Status: u.Status, Header: http.Header{}, Body: []byte(u.Body)}
	setMockContentType(t.Unmatched, u.ContentType)
	tab := newGlobTab()
	// ref checks the pattern first: tab.ref panics on an invalid one.
	ref := func(field, fpath, p string, fold bool) (globRef, error) {
		if _, err := compileOptGlob(p, fold); err != nil {
			return globRef{}, fieldErr(fpath, err.Error())
		}
		return tab.ref(field, p, fold), nil
	}
	for j := range m.Routes {
		r := &m.Routes[j]
		rp := joinIndex(path+".routes", j)
		e := &MockEntry{Name: r.Name, enabled: r.Enabled, method: r.Match.Method, src: r, hits: new(atomic.Uint64)}
		var err error
		if e.path, err = ref("p", rp+".match.path", r.Match.Path, false); err != nil {
			return nil, err
		}
		if e.host, err = ref("h", rp+".match.host", r.Match.Host, true); err != nil {
			return nil, err
		}
		for _, name := range sortedKeys(r.Match.Headers) {
			lname := strings.ToLower(name)
			g, err := ref("H:"+lname, joinKey(rp+".match.headers", name), r.Match.Headers[name], false)
			if err != nil {
				return nil, err
			}
			e.headers = append(e.headers, headerGlob{name: name, hidx: tab.header(lname), ref: g})
		}
		var sum uint64
		for k := range r.Responses {
			rep, err := compileMockReply(joinIndex(rp+".responses", k), &r.Responses[k], files, t.files)
			if err != nil {
				return nil, err
			}
			rep.Index = k + 1
			sum += uint64(max(r.Responses[k].Times, 1))
			e.replies = append(e.replies, rep)
			e.sums = append(e.sums, sum)
		}
		if len(e.replies) == 0 {
			return nil, fieldErr(rp+".responses", "no responses")
		}
		if o := old.route(r.Name); o != nil && reflect.DeepEqual(o.src.Match, r.Match) && reflect.DeepEqual(o.src.Responses, r.Responses) {
			e.hits = o.hits
		}
		t.routes = append(t.routes, e)
		t.byName[r.Name] = e
	}
	t.nG, t.nH = len(tab.pairs), len(tab.hdrs)
	return t, nil
}

func (t *MockTable) route(name string) *MockEntry {
	if t == nil {
		return nil
	}
	return t.byName[name]
}

func compileOptGlob(p string, fold bool) (*Glob, error) {
	if p == "" {
		return nil, nil
	}
	return CompileGlob(p, fold)
}

func compileMockReply(path string, r *MockResponse, files, used map[string][]byte) (*MockReply, error) {
	rep := &MockReply{Status: r.Status, Header: make(http.Header, len(r.Headers)+2)}
	if rep.Status == 0 {
		rep.Status = http.StatusOK
	}
	for _, k := range sortedKeys(r.Headers) {
		v := r.Headers[k]
		ck := http.CanonicalHeaderKey(k)
		if r.Template && strings.Contains(v, "{{") {
			t, err := parseMockTemplate(v)
			if err != nil {
				return nil, fieldErr(joinKey(path+".headers", k), err.Error())
			}
			if t.n == 0 { // only {{open}}: a static value
				rep.Header[ck] = append(rep.Header[ck], t.render(&MockRequest{}))
				continue
			}
			t.mode = escapeHeader
			if rep.tmpl == nil {
				rep.tmpl = map[string]*MockTemplate{}
			}
			rep.tmpl[ck] = t
			continue
		}
		rep.Header[ck] = append(rep.Header[ck], v)
	}
	switch {
	case r.BodyFile != "":
		b, ok := files[r.BodyFile]
		if !ok {
			return nil, fieldErr(path+".body_file", "file not loaded")
		}
		rep.Body, used[r.BodyFile] = b, b
	case r.Template && r.Body != "":
		t, err := parseMockTemplate(r.Body)
		if err != nil {
			return nil, fieldErr(path+".body", err.Error())
		}
		t.mode, _ = mockTemplateMode(r.ContentType)
		rep.body = t
	default:
		rep.Body = []byte(r.Body)
	}
	if !noBodyStatus(rep.Status) {
		setMockContentType(rep, r.ContentType)
	}
	if rep.Templated() {
		rep.Header.Set("X-Content-Type-Options", "nosniff")
	}
	return rep, nil
}

// setMockContentType sets ct, else text/plain for a non-empty body,
// unless the headers already name one.
func setMockContentType(rep *MockReply, ct string) {
	switch {
	case ct != "":
		rep.Header.Set("Content-Type", ct)
	case rep.Header.Get("Content-Type") != "":
	case len(rep.Body) > 0 || rep.body != nil:
		rep.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}
}

// WithMocks returns a RuleSet identical to rs (sharing compiled rules and
// state) with the mock tables mt.
func (rs *RuleSet) WithMocks(mt *MockTables) *RuleSet {
	if rs == nil {
		return nil
	}
	cp := *rs
	cp.mocks = mt
	return &cp
}

// Mock returns the mock table of proxy, or nil.
func (rs *RuleSet) Mock(proxy string) *MockTable {
	if rs == nil {
		return nil
	}
	return rs.mocks.Mock(proxy)
}

// Mocks returns the attached mock tables (nil when none), for carrying
// them over to a RuleSet compiled from the same config.
func (rs *RuleSet) Mocks() *MockTables {
	if rs == nil {
		return nil
	}
	return rs.mocks
}
