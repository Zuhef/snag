package rules

import (
	"encoding/json"
	"mime"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Mock limits. MaxMockFileBytes and MaxMockFileBytesTotal apply when the
// engine reads body_file fixtures; Validate checks the rest.
const (
	MaxMockRoutes         = 256 // per proxy
	MaxMockRoutesTotal    = 512 // per config
	MaxMockResponses      = 64  // per route
	MaxMockResponsesTotal = 2048
	MaxMockHeaders        = 64 // per response
	MaxMockInlineBody     = 64 << 10
	MaxMockUnmatchedBody  = 4096
	MaxMockTimes          = 1<<31 - 1
	MaxMockPathLen        = 1024 // body_file
	MaxMockFiles          = 256  // distinct body_file paths per config
	MaxMockFileBytes      = 8 << 20
	MaxMockFileBytesTotal = 64 << 20
	MaxMockPlaceholders   = 64        // per response, body and headers together
	MaxMockValueBytes     = 1024      // a substituted value, before escaping
	MaxMockEncodedBytes   = 384 << 10 // all mock blocks as compact JSON
	maxMockPlaceholderArg = 128
)

// mockForbiddenHeaders are framing and hop-by-hop headers a mock response
// may not set.
var mockForbiddenHeaders = map[string]bool{
	"content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true,
	"upgrade": true, "proxy-connection": true, "te": true, "trailer": true,
}

// validateMocks checks every proxy's mock block (see MockSpec).
func validateMocks(c *Config, errs *ValidationErrors) {
	routes, responses, encoded := 0, 0, 0
	files := map[string]bool{}
	capped := false
	for i := range c.Proxies {
		p := &c.Proxies[i]
		m := p.Mock
		if m == nil {
			continue
		}
		path := joinIndex("proxies", i) + ".mock"
		if p.Protocol != ProtocolHTTP {
			errs.add(path, "only http proxies support mock")
			continue
		}
		if t := p.TLS; p.Upstream == "" && t != nil && (t.Upstream || t.ServerName != "" || t.CAFile != "" || t.InsecureSkipVerify) {
			errs.add(joinIndex("proxies", i)+".tls", "needs an upstream")
		}
		if u := m.Unmatched; u != nil {
			up := path + ".unmatched"
			checkMockStatus(errs, up+".status", u.Status)
			if u.Body != "" {
				if len(u.Body) > MaxMockUnmatchedBody {
					errs.addf(up+".body", "longer than %d bytes", MaxMockUnmatchedBody)
				} else if !utf8.ValidString(u.Body) {
					errs.add(up+".body", "must be valid UTF-8")
				}
			}
			checkMockValue(errs, up+".content_type", u.ContentType)
			checkNoBody(errs, up, u.Status, u.Body != "", false, u.ContentType != "", false)
		}
		if len(m.Routes) > MaxMockRoutes {
			errs.addf(path+".routes", "at most %d routes per proxy", MaxMockRoutes)
		}
		if routes += len(m.Routes); routes > MaxMockRoutesTotal && routes-len(m.Routes) <= MaxMockRoutesTotal {
			errs.addf(path+".routes", "at most %d mock routes per config", MaxMockRoutesTotal)
		}
		names := make(map[string]bool, len(m.Routes))
		for j := range m.Routes {
			r := &m.Routes[j]
			rp := joinIndex(path+".routes", j)
			if !ValidName(r.Name) {
				errs.add(rp+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
			} else if names[r.Name] {
				errs.addf(rp+".name", "duplicate route name %q", r.Name)
			}
			names[r.Name] = true
			validateMockMatch(rp+".match", &r.Match, errs)
			if n := len(r.Responses); n < 1 || n > MaxMockResponses {
				errs.addf(rp+".responses", "must have 1..%d responses", MaxMockResponses)
			}
			if responses += len(r.Responses); responses > MaxMockResponsesTotal && responses-len(r.Responses) <= MaxMockResponsesTotal {
				errs.addf(rp+".responses", "at most %d mock responses per config", MaxMockResponsesTotal)
			}
			for k := range r.Responses {
				validateMockResponse(joinIndex(rp+".responses", k), &r.Responses[k], files, errs)
			}
		}
		// Known limit: only the JSON export is bounded; YAML indents every line
		// of a multi-line body, so a YAML GET of a config near the cap can
		// exceed a PUT body (as abort bodies already can). Bound the YAML
		// encoding too if YAML round trips through the API must always fit.
		if !capped {
			b, _ := json.Marshal(m) // cannot fail: strings, ints and bools only
			if encoded += len(b); encoded > MaxMockEncodedBytes {
				errs.addf(path, "mock blocks exceed %d bytes encoded; move bodies to body_file", MaxMockEncodedBytes)
				capped = true
			}
		}
	}
	if len(files) > MaxMockFiles {
		errs.addf("proxies", "mock blocks name more than %d distinct body_file paths", MaxMockFiles)
	}
}

// validateMockMatch accepts only method, path, host and headers, checked
// as for rules. The allow-list is by reflection so new Match fields are
// refused without a change here.
func validateMockMatch(path string, m *Match, errs *ValidationErrors) {
	allowed := Match{Method: m.Method, Path: m.Path, Host: m.Host, Headers: m.Headers}
	rest := *m
	rest.Method, rest.Path, rest.Host, rest.Headers = "", "", "", nil
	rv, rt := reflect.ValueOf(rest), reflect.TypeOf(rest)
	for i := range rt.NumField() {
		if !rv.Field(i).IsZero() {
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("yaml"), ",")
			errs.add(path+"."+name, "not valid for mock routes")
		}
	}
	validateMatch(path, &allowed, errs)
}

func validateMockResponse(path string, r *MockResponse, files map[string]bool, errs *ValidationErrors) {
	checkMockStatus(errs, path+".status", r.Status)
	if r.Times < 0 || r.Times > MaxMockTimes {
		errs.addf(path+".times", "must be 0..%d (0 = 1)", MaxMockTimes)
	}
	checkNoBody(errs, path, r.Status, r.Body != "", r.BodyFile != "", r.ContentType != "", r.Template)
	if len(r.Headers) > MaxMockHeaders {
		errs.addf(path+".headers", "at most %d headers per response", MaxMockHeaders)
	}
	checkHeaderMap(errs, path+".headers", r.Headers)
	seen := make(map[string]bool, len(r.Headers))
	for _, k := range sortedKeys(r.Headers) {
		hp := joinKey(path+".headers", k)
		if seen[strings.ToLower(k)] {
			errs.add(hp, "duplicate header name (names are case-insensitive)")
		}
		seen[strings.ToLower(k)] = true
		if mockForbiddenHeaders[strings.ToLower(k)] {
			errs.add(hp, "not allowed in a mock response")
		}
		if strings.ContainsFunc(r.Headers[k], isMockCtl) {
			errs.add(hp, "invalid header value (control character)")
		}
		if r.ContentType != "" && strings.EqualFold(k, "Content-Type") {
			errs.add(path+".content_type", "set content_type or headers.Content-Type, not both")
		}
	}
	checkMockValue(errs, path+".content_type", r.ContentType)
	switch {
	case r.Body != "" && r.BodyFile != "":
		errs.add(path+".body_file", "set body or body_file, not both")
	case len(r.Body) > MaxMockInlineBody:
		errs.addf(path+".body", "longer than %d bytes (use body_file)", MaxMockInlineBody)
	case !utf8.ValidString(r.Body):
		errs.add(path+".body", "must be valid UTF-8 (use body_file for binary content)")
	case r.BodyFile != "":
		if msg := checkBodyFile(r.BodyFile); msg != "" {
			errs.add(path+".body_file", msg)
		} else {
			files[r.BodyFile] = true
		}
	}
	if r.Template && !noBodyStatus(r.Status) {
		validateMockTemplate(path, r, errs)
	}
}

// validateMockTemplate checks a response with template: true. The parser
// is the one CompileMocks uses, so a template that passes here compiles.
func validateMockTemplate(path string, r *MockResponse, errs *ValidationErrors) {
	n := 0
	if r.Body != "" {
		mode, ok := mockTemplateMode(r.ContentType)
		if r.ContentType == "" {
			errs.add(path+".content_type", "required when the body is templated")
		} else if !ok {
			errs.addf(path+".template", "not allowed with content_type %s (allowed: application/json, *+json, text/plain, text/event-stream)", r.ContentType)
		}
		t, err := parseMockTemplate(r.Body)
		if err == nil && ok && mode == escapeJSON {
			err = t.checkJSONStrings()
		}
		if err != nil {
			errs.add(path+".body", err.Error())
		} else {
			n += t.n
		}
	}
	headers := false
	for _, k := range sortedKeys(r.Headers) {
		v := r.Headers[k]
		if !strings.Contains(v, "{{") {
			continue
		}
		hp := joinKey(path+".headers", k)
		if !mockTemplateHeader(k) {
			if t, err := parseMockTemplate(v); err != nil || t.n > 0 {
				errs.add(hp, "templates are only allowed in X-* headers; write {{open}} for a literal {{")
			}
			continue
		}
		headers = true
		if t, err := parseMockTemplate(v); err != nil {
			errs.add(hp, err.Error())
		} else {
			n += t.n
		}
	}
	if r.Body == "" && !headers {
		errs.add(path+".template", "needs an inline body or an X-* header with a placeholder (body_file is never templated)")
	}
	if n > MaxMockPlaceholders {
		errs.addf(path+".template", "at most %d placeholders per response (got %d)", MaxMockPlaceholders, n)
	}
}

// mockTemplateMode returns the escaping for a templated body of media type
// ct, and false when templates are not allowed with it.
func mockTemplateMode(ct string) (mockEscape, bool) {
	mt, _, err := mime.ParseMediaType(ct)
	switch {
	case err != nil:
		return 0, false
	case mt == "application/json", strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"):
		return escapeJSON, true
	case mt == "text/plain", mt == "text/event-stream":
		return escapePlain, true
	}
	return 0, false
}

// mockTemplateHeader reports whether header name may carry a template:
// X-* only, minus the ones with security meaning.
func mockTemplateHeader(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "x-") && n != "x-content-type-options" && n != "x-frame-options" && n != "x-xss-protection"
}

func checkMockStatus(errs *ValidationErrors, path string, s int) {
	if s != 0 && (s < 200 || s > 599) {
		errs.add(path, "must be 200..599 (0 = default)")
	}
}

func noBodyStatus(s int) bool { return s == http.StatusNoContent || s == http.StatusNotModified }

// checkNoBody refuses body settings on a 204 or 304 response.
func checkNoBody(errs *ValidationErrors, path string, status int, body, file, ct, tmpl bool) {
	if !noBodyStatus(status) {
		return
	}
	for _, f := range []struct {
		set  bool
		name string
	}{{body, "body"}, {file, "body_file"}, {ct, "content_type"}, {tmpl, "template"}} {
		if f.set {
			errs.addf(path+"."+f.name, "not allowed with status %d", status)
		}
	}
}

// checkMockValue checks a single header value such as content_type.
func checkMockValue(errs *ValidationErrors, path, v string) {
	if len(v) > maxHeaderValueLen || strings.ContainsFunc(v, isMockCtl) || strings.ContainsAny(v, "\r\n\x00") {
		errs.add(path, "invalid header value")
	}
}

// isMockCtl reports C0 controls other than tab, CR, LF and NUL (which
// checkHeaderMap reports already).
func isMockCtl(r rune) bool {
	return r < 0x20 && r != '\t' && r != '\r' && r != '\n' && r != 0
}

// checkBodyFile checks a body_file path without touching the filesystem.
func checkBodyFile(p string) string {
	switch {
	case len(p) > MaxMockPathLen:
		return "longer than 1024 bytes"
	case !utf8.ValidString(p):
		return "must be valid UTF-8"
	case strings.ContainsAny(p, "\x00\\"):
		return "must not contain NUL or backslash"
	case !filepath.IsLocal(p):
		return "must be a relative path inside the files root"
	case strings.HasSuffix(strings.ToLower(p), ".har"):
		return "HAR files are never served"
	}
	for _, c := range strings.Split(p, "/") {
		// Windows drops a trailing dot or space, so "x.har." would open x.har.
		if c == "" || c[0] == '.' || strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") {
			return "path components must be non-empty, must not start with a dot and must not end with a dot or space"
		}
		// Windows may open a dot file through its 8.3 short name, such as GIT~1.
		for j := 1; j < len(c); j++ {
			if c[j-1] == '~' && c[j] >= '0' && c[j] <= '9' {
				return "path components must not contain ~ followed by a digit (a Windows short name)"
			}
		}
	}
	return ""
}

// appendMockMatches adds every mock route's match to the rules the
// config-wide pattern budgets count, with its field path.
// Known limit: a mock glob equal to a rule glob is counted once but matched by
// both Evaluate and MockTable.Match, which keep separate memos, so the NFA
// work per request is at most twice MaxGlobWords; count mock globs apart or
// share Evaluate's memo when the request path does both in one place.
func appendMockMatches(c *Config, all []Rule, paths []string) ([]Rule, []string) {
	for i := range c.Proxies {
		m := c.Proxies[i].Mock
		if m == nil {
			continue
		}
		for j := range m.Routes {
			r := &m.Routes[j].Match
			// Only the fields mock routes allow; others get their own error.
			all = append(all, Rule{Match: Match{Path: r.Path, Host: r.Host, Headers: r.Headers}})
			paths = append(paths, joinIndex(joinIndex("proxies", i)+".mock.routes", j))
		}
	}
	return all, paths
}
