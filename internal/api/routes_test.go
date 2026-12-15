package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// routeMethods is every route of the control API with the methods it does
// not answer with 405. Catch-all patterns and unknown scenario verbs
// answer 404 to every method.
var routeMethods = map[string]string{
	"/":                                      "GET HEAD",
	"/auth":                                  "GET HEAD",
	"/auth/":                                 "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT ZZPROBE",
	"/metrics":                               "GET HEAD",
	"/metrics/":                              "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT ZZPROBE",
	"/v1":                                    "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT ZZPROBE",
	"/v1/":                                   "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT ZZPROBE",
	"/v1/ca":                                 "GET HEAD",
	"/v1/captures":                           "GET HEAD POST",
	"/v1/captures/{name}":                    "GET HEAD PUT PATCH DELETE",
	"/v1/captures/{name}/clear":              "POST",
	"/v1/captures/{name}/disable":            "POST",
	"/v1/captures/{name}/enable":             "POST",
	"/v1/captures/{name}/har":                "GET HEAD",
	"/v1/config":                             "GET HEAD PUT",
	"/v1/events":                             "GET",
	"/v1/log":                                "GET HEAD",
	"/v1/otel":                               "GET HEAD",
	"/v1/otel/test":                          "POST",
	"/v1/panic":                              "POST",
	"/v1/presets":                            "GET HEAD",
	"/v1/proxies":                            "GET HEAD POST",
	"/v1/proxies/{name}":                     "GET HEAD PUT DELETE",
	"/v1/proxies/{name}/mock":                "GET HEAD PUT DELETE",
	"/v1/proxies/{name}/mock/reload":         "POST",
	"/v1/proxies/{name}/mock/reset":          "POST",
	"/v1/proxies/{name}/mock/routes":         "GET HEAD POST",
	"/v1/proxies/{name}/mock/routes/{route}": "GET HEAD PUT PATCH DELETE",
	"/v1/proxies/{name}/mock/routes/{route}/disable": "POST",
	"/v1/proxies/{name}/mock/routes/{route}/enable":  "POST",
	"/v1/reset":                       "POST",
	"/v1/rules":                       "GET HEAD POST",
	"/v1/rules/{name}":                "GET HEAD PUT PATCH DELETE",
	"/v1/rules/{name}/disable":        "POST",
	"/v1/rules/{name}/enable":         "POST",
	"/v1/scenarios":                   "GET HEAD POST",
	"/v1/scenarios/{name}":            "GET HEAD PUT DELETE",
	"/v1/scenarios/{name}/start":      "POST",
	"/v1/scenarios/{name}/stop":       "POST",
	"/v1/scenarios/{name}/zz-unknown": "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT ZZPROBE",
	"/v1/state":                       "GET HEAD",
	"/v1/stats":                       "GET HEAD",
	"/v1/validate":                    "POST",
}

// TestRouteAllowlist asks every route of routeTable, and /auth, which
// secure answers before the router, with every method for a resource
// that does not exist (so no probe changes what a later probe sees), and
// compares the methods each accepts with routeMethods. A route that
// accepts every method is a catch-all and must be served by notFound, so
// it cannot answer a sub-path. Methods outside the probe set are not
// covered. TestRouteRegistration checks the source
// for handlers registered another way.
func TestRouteAllowlist(t *testing.T) {
	h := newHarness(t)
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect, "ZZPROBE"}
	fill := strings.NewReplacer("{name}", "zz-none", "{route}", "zz-none")
	got := map[string]string{}
	var paths []string
	all := strings.Join(methods, " ")
	for _, rt := range h.srv.routeTable() {
		if routeMethods[rt.pattern] == all && reflect.ValueOf(rt.handler).Pointer() != reflect.ValueOf(notFound).Pointer() {
			t.Errorf("catch-all %s is not served by notFound", rt.pattern)
		}
		if strings.Contains(rt.pattern, "{verb}") {
			for _, v := range []string{"start", "stop", "zz-unknown"} {
				paths = append(paths, strings.Replace(rt.pattern, "{verb}", v, 1))
			}
			continue
		}
		paths = append(paths, rt.pattern)
	}
	for _, path := range append(paths, "/auth") {
		if _, dup := got[path]; dup {
			t.Fatalf("pattern %s registered twice", path)
		}
		var ok []string
		for _, m := range methods {
			r := h.do(m, fill.Replace(path), nil)
			switch {
			case r.status == http.StatusMethodNotAllowed:
			case path != "/auth" && (r.status == http.StatusUnauthorized || r.status == http.StatusForbidden || r.status == http.StatusMisdirectedRequest):
				// The probe must reach the route: /auth alone checks its
				// own token.
				t.Fatalf("%s %s: %d %s", m, path, r.status, r.body)
			default:
				ok = append(ok, m)
			}
		}
		got[path] = strings.Join(ok, " ")
	}
	if !maps.Equal(got, routeMethods) {
		g, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("route table changed; review the new routes and methods, then update routeMethods:\n%s", g)
	}
}

// TestRouteRegistration reads the package source: the one ServeMux is
// built in routes and gets its handlers only from routeTable; routes and
// secure make only the calls listed here, compared as written with their
// receivers, and the only paths they
// test are /auth (answered in secure) and those that get no-store
// headers; and the only scenario verbs compared with == or != are the
// ones TestRouteAllowlist asks. Not covered: what handleUI serves under
// "/", verbs matched by a switch, handlers registered outside a function
// declaration, a path test inside one of the listed callees, and a path
// test without a literal starting with "/", and a listed receiver
// variable assigned another value of the same type.
func TestRouteRegistration(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var calls []string
	var securePaths, verbs []string
	callees := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					switch n.Sel.Name {
					case "Handle", "HandleFunc", "NewServeMux":
						calls = append(calls, fn.Name.Name+":"+n.Sel.Name)
					}
				case *ast.BinaryExpr:
					if id, ok := n.X.(*ast.Ident); ok && id.Name == "verb" {
						if lit, ok := n.Y.(*ast.BasicLit); ok {
							verbs = append(verbs, lit.Value)
						}
					}
				case *ast.CallExpr:
					if fn.Name.Name == "secure" || fn.Name.Name == "routes" {
						callees[types.ExprString(n.Fun)] = true
					}
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); (fn.Name.Name == "secure" || fn.Name.Name == "routes") && err == nil && strings.HasPrefix(s, "/") {
						securePaths = append(securePaths, s)
					}
				}
				return true
			})
		}
	}
	slices.Sort(calls)
	if want := []string{"routes:HandleFunc", "routes:NewServeMux"}; !slices.Equal(calls, want) {
		t.Errorf("handlers registered outside routeTable: %v, want %v", calls, want)
	}
	slices.Sort(securePaths)
	if want := []string{"/auth", "/auth", "/metrics", "/v1", "/v1/"}; !slices.Equal(securePaths, want) {
		t.Errorf("secure tests paths %v, want %v", securePaths, want)
	}
	// A new helper here could answer a path before the router: review it,
	// then add it.
	want := []string{"h.Set", "http.HandlerFunc", "http.NewServeMux", "isMutation", "isUpgrade", "len", "mux.HandleFunc",
		"next.ServeHTTP", "originAllowed", "r.Header.Get", "r.Header.Values", "s.authenticate", "s.handleAuth",
		"s.hostAllowed", "s.routeTable", "s.secure", "setNoStore", "strings.HasPrefix", "takeSessionKey", "w.Header", "writeError"}
	if got := slices.Sorted(maps.Keys(callees)); !slices.Equal(got, want) {
		t.Errorf("routes and secure call %v, want %v", got, want)
	}
	slices.Sort(verbs)
	if want := []string{`"start"`, `"stop"`, `"stop"`}; !slices.Equal(verbs, want) {
		t.Errorf("scenario verbs %v, want %v; add new ones to TestRouteAllowlist", verbs, want)
	}
}
