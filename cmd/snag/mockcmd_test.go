package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// mockCfg has an upstream-less http proxy "api" with route a (503 then
// 200 "ok"), and an http proxy "web" with an upstream and no block.
const mockCfg = `version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    mock:
      routes:
        - {name: a, match: {path: /a}, responses: [{status: 503}, {body: ok}]}
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
`

// startMockInstance starts mockCfg (or cfg when not empty) with a files
// root holding files, and returns the instance and the root directory.
func startMockInstance(t *testing.T, cfg string, files map[string]string) (*instance, string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		writeFile(t, filepath.Join(dir, name), body)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if cfg == "" {
		cfg = mockCfg
	}
	return startInstanceRoot(t, cfg, root), dir
}

// proxyGet sends GET path through proxy and returns the status and body.
func proxyGet(t *testing.T, in *instance, proxy, path string) (int, string) {
	t.Helper()
	var addr string
	for _, st := range in.eng.Status() {
		if st.Name == proxy {
			addr = st.Addr
		}
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Get("http://" + addr + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// mockView reads proxy's block through the API.
func mockView(t *testing.T, proxy string) *client.MockView {
	t.Helper()
	var v client.MockView
	if err := json.Unmarshal([]byte(mustCLI(t, "mock", "ls", "--proxy", proxy, "--json")), &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

// TestMockCommands drives the route commands against a running snag: a
// flag-built route serves at once, a --disabled one misses until "mock on",
// --before places a route, get/set/rm/on/off/reset/reload do what they say
// and every command line problem exits 2.
func TestMockCommands(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in, dir := startMockInstance(t, "", nil)

	out := mustCLI(t, "mock", "ls", "--proxy", "api")
	for _, want := range []string{"ROUTE  ENABLED  MATCH  RESPONSES  HITS  NEXT", "a      on       /a     2          0     1", "files root: " + dir} {
		if !strings.Contains(out, want) {
			t.Fatalf("ls lacks %q:\n%s", want, out)
		}
	}

	out = mustCLI(t, "mock", "add", "--proxy", "api", "--name", "b", "--method", "GET", "--path", "/b", "--host", "*",
		"--header", "x-h=", "--status", "201", "--body", "B", "--content-type", "text/plain", "--set-header", "X-A=1=2", "--template")
	if out != "added mock route b on api: on, match GET /b host=* x-h=, 1 response\n" {
		t.Fatalf("add: %q", out)
	}
	if code, body := proxyGet(t, in, "api", "/b"); code != 404 || body == "B" {
		t.Fatalf("/b without x-h: %d %q", code, body)
	}
	b := in.eng.Config().Proxies[0].Mock.Routes[1]
	want := rules.MockRoute{Name: "b", Enabled: true,
		Match:     rules.Match{Method: "GET", Path: "/b", Host: "*", Headers: map[string]string{"x-h": ""}},
		Responses: []rules.MockResponse{{Status: 201, Body: "B", ContentType: "text/plain", Headers: map[string]string{"X-A": "1=2"}, Template: true}}}
	if !reflect.DeepEqual(b, want) {
		t.Fatalf("route b:\n%+v\nwant\n%+v", b, want)
	}

	// Served at once; --disabled misses (unmatched answer) until on.
	mustCLI(t, "mock", "add", "--proxy", "api", "--name", "c", "--path", "/c", "--body", "C")
	if code, body := proxyGet(t, in, "api", "/c"); code != 200 || body != "C" {
		t.Fatalf("/c: %d %q", code, body)
	}
	out = mustCLI(t, "mock", "add", "--proxy", "api", "--name", "d", "--path", "/d", "--body", "D", "--disabled", "--before", "a")
	if !strings.Contains(out, "route d on api: off") {
		t.Fatalf("add --disabled: %q", out)
	}
	if code, _ := proxyGet(t, in, "api", "/d"); code != 404 {
		t.Fatalf("disabled /d: %d", code)
	}
	if out := mustCLI(t, "mock", "on", "--proxy", "api", "d"); out != "mock route d on\n" {
		t.Fatalf("on: %q", out)
	}
	if code, body := proxyGet(t, in, "api", "/d"); code != 200 || body != "D" {
		t.Fatalf("enabled /d: %d %q", code, body)
	}
	if names := routeNames(in, "api"); names != "d,a,b,c" {
		t.Fatalf("order: %s", names)
	}

	// get prints YAML that replace takes back, or JSON.
	y := mustCLI(t, "mock", "get", "--proxy", "api", "d")
	if !strings.Contains(y, "name: d") || !strings.Contains(y, "body: D") {
		t.Fatalf("get: %q", y)
	}
	var r rules.MockRoute
	if err := json.Unmarshal([]byte(mustCLI(t, "mock", "get", "--proxy", "api", "d", "--json")), &r); err != nil || r.Name != "d" || !r.Enabled {
		t.Fatalf("get --json: %v %+v", err, r)
	}

	// set: typed values, the whole responses list is sent.
	out = mustCLI(t, "mock", "set", "--proxy", "api", "a", "responses[1].status=202", "match.headers.x-k=v")
	if out != "updated mock route a on api: on, match /a x-k=v, 2 responses\n" {
		t.Fatalf("set: %q", out)
	}
	if got := in.eng.Config().Proxies[0].Mock.Routes[1]; got.Responses[0].Status != 503 || got.Responses[1].Status != 202 || got.Responses[1].Body != "ok" {
		t.Fatalf("after set: %+v", got)
	}
	mustCLI(t, "mock", "set", "--proxy", "api", "a", "enabled=false", "match.headers=null")
	if got := in.eng.Config().Proxies[0].Mock.Routes[1]; got.Enabled || got.Match.Headers != nil || got.Match.Path != "/a" {
		t.Fatalf("after set enabled=false match.headers=null: %+v", got)
	}
	if out := mustCLI(t, "mock", "set", "--proxy", "api", "a", "enabled=false"); !strings.Contains(out, "on api: off") {
		t.Fatalf("set to the current value: %q", out)
	}
	if r := runCLI(t, "mock", "set", "--proxy", "api", "a", "name=z"); r.code != codeUsage || !strings.Contains(r.stderr, "cannot be changed") {
		t.Fatalf("set name: %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "mock", "set", "--proxy", "api", "a", "responses[0].status=x"); r.code != codeUsage {
		t.Fatalf("set status=x: %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "mock", "set", "--proxy", "api", "a", "responses[0].status=99"); r.code != 1 || !strings.Contains(r.stderr, "responses[0].status") {
		t.Fatalf("set status=99: %d %q", r.code, r.stderr)
	}

	// off keeps hits; several names stop at the first failure.
	proxyGet(t, in, "api", "/c")
	if out := mustCLI(t, "mock", "off", "--proxy", "api", "c"); out != "mock route c off\n" {
		t.Fatalf("off: %q", out)
	}
	if v := mockView(t, "api"); v.Status.Routes[3].Name != "c" || v.Status.Routes[3].Hits != 2 {
		t.Fatalf("hits after off: %+v", v.Status.Routes)
	}
	r2 := runCLI(t, "mock", "rm", "--proxy", "api", "d", "nope", "c")
	if r2.code != 1 || r2.stdout != "removed mock route d from api\n" || !strings.Contains(r2.stderr, "mock route nope: ") {
		t.Fatalf("rm d nope c: %d %q %q", r2.code, r2.stdout, r2.stderr)
	}
	if names := routeNames(in, "api"); names != "a,b,c" {
		t.Fatalf("after rm: %s", names)
	}
	mustCLI(t, "mock", "delete", "--proxy", "api", "c", "b")
	if names := routeNames(in, "api"); names != "a" {
		t.Fatalf("after delete: %s", names)
	}

	// reset restarts sequences without a new version; reload makes one.
	mustCLI(t, "mock", "on", "--proxy", "api", "a")
	proxyGet(t, in, "api", "/a")
	v0 := in.eng.Version()
	if out := mustCLI(t, "mock", "reset", "--proxy", "api"); out != "mock api: sequences restarted (version "+itoa(int64(v0))+")\n" {
		t.Fatalf("reset: %q", out)
	}
	if code, _ := proxyGet(t, in, "api", "/a"); code != 503 {
		t.Fatalf("/a after reset: %d", code)
	}
	if out := mustCLI(t, "mock", "reload", "--proxy", "api"); !strings.HasPrefix(out, "mock api: fixtures reloaded (version ") {
		t.Fatalf("reload: %q", out)
	}

	for _, args := range [][]string{
		{"mock", "ls"},
		{"mock", "ls", "--proxy", ""},
		{"mock", "add", "--proxy", "api"},
		{"mock", "add", "--proxy", "api", "-f", "x.yaml", "--path", "/x"},
		{"mock", "add", "--proxy", "api", "-f", "x.yaml", "--disabled"},
		{"mock", "add", "--proxy", "api", "--name", "x", "--body", "", "--body-file", "f"},
		{"mock", "add", "--proxy", "api", "--name", "x", "--header", "novalue"},
		{"mock", "add", "--proxy", "api", "--name", "x", "--set-header", "=v"},
		{"mock", "replace", "--proxy", "api", "a"},
		{"mock", "import", "--proxy", "api"},
		{"mock", "block", "--proxy", "api", "maybe"},
		{"mock", "block", "--proxy", "api"},
		{"mock", "get", "--proxy", "api"},
		{"mock", "rm", "--proxy", "api"},
		{"mock", "drop", "--proxy", "api", "x"},
	} {
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %s: exit %d, want %d (%s)", strings.Join(args, " "), r.code, codeUsage, r.stderr)
		}
	}
	if r := runCLI(t, "mock", "ls", "--proxy", "web"); r.code != 1 || !strings.Contains(r.stderr, "no mock block") {
		t.Fatalf("ls web: %d %q", r.code, r.stderr)
	}
}

// routeNames lists the mock routes of proxy, comma separated.
func routeNames(in *instance, proxy string) string {
	for _, p := range in.eng.Config().Proxies {
		if p.Name == proxy && p.Mock != nil {
			var names []string
			for _, r := range p.Mock.Routes {
				names = append(names, r.Name)
			}
			return strings.Join(names, ",")
		}
	}
	return ""
}

// TestMockLsNoFilesRoot: without a files root, ls says so; --json is the
// block with its status.
func TestMockLsNoFilesRoot(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, mockCfg)
	// --api in place of SNAG_API.
	t.Setenv(client.EnvAPI, "")
	if out := mustCLI(t, "mock", "ls", "--proxy", "api", "--api", in.baseURL()); !strings.HasSuffix(out, "\nfiles root: none\n") {
		t.Fatalf("ls: %q", out)
	}
	t.Setenv(client.EnvAPI, in.baseURL())
	proxyGet(t, in, "api", "/a")
	v := mockView(t, "api")
	if len(v.Routes) != 1 || !v.Status.UpstreamLess || len(v.Status.Routes) != 1 || v.Status.Routes[0].Hits != 1 || v.Status.Routes[0].NextResponse != 2 {
		t.Fatalf("ls --json: %+v", v)
	}
}

// TestMockOutputCleaned: route names and match globs are printed with
// terminal controls replaced; --json escapes them.
func TestMockOutputCleaned(t *testing.T) {
	isolateHome(t)
	startMockInstance(t, "", nil)
	const evil = "/x\x1b]0;pwn\x07\u202e"
	out := mustCLI(t, "mock", "add", "--proxy", "api", "--name", "e", "--path", evil, "--header", "x-e="+evil, "--body", evil)
	ls := mustCLI(t, "mock", "ls", "--proxy", "api")
	j := mustCLI(t, "mock", "ls", "--proxy", "api", "--json")
	g := mustCLI(t, "mock", "get", "--proxy", "api", "e")
	s := mustCLI(t, "mock", "set", "--proxy", "api", "e", "match.method=GET")
	for name, o := range map[string]string{"add": out, "ls": ls, "ls --json": j, "get": g, "set": s} {
		if strings.ContainsAny(o, "\x1b\x07\u202e") {
			t.Errorf("%s printed a control character: %q", name, o)
		}
	}
	if !strings.Contains(ls, "/x?]0;pwn??") || !strings.Contains(j, `\u202e`) || !strings.Contains(g, `body: "/x\e]0;pwn\a\u202E"`) {
		t.Fatalf("ls:\n%s\njson:\n%s", ls, j)
	}
}

// TestMockMatchSorted: the MATCH summary lists header matches sorted by
// name, in every rendering.
func TestMockMatchSorted(t *testing.T) {
	isolateHome(t)
	startMockInstance(t, "", nil)
	const want = "match x-a=1 x-b=2 x-c=3,"
	if out := mustCLI(t, "mock", "add", "--proxy", "api", "--name", "h", "--header", "x-b=2", "--header", "x-c=3", "--header", "x-a=1"); !strings.Contains(out, want) {
		t.Fatalf("add: %q", out)
	}
	for range 10 {
		if out := mustCLI(t, "mock", "ls", "--proxy", "api"); !strings.Contains(out, " x-a=1 x-b=2 x-c=3 ") {
			t.Fatalf("ls: %q", out)
		}
	}
}

// TestMockAddFileAndReplace: -f takes YAML or JSON (also on stdin) with a
// whole sequence; replace keeps the place and a file without "enabled"
// gives an enabled route.
func TestMockAddFileAndReplace(t *testing.T) {
	isolateHome(t)
	in, _ := startMockInstance(t, "", nil)
	dir := t.TempDir()
	f := writeFile(t, filepath.Join(dir, "r.yaml"), "name: s\nmatch: {path: /s}\nresponses:\n  - {status: 500, times: 2}\n  - {body: fine}\n")
	if out := mustCLI(t, "mock", "add", "--proxy", "api", "-f", f, "--before", "a"); out != "added mock route s on api: on, match /s, 2 responses\n" {
		t.Fatalf("add -f: %q", out)
	}
	for i, want := range []int{500, 500, 200, 200} {
		if code, _ := proxyGet(t, in, "api", "/s"); code != want {
			t.Fatalf("/s #%d: %d, want %d", i+1, code, want)
		}
	}
	if r := runCLIInput(t, `{"name":"j","match":{"path":"/j"},"responses":[{"body":"\/j"}]}`, "mock", "add", "--proxy", "api", "-f", "-", "--before", "a"); r.code != 0 {
		t.Fatalf("add JSON stdin: %d %q", r.code, r.stderr)
	}
	if code, body := proxyGet(t, in, "api", "/j"); code != 200 || body != "/j" {
		t.Fatalf("/j: %d %q", code, body)
	}
	if r := runCLI(t, "mock", "add", "--proxy", "api", "-f", f); r.code != 1 || !strings.Contains(r.stderr, "409") {
		t.Fatalf("duplicate add: %d %q", r.code, r.stderr)
	}

	mustCLI(t, "mock", "off", "--proxy", "api", "s")
	writeFile(t, f, "match: {path: /s2}\nresponses: [{body: two}]\n")
	if out := mustCLI(t, "mock", "replace", "--proxy", "api", "s", "-f", f); out != "replaced mock route s on api: on, match /s2, 1 response\n" {
		t.Fatalf("replace: %q", out)
	}
	if code, body := proxyGet(t, in, "api", "/s2"); code != 200 || body != "two" {
		t.Fatalf("/s2: %d %q", code, body)
	}
	if r := runCLIInput(t, `{"name":"s","enabled":false,"responses":[{"body":"\/3"}]}`, "mock", "replace", "--proxy", "api", "s", "-f", "-"); r.code != 0 || !strings.Contains(r.stdout, "s on api: off, match any") {
		t.Fatalf("replace JSON: %d %q %q", r.code, r.stdout, r.stderr)
	}
	if got := in.eng.Config().Proxies[0].Mock.Routes[0].Responses[0].Body; got != "/3" {
		t.Fatalf("replaced body: %q", got)
	}
	if names := routeNames(in, "api"); names != "s,j,a" {
		t.Fatalf("order: %s", names)
	}
	if r := runCLIInput(t, "", "mock", "replace", "--proxy", "api", "s", "-f", "-"); r.code != 1 {
		t.Fatalf("replace with empty file: %d %q", r.code, r.stderr)
	}
}

// TestMockExportImport: export writes the block (not its status) through
// the snag export writer; importing it back changes nothing, awkward
// strings included, and keeps hits. An empty document changes nothing.
func TestMockExportImport(t *testing.T) {
	isolateHome(t)
	in, _ := startMockInstance(t, "", nil)
	m := rules.MockSpec{BlockUnmatched: true, Unmatched: &rules.MockUnmatched{Status: 418, Body: "# no"}, Routes: []rules.MockRoute{
		{Name: "a", Enabled: true, Match: rules.Match{Path: "/a"}, Responses: []rules.MockResponse{
			{Body: "~"}, {Body: "# not a comment"}, {Body: "line 1\nline 2\n", Times: 2},
			{Body: "\nleading break"}, {Body: "tab\t\nbreak"}, {Headers: map[string]string{"X-Y": "a: b"}, Body: "- x"}}},
		{Name: "off", Enabled: false, Match: rules.Match{Path: "/off"}, Responses: []rules.MockResponse{{Status: 204}}},
	}}
	c, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.PutMock(t.Context(), "api", m); err != nil {
		t.Fatal(err)
	}
	proxyGet(t, in, "api", "/a")

	out := mustCLI(t, "mock", "export", "--proxy", "api")
	if strings.Contains(out, "status:\n") || strings.Contains(out, "hits") {
		t.Fatalf("export holds the status:\n%s", out)
	}
	file := filepath.Join(t.TempDir(), "m.yaml")
	if r := runCLI(t, "mock", "export", "--proxy", "api", "-o", file); r.code != 0 || r.stdout != "" || r.stderr != "exported the mock block of api to "+file+"\n" {
		t.Fatalf("export -o: %d %q %q", r.code, r.stdout, r.stderr)
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != out {
		t.Fatalf("file export differs from stdout export: %v", err)
	}
	before := in.eng.Config().Proxies[0].Mock
	if out := mustCLI(t, "mock", "import", "--proxy", "api", "-f", file); out != "imported "+file+" into the mock block of api (2 routes)\n" {
		t.Fatalf("import: %q", out)
	}
	if after := in.eng.Config().Proxies[0].Mock; !reflect.DeepEqual(after, before) || !reflect.DeepEqual(*after, m) {
		t.Fatalf("import changed the block:\n%+v\nwant\n%+v", after, m)
	}
	if v := mockView(t, "api"); v.Status.Routes[0].Hits != 1 || v.Status.Routes[0].NextResponse != 2 {
		t.Fatalf("hits after import: %+v", v.Status.Routes)
	}

	// JSON on stdin; then empty or null documents are refused.
	j, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	// "\/" is a JSON escape YAML does not know.
	js := strings.Replace(string(j), `"/a"`, `"\/a"`, 1)
	if r := runCLIInput(t, js, "mock", "import", "--proxy", "api", "-f", "-"); r.code != 0 || !strings.Contains(r.stdout, "imported stdin") {
		t.Fatalf("JSON import: %d %q %q", r.code, r.stdout, r.stderr)
	}
	for _, doc := range []string{"", "# nothing\n", "null\n"} {
		if r := runCLIInput(t, doc, "mock", "import", "--proxy", "api", "-f", "-"); r.code != 1 {
			t.Errorf("import %q: exit %d %q", doc, r.code, r.stderr)
		}
	}
	if got := in.eng.Config().Proxies[0].Mock; !reflect.DeepEqual(*got, m) {
		t.Fatalf("block after refused imports: %+v", got)
	}
	// get prints YAML that replace takes back unchanged.
	for _, name := range []string{"a", "off"} {
		route := writeFile(t, filepath.Join(t.TempDir(), "r.yaml"), mustCLI(t, "mock", "get", "--proxy", "api", name))
		mustCLI(t, "mock", "replace", "--proxy", "api", name, "-f", route)
	}
	if got := in.eng.Config().Proxies[0].Mock; !reflect.DeepEqual(*got, m) {
		t.Fatalf("block after get and replace: %+v", got)
	}
	big := bytes.Repeat([]byte("#"), rules.MaxConfigBytes+1)
	if r := runCLIInput(t, string(big), "mock", "import", "--proxy", "api", "-f", "-"); r.code != 1 || !strings.Contains(r.stderr, "larger than") {
		t.Fatalf("oversized import: %d %q", r.code, r.stderr)
	}
}

// TestMockGetEscaped: a route holding format characters next to strings
// yaml writes double-quoted (a leading line break, a tab before one,
// leading spaces) prints at indent 2 with every format character escaped,
// and replace takes it back unchanged.
func TestMockGetEscaped(t *testing.T) {
	isolateHome(t)
	in, _ := startMockInstance(t, "", nil)
	want := rules.MockRoute{Name: "p0", Enabled: true, Match: rules.Match{Path: "/p\ufeff"}, Responses: []rules.MockResponse{
		{Body: "x\u200dy"}, {Body: "\nlead"}, {Body: "x\ufffdy"}, {Body: "\n\nx"}, {Body: "\n x"}, {Body: "  x\ny"},
		{Body: "\t\nx"}, {Body: "a\t\nb\u200b"}, {Body: "~"}, {Body: "# c"}, {Body: "k: v"},
		{Headers: map[string]string{"X-B": "bi\u202edi"}, Body: "x\u00ady\x7f"}}}
	c, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.AddMockRoute(t.Context(), "api", want); err != nil {
		t.Fatal(err)
	}
	y := mustCLI(t, "mock", "get", "--proxy", "api", "p0")
	for _, r := range y {
		if r != '\n' && clean(string(r)) != string(r) {
			t.Fatalf("get printed %U:\n%s", r, y)
		}
	}
	if !strings.Contains(y, "\nresponses:\n  - body: ") {
		t.Fatalf("get is not at indent 2:\n%s", y)
	}
	mustCLI(t, "mock", "replace", "--proxy", "api", "p0", "-f", writeFile(t, filepath.Join(t.TempDir(), "r.yaml"), y))
	if got := in.eng.Config().Proxies[0].Mock.Routes[1]; !reflect.DeepEqual(got, want) {
		t.Fatalf("after get and replace:\n%#v\nwant\n%#v", got, want)
	}
}

// TestMockBlock: "mock block" writes back the block with only
// block_unmatched and the unmatched answer changed: hits, sequences and
// served fixture bytes are kept (no fixture is read again).
func TestMockBlock(t *testing.T) {
	isolateHome(t)
	in, dir := startMockInstance(t, `version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
    mock:
      routes:
        - {name: f, match: {path: /f}, responses: [{body_file: f.txt}, {body: two}]}
  - {name: api, protocol: http, listen: 127.0.0.1:0, mock: {}}
`, map[string]string{"f.txt": "old"})
	if code, body := proxyGet(t, in, "web", "/f"); code != 200 || body != "old" {
		t.Fatalf("/f: %d %q", code, body)
	}
	writeFile(t, filepath.Join(dir, "f.txt"), "new")
	if out := mustCLI(t, "mock", "block", "--proxy", "web", "on", "--status", "418", "--body", "nope"); out != "proxy web: block_unmatched on\n" {
		t.Fatalf("block on: %q", out)
	}
	if v := mockView(t, "web"); v.Status.Routes[0].Hits != 1 || v.Status.Routes[0].NextResponse != 2 || !v.BlockUnmatched ||
		v.Unmatched == nil || *v.Unmatched != (rules.MockUnmatched{Status: 418, Body: "nope"}) {
		t.Fatalf("after block on: %+v", v)
	}
	if code, body := proxyGet(t, in, "web", "/other"); code != 418 || body != "nope" {
		t.Fatalf("unmatched: %d %q", code, body)
	}
	// Only the parts of the unmatched answer whose flags are given change.
	c, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m := mockView(t, "web").MockSpec
	m.Unmatched.ContentType = "text/x-no"
	if _, err := c.PutMock(t.Context(), "web", m); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "mock", "block", "--proxy", "web", "on", "--body", "other")
	u := rules.MockUnmatched{Status: 418, Body: "other", ContentType: "text/x-no"}
	for _, args := range [][]string{nil, {"off"}, {"on"}} {
		if args != nil {
			mustCLI(t, append([]string{"mock", "block", "--proxy", "web"}, args...)...)
		}
		if got := in.eng.Config().Proxies[0].Mock.Unmatched; got == nil || *got != u {
			t.Fatalf("unmatched after block %v: %+v", args, got)
		}
	}
	mustCLI(t, "mock", "reset", "--proxy", "web")
	if code, body := proxyGet(t, in, "web", "/f"); code != 200 || body != "old" {
		t.Fatalf("/f after block on: %d %q (fixture read again)", code, body)
	}
	mustCLI(t, "mock", "block", "--proxy", "web", "off", "--status", "410")
	if u := in.eng.Config().Proxies[0].Mock.Unmatched; u == nil || *u != (rules.MockUnmatched{Status: 410, Body: "other", ContentType: "text/x-no"}) {
		t.Fatalf("unmatched after off --status: %+v", u)
	}
	if code, _ := proxyGet(t, in, "web", "/other"); code != http.StatusBadGateway {
		t.Fatalf("unmatched after off: %d", code)
	}
	// A new route reads its fixture (--body-file is a path in the files root).
	mustCLI(t, "mock", "add", "--proxy", "web", "--name", "g", "--path", "/g", "--body-file", "f.txt")
	if code, body := proxyGet(t, in, "web", "/g"); code != 200 || body != "new" {
		t.Fatalf("/g: %d %q", code, body)
	}
	if out := mustCLI(t, "mock", "ls", "--proxy", "api"); out != "ROUTE  ENABLED  MATCH  RESPONSES  HITS  NEXT\nfiles root: "+dir+"\n" {
		t.Fatalf("ls of an empty block: %q", out)
	}
	if out := mustCLI(t, "mock", "block", "--proxy", "api", "off"); out != "proxy api: block_unmatched off (no upstream: unmatched requests are still answered)\n" {
		t.Fatalf("block off without upstream: %q", out)
	}
}

// TestMockDrop: drop removes the whole block of a proxy with an upstream;
// a proxy without one keeps it (422 on upstream).
func TestMockDrop(t *testing.T) {
	isolateHome(t)
	in, _ := startMockInstance(t, "", nil)
	mustCLI(t, "mock", "add", "--proxy", "web", "--name", "x", "--body", "x")
	if out := mustCLI(t, "mock", "drop", "--proxy", "web"); out != "removed the mock block of web\n" || in.eng.Config().Proxies[1].Mock != nil {
		t.Fatalf("drop web: %q %+v", out, in.eng.Config().Proxies[1].Mock)
	}
	if r := runCLI(t, "mock", "drop", "--proxy", "api"); r.code != 1 || !strings.Contains(r.stderr, "  upstream: ") || in.eng.Config().Proxies[0].Mock == nil {
		t.Fatalf("drop api: %d %q", r.code, r.stderr)
	}
}

// TestProxyAddMock: --mock lets --upstream be left out (an http proxy then
// answers everything itself); the UPSTREAM column says mock or +mock in
// snag proxy ls (from status.mock) and snag up; enable and disable keep
// the routes and their hits.
func TestProxyAddMock(t *testing.T) {
	isolateHome(t)
	in := startInstance(t, mockCfg)
	out := mustCLI(t, "proxy", "add", "--name", "stub", "--protocol", "http", "--listen", "127.0.0.1:0", "--mock")
	if !strings.Contains(out, "-> mock [listening]") || in.eng.Config().Proxies[2].Mock == nil {
		t.Fatalf("add --mock: %q", out)
	}
	if code, _ := proxyGet(t, in, "stub", "/x"); code != 404 {
		t.Fatalf("stub: %d", code)
	}
	out = mustCLI(t, "proxy", "add", "--name", "part", "--protocol", "http", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1", "--mock")
	if !strings.Contains(out, "-> 127.0.0.1:1 +mock [listening]") {
		t.Fatalf("add --mock --upstream: %q", out)
	}
	if r := runCLI(t, "proxy", "add", "--name", "nope", "--protocol", "http", "--listen", "127.0.0.1:0"); r.code != 1 || !strings.Contains(r.stderr, `required flag(s) "upstream" not set`) {
		t.Fatalf("add without upstream: %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "proxy", "add", "--name", "t", "--listen", "127.0.0.1:0", "--mock"); r.code != 1 || !strings.Contains(r.stderr, "mock: only http proxies support mock") {
		t.Fatalf("tcp --mock: %d %q", r.code, r.stderr)
	}
	// The fourth column of both tables is UPSTREAM.
	upstreams := func(table string) map[string]string {
		m := map[string]string{}
		for _, l := range strings.Split(strings.TrimSpace(table), "\n")[1:] {
			if f := regexp.MustCompile(` {2,}`).Split(l, -1); len(f) > 3 {
				m[f[0]] = f[3]
			}
		}
		return m
	}
	want := map[string]string{"api": "mock", "web": "127.0.0.1:1", "stub": "mock", "part": "127.0.0.1:1 +mock"}
	ls := mustCLI(t, "proxy", "ls")
	if got := upstreams(ls); !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy ls UPSTREAM %v, want %v:\n%s", got, want, ls)
	}
	var b strings.Builder
	printProxies(&b, in)
	if got := upstreams(b.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("up table UPSTREAM %v, want %v:\n%s", got, want, b.String())
	}

	// disable/enable (GET then PUT of the proxy) keep routes and hits.
	mustCLI(t, "mock", "add", "--proxy", "part", "--name", "p", "--path", "/p", "--body", "P")
	proxyGet(t, in, "api", "/a")
	proxyGet(t, in, "part", "/p")
	for _, p := range []string{"api", "part"} {
		mustCLI(t, "proxy", "disable", p)
		mustCLI(t, "proxy", "enable", p)
		v := mockView(t, p)
		if len(v.Routes) != 1 || len(v.Status.Routes) != 1 || v.Status.Routes[0].Hits != 1 {
			t.Fatalf("%s after disable/enable: %+v", p, v)
		}
	}
	if code, body := proxyGet(t, in, "part", "/p"); code != 200 || body != "P" {
		t.Fatalf("/p after enable: %d %q", code, body)
	}
}

// TestMockHelp: the help says where --body-file is read and that "mock
// block" can lose a concurrent change.
func TestMockHelp(t *testing.T) {
	for args, wants := range map[string][]string{
		"mock add --help":   {"--body-file PATH is sent as given and read on the server, under the files root"},
		"mock block --help": {"a change another client makes in between (a route added, removed, edited or toggled, or the block dropped) is undone"},
		"mock set --help":   {"null clears an optional field that is not text (match.headers=null); an empty value clears an optional text field"},
		"proxy add --help":  {"--upstream is required, except for an http proxy with --mock", "--mock"},
	} {
		flat := strings.Join(strings.Fields(mustCLI(t, strings.Fields(args)...)), " ")
		for _, want := range wants {
			if !strings.Contains(flat, want) {
				t.Errorf("snag %s lacks %q:\n%s", args, want, flat)
			}
		}
	}
}
