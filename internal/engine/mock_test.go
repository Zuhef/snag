package engine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
	"github.com/zuhef/snag/internal/scenario"
)

// mockDoc has a disabled http proxy "web" whose route a answers from
// a.txt (twice 503, then ok) and route b inline, a rule m off in the base
// and a scenario s enabling it (phase one 10s, then two).
const mockDoc = `version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: '127.0.0.1:0'
    upstream: '127.0.0.1:1'
    enabled: false
    mock:
      routes:
        - name: a
          match: {path: /a}
          responses: [{status: 503, times: 2, body_file: a.txt}, {body: ok}]
        - name: b
          match: {path: /b}
          responses: [{body: b1}]
rules:
  - {name: m, proxy: '*', enabled: false, actions: [{latency: {ms: 5}}]}
scenarios:
  - {name: s, phases: [{name: one, duration: 10s, enable: [m]}, {name: two, enable: [m]}]}
`

// filesRoot returns a files root holding files and its directory.
func filesRoot(t *testing.T, files map[string]string) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

// mockEngine builds an unstarted engine on a Fake clock from mockDoc,
// with a.txt holding "A1".
func mockEngine(t *testing.T) (*Engine, *clock.Fake, string) {
	t.Helper()
	root, dir := filesRoot(t, map[string]string{"a.txt": "A1"})
	e, fc := ttlEngine(t, mockDoc, Options{FilesRoot: root})
	return e, fc, dir
}

// countReads makes e count its body_file reads. Call it while no commit
// runs.
func countReads(e *Engine) *atomic.Int64 {
	var n atomic.Int64
	read := e.readFile
	e.readFile = func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error) {
		n.Add(1)
		return read(root, name, max)
	}
	return &n
}

// serve answers a GET of path from web's mock table as a request would,
// and returns the table, the reply body and the route's hit number.
func serve(t *testing.T, e *Engine, path string) (*rules.MockTable, string, uint64) {
	t.Helper()
	tab := e.RuleSet().Mock("web")
	ent := tab.Match(&rules.Facts{Method: "GET", Path: path})
	if ent == nil {
		t.Fatalf("v%d: no mock route for %s", e.Version(), path)
	}
	rep, n := ent.Next()
	return tab, string(rep.Body), n
}

func mustApply(t *testing.T, e *Engine, what string, mut func(c *rules.Config)) {
	t.Helper()
	if _, err := e.Apply(func(c *rules.Config) error { mut(c); return nil }); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func webMock(c *rules.Config) *rules.MockSpec {
	for i := range c.Proxies {
		if c.Proxies[i].Name == "web" {
			return c.Proxies[i].Mock
		}
	}
	return nil
}

// TestMockTableSurvivesCommits drives every commit and swap site and
// checks that the mock table, and with it every route's hit count, is
// the one New built; an apply changing one route restarts only that
// route, and Reset restarts every route without reading a file.
func TestMockTableSurvivesCommits(t *testing.T) {
	checkGoroutines(t)
	e, fc, _ := mockEngine(t)
	tab0, body, n := serve(t, e, "/a")
	if body != "A1" || n != 1 {
		t.Fatalf("first hit: %q #%d", body, n)
	}
	want := n
	step := func(what string) {
		t.Helper()
		tab, _, n := serve(t, e, "/a")
		want++
		if tab != tab0 || n != want {
			t.Fatalf("%s: table %p hit %d; want %p hit %d", what, tab, n, tab0, want)
		}
	}
	start := func() {
		t.Helper()
		if _, err := e.StartScenario("s", StartScenarioOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	reads := countReads(e)

	mustApply(t, e, "rule edit", func(c *rules.Config) { c.Rules[0].Actions[0].Latency.MS = 6 })
	step("apply")
	addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	fc.Advance(time.Second)
	if _, ok := findRule(e, "x"); ok {
		t.Fatal("x did not expire")
	}
	step("expire")

	start()
	step("scenario start")
	fc.Advance(10 * time.Second)
	if v, _ := e.Scenario("s"); v.Status.Phase == nil || v.Status.Phase.Name != "two" {
		t.Fatalf("phase %+v, want two", v.Status.Phase)
	}
	step("phase transition")
	if _, err := e.StopScenario("s"); err != nil {
		t.Fatal(err)
	}
	step("scenario stop")
	start()
	if vs := e.EndScenarios(scenario.ResultCommandExited); len(vs) != 1 {
		t.Fatalf("EndScenarios ended %d runs", len(vs))
	}
	step("EndScenarios")

	start()
	setCompileFault(e, func(validate bool) error {
		if !validate {
			return errors.New("boom")
		}
		return nil
	})
	fc.Advance(10 * time.Second) // the transition fails; the fail-safe compiles the base
	setCompileFault(e, nil)
	if e.ScenarioRunning("s") || e.Panic() {
		t.Fatalf("fail-safe: running %v, panic %v", e.ScenarioRunning("s"), e.Panic())
	}
	step("fail-safe")

	start()
	e.SetPanic(true)
	if e.ScenarioRunning("s") {
		t.Fatal("panic left the run running")
	}
	step("panic on with a running scenario")
	e.SetPanic(false)
	step("panic off")
	e.SetPanicTTL(time.Second)
	fc.Advance(time.Second)
	if e.Panic() {
		t.Fatal("timed panic still on")
	}
	step("timed panic end")

	start()
	setCompileFault(e, func(bool) error { return errors.New("boom") })
	fc.Advance(10 * time.Second) // the transition and its rollback fail: panic on
	setCompileFault(e, nil)
	if !e.Panic() {
		t.Fatal("a failed rollback did not turn panic on")
	}
	step("failed rollback")
	e.SetPanic(false)
	if e.Panic() {
		t.Fatal("panic still on")
	}
	step("panic off after a failed rollback")
	if r := reads.Load(); r != 0 {
		t.Fatalf("%d body_file reads", r)
	}

	// Editing route b restarts b only.
	if _, _, n := serve(t, e, "/b"); n != 1 {
		t.Fatalf("b hit %d", n)
	}
	mustApply(t, e, "route b edit", func(c *rules.Config) { webMock(c).Routes[1].Responses[0].Body = "b2" })
	tab0 = e.RuleSet().Mock("web")
	step("route b edit")
	if _, body, n := serve(t, e, "/b"); body != "b2" || n != 1 {
		t.Fatalf("edited b: %q #%d; want b2 #1", body, n)
	}

	reads.Store(0)
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/a", "/b"} {
		if tab, _, n := serve(t, e, p); tab == tab0 || n != 1 {
			t.Fatalf("after Reset %s: same table %v, hit %d", p, tab == tab0, n)
		}
	}
	if r := reads.Load(); r != 0 {
		t.Fatalf("Reset read %d files", r)
	}
}

// TestMockFilesReadOnce: a commit that leaves every route's responses
// alone (a rule edit, a sibling route's inline body, block_unmatched, a
// toggle, a rematch) reads nothing and runs mut once; editing a route's
// responses re-reads its fixtures (and runs mut again), a new reference
// elsewhere reads only its own file.
func TestMockFilesReadOnce(t *testing.T) {
	checkGoroutines(t)
	e, _, dir := mockEngine(t)
	reads := countReads(e)
	runs := 0
	apply := func(what string, mut func(c *rules.Config)) {
		t.Helper()
		runs = 0
		mustApply(t, e, what, func(c *rules.Config) { runs++; mut(c) })
	}
	cached := func() string {
		e.mu.Lock()
		defer e.mu.Unlock()
		return string(e.files["a.txt"].data)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("A2"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		mut  func(c *rules.Config)
	}{
		{"rule edit", func(c *rules.Config) { c.Rules[0].Enabled = true }},
		{"route b edit", func(c *rules.Config) { webMock(c).Routes[1].Responses[0].Body = "b2" }},
		{"block_unmatched edit", func(c *rules.Config) { webMock(c).BlockUnmatched = true }},
		{"route a disabled", func(c *rules.Config) { webMock(c).Routes[0].Enabled = false }},
		{"route a enabled and rematched", func(c *rules.Config) {
			webMock(c).Routes[0].Enabled = true
			webMock(c).Routes[0].Match.Path = "/a"
			webMock(c).Routes[0].Match.Method = "GET"
		}},
		{"route b moved first", func(c *rules.Config) { m := webMock(c); m.Routes[0], m.Routes[1] = m.Routes[1], m.Routes[0] }},
	} {
		apply(c.what, c.mut)
		if got := cached(); got != "A1" || reads.Load() != 0 || runs != 1 {
			t.Fatalf("%s: a.txt %q, %d reads, mut ran %d times", c.what, got, reads.Load(), runs)
		}
	}
	apply("route a edit", func(c *rules.Config) { webMock(c).Routes[1].Responses[0].Status = 502 })
	if got := cached(); got != "A2" || reads.Load() != 1 || runs != 2 {
		t.Fatalf("route a edit: a.txt %q, %d reads, mut ran %d times", got, reads.Load(), runs)
	}
	if err := os.WriteFile(filepath.Join(dir, "c.txt"), []byte("C"), 0o600); err != nil {
		t.Fatal(err)
	}
	reads.Store(0)
	apply("second proxy", func(c *rules.Config) {
		p := c.Proxies[0]
		p.Name, p.Mock = "web2", &rules.MockSpec{Routes: []rules.MockRoute{{Name: "c", Enabled: true, Responses: []rules.MockResponse{{BodyFile: "c.txt"}}}}}
		c.Proxies = append(c.Proxies, p)
	})
	if reads.Load() != 1 || runs != 2 {
		t.Fatalf("new reference: %d reads, mut ran %d times", reads.Load(), runs)
	}
	if got := e.RuleSet().Mock("web2").Match(&rules.Facts{Method: "GET", Path: "/"}); got == nil {
		t.Fatal("web2 has no route")
	}
	apply("rule edit", func(c *rules.Config) { c.Rules[0].Enabled = false })
	if reads.Load() != 1 || runs != 1 {
		t.Fatalf("rule edit after the new reference: %d reads, mut ran %d times", reads.Load(), runs)
	}
}

// TestMockFilesConcurrentCommit: a commit landing while files are read
// makes the next try need another file, which is read alone (what was
// read before stays staged); after three batches the apply gives up with
// ErrFilesChanged and commits nothing.
func TestMockFilesConcurrentCommit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		commits   int
		wantRuns  int
		wantErr   error
		wantFile  string
		wantReads int64
	}{
		{name: "retry", commits: 1, wantRuns: 3, wantFile: "f3.txt", wantReads: 3},
		{name: "gives up", commits: 100, wantRuns: 4, wantErr: ErrFilesChanged, wantReads: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkGoroutines(t)
			root, _ := filesRoot(t, map[string]string{"a.txt": "A", "f2.txt": "2", "f3.txt": "3", "f4.txt": "4", "f5.txt": "5"})
			e, _ := ttlEngine(t, mockDoc, Options{FilesRoot: root})
			reads := countReads(e)
			read, commits := e.readFile, tc.commits
			e.readFile = func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error) {
				if commits > 0 {
					commits--
					if _, err := e.Apply(func(c *rules.Config) error {
						c.Rules = append(c.Rules, latencyRule(fmt.Sprintf("r%d", len(c.Rules)), "*", 1, true))
						return nil
					}); err != nil {
						t.Errorf("concurrent rule add: %v", err)
					}
				}
				return read(root, name, max)
			}
			runs := 0
			// Route a's edit re-reads a.txt; route b's file depends on the
			// rule count.
			_, err := e.Apply(func(c *rules.Config) error {
				runs++
				m := webMock(c)
				m.Routes[0].Responses[0].Status = 500
				m.Routes[1].Responses[0] = rules.MockResponse{BodyFile: fmt.Sprintf("f%d.txt", len(c.Rules)+1)}
				return nil
			})
			if !errors.Is(err, tc.wantErr) || runs != tc.wantRuns || reads.Load() != tc.wantReads {
				t.Fatalf("err %v, mut ran %d times, %d reads; want %v, %d, %d", err, runs, reads.Load(), tc.wantErr, tc.wantRuns, tc.wantReads)
			}
			if got := webMock(e.Config()).Routes[1].Responses[0].BodyFile; got != tc.wantFile {
				t.Fatalf("committed body_file %s, want %s", got, tc.wantFile)
			}
		})
	}
}

// TestMockFilesLoaderSlot: one batch of reads at a time. A commit needing
// files waits for the slot within the wait, and is busy past it. A batch
// that outlives the wait times out and keeps the slot until its read
// returns; meanwhile commits needing files are busy and the others go on.
func TestMockFilesLoaderSlot(t *testing.T) {
	checkGoroutines(t)
	e, _, _ := mockEngine(t)
	editA := func(c *rules.Config) error { webMock(c).Routes[0].Responses[0].Status = 500; return nil }
	ruleEdit := func(c *rules.Config) error { c.Rules[0].Enabled = !c.Rules[0].Enabled; return nil }

	e.loadSlot <- struct{}{}
	e.filesWait = 20 * time.Millisecond
	if _, err := e.Apply(editA); !errors.Is(err, ErrFilesBusy) {
		t.Fatalf("busy slot: %v", err)
	}
	<-e.loadSlot

	release, entered := make(chan struct{}), make(chan struct{}, 1)
	read := e.readFile
	e.readFile = func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error) {
		entered <- struct{}{}
		<-release
		return read(root, name, max)
	}
	v := e.Version()
	if _, err := e.Apply(editA); !errors.Is(err, ErrFilesTimeout) {
		t.Fatalf("hung read: %v", err)
	}
	<-entered
	if _, err := e.Apply(editA); !errors.Is(err, ErrFilesBusy) {
		t.Fatalf("while the hung read holds the slot: %v", err)
	}
	if _, err := e.Apply(ruleEdit); err != nil {
		t.Fatalf("a rule edit while a read hangs: %v", err)
	}
	if e.Version() != v+1 {
		t.Fatalf("version %d, want %d", e.Version(), v+1)
	}
	close(release)
	e.loadSlot <- struct{}{} // waits for the hung read to give the slot back
	e.readFile, e.filesWait = read, filesWait
	planned := make(chan struct{}, 1)
	go func() {
		// Gives the slot back while the Apply below waits for it.
		<-planned
		time.Sleep(20 * time.Millisecond)
		<-e.loadSlot
	}()
	if _, err := e.Apply(func(c *rules.Config) error {
		select {
		case planned <- struct{}{}:
		default:
		}
		return editA(c)
	}); err != nil {
		t.Fatalf("a read that waits for the slot: %v", err)
	}
	if got := webMock(e.Config()).Routes[0].Responses[0].Status; got != 500 {
		t.Fatalf("status %d", got)
	}
}

// fieldErr returns the field and message of a single-error ValidationErrors.
func fieldErr(t *testing.T, err error) (string, string) {
	t.Helper()
	var ve rules.ValidationErrors
	if !errors.As(err, &ve) || len(ve) != 1 {
		t.Fatalf("err %v, want one validation error", err)
	}
	return ve[0].Field, ve[0].Message
}

// TestMockFilesCaps: a file over rules.MaxMockFileBytes, and contents over
// rules.MaxMockFileBytesTotal for the whole config (in one batch, or
// added to fixtures already read), are 422s at the field read for the
// commit that crossed.
func TestMockFilesCaps(t *testing.T) {
	checkGoroutines(t)
	root, dir := filesRoot(t, map[string]string{"a.txt": "A"})
	sparse := func(name string, size int64) {
		t.Helper()
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
	}
	e, _ := ttlEngine(t, mockDoc, Options{FilesRoot: root})
	proxy := func(name string, files ...string) func(c *rules.Config) error {
		return func(c *rules.Config) error {
			p := c.Proxies[0]
			p.Name, p.Mock = name, &rules.MockSpec{}
			for i, f := range files {
				p.Mock.Routes = append(p.Mock.Routes, rules.MockRoute{Name: fmt.Sprintf("r%d", i), Enabled: true,
					Match: rules.Match{Path: fmt.Sprintf("/%d", i)}, Responses: []rules.MockResponse{{BodyFile: f}}})
			}
			c.Proxies = append(c.Proxies, p)
			return nil
		}
	}

	sparse("big", rules.MaxMockFileBytes+1)
	_, err := e.Apply(proxy("p1", "big"))
	if f, msg := fieldErr(t, err); f != "proxies[1].mock.routes[0].responses[0].body_file" || !strings.Contains(msg, "larger than") {
		t.Fatalf("file cap: %s: %s", f, msg)
	}

	// With a.txt (1 byte), f0 to f7 add up to the total exactly.
	var fixtures []string
	for i := range 10 {
		fixtures = append(fixtures, fmt.Sprintf("f%d", i))
		size := int64(rules.MaxMockFileBytes)
		if i == 0 {
			size--
		}
		sparse(fixtures[i], size)
	}
	reads := countReads(e)
	_, err = e.Apply(proxy("p1", fixtures...))
	if f, msg := fieldErr(t, err); f != "proxies[1].mock.routes[8].responses[0].body_file" || !strings.Contains(msg, "in total") || reads.Load() != 9 {
		t.Fatalf("total cap in one batch: %s: %s after %d reads", f, msg, reads.Load())
	}
	if _, err := e.Apply(proxy("p1", fixtures[:8]...)); err != nil {
		t.Fatalf("exactly the total: %v", err)
	}
	// One more byte in web's fixture crosses the total; p1, unchanged and
	// listed after web, is not to blame.
	if err := os.WriteFile(filepath.Join(dir, "two.txt"), []byte("AA"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = e.Apply(func(c *rules.Config) error { webMock(c).Routes[0].Responses[0].BodyFile = "two.txt"; return nil })
	if f, msg := fieldErr(t, err); f != "proxies[0].mock.routes[0].responses[0].body_file" || !strings.Contains(msg, "in total") {
		t.Fatalf("total cap crossed by an edited proxy: %s: %s", f, msg)
	}
	_, err = e.Apply(proxy("p2", "f8"))
	if f, msg := fieldErr(t, err); f != "proxies[2].mock.routes[0].responses[0].body_file" || !strings.Contains(msg, "in total") {
		t.Fatalf("total cap across batches: %s: %s", f, msg)
	}
	if _, err := e.Apply(proxy("p2", "a.txt")); err != nil {
		t.Fatalf("a small file under the total: %v", err)
	}
}

// TestMockFilesStart: New reads every fixture; a missing one, or a
// body_file without a files root, is a start error naming the field, and
// an Apply adding a body_file without a root is refused the same way.
func TestMockFilesStart(t *testing.T) {
	checkGoroutines(t)
	cfg, err := rules.Parse([]byte(mockDoc))
	if err != nil {
		t.Fatal(err)
	}
	const field = "proxies[0].mock.routes[0].responses[0].body_file"
	root, _ := filesRoot(t, nil)
	_, err = New(cfg, Options{FilesRoot: root})
	if f, msg := fieldErr(t, err); f != field || !strings.Contains(msg, "cannot read") {
		t.Fatalf("missing fixture: %s: %s", f, msg)
	}
	_, err = New(cfg, Options{})
	if f, msg := fieldErr(t, err); f != field || !strings.Contains(msg, "no files root") {
		t.Fatalf("no root: %s: %s", f, msg)
	}

	webMock(cfg).Routes[0].Responses[0] = rules.MockResponse{Body: "inline"}
	e, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	_, err = e.Apply(func(c *rules.Config) error {
		webMock(c).Routes[1].Responses[0] = rules.MockResponse{BodyFile: "b.txt"}
		return nil
	})
	if f, msg := fieldErr(t, err); f != "proxies[0].mock.routes[1].responses[0].body_file" || !strings.Contains(msg, "no files root") {
		t.Fatalf("apply without a root: %s: %s", f, msg)
	}
}

// TestMockFixtureGone: once a fixture is deleted, commits that leave the
// mock blocks alone (a rule edit, rule expiry, Reset, panic) still commit
// without reading it, and expiry leaves a running scenario running.
func TestMockFixtureGone(t *testing.T) {
	checkGoroutines(t)
	e, fc, dir := mockEngine(t)
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	reads := countReads(e)
	commitsWithoutFixture(t, e, fc)
	if r := reads.Load(); r != 0 {
		t.Fatalf("%d body_file reads", r)
	}
}

// commitsWithoutFixture runs every commit that must not read a fixture.
func commitsWithoutFixture(t *testing.T, e *Engine, fc *clock.Fake) {
	t.Helper()
	mustApply(t, e, "rule edit", func(c *rules.Config) { c.Rules[0].Actions[0].Latency.MS = 6 })
	if _, err := e.StartScenario("s", StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	fc.Advance(time.Second)
	if _, ok := findRule(e, "x"); ok {
		t.Fatal("x did not expire")
	}
	if !e.ScenarioRunning("s") {
		t.Fatal("expiry ended the scenario")
	}
	e.SetPanic(true)
	e.SetPanic(false)
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, _, n := serve(t, e, "/a"); n != 1 {
		t.Fatalf("hit %d after Reset", n)
	}
}

// TestMockNeedEmptyForExpiry: deleting rules, as expiry does, needs no
// file whatever is cached.
func TestMockNeedEmptyForExpiry(t *testing.T) {
	e, _, _ := mockEngine(t)
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.cfg.Load()
	next := cur.DeepCopy()
	next.Rules = nil
	if _, err := e.mockFilesLocked(cur, next, nil); err != nil {
		t.Fatal(err)
	}
}

// TestSpecEqualIgnoresMock: a mock-only edit does not restart the listener.
func TestSpecEqualIgnoresMock(t *testing.T) {
	a := rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Mock: &rules.MockSpec{BlockUnmatched: true}}
	b := a
	b.Mock = &rules.MockSpec{}
	if !specEqual(a, b) {
		t.Fatal("specs differing only in mock compare unequal")
	}
	if b.Upstream = "x:1"; specEqual(a, b) {
		t.Fatal("upstream change compares equal")
	}
}

// replyBody answers a GET of path from proxy's mock table and returns the
// reply body.
func replyBody(t *testing.T, e *Engine, proxy, path string) []byte {
	t.Helper()
	ent := e.RuleSet().Mock(proxy).Match(&rules.Facts{Method: "GET", Path: path})
	if ent == nil {
		t.Fatalf("%s: no mock route for %s", proxy, path)
	}
	rep, _ := ent.Next()
	return rep.Body
}

// addWeb2 adds web2, a copy of web whose mock block has web's routes and
// then extra.
func addWeb2(extra ...rules.MockRoute) func(c *rules.Config) error {
	return func(c *rules.Config) error {
		p := c.Proxies[0]
		p.Name, p.Mock = "web2", webMock(c).DeepCopy()
		p.Mock.Routes = append(p.Mock.Routes, extra...)
		c.Proxies = append(c.Proxies, p)
		return nil
	}
}

// TestMockFilesSharedPath: a fixture two proxies reference is held once,
// whichever of them is edited, and an error reading it names the field in
// the proxy edited, not its first reference in the config.
func TestMockFilesSharedPath(t *testing.T) {
	checkGoroutines(t)
	e, _, dir := mockEngine(t)
	_, err := e.Apply(addWeb2(rules.MockRoute{Name: "c", Enabled: true, Match: rules.Match{Path: "/c"},
		Responses: []rules.MockResponse{{BodyFile: "missing.txt"}}}))
	if f, msg := fieldErr(t, err); f != "proxies[1].mock.routes[2].responses[0].body_file" || !strings.Contains(msg, "missing.txt") {
		t.Fatalf("second reference missing: %s: %s", f, msg)
	}

	mustApply(t, e, "web2", func(c *rules.Config) { _ = addWeb2()(c) })
	held := func(what string) {
		t.Helper()
		e.mu.Lock()
		cached := &e.files["a.txt"].data[0]
		e.mu.Unlock()
		if a, b := &replyBody(t, e, "web", "/a")[0], &replyBody(t, e, "web2", "/a")[0]; a != cached || b != cached {
			t.Fatalf("%s: a.txt held at %p (web), %p (web2), %p (cache)", what, a, b, cached)
		}
	}
	held("web2 added")
	mustApply(t, e, "web2 route b", func(c *rules.Config) { c.Proxies[1].Mock.Routes[1].Responses[0].Body = "b2" })
	held("web2 edited")

	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	mustApply(t, e, "web2 route b, a.txt gone", func(c *rules.Config) { c.Proxies[1].Mock.Routes[1].Responses[0].Body = "b3" })
	_, err = e.Apply(func(c *rules.Config) error { c.Proxies[1].Mock.Routes[0].Responses[0].Status = 500; return nil })
	if f, msg := fieldErr(t, err); f != "proxies[1].mock.routes[0].responses[0].body_file" || !strings.Contains(msg, "cannot read") {
		t.Fatalf("shared fixture gone: %s: %s", f, msg)
	}
}

// TestMockFilesSharedRoute: adding a route, or editing its responses,
// re-reads a fixture it shares with an earlier, unchanged route of the
// same block, and an error names that route.
func TestMockFilesSharedRoute(t *testing.T) {
	e, _, dir := mockEngine(t)
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reads := countReads(e)
	write("A2")
	mustApply(t, e, "route c", func(c *rules.Config) {
		webMock(c).Routes = append(webMock(c).Routes, rules.MockRoute{Name: "c", Enabled: true, Match: rules.Match{Path: "/c"},
			Responses: []rules.MockResponse{{BodyFile: "a.txt"}}})
	})
	if got := string(replyBody(t, e, "web", "/c")); got != "A2" || reads.Load() != 1 {
		t.Fatalf("route c added: body %q, %d reads", got, reads.Load())
	}
	write("A3")
	mustApply(t, e, "route c edit", func(c *rules.Config) { webMock(c).Routes[2].Responses[0].Status = 201 })
	if got := string(replyBody(t, e, "web", "/c")); got != "A3" || reads.Load() != 2 {
		t.Fatalf("route c edit: body %q, %d reads", got, reads.Load())
	}
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	_, err := e.Apply(func(c *rules.Config) error { webMock(c).Routes[2].Responses[0].Status = 202; return nil })
	if f, _ := fieldErr(t, err); f != "proxies[0].mock.routes[2].responses[0].body_file" {
		t.Fatalf("shared fixture gone: field %s", f)
	}
}

// TestMockFilesLaterReadWins: a commit that read a fixture before another
// commit read it again does not put its older contents back, here into a
// proxy it did not edit.
func TestMockFilesLaterReadWins(t *testing.T) {
	e, _, dir := mockEngine(t)
	add := addWeb2()
	// The first try of an Apply adding web2, as ApplyReport runs it.
	e.mu.Lock()
	_, err := e.applyLocked(add, commitApply, e.clock.Now(), nil)
	e.mu.Unlock()
	need, ok := err.(*errNeedFiles)
	if !ok {
		t.Fatalf("first try: %v", err)
	}
	staged, err := e.loadFiles(need.refs)
	if err != nil {
		t.Fatal(err)
	}
	// Meanwhile the fixture changes and an edit of web reads it again.
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("A2"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustApply(t, e, "web edit", func(c *rules.Config) { webMock(c).Routes[0].Responses[0].Status = 500 })
	e.mu.Lock()
	_, err = e.applyLocked(add, commitApply, e.clock.Now(), staged)
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"web", "web2"} {
		if b := replyBody(t, e, p, "/a"); string(b) != "A2" {
			t.Fatalf("%s serves %q, want A2", p, b)
		}
	}
}

// TestMockFilesStarted: on a started engine a mock-only edit restarts no
// listener, and a commit whose listener cannot bind leaves the fixtures of
// the committed config cached: once one is deleted, rule expiry still
// commits without reading.
func TestMockFilesStarted(t *testing.T) {
	checkGoroutines(t)
	root, dir := filesRoot(t, map[string]string{"a.txt": "A", "b.txt": "B"})
	e, fc := ttlEngine(t, strings.Replace(mockDoc, "enabled: false", "enabled: true", 1), Options{FilesRoot: root, ShutdownGrace: 100 * time.Millisecond,
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	addr := status(t, e, "web").Addr
	mustApply(t, e, "mock-only edit", func(c *rules.Config) { webMock(c).Routes[0].Responses[0].Status = 500 })
	if cs := recent(e, events.KindConfig); len(cs) == 0 {
		t.Fatal("no config event")
	} else if d := cs[len(cs)-1].Detail; strings.Contains(d, "started") || strings.Contains(d, "stopped") || status(t, e, "web").Addr != addr {
		t.Fatalf("mock-only edit: %q, listening on %s (was %s)", d, status(t, e, "web").Addr, addr)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addRule(t, e, `{name: x, proxy: '*', ttl: 1s, actions: [{latency: {ms: 1}}]}`)
	v := e.Version()
	if _, err := e.Apply(func(c *rules.Config) error {
		webMock(c).Routes[0].Responses[0].BodyFile = "b.txt"
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "busy", Protocol: rules.ProtocolTCP, Listen: ln.Addr().String(), Upstream: "127.0.0.1:1", Enabled: true})
		return nil
	}); err == nil || e.Version() != v {
		t.Fatalf("bind failure: err %v, version %d (was %d)", err, e.Version(), v)
	}
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	reads := countReads(e)
	fc.Advance(time.Second)
	if _, ok := findRule(e, "x"); ok || reads.Load() != 0 {
		t.Fatalf("expiry: rule x still there %v, %d reads", ok, reads.Load())
	}
}
