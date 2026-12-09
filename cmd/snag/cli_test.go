package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

const baseConfig = `version: 1
seed: 7
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
  - {name: raw, protocol: tcp, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
rules:
  - name: slow
    proxy: web
    trigger: {every_nth: 4}
    actions:
      - delay: {ms: 100}
      - set_headers: {response: {x-a: "1"}}
`

func TestVersion(t *testing.T) {
	r := runCLI(t, "version")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{"snag dev", "go: " + runtime.Version(), "commit: ", "built: "} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("version output %q lacks %q", r.stdout, want)
		}
	}
}

func TestValidate(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(good, []byte(baseConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "validate", "-c", good)
	if r.code != 0 || !strings.Contains(r.stdout, "ok (2 proxies, 1 rules)") {
		t.Fatalf("good config: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}

	bad := filepath.Join(dir, "bad.yaml")
	doc := `version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
rules:
  - {name: r, proxy: web, actions: [{abort: {status: 999}}]}
  - {name: q, proxy: nope, actions: [{delay: {ms: 1}}]}
`
	if err := os.WriteFile(bad, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r = runCLI(t, "validate", "-c", bad)
	if r.code != 1 {
		t.Fatalf("bad config: exit %d, want 1", r.code)
	}
	for _, want := range []string{"rules[0].actions[0].abort.status: ", "rules[1].proxy: "} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout %q lacks %q", r.stdout, want)
		}
	}
	if !strings.Contains(r.stderr, "problem(s)") {
		t.Errorf("stderr %q", r.stderr)
	}

	// stdin, a missing file and a usage error.
	if r := runCLIInput(t, baseConfig, "validate", "-c", "-"); r.code != 0 || !strings.Contains(r.stdout, "stdin: ok") {
		t.Errorf("stdin: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "validate", "-c", filepath.Join(dir, "missing.yaml")); r.code != 1 {
		t.Errorf("missing file: exit %d", r.code)
	}
	if r := runCLI(t, "validate", "extra"); r.code != codeUsage {
		t.Errorf("extra arg: exit %d, want %d", r.code, codeUsage)
	}
	if r := runCLI(t, "validate", "-c", dir); r.code != 1 || !strings.Contains(r.stderr, "directory") {
		t.Errorf("directory: exit %d %q", r.code, r.stderr)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"nope"}, {"up", "--bogus"}, {"panic", "maybe"}, {"rule", "get"}, {"--log-level", "loud", "up"}} {
		isolateHome(t)
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %v: exit %d, want %d (stderr %q)", args, r.code, codeUsage, r.stderr)
		}
	}
}

func TestTUIUnavailable(t *testing.T) {
	isolateHome(t)
	prev := runTUI
	runTUI = nil
	t.Cleanup(func() { runTUI = prev })
	r := runCLI(t, "tui")
	if r.code != 1 || !strings.Contains(r.stderr, "TUI not available in this build") {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
}

func TestTUIHook(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, baseConfig)
	prev := runTUI
	t.Cleanup(func() { runTUI = prev })
	called := false
	runTUI = func(ctx context.Context, c *client.Client) error {
		called = true
		st, err := c.State(ctx)
		if err != nil {
			return err
		}
		if st.Seed != 7 {
			return fmt.Errorf("seed %d", st.Seed)
		}
		return nil
	}
	if r := runCLI(t, "tui"); r.code != 0 || !called {
		t.Fatalf("exit %d called %v stderr %q", r.code, called, r.stderr)
	}
	runTUI = func(context.Context, *client.Client) error { return errors.New("terminal too small") }
	if r := runCLI(t, "tui"); r.code != 1 || !strings.Contains(r.stderr, "terminal too small") {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
}

func TestClientWithoutToken(t *testing.T) {
	isolateHome(t)
	r := runCLI(t, "proxy", "ls", "--api", "http://127.0.0.1:1")
	if r.code != 1 || !strings.Contains(r.stderr, client.EnvToken) {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
}

func TestExportImport(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)

	out := mustCLI(t, "export")
	if !strings.Contains(out, "name: slow") || !strings.Contains(out, "seed: 7") {
		t.Fatalf("export:\n%s", out)
	}
	cfg, err := rules.Load([]byte(out))
	if err != nil {
		t.Fatalf("export does not load back: %v", err)
	}
	if len(cfg.Rules) != 1 || len(cfg.Proxies) != 2 {
		t.Fatalf("exported %d rules, %d proxies", len(cfg.Rules), len(cfg.Proxies))
	}

	// Export to a file, change it and import it back.
	dir := t.TempDir()
	file := filepath.Join(dir, "export.yaml")
	if r := runCLI(t, "export", "-o", file); r.code != 0 || r.stdout != "" {
		t.Fatalf("export -o: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != out {
		t.Fatalf("file export differs from stdout export")
	}
	changed := strings.Replace(string(data), "name: slow", "name: slower", 1)
	if err := os.WriteFile(file, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustCLI(t, "import", "-f", file); !strings.Contains(out, "imported") {
		t.Fatalf("import: %q", out)
	}
	if got := in.eng.Config().Rules; len(got) != 1 || got[0].Name != "slower" {
		t.Fatalf("rules after import: %+v", got)
	}

	// JSON import through stdin, using --api instead of SNAG_API.
	b, err := json.Marshal(in.eng.Config())
	if err != nil {
		t.Fatal(err)
	}
	api := os.Getenv(client.EnvAPI)
	t.Setenv(client.EnvAPI, "")
	if r := runCLIInput(t, string(b), "import", "-f", "-", "--api", api); r.code != 0 {
		t.Fatalf("json import: exit %d %q", r.code, r.stderr)
	}

	// An invalid import is rejected with field errors and changes nothing.
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nrules: [{name: x, proxy: nope, actions: [drop]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "import", "-f", bad, "--api", api)
	if r.code != 1 || !strings.Contains(r.stderr, "rules[0].proxy") {
		t.Fatalf("bad import: exit %d stderr %q", r.code, r.stderr)
	}
	if got := in.eng.Config().Rules; len(got) != 1 || got[0].Name != "slower" {
		t.Fatalf("rules after failed import: %+v", got)
	}
}

func TestClientCommands(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	echo := startEcho(t)
	in := startInstance(t, baseConfig)

	// proxy add / ls / disable / enable / rm
	out := mustCLI(t, "proxy", "add", "--name", "echo", "--protocol", "tcp", "--listen", "127.0.0.1:0", "--upstream", echo)
	if !strings.Contains(out, "added proxy echo") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add: %q", out)
	}
	out = mustCLI(t, "proxy", "ls")
	if !strings.Contains(out, "echo") || !strings.Contains(out, "NAME") {
		t.Fatalf("proxy ls: %q", out)
	}
	var views []client.ProxyView
	if err := json.Unmarshal([]byte(mustCLI(t, "proxy", "ls", "--json")), &views); err != nil || len(views) != 3 {
		t.Fatalf("proxy ls --json: %v %+v", err, views)
	}
	if out := mustCLI(t, "proxy", "disable", "echo"); !strings.Contains(out, "proxy echo disabled") {
		t.Fatalf("disable: %q", out)
	}
	if out := mustCLI(t, "proxy", "enable", "echo"); !strings.Contains(out, "proxy echo listening") {
		t.Fatalf("enable: %q", out)
	}
	if r := runCLI(t, "proxy", "add", "--name", "echo", "--listen", ":0", "--upstream", echo); r.code != 1 {
		t.Fatalf("duplicate add: exit %d", r.code)
	}

	// rule add (flags, preset, file), get, set, on/off, ls, rm
	out = mustCLI(t, "rule", "add", "--name", "lat", "--proxy", "echo", "--action", "latency.ms=50", "--action", "latency.jitter_ms=5", "--trigger", "every_nth=2")
	if !strings.Contains(out, "added rule lat on echo") {
		t.Fatalf("rule add: %q", out)
	}
	mustCLI(t, "rule", "add", "--preset", "3g", "--proxy", "echo", "--name", "mobile", "--disabled")
	mustCLI(t, "preset", "apply", "http-500", "--proxy", "web", "--name", "boom")
	ruleFile := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(ruleFile, []byte("- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, enabled: false, actions: [{abort: {status: 502}}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "rule", "add", "-f", ruleFile)

	out = mustCLI(t, "rule", "set", "lat", "actions[0].latency.ms=300", "trigger.percent=50")
	if !strings.Contains(out, "percent=50") {
		t.Fatalf("rule set: %q", out)
	}
	var lat client.Rule
	if err := json.Unmarshal([]byte(mustCLI(t, "rule", "get", "lat", "--json")), &lat); err != nil {
		t.Fatal(err)
	}
	if lat.Actions[0].Latency == nil || lat.Actions[0].Latency.MS != 300 || lat.Actions[0].Latency.JitterMS != 5 {
		t.Fatalf("latency after set: %+v", lat.Actions[0].Latency)
	}
	if lat.Trigger.EveryNth != nil || lat.Trigger.Percent == nil || *lat.Trigger.Percent != 50 {
		t.Fatalf("trigger after set: %+v", lat.Trigger)
	}
	if out := mustCLI(t, "rule", "get", "lat"); !strings.Contains(out, "ms: 300") {
		t.Fatalf("rule get yaml: %q", out)
	}
	if r := runCLI(t, "rule", "set", "lat", "actions[5].latency.ms=1"); r.code != codeUsage || !strings.Contains(r.stderr, "out of range") {
		t.Fatalf("out of range set: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "rule", "set", "lat", "actions[0].latency.ms=-5"); r.code != 1 || !strings.Contains(r.stderr, "actions[0].latency.ms") {
		t.Fatalf("invalid set: exit %d %q", r.code, r.stderr)
	}
	mustCLI(t, "rule", "on", "mobile")
	mustCLI(t, "rule", "off", "mobile", "boom")
	out = mustCLI(t, "rule", "ls")
	for _, want := range []string{"lat", "mobile", "boom", "f1", "f2", "slow", "percent=50"} {
		if !strings.Contains(out, want) {
			t.Errorf("rule ls lacks %q:\n%s", want, out)
		}
	}
	names := []string{}
	for _, r := range in.eng.Config().Rules {
		if r.Name == "mobile" && r.Enabled {
			t.Errorf("mobile still enabled")
		}
		// Rules from a file default to enabled unless they say otherwise.
		if (r.Name == "f1") != r.Enabled && (r.Name == "f1" || r.Name == "f2") {
			t.Errorf("rule %s enabled=%v", r.Name, r.Enabled)
		}
		names = append(names, r.Name)
	}
	if strings.Join(names, ",") != "slow,lat,mobile,boom,f1,f2" {
		t.Fatalf("rules: %v", names)
	}
	mustCLI(t, "rule", "rm", "f1", "f2")
	if r := runCLI(t, "rule", "rm", "f1"); r.code != 1 || !strings.Contains(r.stderr, "rule f1") {
		t.Fatalf("rm missing: exit %d %q", r.code, r.stderr)
	}

	// Traffic through the proxy makes the latency rule fire.
	mustCLI(t, "rule", "set", "lat", "trigger.always=true", "actions[0].latency.ms=1")
	var addr string
	for _, st := range in.eng.Status() {
		if st.Name == "echo" {
			addr = st.Addr
		}
	}
	if err := echoOnce(t.Context(), addr); err != nil {
		t.Fatal(err)
	}

	// panic, log, presets, reset
	if out := mustCLI(t, "panic", "on"); out != "panic: on\n" {
		t.Fatalf("panic on: %q", out)
	}
	if out := mustCLI(t, "panic"); out != "panic: on\n" || !in.eng.Panic() {
		t.Fatalf("panic: %q", out)
	}
	if out := mustCLI(t, "panic", "off"); out != "panic: off\n" || in.eng.Panic() {
		t.Fatalf("panic off: %q", out)
	}
	out = mustCLI(t, "log", "--limit", "500")
	if !strings.Contains(out, "config") || !strings.Contains(out, "panic on") {
		t.Fatalf("log:\n%s", out)
	}
	out = mustCLI(t, "log", "--json", "--kind", "fault", "--rule", "lat")
	if strings.TrimSpace(out) == "" {
		t.Fatalf("no fault events for lat")
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var e client.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil || e.Kind != client.KindFault {
			t.Fatalf("log --json line %q: %v", line, err)
		}
	}
	if out := mustCLI(t, "preset", "ls"); !strings.Contains(out, "serialization_failure") || !strings.Contains(out, "3g") {
		t.Fatalf("preset ls: %q", out)
	}
	if r := runCLI(t, "preset", "apply", "no-such-preset", "--proxy", "web"); r.code != 1 {
		t.Fatalf("unknown preset: exit %d", r.code)
	}
	mustCLI(t, "reset")
	for _, r := range in.eng.Config().Rules {
		if r.Enabled {
			t.Errorf("rule %s still enabled after reset", r.Name)
		}
	}
	mustCLI(t, "rule", "rm", "lat", "mobile")
	mustCLI(t, "proxy", "rm", "echo")
	if len(in.eng.Config().Proxies) != 2 {
		t.Fatalf("proxies after rm: %d", len(in.eng.Config().Proxies))
	}

	// A wrong token is refused.
	t.Setenv(client.EnvToken, strings.Repeat("x", 43))
	if r := runCLI(t, "proxy", "ls"); r.code != 1 || !strings.Contains(r.stderr, "401") {
		t.Fatalf("wrong token: exit %d %q", r.code, r.stderr)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestLogFollowStopsOnServerShutdown(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(t.Context(), []string{"log", "--follow", "--limit", "0"}, strings.NewReader(""), &out, &errb)
	}()
	// Keep changing the config until the follower prints a config event.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "config") {
		if time.Now().After(deadline) {
			t.Fatalf("log --follow printed nothing; stderr %q", errb.String())
		}
		if _, err := in.eng.Apply(func(c *rules.Config) error { c.Rules[0].Enabled = !c.Rules[0].Enabled; return nil }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := in.stopAPI(); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(errb.String(), "shut down") {
			t.Fatalf("log --follow: exit %d stderr %q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("log --follow did not stop when the server shut down")
	}
}

func TestLogFollowStopsOnCancel(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	ctx, cancel := context.WithCancel(t.Context())
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(ctx, []string{"log", "-f", "--json", "--limit", "0"}, strings.NewReader(""), &out, &errb)
	}()
	// Keep changing the config until the follower prints an event, so the
	// cancel hits a connected stream.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), `"kind":"config"`) {
		if time.Now().After(deadline) {
			t.Fatalf("log --follow printed nothing; stderr %q", errb.String())
		}
		if _, err := in.eng.Apply(func(c *rules.Config) error { c.Rules[0].Enabled = !c.Rules[0].Enabled; return nil }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d stderr %q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("log --follow did not stop on cancel")
	}
}
