package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

var (
	binOnce sync.Once
	binDir  string
	binPath string
	binErr  error
)

// snagBinary builds cmd/snag once per test run and returns its path. The
// test is skipped in -short mode or when no go command is available.
func snagBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("end-to-end test builds the binary; skipped in -short mode")
	}
	binOnce.Do(func() {
		goCmd, err := exec.LookPath("go")
		if err != nil {
			goCmd = filepath.Join(runtime.GOROOT(), "bin", "go")
			if _, statErr := os.Stat(goCmd); statErr != nil {
				binErr = fmt.Errorf("no go command: %w", err)
				return
			}
		}
		binDir, binErr = os.MkdirTemp("", "snag-e2e-")
		if binErr != nil {
			return
		}
		binPath = filepath.Join(binDir, "snag")
		if runtime.GOOS == "windows" {
			binPath += ".exe"
		}
		out, err := exec.Command(goCmd, "build", "-o", binPath, ".").CombinedOutput()
		if err != nil {
			binErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if binErr != nil {
		if strings.HasPrefix(binErr.Error(), "no go command") {
			t.Skip(binErr)
		}
		t.Fatal(binErr)
	}
	return binPath
}

// cleanupBinary removes the binary built by snagBinary.
func cleanupBinary() {
	if binDir != "" {
		os.RemoveAll(binDir)
	}
}

// testEnv returns the current environment without SNAG_*, HOME and
// XDG_STATE_HOME, plus HOME and XDG_STATE_HOME set to home and extra.
func testEnv(home string, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SNAG_") || strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_STATE_HOME=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "XDG_STATE_HOME="+home)
	return append(env, extra...)
}

// runBinary runs the snag binary and returns its result.
func runBinary(t *testing.T, bin string, env []string, args ...string) result {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run snag %v: %v", args, err)
		}
		code = ee.ExitCode()
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
	}
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

func TestE2EUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses SIGTERM")
	}
	bin := snagBinary(t)
	home := t.TempDir()
	echo := startEcho(t)
	cfgPath := filepath.Join(t.TempDir(), "snag.yaml")
	cfg := fmt.Sprintf("version: 1\nseed: 99\napi: {listen: 127.0.0.1:1}\nproxies:\n  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: %q}\n"+
		"  - {name: pg, protocol: pg, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}\n", echo)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	up := exec.Command(bin, "up", "-c", cfgPath, "--api", "127.0.0.1:0")
	up.Env = testEnv(home)
	stdout, err := up.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr syncBuffer
	up.Stderr = &stderr
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		exited <- up.Wait()
	}()
	t.Cleanup(func() {
		if up.ProcessState == nil {
			_ = up.Process.Kill()
			<-exited
		}
	})

	var dashboard string
	var header []string
	timeout := time.After(20 * time.Second)
	for done := false; !done; {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("snag up exited early; stderr:\n%s", stderr.String())
			}
			header = append(header, l)
			if strings.HasPrefix(l, "Dashboard: ") {
				dashboard = strings.TrimPrefix(l, "Dashboard: ")
			}
			if strings.HasPrefix(l, "Seed: ") {
				done = true
			}
		case <-timeout:
			t.Fatalf("snag up printed no seed line; stdout %q stderr:\n%s", header, stderr.String())
		}
	}
	text := strings.Join(header, "\n")
	if !strings.Contains(text, "Seed: 99") || !strings.Contains(text, "echo") || !strings.Contains(text, "listening") {
		t.Fatalf("up output:\n%s", text)
	}
	if strings.Count(text, "Dashboard:") != 1 {
		t.Fatalf("want exactly one dashboard line:\n%s", text)
	}
	u, err := url.Parse(dashboard)
	if err != nil || u.Path != "/auth" || u.Query().Get("t") == "" {
		t.Fatalf("dashboard URL %q: %v", dashboard, err)
	}
	apiURL := u.Scheme + "://" + u.Host
	token := u.Query().Get("t")
	if strings.Contains(stderr.String(), token) {
		t.Fatalf("token appears in the logs")
	}

	// The generated token was written to the isolated state dir, 0600.
	tokFile := filepath.Join(home, "snag", "token")
	fi, err := os.Stat(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(tokFile); strings.TrimSpace(string(b)) != token {
		t.Fatalf("token file content differs from the dashboard token")
	}

	env := testEnv(home, client.EnvAPI+"="+apiURL, client.EnvToken+"="+token)
	must := func(args ...string) string {
		t.Helper()
		r := runBinary(t, bin, env, args...)
		if r.code != 0 {
			t.Fatalf("snag %v: exit %d\n%s%s", args, r.code, r.stdout, r.stderr)
		}
		return r.stdout
	}
	if out := must("proxy", "ls"); !strings.Contains(out, "echo") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy ls: %q", out)
	}
	// The token file alone is enough.
	if r := runBinary(t, bin, testEnv(home), "proxy", "ls", "--api", apiURL); r.code != 0 {
		t.Fatalf("proxy ls with token file: exit %d %s", r.code, r.stderr)
	}
	if r := runBinary(t, bin, testEnv(home, client.EnvAPI+"="+apiURL, client.EnvToken+"="+strings.Repeat("y", 43)), "proxy", "ls"); r.code != 1 {
		t.Fatalf("wrong token: exit %d", r.code)
	}
	must("rule", "add", "--preset", "3g", "--proxy", "echo", "--name", "mobile")
	must("rule", "add", "--name", "lat", "--proxy", "echo", "--action", "latency.ms=50")
	must("rule", "set", "lat", "actions[0].latency.ms=300")
	var lat client.Rule
	if err := json.Unmarshal([]byte(must("rule", "get", "lat", "--json")), &lat); err != nil {
		t.Fatal(err)
	}
	if lat.Actions[0].Latency == nil || lat.Actions[0].Latency.MS != 300 {
		t.Fatalf("slider did not move: %+v", lat.Actions)
	}
	// Values take the type of their field: the SQLSTATE is a string.
	must("rule", "add", "--name", "pgfail", "--proxy", "pg", "--action", "pg_error.sqlstate=40001")
	must("rule", "set", "pgfail", "actions[0].pg_error.message=true")
	var pgfail client.Rule
	if err := json.Unmarshal([]byte(must("rule", "get", "pgfail", "--json")), &pgfail); err != nil {
		t.Fatal(err)
	}
	if p := pgfail.Actions[0].PGError; p == nil || p.SQLState != "40001" || p.Message != "true" {
		t.Fatalf("pgfail: %+v", pgfail.Actions)
	}
	// A rule list with an invalid second rule adds nothing.
	listPath := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(listPath, []byte("- {name: ok1, proxy: echo, actions: [refuse]}\n- {name: bad2, proxy: echo, actions: [{latency: {ms: -1}}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runBinary(t, bin, env, "rule", "add", "-f", listPath); r.code != 1 || !strings.Contains(r.stderr, "rule bad2") {
		t.Fatalf("invalid rule list: exit %d %q", r.code, r.stderr)
	}
	if r := runBinary(t, bin, env, "rule", "get", "ok1"); r.code != 1 {
		t.Fatalf("rule ok1 was added from an invalid list: exit %d", r.code)
	}
	if r := runBinary(t, bin, env, "log", "--limit", "0"); r.code != codeUsage {
		t.Fatalf("log --limit 0: exit %d %q", r.code, r.stderr)
	}
	if out := must("panic", "on"); out != "panic: on\n" {
		t.Fatalf("panic on: %q", out)
	}
	if out := must("panic"); out != "panic: on\n" {
		t.Fatalf("panic: %q", out)
	}
	if out := must("panic", "off"); out != "panic: off\n" {
		t.Fatalf("panic off: %q", out)
	}
	// A rule with a ttl is deleted by the running server once it ends.
	if out := must("rule", "add", "--name", "brief", "--proxy", "echo", "--action", "latency.ms=10", "--ttl", "1s"); !strings.Contains(out, ", expires ") {
		t.Fatalf("rule add --ttl: %q", out)
	}
	if out := must("rule", "ls"); !strings.Contains(out, "brief") || !strings.Contains(out, "EXPIRES") {
		t.Fatalf("rule ls: %q", out)
	}
	for deadline := time.Now().Add(3 * time.Second); strings.Contains(must("rule", "ls"), "brief"); {
		if time.Now().After(deadline) {
			t.Fatalf("rule brief still listed 3s after a 1s ttl")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if out := must("log", "--json", "--rule", "brief"); !strings.Contains(out, `"action":"expire"`) {
		t.Fatalf("no expire event in the log:\n%s", out)
	}
	out := must("export")
	for _, want := range []string{"name: mobile", "name: lat", "ms: 300", "seed: 99", "api:\n  listen: 127.0.0.1:0\n", "sqlstate: \"40001\""} {
		if !strings.Contains(out, want) {
			t.Errorf("export lacks %q:\n%s", want, out)
		}
	}

	start := time.Now()
	if err := up.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	drained := make(chan struct{})
	go func() {
		for range lines {
		}
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatalf("snag up did not close stdout within 5s of SIGTERM")
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("snag up exit: %v\nstderr:\n%s", err, stderr.String())
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("shutdown took %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("snag up did not exit within 5s of SIGTERM")
	}
}

// junitDoc is the parsed JUnit report.
type junitDoc struct {
	XMLName  xml.Name `xml:"testsuite"`
	Name     string   `xml:"name,attr"`
	Tests    int      `xml:"tests,attr"`
	Failures int      `xml:"failures,attr"`
	Skipped  int      `xml:"skipped,attr"`
	Cases    []struct {
		Name    string `xml:"name,attr"`
		Failure *struct {
			Message string `xml:"message,attr"`
		} `xml:"failure"`
		Skipped *struct {
			Message string `xml:"message,attr"`
		} `xml:"skipped"`
	} `xml:"testcase"`
}

// runConfig is the config of the snag run tests: a latency rule on a proxy
// the child uses and one on a proxy nobody uses.
func runConfig(t *testing.T, echo string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ci.yaml")
	doc := fmt.Sprintf(`version: 1
seed: 77
proxies:
  - {name: echo, protocol: tcp, listen: 127.0.0.1:0, upstream: %q}
  - {name: idle, protocol: tcp, listen: 127.0.0.1:0, upstream: %q}
rules:
  - {name: echo-lat, proxy: echo, actions: [{latency: {ms: 1}}]}
  - {name: idle-lat, proxy: idle, actions: [{latency: {ms: 1}}]}
`, echo, echo)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// checkRunOutputs verifies the child's findings and both reports.
func checkRunOutputs(t *testing.T, childOut, reportPath, junitPath string, wantCode int) {
	t.Helper()
	b, err := os.ReadFile(childOut)
	if err != nil {
		t.Fatalf("child output: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, "api=http://127.0.0.1:") || !strings.Contains(got, "seed=77") || !strings.Contains(got, "dial=ok") || strings.Contains(got, "error=") {
		t.Fatalf("child saw:\n%s", got)
	}
	for _, l := range strings.Split(got, "\n") {
		if tok, ok := strings.CutPrefix(l, "token="); ok && len(tok) < 32 {
			t.Fatalf("child token %q too short", tok)
		}
	}

	var rep runReport
	b, err = os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("report: %v\n%s", err, b)
	}
	var raw map[string]any
	_ = json.Unmarshal(b, &raw)
	for _, k := range []string{"snag_version", "seed", "started_at", "finished_at", "duration_ms", "command", "exit_code", "proxies", "rules", "events_dropped"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("report lacks %q", k)
		}
	}
	if rep.Seed != 77 || rep.ExitCode != wantCode || rep.SnagVersion == "" || len(rep.Command) == 0 || rep.FinishedAt.Before(rep.StartedAt) {
		t.Fatalf("report: %+v", rep)
	}
	if len(rep.Rules) != 2 || rep.Rules[0].Name != "echo-lat" || rep.Rules[0].Proxy != "echo" || rep.Rules[0].Fired == 0 || rep.Rules[0].ByAction["latency"] == 0 {
		t.Fatalf("report rules: %+v", rep.Rules)
	}
	if rep.Rules[1].Name != "idle-lat" || rep.Rules[1].Fired != 0 {
		t.Fatalf("report rules: %+v", rep.Rules)
	}
	if _, ok := rep.Proxies["echo"]; !ok {
		t.Fatalf("report proxies: %+v", rep.Proxies)
	}

	b, err = os.ReadFile(junitPath)
	if err != nil {
		t.Fatal(err)
	}
	var j junitDoc
	if err := xml.Unmarshal(b, &j); err != nil {
		t.Fatalf("junit: %v\n%s", err, b)
	}
	if j.Name != "snag" || j.Tests != 3 || len(j.Cases) != 3 || j.Skipped != 1 {
		t.Fatalf("junit:\n%s", b)
	}
	if (j.Cases[0].Failure != nil) != (wantCode != 0) || j.Failures != boolInt(wantCode != 0) {
		t.Fatalf("junit command case:\n%s", b)
	}
	if j.Cases[1].Name != "echo-lat" || j.Cases[1].Skipped != nil || j.Cases[2].Name != "idle-lat" || j.Cases[2].Skipped == nil || j.Cases[2].Skipped.Message != "rule never fired" {
		t.Fatalf("junit rule cases:\n%s", b)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestE2ERun(t *testing.T) {
	bin := snagBinary(t)
	home := t.TempDir()
	echo := startEcho(t)
	cfgPath := runConfig(t, echo)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, code := range []int{0, 3} {
		t.Run(fmt.Sprintf("exit%d", code), func(t *testing.T) {
			dir := t.TempDir()
			childOut := filepath.Join(dir, "child.txt")
			report, junit := filepath.Join(dir, "report.json"), filepath.Join(dir, "junit.xml")
			env := testEnv(home, envChild+"=env", envChildOut+"="+childOut, envChildDial+"=echo",
				fmt.Sprintf("%s=%d", envChildExit, code),
				// A SNAG_TOKEN of the parent must not leak into the child,
				// nor a Host override that would get it refused.
				client.EnvToken+"=parent-token-must-be-replaced", client.EnvAPIHost+"=127.0.0.1:1")
			r := runBinary(t, bin, env, "run", "-c", cfgPath, "--report", report, "--junit", junit, "--", self, "-test.run=^$")
			if r.code != code {
				t.Fatalf("exit %d, want %d; stderr:\n%s", r.code, code, r.stderr)
			}
			checkRunOutputs(t, childOut, report, junit, code)
		})
	}

	t.Run("bad-config", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(bad, []byte("version: 1\nrules: [{name: x, proxy: nope, actions: [drop]}]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := runBinary(t, bin, testEnv(home), "run", "-c", bad, "--", self, "-test.run=^$")
		if r.code != 125 || !strings.Contains(r.stderr, "rules[0].proxy") {
			t.Fatalf("exit %d stderr %q", r.code, r.stderr)
		}
	})
	t.Run("not-found", func(t *testing.T) {
		r := runBinary(t, bin, testEnv(home), "run", "--", "snag-no-such-command-xyz")
		if r.code != 125 || !strings.Contains(r.stderr, "command not found") {
			t.Fatalf("exit %d stderr %q", r.code, r.stderr)
		}
	})
	t.Run("no-command", func(t *testing.T) {
		if r := runBinary(t, bin, testEnv(home), "run"); r.code != 125 {
			t.Fatalf("exit %d", r.code)
		}
	})
	t.Run("signal", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX signals")
		}
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("no sh")
		}
		r := runBinary(t, bin, testEnv(home), "run", "--", "sh", "-c", "kill -TERM $$")
		if r.code != 128+int(syscall.SIGTERM) {
			t.Fatalf("exit %d, want %d; stderr %q", r.code, 128+int(syscall.SIGTERM), r.stderr)
		}
	})
	t.Run("forwards-sigterm", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX signals")
		}
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("no sh")
		}
		dir := t.TempDir()
		ready := filepath.Join(dir, "ready")
		cmd := exec.Command(bin, "run", "--", "sh", "-c", `trap 'exit 42' TERM; touch "$0"; while :; do sleep 0.05; done`, ready)
		cmd.Env = testEnv(home)
		var errb syncBuffer
		cmd.Stderr = &errb
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("child never started; stderr %q", errb.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Fatal("snag run did not exit after SIGTERM")
		}
		if got := cmd.ProcessState.ExitCode(); got != 42 {
			t.Fatalf("exit %d, want 42 (the child's trap); stderr %q", got, errb.String())
		}
	})

	// snag run never writes a token file.
	if _, err := os.Stat(filepath.Join(home, "snag", "token")); !os.IsNotExist(err) {
		t.Fatalf("snag run wrote a token file: %v", err)
	}
}
