package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// TestRunInProcess runs "snag run" inside the test process (so the race
// detector sees it) with the test binary as the child.
func TestRunInProcess(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	echo := startEcho(t)
	cfgPath := runConfig(t, echo)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{0, 3} {
		dir := t.TempDir()
		childOut := filepath.Join(dir, "child.txt")
		report, junit := filepath.Join(dir, "report.json"), filepath.Join(dir, "junit.xml")
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, childOut)
		t.Setenv(envChildDial, "echo")
		t.Setenv(envChildExit, fmt.Sprint(code))
		t.Setenv(client.EnvToken, "parent-token-must-be-replaced")
		r := runCLI(t, "run", "-c", cfgPath, "--report", report, "--junit", junit, "--", self, "-test.run=^$")
		if r.code != code {
			t.Fatalf("exit %d, want %d\nstdout %s\nstderr %s", r.code, code, r.stdout, r.stderr)
		}
		checkRunOutputs(t, childOut, report, junit, code)
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "token")); !os.IsNotExist(err) {
		t.Fatalf("snag run wrote a token file: %v", err)
	}
}

func TestRunFailures(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	dir := t.TempDir()
	if r := runCLI(t, "run", "--", "snag-no-such-command-xyz"); r.code != codeRunFailure || !strings.Contains(r.stderr, "command not found") {
		t.Fatalf("not found: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "run"); r.code != codeRunFailure {
		t.Fatalf("no command: exit %d", r.code)
	}
	if r := runCLI(t, "run", "--bogus", "--", "true"); r.code != codeRunFailure {
		t.Fatalf("bad flag: exit %d", r.code)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nseed: -1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "run", "-c", bad, "--", self); r.code != codeRunFailure {
		t.Fatalf("bad config: exit %d %q", r.code, r.stderr)
	}
	// A report that cannot be written is a snag failure, even when the
	// command succeeded.
	t.Setenv(envChild, "env")
	t.Setenv(envChildExit, "0")
	r := runCLI(t, "run", "--report", filepath.Join(dir, "missing", "r.json"), "--", self, "-test.run=^$")
	if r.code != codeRunFailure || !strings.Contains(r.stderr, "write report") {
		t.Fatalf("report failure: exit %d %q", r.code, r.stderr)
	}
}

// TestRunAPIInConfig checks that the running config of "snag run" reports
// the API address snag run was told to use (--api, default 127.0.0.1:0),
// not api.listen of the file, which snag run does not listen on.
func TestRunAPIInConfig(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nseed: 5\napi: {listen: \"127.0.0.1:1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{nil, "api_listen=127.0.0.1:0\n"},
		{[]string{"--api", ":0"}, "api_listen=127.0.0.1:0\n"},
	} {
		childOut := filepath.Join(t.TempDir(), "child.txt")
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, childOut)
		t.Setenv(envChildDial, "")
		t.Setenv(envChildExit, "0")
		args := append([]string{"run", "-c", cfgPath}, tc.flags...)
		args = append(args, "--", self, "-test.run=^$")
		if r := runCLI(t, args...); r.code != 0 {
			t.Fatalf("%v: exit %d\nstdout %s\nstderr %s", tc.flags, r.code, r.stdout, r.stderr)
		}
		b, err := os.ReadFile(childOut)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), tc.want) || strings.Contains(string(b), "error=") {
			t.Fatalf("%v: child saw:\n%s\nwant %q", tc.flags, b, tc.want)
		}
	}
}

// expectRun is the outcome of one snag run with an expect block.
type expectRun struct {
	result
	report map[string]any
	junit  junitFull
	child  string
	// raw is the report file followed by the JUnit file, as written.
	raw string
}

// runWithExpect writes cfg (with %s replaced by the upstream address)
// and runs snag run with flags and the test binary as the child,
// configured by env.
func runWithExpect(t *testing.T, upstream, cfg string, flags []string, env map[string]string) expectRun {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(cfg, upstream)), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childOut := filepath.Join(dir, "child.txt")
	report, junit := filepath.Join(dir, "report.json"), filepath.Join(dir, "junit.xml")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	for _, k := range []string{envChildDial, envChildHTTP, envChildRedis, envChildMySQL, envChildReset, envChildPut, envChildSleep} {
		t.Setenv(k, env[k])
	}
	exit := env[envChildExit]
	if exit == "" {
		exit = "0"
	}
	t.Setenv(envChildExit, exit)
	args := append([]string{"run", "-c", cfgPath, "--report", report, "--junit", junit}, flags...)
	args = append(args, "--", self, "-test.run=^$")
	out := expectRun{result: runCLI(t, args...)}
	if b, err := os.ReadFile(childOut); err == nil {
		out.child = string(b)
		if strings.Contains(out.child, "error=") {
			t.Fatalf("child failed:\n%s", out.child)
		}
	}
	if b, err := os.ReadFile(report); err == nil {
		out.raw += string(b)
		if err := json.Unmarshal(b, &out.report); err != nil {
			t.Fatalf("report: %v\n%s", err, b)
		}
	}
	if b, err := os.ReadFile(junit); err == nil {
		out.raw += string(b)
		if err := xml.Unmarshal(b, &out.junit); err != nil {
			t.Fatalf("junit: %v\n%s", err, b)
		}
	}
	return out
}

// verdict returns the report's expectations verdict, or "".
func (r expectRun) verdict() string {
	ex, _ := r.report["expectations"].(map[string]any)
	v, _ := ex["verdict"].(string)
	return v
}

// check returns the report check with id, or nil.
func (r expectRun) check(id string) map[string]any {
	ex, _ := r.report["expectations"].(map[string]any)
	cs, _ := ex["checks"].([]any)
	for _, c := range cs {
		if m := c.(map[string]any); m["id"] == id {
			return m
		}
	}
	return nil
}

// junitCase returns the JUnit testcase classname/name, or nil.
func (r expectRun) junitCase(classname, name string) *junitTestCase {
	for i := range r.junit.Cases {
		if c := &r.junit.Cases[i]; c.Classname == classname && c.Name == name {
			return c
		}
	}
	return nil
}

func startHTTPUpstream(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok\n")
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

const expectProxies = `version: 1
seed: 3
proxies:
  - {name: api, protocol: http, listen: 127.0.0.1:0, upstream: %q}
`

const expectRedisProxy = `version: 1
seed: 3
proxies:
  - {name: cache, protocol: redis, listen: 127.0.0.1:0, upstream: %q}
`

const expectMySQLProxy = `version: 1
seed: 3
proxies:
  - {name: db, protocol: mysql, listen: 127.0.0.1:0, upstream: %q}
`

// TestRunExpectations runs snag run end to end with expect blocks.
func TestRunExpectations(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	up := startHTTPUpstream(t)
	rup := startRedisUpstream(t)
	mup := startMySQLUpstream(t)

	t.Run("pass", func(t *testing.T) {
		r := runWithExpect(t, up, expectProxies+`rules:
  - {name: boom, proxy: api, match: {path: /boom}, actions: [{abort: {status: 503}}]}
expect:
  rules: [{name: boom, action: abort, min_fired: 3, max_fired: 3}]
  proxies: [{name: api, min_requests: 3, min_samples: 3, min_fault_rate: 1, max_latency: [{quantile: 0.99, max_ms: 10000}]}]
`, nil, map[string]string{envChildHTTP: "api:3:/boom"})
		if r.code != 0 || r.verdict() != "PASS" {
			t.Fatalf("exit %d verdict %q\nstderr %s\nreport %v", r.code, r.verdict(), r.stderr, r.report)
		}
		if strings.Contains(r.stderr, "expectations") {
			t.Fatalf("PASS printed a summary: %s", r.stderr)
		}
		for _, id := range []string{"rule:boom:abort:fired", "proxy:api:min_requests", "proxy:api:min_fault_rate", "proxy:api:max_latency:p99"} {
			if c := r.check(id); c == nil || c["verdict"] != "PASS" {
				t.Errorf("check %s = %v", id, c)
			}
		}
		if r.report["command_exit_code"] != float64(0) || r.report["exit_code"] != float64(0) {
			t.Fatalf("exit codes in report %v", r.report)
		}
	})

	t.Run("misrouted rule fails under fail-unfired", func(t *testing.T) {
		cfg := expectProxies + `rules:
  - {name: misrouted, proxy: api, match: {path: /nowhere}, actions: [{abort: {status: 500}}]}
  - {name: off, proxy: api, enabled: false, actions: [{abort: {status: 500}}]}
`
		r := runWithExpect(t, up, cfg, []string{"--fail-unfired"}, map[string]string{envChildHTTP: "api:2:/x"})
		if r.code != codeExpectFailed || r.verdict() != "FAIL" {
			t.Fatalf("exit %d verdict %q\nstderr %s", r.code, r.verdict(), r.stderr)
		}
		if !strings.Contains(r.stderr, "snag: expectations FAILED (1 of 1 checks)") || !strings.Contains(r.stderr, "unfired:misrouted") {
			t.Fatalf("stderr %s", r.stderr)
		}
		if c := r.junitCase("snag.rules", "misrouted"); c == nil || c.Failure == nil || c.Failure.Type != "unfired" {
			t.Fatalf("junit misrouted case %+v", c)
		}
		if c := r.junitCase("snag.rules", "off"); c != nil {
			t.Fatalf("a rule never enabled is in the JUnit report: %+v", c)
		}
		if c := r.junitCase("snag", "command"); c == nil || c.Failure != nil {
			t.Fatalf("command case %+v", c)
		}
		// --no-expect skips the evaluation.
		r = runWithExpect(t, up, cfg, []string{"--no-expect"}, map[string]string{envChildHTTP: "api:2:/x"})
		if r.code != 0 || r.report["expectations"] != nil {
			t.Fatalf("--no-expect: exit %d report %v", r.code, r.report["expectations"])
		}
	})

	t.Run("fires survive a reset", func(t *testing.T) {
		r := runWithExpect(t, up, expectProxies+`rules:
  - {name: boom, proxy: api, actions: [{abort: {status: 503}}]}
expect:
  fail_unfired: true
  rules: [{name: boom, min_fired: 2}]
`, nil, map[string]string{envChildHTTP: "api:2", envChildReset: "1"})
		if r.code != 0 || r.verdict() != "PASS" {
			t.Fatalf("exit %d verdict %q\nstderr %s\nchild %s", r.code, r.verdict(), r.stderr, r.child)
		}
		lt := r.report["lifetime"].(map[string]any)
		if lt["resets"] != float64(1) || lt["rules"].(map[string]any)["boom"].(map[string]any)["fired"] != float64(2) {
			t.Fatalf("lifetime %v", lt)
		}
		// The since-reset view is empty.
		for _, rr := range r.report["rules"].([]any) {
			if m := rr.(map[string]any); m["name"] == "boom" && m["fired"] != float64(0) {
				t.Fatalf("since-reset rules %v", r.report["rules"])
			}
		}
	})

	t.Run("expired rule that never fired", func(t *testing.T) {
		r := runWithExpect(t, up, expectProxies+`rules:
  - {name: short, proxy: api, ttl: 200ms, match: {path: /never}, actions: [{abort: {status: 500}}]}
`, []string{"--fail-unfired"}, map[string]string{envChildSleep: "600ms"})
		if r.code != codeExpectFailed {
			t.Fatalf("exit %d\nstderr %s", r.code, r.stderr)
		}
		if c := r.check("unfired:short"); c == nil || c["verdict"] != "FAIL" {
			t.Fatalf("check %v", c)
		}
		for _, rr := range r.report["rules"].([]any) {
			if rr.(map[string]any)["name"] == "short" {
				t.Fatalf("expired rule still in the final config: %v", r.report["rules"])
			}
		}
		if _, ok := r.report["lifetime"].(map[string]any)["rules"].(map[string]any)["short"]; !ok {
			t.Fatalf("lifetime lacks the expired rule: %v", r.report["lifetime"])
		}
		if c := r.junitCase("snag.rules", "short"); c == nil || c.Failure == nil || c.Failure.Type != "unfired" {
			t.Fatalf("junit short case %+v", c)
		}
	})

	t.Run("start snapshot of expect is evaluated", func(t *testing.T) {
		r := runWithExpect(t, up, expectProxies+`expect:
  rules: [{name: added-by-test}]
`, nil, map[string]string{envChildPut: "1"})
		if !strings.Contains(r.child, "put=ok") {
			t.Fatalf("child %s", r.child)
		}
		if r.code != codeExpectFailed || r.check("rule:added-by-test:fired") == nil {
			t.Fatalf("exit %d report %v\nstderr %s", r.code, r.report["expectations"], r.stderr)
		}
	})

	t.Run("too few samples is inconclusive", func(t *testing.T) {
		cfg := expectProxies + `expect:
  proxies: [{name: api, max_error_rate: 0.01}]
`
		env := map[string]string{envChildHTTP: "api:3"}
		r := runWithExpect(t, up, cfg, nil, env)
		if r.code != codeExpectInconclusive || r.verdict() != "INCONCLUSIVE" {
			t.Fatalf("exit %d verdict %q\nstderr %s", r.code, r.verdict(), r.stderr)
		}
		if !strings.Contains(r.stderr, "snag: expectations INCONCLUSIVE") {
			t.Fatalf("stderr %s", r.stderr)
		}
		if c := r.junitCase("snag.expect", "proxy:api:max_error_rate"); c == nil || c.Failure == nil || c.Failure.Type != "inconclusive" {
			t.Fatalf("junit %+v", c)
		}
		r = runWithExpect(t, up, cfg, []string{"--inconclusive", "pass"}, env)
		if r.code != 0 || r.verdict() != "INCONCLUSIVE" {
			t.Fatalf("--inconclusive pass: exit %d verdict %q", r.code, r.verdict())
		}
		if c := r.junitCase("snag.expect", "proxy:api:max_error_rate"); c == nil || c.Skipped == nil {
			t.Fatalf("junit %+v", c)
		}
	})

	t.Run("redis requests, faults and latency pass", func(t *testing.T) {
		r := runWithExpect(t, rup, expectRedisProxy+`rules:
  - {name: ro, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {preset: redis_readonly}}]}
expect:
  rules: [{name: ro, action: redis_error, min_fired: 5, max_fired: 5}]
  proxies: [{name: cache, min_samples: 5, min_requests: 5, min_fault_rate: 1, max_latency: [{quantile: 0.99, max_ms: 10000}]}]
`, nil, map[string]string{envChildRedis: "cache:5:SET k v"})
		if r.code != 0 || r.verdict() != "PASS" || !strings.Contains(r.child, "redis=map[-READONLY:5]") {
			t.Fatalf("exit %d verdict %q\nstderr %s\nchild %s\nreport %v", r.code, r.verdict(), r.stderr, r.child, r.report["expectations"])
		}
		for _, id := range []string{"rule:ro:redis_error:fired", "proxy:cache:min_requests", "proxy:cache:min_fault_rate", "proxy:cache:max_latency:p99"} {
			if c := r.check(id); c == nil || c["verdict"] != "PASS" {
				t.Errorf("check %s = %v", id, c)
			}
		}
	})

	t.Run("redis min_requests fails", func(t *testing.T) {
		r := runWithExpect(t, rup, expectRedisProxy+`expect:
  proxies: [{name: cache, min_requests: 4}]
`, nil, map[string]string{envChildRedis: "cache:3"})
		if r.code != codeExpectFailed || !strings.Contains(r.child, "redis=map[+OK:3]") {
			t.Fatalf("exit %d\nstderr %s\nchild %s", r.code, r.stderr, r.child)
		}
		if c := r.check("proxy:cache:min_requests"); c == nil || c["verdict"] != "FAIL" || c["observed"] != float64(3) {
			t.Fatalf("check %v", c)
		}
	})

	t.Run("redis latency above the bound fails", func(t *testing.T) {
		r := runWithExpect(t, rup, expectRedisProxy+`rules:
  - {name: slow, proxy: cache, actions: [{redis_delay: {ms: 300}}]}
expect:
  proxies: [{name: cache, min_samples: 3, max_latency: [{quantile: 0.5, max_ms: 100}]}]
`, nil, map[string]string{envChildRedis: "cache:3"})
		if r.code != codeExpectFailed {
			t.Fatalf("exit %d\nstderr %s\nchild %s", r.code, r.stderr, r.child)
		}
		if c := r.check("proxy:cache:max_latency:p50"); c == nil || c["verdict"] != "FAIL" || c["observed"] == nil || c["observed"].(float64) < 500 {
			t.Fatalf("check %v", c)
		}
	})

	t.Run("mysql requests, faults and latency pass", func(t *testing.T) {
		r := runWithExpect(t, mup, expectMySQLProxy+`rules:
  - {name: dl, proxy: db, match: {statement: "^update "}, actions: [{mysql_error: {errno: 1213, sqlstate: "40001", message: deadlock}}]}
expect:
  rules: [{name: dl, action: mysql_error, min_fired: 5, max_fired: 5}]
  proxies: [{name: db, min_samples: 5, min_requests: 5, min_fault_rate: 1, max_latency: [{quantile: 0.99, max_ms: 10000}]}]
`, nil, map[string]string{envChildMySQL: "db:5:UPDATE t SET v = 'faulted'"})
		if r.code != 0 || r.verdict() != "PASS" || !strings.Contains(r.child, "mysql=map[1213:5]") {
			t.Fatalf("exit %d verdict %q\nstderr %s\nchild %s\nreport %v", r.code, r.verdict(), r.stderr, r.child, r.report["expectations"])
		}
		for _, id := range []string{"rule:dl:mysql_error:fired", "proxy:db:min_requests", "proxy:db:min_fault_rate", "proxy:db:max_latency:p99"} {
			if c := r.check(id); c == nil || c["verdict"] != "PASS" {
				t.Errorf("check %s = %v", id, c)
			}
		}
	})

	t.Run("mysql fault rate below the bound fails", func(t *testing.T) {
		r := runWithExpect(t, mup, expectMySQLProxy+`rules:
  - {name: dl, proxy: db, match: {statement: "^update "}, actions: [{mysql_error: {errno: 1213, sqlstate: "40001", message: deadlock}}]}
expect:
  proxies: [{name: db, min_samples: 4, min_fault_rate: 0.5}]
`, nil, map[string]string{envChildMySQL: "db:4"})
		if r.code != codeExpectFailed || !strings.Contains(r.child, "mysql=map[OK:4]") {
			t.Fatalf("exit %d\nstderr %s\nchild %s", r.code, r.stderr, r.child)
		}
		if c := r.check("proxy:db:min_fault_rate"); c == nil || c["verdict"] != "FAIL" || c["observed"] != float64(0) {
			t.Fatalf("check %v", c)
		}
	})

	t.Run("mysql latency above the bound fails", func(t *testing.T) {
		r := runWithExpect(t, mup, expectMySQLProxy+`rules:
  - {name: slow, proxy: db, actions: [{mysql_delay: {ms: 300}}]}
expect:
  proxies: [{name: db, min_samples: 3, max_latency: [{quantile: 0.5, max_ms: 100}]}]
`, nil, map[string]string{envChildMySQL: "db:3"})
		if r.code != codeExpectFailed || !strings.Contains(r.child, "mysql=map[OK:3]") {
			t.Fatalf("exit %d\nstderr %s\nchild %s", r.code, r.stderr, r.child)
		}
		if c := r.check("proxy:db:max_latency:p50"); c == nil || c["verdict"] != "FAIL" || c["observed"] == nil || c["observed"].(float64) < 300 {
			t.Fatalf("check %v", c)
		}
	})

	t.Run("child failure wins", func(t *testing.T) {
		r := runWithExpect(t, up, expectProxies+`expect:
  rules: [{name: nothing}]
`, nil, map[string]string{envChildExit: "3"})
		if r.code != 3 || r.verdict() != "FAIL" || r.report["command_exit_code"] != float64(3) || r.report["exit_code"] != float64(3) {
			t.Fatalf("exit %d verdict %q report %v", r.code, r.verdict(), r.report)
		}
		if c := r.junitCase("snag", "command"); c == nil || c.Failure == nil {
			t.Fatalf("command case %+v", c)
		}
	})
}

// TestRunExpectSnagFailures: problems with the expect block or the flags
// are snag failures (125) and the command does not run.
func TestRunExpectSnagFailures(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	dir := t.TempDir()
	write := func(name, doc string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pgLatency := write("pg.yaml", `version: 1
proxies:
  - {name: db, protocol: pg, listen: 127.0.0.1:0, upstream: "127.0.0.1:1"}
expect:
  proxies: [{name: db, max_latency: [{quantile: 0.99, max_ms: 100}]}]
`)
	redisErrors := write("redis.yaml", `version: 1
proxies:
  - {name: cache, protocol: redis, listen: 127.0.0.1:0, upstream: "127.0.0.1:1"}
expect:
  proxies: [{name: cache, max_error_rate: 0.1}]
`)
	invalid := write("invalid.yaml", "version: 1\nexpect: {inconclusive: maybe}\n")
	plain := write("plain.yaml", "version: 1\n")
	marker := filepath.Join(dir, "ran.txt")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, marker)
	t.Setenv(envChildExit, "0")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-c", pgLatency}, "expect.proxies[0].max_latency"},
		{[]string{"-c", redisErrors}, `expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "cache" is redis)`},
		{[]string{"-c", invalid}, "expect.inconclusive"},
		{[]string{"-c", plain, "--no-expect", "--fail-unfired"}, "--no-expect conflicts with --fail-unfired/--inconclusive"},
		{[]string{"-c", plain, "--no-expect", "--inconclusive", "pass"}, "--no-expect conflicts"},
		{[]string{"-c", plain, "--inconclusive", "maybe"}, "--inconclusive"},
	} {
		args := append([]string{"run"}, tc.args...)
		args = append(args, "--", self, "-test.run=^$")
		r := runCLI(t, args...)
		if r.code != codeRunFailure || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%v: exit %d, stderr %q, want 125 and %q", tc.args, r.code, r.stderr, tc.want)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%v: the command ran", tc.args)
		}
	}
	// --no-expect also skips the reference check.
	if r := runCLI(t, "run", "-c", pgLatency, "--no-expect", "--", self, "-test.run=^$"); r.code != 0 {
		t.Fatalf("--no-expect with an unusable check: exit %d %s", r.code, r.stderr)
	}
}

func TestValidateExpectRefs(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(`version: 1
proxies:
  - {name: raw, protocol: tcp, listen: 127.0.0.1:0, upstream: "127.0.0.1:1"}
  - {name: cache, protocol: redis, listen: 127.0.0.1:0, upstream: "127.0.0.1:1"}
expect:
  proxies:
    - {name: raw, min_requests: 1}
    - {name: later, max_latency: [{quantile: 0.5, max_ms: 1}]}
    - {name: cache, min_requests: 1, min_fault_rate: 0, max_latency: [{quantile: 0.5, max_ms: 1}], max_error_rate: 0.5}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "validate", "-c", p)
	if r.code != codeFailure || !strings.Contains(r.stdout, "expect.proxies[0].min_requests: only http, grpc, pg, redis and mysql proxies count requests") ||
		!strings.Contains(r.stdout, `expect.proxies[2].max_error_rate: only http and grpc proxies report upstream errors (proxy "cache" is redis)`) ||
		strings.Count(r.stdout, "expect.proxies[") != 2 {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// TestRunCountsInFlightRequests: a request still in flight when the
// command exits is counted in the report and recorded in the --har file,
// since both are read only after the proxies drained.
func TestRunCountsInFlightRequests(t *testing.T) {
	isolateHome(t)
	// The proxy sends the upstream's address as Host, so the upstream
	// learns the proxy's from a port picked here.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	ln.Close()
	arrived := make(chan struct{})
	var slow sync.WaitGroup
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	defer hc.CloseIdleConnections()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gate":
			// The child's answer waits until a second request is in
			// flight through the proxy.
			slow.Go(func() {
				if resp, err := hc.Get("http://" + listen + "/slow"); err == nil {
					resp.Body.Close()
				}
			})
			select {
			case <-arrived:
			case <-time.After(10 * time.Second):
			}
		case "/slow":
			close(arrived)
			time.Sleep(500 * time.Millisecond)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\nproxies:\n  - {name: web, protocol: http, listen: "+listen+", upstream: "+srv.Listener.Addr().String()+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, filepath.Join(dir, "child.txt"))
	t.Setenv(envChildExit, "0")
	t.Setenv(envChildHTTP, "web:1:/gate")
	harFile := filepath.Join(dir, "run.har")
	r := runCLI(t, "run", "-c", cfg, "--report", report, "--har", harFile, "--", self, "-test.run=^$")
	slow.Wait()
	if r.code != 0 {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Proxies map[string]struct{ Requests uint64 } `json:"proxies"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if got := rep.Proxies["web"].Requests; got != 2 {
		t.Fatalf("requests %d, want 2 (the one in flight at exit included)", got)
	}
	if n := len(harEntries(t, harFile)); n != 2 {
		t.Fatalf("HAR entries %d, want 2 (the one in flight at exit included)", n)
	}
}
