package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
