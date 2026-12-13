package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// bodyFileDoc is a config whose upstream-less proxy web answers /a from
// the body_file %s.
const bodyFileDoc = `version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    mock:
      routes: [{name: a, match: {path: /a}, responses: [{body_file: %s}]}]
`

const bodyFileField = "proxies[0].mock.routes[0].responses[0].body_file"

// bodyFileConfig returns bodyFileDoc for file.
func bodyFileConfig(file string) string { return strings.Replace(bodyFileDoc, "%s", file, 1) }

// writeFile writes body to path, failing the test on error.
func writeFile(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// filesDir returns a new directory holding a snag-files directory with
// a.json and big.json (one byte over the per-file cap, sparse).
func filesDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := filepath.Join(dir, "snag-files")
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(files, "a.json"), `{"a":1}`)
	f, err := os.Create(filepath.Join(files, "big.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(rules.MaxMockFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestValidateMockFiles: snag validate reads every body_file through the
// files root (snag-files next to the config, or --files-root) with the
// engine's limits, unless --no-files.
func TestValidateMockFiles(t *testing.T) {
	isolateHome(t)
	dir := filesDir(t)
	cfg := func(file string) string {
		return writeFile(t, filepath.Join(dir, "c.yaml"), bodyFileConfig(file))
	}
	if r := runCLI(t, "validate", "-c", cfg("a.json")); r.code != 0 || !strings.Contains(r.stdout, "ok (1 proxies, 0 rules)") {
		t.Fatalf("present: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	for _, tc := range []struct{ file, want string }{
		{"missing.json", bodyFileField + ": cannot read: "},
		{"big.json", bodyFileField + ": cannot read: big.json: larger than 8388608 bytes"},
		// Refused before any read, with or without --no-files.
		{"x.har", bodyFileField + ": HAR files are never served"},
		{"/etc/hostname", bodyFileField + ": must be a relative path inside the files root"},
		{"../snag-files/a.json", bodyFileField + ": must be a relative path inside the files root"},
	} {
		r := runCLI(t, "validate", "-c", cfg(tc.file))
		if r.code != 1 || !strings.Contains(r.stdout, tc.want) || !strings.Contains(r.stderr, "1 problem(s)") {
			t.Errorf("%s: exit %d %q %q, want %q", tc.file, r.code, r.stdout, r.stderr, tc.want)
		}
	}
	// --no-files checks the file alone.
	if r := runCLI(t, "validate", "--no-files", "-c", cfg("missing.json")); r.code != 0 {
		t.Fatalf("--no-files: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "validate", "--no-files", "-c", cfg("x.har")); r.code != 1 {
		t.Fatalf("--no-files .har: exit %d", r.code)
	}
	if r := runCLI(t, "validate", "--no-files", "--files-root", dir, "-c", cfg("a.json")); r.code != codeUsage || !strings.Contains(r.stderr, "--no-files cannot be combined with --files-root") {
		t.Fatalf("both flags: exit %d %q", r.code, r.stderr)
	}

	// No snag-files next to the config: the engine's message, unless
	// --files-root names one.
	other := writeFile(t, filepath.Join(t.TempDir(), "c.yaml"), bodyFileConfig("a.json"))
	const noRoot = bodyFileField + ": no files root (create <config dir>/snag-files or start snag with --files-root DIR)"
	if r := runCLI(t, "validate", "-c", other); r.code != 1 || !strings.Contains(r.stdout, noRoot) {
		t.Fatalf("no root: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "validate", "--files-root", filepath.Join(dir, "snag-files"), "-c", other); r.code != 0 {
		t.Fatalf("--files-root: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLI(t, "validate", "--files-root", filepath.Join(dir, "snag-files", "a.json"), "-c", other); r.code != 1 || !strings.Contains(r.stderr, "a.json: not a directory") {
		t.Fatalf("root is a file: exit %d %q", r.code, r.stderr)
	}

	// The default -c snag.yaml finds snag-files next to it; stdin has no
	// directory, so no default root even where snag-files exists.
	writeFile(t, filepath.Join(dir, "snag.yaml"), bodyFileConfig("a.json"))
	t.Chdir(dir)
	if r := runCLI(t, "validate"); r.code != 0 {
		t.Fatalf("default config: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLIInput(t, bodyFileConfig("a.json"), "validate", "-c", "-"); r.code != 1 || !strings.Contains(r.stdout, noRoot) {
		t.Fatalf("stdin: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLIInput(t, bodyFileConfig("a.json"), "validate", "-c", "-", "--files-root", "snag-files"); r.code != 0 {
		t.Fatalf("stdin with --files-root: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
}

// checkRootRefused checks that snag up (exit 1), snag run (exit 125,
// before the command starts) and snag validate (exit 1) refuse
// --files-root root, saying want.
func checkRootRefused(t *testing.T, root, want string) {
	t.Helper()
	// A context bound, so that a root wrongly accepted fails the test
	// instead of leaving snag up running.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out, errb syncBuffer
	if code := execute(ctx, []string{"up", "--files-root", root, "--api", "127.0.0.1:0", "--no-ui"}, strings.NewReader(""), &out, &errb); code != 1 || !strings.Contains(errb.String(), want) {
		t.Errorf("up --files-root %s: exit %d %q, want 1 and %q", root, code, errb.String(), want)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childOut := filepath.Join(t.TempDir(), "child.txt")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	t.Setenv(envChildExit, "0")
	if r := runCLI(t, "run", "--files-root", root, "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, want) {
		t.Errorf("run --files-root %s: exit %d %q, want %d and %q", root, r.code, r.stderr, codeRunFailure, want)
	}
	if _, err := os.Stat(childOut); !os.IsNotExist(err) {
		t.Errorf("run --files-root %s started the command: %v", root, err)
	}
	if r := runCLIInput(t, "version: 1\n", "validate", "-c", "-", "--files-root", root); r.code != 1 || !strings.Contains(r.stderr, want) {
		t.Errorf("validate --files-root %s: exit %d %q, want 1 and %q", root, r.code, r.stderr, want)
	}
}

// TestFilesRootRefusedNotDir: a root that is not a directory, or does not
// exist, is a start error naming the check.
func TestFilesRootRefusedNotDir(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	dir := filesDir(t)
	checkRootRefused(t, filepath.Join(dir, "snag-files", "a.json"), "a.json: not a directory")
	checkRootRefused(t, filepath.Join(dir, "nope"), "files root: ")
}

// TestUpFilesRoot: snag up serves body_file from snag-files next to the
// config.
func TestUpFilesRoot(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	send := fakeSignals(t)
	dir := filesDir(t)
	cfg := writeFile(t, filepath.Join(dir, "snag.yaml"), bodyFileConfig("a.json"))
	// boot shows the root by root.Name(): the resolved path.
	root, path, err := safefile.ResolveRoot("", cfg)
	if err != nil || root == nil || root.Name() != path || filepath.Base(path) != "snag-files" {
		t.Fatalf("ResolveRoot: %v %v %q", root, err, path)
	}
	root.Close()

	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	if !strings.Contains(out.String(), "listening") {
		t.Fatalf("output:\n%s", out.String())
	}
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snag up did not stop within 5s")
	}
}

// TestFilesRootStdin: a stdin config has no directory, so no default
// root: its body_file is a start error even where snag-files exists.
func TestFilesRootStdin(t *testing.T) {
	isolateHome(t)
	t.Chdir(filesDir(t))
	const noRoot = bodyFileField + ": no files root"
	// Bounded, so that a wrongly found root fails instead of serving.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out, errb syncBuffer
	if code := execute(ctx, []string{"up", "-c", "-", "--api", "127.0.0.1:0", "--no-ui"}, strings.NewReader(bodyFileConfig("a.json")), &out, &errb); code != 1 || !strings.Contains(errb.String(), noRoot) {
		t.Fatalf("up stdin: exit %d %q", code, errb.String())
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r := runCLIInput(t, bodyFileConfig("a.json"), "run", "-c", "-", "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, noRoot) {
		t.Fatalf("run stdin: exit %d %q", r.code, r.stderr)
	}
}
