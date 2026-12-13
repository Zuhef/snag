//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFilesRootRefusedUnix: a root that is a symbolic link, world-writable,
// the home directory or an ancestor of it is a start error naming the
// check.
func TestFilesRootRefusedUnix(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	dir := filesDir(t)
	files := filepath.Join(dir, "snag-files")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(files, link); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil { // past the umask
		t.Fatal(err)
	}
	inHome := filepath.Join(home, "fixtures")
	if err := os.Mkdir(inHome, 0o700); err != nil {
		t.Fatal(err)
	}
	checkRootRefused(t, link, "link: must not be a symbolic link")
	checkRootRefused(t, open, "open: must not be world-writable")
	checkRootRefused(t, home, "must not be the home directory or contain it")
	checkRootRefused(t, filepath.Dir(home), "must not be the home directory or contain it")
	checkRootRefused(t, "/", "must not be the filesystem root")
	// Below the home directory is allowed.
	if r := runCLIInput(t, "version: 1\n", "validate", "-c", "-", "--files-root", inHome); r.code != 0 {
		t.Fatalf("root below home: exit %d %q", r.code, r.stderr)
	}
}

// TestValidateMockFilesSymlink: a body_file symlink is followed inside the
// root only; one that leads out of it cannot be read.
func TestValidateMockFilesSymlink(t *testing.T) {
	isolateHome(t)
	dir := filesDir(t)
	files := filepath.Join(dir, "snag-files")
	writeFile(t, filepath.Join(dir, "secret.json"), "secret")
	if err := os.Symlink("../secret.json", filepath.Join(files, "escape.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.json", filepath.Join(files, "inside.json")); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "c.yaml")
	writeFile(t, cfg, bodyFileConfig("escape.json"))
	if r := runCLI(t, "validate", "-c", cfg); r.code != 1 || !strings.Contains(r.stdout, bodyFileField+": cannot read: ") || strings.Contains(r.stdout+r.stderr, "secret") {
		t.Fatalf("escape: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	writeFile(t, cfg, bodyFileConfig("inside.json"))
	if r := runCLI(t, "validate", "-c", cfg); r.code != 0 {
		t.Fatalf("inside: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
}
