//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// within fails the test when fn does not return within a few seconds.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func TestSkillInstallFIFORefused(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "snag"), 0o755); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, installed(dir))
	for _, args := range [][]string{
		{"skill", "install", "--dir", dir},
		{"skill", "install", "--dir", dir, "--force"},
	} {
		var r result
		within(t, "install over a FIFO", func() { r = runCLI(t, args...) })
		if r.code != 1 {
			t.Errorf("%q: exit %d, want 1 (stderr %q)", args, r.code, r.stderr)
		}
		if fi, err := os.Lstat(installed(dir)); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Errorf("%q: FIFO replaced", args)
		}
	}
}

// A FIFO swapped in after the Lstat does not block the open and is
// refused.
func TestSkillReadExistingFIFOSwap(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	lfi, err := root.Lstat("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, filepath.Join(dir, "SKILL.md"))
	fifoInfo, err := root.Lstat("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, fi := range []os.FileInfo{lfi, fifoInfo} {
		within(t, "readExisting on a FIFO", func() {
			if _, err := readExisting(root, "SKILL.md", fi, 10); !errors.Is(err, errNotRegular) {
				t.Errorf("readExisting on a FIFO: %v, want %v", err, errNotRegular)
			}
		})
	}
}
