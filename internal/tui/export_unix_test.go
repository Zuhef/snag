//go:build unix

package tui

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestExportWriteMode checks that a new export is created with mode 0600
// (the configuration can hold secrets) and that replacing an existing file
// keeps its permission bits instead of loosening them.
func TestExportWriteMode(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := t.TempDir()
	mode := func(p string) os.FileMode {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}

	p := filepath.Join(dir, "new.yaml")
	if err := writeExport(p, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	if m := mode(p); m != 0o600 {
		t.Errorf("new export has mode %v, want 0600", m)
	}

	syscall.Umask(0o077)
	private := filepath.Join(dir, "private.yaml")
	if err := os.WriteFile(private, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeExport(private, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	if m := mode(private); m != 0o600 {
		t.Errorf("existing 0600 file replaced with mode %v", m)
	}

	shared := filepath.Join(dir, "shared.yaml")
	if err := os.WriteFile(shared, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeExport(shared, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	if m := mode(shared); m != 0o644 {
		t.Errorf("existing 0644 file replaced with mode %v", m)
	}
}
