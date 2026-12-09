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

// TestExportForeignFileMode checks that replacing a file another user owns
// does not copy its permission bits: a 0666 file planted in a shared
// directory must not leave the exported secrets world-readable.
func TestExportForeignFileMode(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	planted := filepath.Join(t.TempDir(), "snag-export.yaml")
	if err := os.WriteFile(planted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(planted, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := writeExportAs(planted, []byte("version: 1\n"), os.Geteuid()+1); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(planted)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("replaced another user's 0666 file with mode %v, want 0600", m)
	}
}
