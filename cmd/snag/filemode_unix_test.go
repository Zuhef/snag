//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// setUmask sets the process umask for the rest of the test. Tests that call
// it must not run in parallel.
func setUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// TestWriteFileAtomicMode checks that a new file gets perm minus the umask
// and that replacing an existing file keeps that file's permission bits.
func TestWriteFileAtomicMode(t *testing.T) {
	dir := t.TempDir()

	setUmask(t, 0o077)
	strict := filepath.Join(dir, "strict.json")
	if err := writeFileAtomic(strict, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, strict); m != 0o600 {
		t.Errorf("new file under umask 077: %v, want 0600", m)
	}
	private := filepath.Join(dir, "private.yaml")
	if err := os.WriteFile(private, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(private, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, private); m != 0o600 {
		t.Errorf("existing 0600 file replaced with mode %v", m)
	}

	syscall.Umask(0o022)
	plain := filepath.Join(dir, "plain.json")
	if err := writeFileAtomic(plain, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, plain); m != 0o644 {
		t.Errorf("new file under umask 022: %v, want 0644", m)
	}
	shared := filepath.Join(dir, "shared.json")
	if err := os.WriteFile(shared, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o664); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(shared, []byte("d"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, shared); m != 0o664 {
		t.Errorf("existing 0664 file replaced with mode %v", m)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 4 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

// TestExportFileMode checks that "snag export -o" creates a new file with
// mode 0600, since the configuration can hold secrets, and keeps the mode
// of a file it replaces.
func TestExportFileMode(t *testing.T) {
	isolateHome(t)
	startInstance(t, baseConfig)
	setUmask(t, 0o022)
	dir := t.TempDir()

	file := filepath.Join(dir, "new.yaml")
	if r := runCLI(t, "export", "-o", file); r.code != 0 {
		t.Fatalf("export -o: exit %d stderr %q", r.code, r.stderr)
	}
	if m := fileMode(t, file); m != 0o600 {
		t.Errorf("new export has mode %v, want 0600", m)
	}

	live := filepath.Join(dir, "live.yaml")
	if err := os.WriteFile(live, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(live, 0o640); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "export", "-o", live); r.code != 0 {
		t.Fatalf("export -o: exit %d stderr %q", r.code, r.stderr)
	}
	if m := fileMode(t, live); m != 0o640 {
		t.Errorf("replaced export has mode %v, want 0640", m)
	}
}
