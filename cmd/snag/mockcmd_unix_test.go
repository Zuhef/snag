//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMockExportFileMode: a new export file is readable by the owner only,
// even under umask 0, as for snag export.
func TestMockExportFileMode(t *testing.T) {
	isolateHome(t)
	startInstance(t, mockCfg)
	setUmask(t, 0)
	file := filepath.Join(t.TempDir(), "m.yaml")
	mustCLI(t, "mock", "export", "--proxy", "api", "-o", file)
	if m := fileMode(t, file); m != 0o600 {
		t.Fatalf("export file mode %v, want 0600", m)
	}
}

// TestMockLsFilesRootCleaned: a files root whose name holds terminal
// controls is printed with them replaced (such names are valid on unix).
func TestMockLsFilesRootCleaned(t *testing.T) {
	isolateHome(t)
	dir := filepath.Join(t.TempDir(), "r\x1b]0;x\x07\u202e")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	startInstanceRoot(t, mockCfg, root)
	out := mustCLI(t, "mock", "ls", "--proxy", "api")
	if strings.ContainsAny(out, "\x1b\x07\u202e") || !strings.Contains(out, "\nfiles root: "+filepath.Dir(dir)+"/r?]0;x??\n") {
		t.Fatalf("ls: %q", out)
	}
}
