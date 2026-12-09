//go:build integration

package integration

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestE2EShotsDir runs the unit test of web/e2e/shotsdir.cjs: by default
// the dashboard e2e test must write its screenshots to a fresh private
// directory, never to a fixed name in the shared temp directory that
// another local user could pre-create and fill with symlinks. The test
// skips when node is missing.
func TestE2EShotsDir(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--test", filepath.Join(root, "web", "e2e", "shotsdir.test.cjs"))
	cmd.Env = append(baseEnv(t.TempDir()), "TMPDIR="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node --test shotsdir.test.cjs: %v\n%s", err, out)
	}
}
