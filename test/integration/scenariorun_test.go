//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRunScenario runs the snag binary with --scenario: the command's
// traffic sees the phase from its first request, a run still active when
// the command exits ends with command_exited, and a run that ended before
// leaves no summary line but its phase-only rule counts for
// --fail-unfired.
func TestRunScenario(t *testing.T) {
	up := startHTTPUpstream(t)
	cfg := yamlf(`version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: %s}
rules:
  - {name: outage, proxy: web, enabled: false, actions: [{abort: {status: 503}}]}
scenarios:
  - name: down
    phases:
      - {name: storm, enable: [outage]}
  - name: blip
    phases:
      - {name: storm, duration: 1s, enable: [outage]}
`, up.Addr())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("the command exits while the run is active", func(t *testing.T) {
		env := append(baseEnv(dir), childEnv+"=http-traffic", "SNAG_INTEG_REQUESTS=4", "SNAG_INTEG_EXIT=0")
		code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", cfgPath, "--fail-unfired", "--scenario", "down", "--", self, "-test.run=^$")
		if code != 0 || !strings.Contains(out, "child statuses: 200=0 503=4") || !strings.Contains(out, "snag: scenario down ended (command_exited) after ") {
			t.Fatalf("exit %d; output:\n%s", code, out)
		}
	})

	t.Run("the command outlives the run", func(t *testing.T) {
		code, out := runSnagOnce(t, 60*time.Second, baseEnv(dir), "run", "-c", cfgPath, "--fail-unfired", "--scenario", "blip", "--", "sleep", "2")
		if code != 122 || strings.Contains(out, "scenario blip") || !strings.Contains(out, "unfired:outage") {
			t.Fatalf("exit %d; output:\n%s", code, out)
		}
	})
}
