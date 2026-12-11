package main

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// With --allow-remote-api, snag up refuses a SNAG_TOKEN shorter than 32
// characters; 32 is enough, and without the flag nothing changes.
func TestUpAllowRemoteTokenMinimum(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	short := strings.Repeat("s", 20)
	t.Setenv(client.EnvToken, short)
	r := runCLI(t, "up", "--allow-remote-api", "--api", "127.0.0.1:0", "--no-ui")
	if want := "snag: api: with --allow-remote-api the token must be at least 32 characters\n"; r.code != 1 || r.stderr != want || r.stdout != "" {
		t.Fatalf("20-char token with --allow-remote-api: exit %d stdout %q stderr %q, want exit 1 and %q", r.code, r.stdout, r.stderr, want)
	}

	// Without the flag a 20-character token is still fine.
	if out, _ := upOnce(t, "--api", "127.0.0.1:0", "--no-ui"); !strings.HasPrefix(out, "API: http://127.0.0.1:") {
		t.Fatalf("loopback with a 20-char token:\n%s", out)
	}

	t.Setenv(client.EnvToken, strings.Repeat("s", 32))
	if out, _ := upOnce(t, "--allow-remote-api", "--api", "127.0.0.1:0", "--no-ui"); !strings.HasPrefix(out, "API: http://127.0.0.1:") {
		t.Fatalf("32-char token with --allow-remote-api:\n%s", out)
	}
	// A generated token (43 characters) is unaffected.
	t.Setenv(client.EnvToken, "")
	if out, _ := upOnce(t, "--allow-remote-api", "--api", "127.0.0.1:0", "--no-ui"); !strings.HasPrefix(out, "API: http://127.0.0.1:") {
		t.Fatalf("generated token with --allow-remote-api:\n%s", out)
	}
}
