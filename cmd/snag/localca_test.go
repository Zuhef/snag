package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/localca"
)

// tlsConfigFile writes a config with one http proxy that terminates
// client TLS, or none when terminate is false.
func tlsConfigFile(t *testing.T, terminate bool) string {
	t.Helper()
	doc := "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}\n"
	if terminate {
		doc = "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1, tls: {client: terminate, cert_names: [localhost]}}\n"
	}
	path := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// createTestCA makes the persistent CA of the isolated home.
func createTestCA(t *testing.T, validFor time.Duration) localca.Info {
	t.Helper()
	dir, err := localca.DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	info, _, err := localca.Create(dir, localca.CreateOptions{ValidFor: validFor, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

const noCAHint = `proxy web: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca`

// TestUpLocalCA: snag up loads the persistent CA for a terminating proxy
// of the startup config, prints its fingerprint and warns when it
// expires within 30 days; without a CA it does not start.
func TestUpLocalCA(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	if r := runCLI(t, "up", "-c", tlsConfigFile(t, true), "--api", "127.0.0.1:0", "--no-ui"); r.code != 1 || !strings.Contains(r.stderr, noCAHint) {
		t.Fatalf("no CA: exit %d\n%s", r.code, r.stderr)
	}
	for _, validFor := range []time.Duration{24 * time.Hour, 0} {
		info := createTestCA(t, validFor)
		send := fakeSignals(t)
		var out, errb syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- execute(context.Background(), []string{"up", "-c", tlsConfigFile(t, true), "--api", "127.0.0.1:0", "--no-ui"}, strings.NewReader(""), &out, &errb)
		}()
		waitFor(t, &out, "Seed: ")
		if !strings.Contains(out.String(), "Local CA: sha256 "+info.SHA256+"\n") {
			t.Fatalf("banner lacks the CA line:\n%s", out.String())
		}
		logs := errb.String()
		if !strings.Contains(logs, "local CA loaded") || strings.Contains(logs, "local CA expires in less than 30 days") != (validFor != 0) {
			t.Fatalf("valid for %v: logs:\n%s", validFor, logs)
		}
		send(syscall.SIGTERM)
		if code := <-done; code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	}
}

// TestRunLocalCANoStateDir: without a state directory a terminating proxy
// fails with that cause, not with the hint to create a CA.
func TestRunLocalCANoStateDir(t *testing.T) {
	isolateHome(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	r := runCLI(t, "run", "-c", tlsConfigFile(t, true), "--no-expect", "--", self, "-test.run=^$")
	if r.code != codeRunFailure || !strings.Contains(r.stderr, "proxy web: client TLS needs a usable local CA: local CA dir: ") || strings.Contains(r.stderr, "snag cert init") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

// TestLocalCANoStateDirInfo: with no state directory the source reports
// no CA the same way as an empty CA directory, and says why.
func TestLocalCANoStateDirInfo(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	src, path := localCA(nil)
	info, ok := src.Info()
	if ok || path != "" || info.Source != "none" || !strings.HasPrefix(info.Error, "local CA dir: ") {
		t.Fatalf("ok=%v path=%q info=%+v", ok, path, info)
	}
}

// TestUpLocalCALazy: without a terminating proxy snag up neither reads nor
// mentions the CA, even a broken one.
func TestUpLocalCALazy(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	createTestCA(t, 24*time.Hour)
	dir, _ := localca.DefaultDir()
	if err := os.Chmod(filepath.Join(dir, "ca-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	send := fakeSignals(t)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"up", "-c", tlsConfigFile(t, false), "--api", "127.0.0.1:0", "--no-ui"}, strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	if strings.Contains(out.String(), "Local CA") || strings.Contains(errb.String(), "local CA") {
		t.Fatalf("CA mentioned without a terminating proxy:\n%s\n%s", out.String(), errb.String())
	}
	send(syscall.SIGTERM)
	if code := <-done; code != 0 {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
}

// TestRunCACert: snag run exports SNAG_CA_CERT, the persistent root.pem,
// when the config terminates client TLS, and drops an inherited one otherwise.
func TestRunCACert(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envCACert, "/stale/other-ca/root.pem")
	if r := runCLI(t, "run", "-c", tlsConfigFile(t, true), "--no-expect", "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, noCAHint) {
		t.Fatalf("no CA: exit %d\n%s", r.code, r.stderr)
	}
	createTestCA(t, 0)
	for _, terminate := range []bool{true, false} {
		childOut := filepath.Join(t.TempDir(), "child.txt")
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, childOut)
		r := runCLI(t, "run", "-c", tlsConfigFile(t, terminate), "--no-expect", "--", self, "-test.run=^$")
		if r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		b, err := os.ReadFile(childOut)
		if err != nil {
			t.Fatal(err)
		}
		want := "ca_cert=\n"
		if terminate {
			want = "ca_cert=" + filepath.Join(home, "snag", "ca", "root.pem") + "\n"
		}
		if !strings.Contains(string(b), want) || strings.Contains(string(b), "error=") {
			t.Fatalf("terminate %v: child saw\n%s\nwant %q", terminate, b, want)
		}
	}
}
