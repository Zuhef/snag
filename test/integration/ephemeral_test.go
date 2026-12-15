//go:build integration

package integration

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// noKeyUnder fails the test when a file under one of dirs holds a
// private key.
func noKeyUnder(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("PRIVATE KEY")) {
				t.Errorf("%s holds a private key", p)
			}
			return nil
		})
	}
}

// runRoots lists the temporary root directories of snag run under tmp.
func runRoots(t *testing.T, tmp string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(tmp, "snag-run-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestRunEphemeralCAHTTPS: under snag run --ephemeral-ca, a Go client
// and curl that trust only $SNAG_CA_CERT make HTTPS requests through a
// terminating proxy. The root lives in a private temporary directory that
// is gone when the run ends; no CA directory and no key file appear.
func TestRunEphemeralCAHTTPS(t *testing.T) {
	up := startHTTPUpstream(t)
	dir, tmp := t.TempDir(), t.TempDir()
	cfg := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfg, []byte(yamlf(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [127.0.0.1] }
`, up.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := append(baseEnv(dir), "TMPDIR="+tmp, childEnv+"=https-traffic", "SNAG_INTEG_REQUESTS=3", "SNAG_INTEG_TRUST=1")
	code, out := runSnagOnce(t, 60*time.Second, env, "run", "--ephemeral-ca", "-c", cfg, "--", self, "-test.run=^$")
	if code != 0 || !strings.Contains(out, "child https: ok=3 failed=0") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if !regexp.MustCompile(`child ca: "` + regexp.QuoteMeta(tmp) + `/snag-run-[^/"]+/ca\.pem"`).MatchString(out) {
		t.Errorf("SNAG_CA_CERT not in a snag-run-* directory of %s:\n%s", tmp, out)
	}

	// A shell command trusting $SNAG_CA_CERT with curl --cacert.
	t.Run("curl", func(t *testing.T) {
		if _, err := exec.LookPath("curl"); err != nil {
			t.Skip("curl not on PATH")
		}
		script := `addr=$("$SNAG_INTEG_BIN" proxy ls | awk '$1=="web"{print $3}')
curl -fsS --cacert "$SNAG_CA_CERT" "https://$addr/" >/dev/null && echo curl=ok
curl -fsS "https://$addr/" >/dev/null 2>&1 || echo untrusted=refused`
		env := append(baseEnv(dir), "TMPDIR="+tmp, "SNAG_INTEG_BIN="+snagBin)
		code, out := runSnagOnce(t, 60*time.Second, env, "run", "--ephemeral-ca", "-c", cfg, "--", "sh", "-c", script)
		if code != 0 || !strings.Contains(out, "curl=ok") || !strings.Contains(out, "untrusted=refused") {
			t.Fatalf("curl: exit %d, output:\n%s", code, out)
		}
	})
	if left := runRoots(t, tmp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "snag", "ca")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a CA directory appeared: %v", err)
	}
	noKeyUnder(t, dir, tmp)
}

// TestRunEphemeralCASignals: the temporary root exists while the command
// runs, holds no key, and is removed when SIGINT or SIGTERM ends snag run.
func TestRunEphemeralCASignals(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			dir, tmp := t.TempDir(), t.TempDir()
			cmd := exec.Command(snagBin, "run", "--ephemeral-ca", "--", "sleep", "60")
			cmd.Env = append(baseEnv(dir), "TMPDIR="+tmp)
			var out syncBuffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				<-done
			})
			var root string
			for deadline := time.Now().Add(20 * time.Second); root == ""; {
				if m, _ := filepath.Glob(filepath.Join(tmp, "snag-run-*", "ca.pem")); len(m) == 1 {
					root = m[0]
				} else if time.Now().After(deadline) {
					t.Fatalf("no temporary root appeared:\n%s", out.String())
				} else {
					time.Sleep(20 * time.Millisecond)
				}
			}
			b, err := os.ReadFile(root)
			if err != nil || !x509.NewCertPool().AppendCertsFromPEM(b) {
				t.Fatalf("root %s: %v\n%s", root, err, b)
			}
			fi, _ := os.Stat(root)
			di, _ := os.Stat(filepath.Dir(root))
			if fi.Mode().Perm() != 0o644 || di.Mode().Perm() != 0o700 {
				t.Errorf("modes: file %v, dir %v", fi.Mode(), di.Mode())
			}
			noKeyUnder(t, dir, tmp)
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				done <- err
				if code := exitCode(err); code != 128+int(sig) {
					t.Fatalf("exit %d, want %d:\n%s", code, 128+int(sig), out.String())
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("snag run did not end:\n%s", out.String())
			}
			if left := runRoots(t, tmp); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestUpEphemeralCAExport: snag up --ephemeral-ca prints the fingerprint
// of its in-memory CA, which GET /v1/ca and the log agree on; snag cert
// export --from-api --expect-sha256 writes the root a client then
// trusts, and writes nothing for another fingerprint.
func TestUpEphemeralCAExport(t *testing.T) {
	up := startHTTPUpstream(t)
	dir, tmp := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", tmp) // baseEnv passes it to snag up and the client commands
	snag := startSnagIn(t, dir, yamlf(`version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
`, up.Addr()), "--ephemeral-ca")
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(snag.stdout.String(), "Seed: ") && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	m := regexp.MustCompile(`(?m)^Local CA: sha256 ([0-9a-f]{64})$`).FindStringSubmatch(snag.stdout.String())
	if m == nil {
		t.Fatalf("no Local CA line:\n%s", snag.stdout.String())
	}
	fp := m[1]
	if logs := snag.Stderr(); strings.Count(logs, "local CA loaded") != 1 || !strings.Contains(logs, "sha256="+fp) {
		t.Errorf("log:\n%s", logs)
	}
	info, err := snag.Client.CA(ctxFor(t, 10*time.Second))
	if err != nil || info.Source != "ephemeral" || info.SHA256 != fp {
		t.Fatalf("/v1/ca: %+v, %v", info, err)
	}

	root := filepath.Join(dir, "root.pem")
	if _, errOut, err := snag.TryCLI("cert", "export", "--from-api", "--expect-sha256", strings.Repeat("0", 64), "-o", root); exitCode(err) != 1 {
		t.Fatalf("wrong fingerprint: %v\n%s", err, errOut)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a mismatch wrote %s: %v", root, err)
	}
	snag.CLI("cert", "export", "--from-api", "--expect-sha256", strings.ToUpper(fp), "-o", root)
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if string(b) != info.RootPEM || !pool.AppendCertsFromPEM(b) {
		t.Fatalf("exported root:\n%s", b)
	}
	for _, name := range []string{"localhost", "127.0.0.1"} {
		resp, err := httpsClient(t, pool, name, 30*time.Second).Get("https://" + snag.Addr("api") + "/")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
	}
	if _, err := httpsClient(t, x509.NewCertPool(), "localhost", 30*time.Second).Get("https://" + snag.Addr("api") + "/"); err == nil {
		t.Error("a client trusting no root got through")
	}
	snag.Stop()
	if _, err := os.Stat(filepath.Join(snag.State, "snag", "ca")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a CA directory appeared: %v", err)
	}
	if left := runRoots(t, tmp); len(left) != 0 {
		t.Errorf("snag up wrote %v", left)
	}
	noKeyUnder(t, dir, tmp)
	if s := snag.stdout.String() + snag.Stderr(); strings.Contains(s, "PRIVATE KEY") {
		t.Errorf("output holds a key:\n%s", s)
	}
}
