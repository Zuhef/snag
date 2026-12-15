package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// describeCAFile is what the child helper reports about the root
// certificate file SNAG_CA_CERT names: the modes of the file and its
// directory, the directory's entries, the number of PEM blocks and the
// fingerprint of the certificate.
func describeCAFile(path string) string {
	dir, err1 := os.Stat(filepath.Dir(path))
	file, err2 := os.Stat(path)
	entries, err3 := os.ReadDir(filepath.Dir(path))
	b, err4 := os.ReadFile(path)
	for _, err := range []error{err1, err2, err3, err4} {
		if err != nil {
			return "error " + err.Error()
		}
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	blocks, fp := 0, ""
	for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
		blocks++
		if blk.Type == "CERTIFICATE" {
			sum := sha256.Sum256(blk.Bytes)
			fp = hex.EncodeToString(sum[:])
		}
	}
	return fmt.Sprintf("dir=%v file=%v entries=%v blocks=%d sha256=%s", dir.Mode().Perm(), file.Mode().Perm(), names, blocks, fp)
}

// noPrivateKey fails the test when a file under one of dirs holds a
// private key.
func noPrivateKey(t *testing.T, dirs ...string) {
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

// runCATemps lists the snag run temporary CA directories under dir.
func runCATemps(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "snag-run-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// upInProcess starts snag up in-process with args (plus --api and
// --no-ui) and returns once its banner is complete, with a client of its
// API. stop sends SIGTERM and waits for exit 0.
func upInProcess(t *testing.T, args ...string) (out, errb *syncBuffer, c *client.Client, stop func()) {
	t.Helper()
	tok := strings.Repeat("e", 43)
	t.Setenv(client.EnvToken, tok)
	send := fakeSignals(t)
	out, errb = &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), append([]string{"up", "--api", "127.0.0.1:0", "--no-ui"}, args...), strings.NewReader(""), out, errb)
	}()
	waitFor(t, out, "Seed: ")
	api := strings.TrimPrefix(strings.SplitN(out.String(), "\n", 2)[0], "API: ")
	c, err := client.New(api, tok)
	if err != nil {
		t.Fatal(err)
	}
	return out, errb, c, func() {
		t.Helper()
		c.Close()
		send(syscall.SIGTERM)
		if code := <-done; code != 0 {
			t.Fatalf("exit %d\n%s", code, errb.String())
		}
	}
}

// bannerCA returns the fingerprint of the "Local CA" banner line.
func bannerCA(t *testing.T, out string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if fp, ok := strings.CutPrefix(l, "Local CA: sha256 "); ok {
			return fp
		}
	}
	t.Fatalf("no Local CA line in the banner:\n%s", out)
	return ""
}

// TestUpEphemeralCA: snag up --ephemeral-ca, the hint of a terminating
// proxy without a CA, starts with an in-memory CA whose fingerprint the
// banner, the log, GET /v1/ca and status.tls agree on. It neither reads
// nor creates the persistent CA, and writes no key.
func TestUpEphemeralCA(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	cfg := tlsConfigFile(t, true)
	if r := runCLI(t, "up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui"); r.code != 1 || !strings.Contains(r.stderr, noCAHint) {
		t.Fatalf("no CA: exit %d\n%s", r.code, r.stderr)
	}
	out, errb, c, stop := upInProcess(t, "-c", cfg, "--ephemeral-ca")
	fp := bannerCA(t, out.String())
	ctx := context.Background()
	info, err := c.CA(ctx)
	if err != nil || info.Source != "ephemeral" || info.SHA256 != fp || info.Error != "" {
		t.Fatalf("/v1/ca: %+v, %v; banner %s", info, err, fp)
	}
	if v, err := c.Proxy(ctx, "web"); err != nil || v.Status.TLS == nil || v.Status.TLS.CASHA256 != fp {
		t.Fatalf("proxy web: %+v, %v", v, err)
	}
	t.Setenv(client.EnvAPI, strings.TrimPrefix(strings.SplitN(out.String(), "\n", 2)[0], "API: "))
	if st := mustCLI(t, "cert", "status", "--from-api"); !strings.Contains(st, "\n  source:        ephemeral\n") || strings.Contains(st, "root:") || !strings.Contains(st, "sha256:        "+fp) {
		t.Fatalf("status --from-api:\n%s", st)
	}
	stop()
	logs := errb.String()
	if strings.Count(logs, "local CA loaded") != 1 || !strings.Contains(logs, "sha256="+fp) || strings.Contains(logs, "expires in less than 30 days") {
		t.Fatalf("logs:\n%s", logs)
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "ca")); !os.IsNotExist(err) {
		t.Fatalf("the persistent CA directory was touched: %v", err)
	}
	if left := runCATemps(t, tmp); len(left) != 0 {
		t.Fatalf("snag up wrote %v", left)
	}
	noPrivateKey(t, home, tmp)

	// A persistent CA, even a broken one, is not read: without a
	// terminating proxy the banner still names the ephemeral CA.
	persistent := createTestCA(t, 0)
	dir, _ := localca.DefaultDir()
	key := filepath.Join(dir, "ca-key.pem")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(key)
	fiBefore, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	out, errb, c, stop = upInProcess(t, "-c", tlsConfigFile(t, false), "--ephemeral-ca")
	fp2 := bannerCA(t, out.String())
	if info, err := c.CA(ctx); err != nil || info.Source != "ephemeral" || info.SHA256 != fp2 {
		t.Fatalf("/v1/ca: %+v, %v", info, err)
	}
	stop()
	if fp2 == fp || fp2 == persistent.SHA256 {
		t.Fatalf("fingerprint %s reused (first %s, persistent %s)", fp2, fp, persistent.SHA256)
	}
	after, _ := os.ReadFile(key)
	if fi, err := os.Stat(key); err != nil || fi.Mode() != fiBefore.Mode() || !fi.ModTime().Equal(fiBefore.ModTime()) || !bytes.Equal(before, after) {
		t.Fatalf("persistent key changed: %v", err)
	}
	if strings.Contains(errb.String(), dir) || strings.Count(errb.String(), "local CA loaded") != 1 {
		t.Fatalf("logs:\n%s", errb.String())
	}
}

// TestEphemeralCAFlags: the CA options need --ephemeral-ca, and refused
// permits read as snag cert init's refusals, in the up/run flag names.
func TestEphemeralCAFlags(t *testing.T) {
	home := isolateHome(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const (
		need      = "--ca-permit and --ca-allow-real-names need --ephemeral-ca"
		realNames = `--ca-permit "local": refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root. Pass --ca-allow-real-names to accept the risk.`
		single    = `--ca-permit: refusing single-label "dev": it would let the CA sign every name under a top-level domain`
	)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"up", "--ca-permit", "test"}, 2, need},
		{[]string{"up", "--ca-allow-real-names"}, 2, need},
		{[]string{"run", "--ca-permit", "test", "--", self}, codeRunFailure, need},
		{[]string{"run", "--ca-allow-real-names", "--", self}, codeRunFailure, need},
		{[]string{"up", "--ephemeral-ca", "--ca-permit", "local"}, 1, realNames},
		{[]string{"up", "--ephemeral-ca", "--ca-permit", "dev", "--ca-allow-real-names"}, 1, single},
		{[]string{"run", "--ephemeral-ca", "--ca-permit", "local", "--", self}, codeRunFailure, realNames},
	} {
		r := runCLI(t, slices.Insert(slices.Clone(tc.args), 1, "--api", "127.0.0.1:0")...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("snag %s: exit %d, want %d with %q\n%s", strings.Join(tc.args, " "), r.code, tc.code, tc.want, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "ca")); !os.IsNotExist(err) {
		t.Fatalf("a CA directory appeared: %v", err)
	}
}

// TestUpEphemeralCAPermits: --ca-permit widens the ephemeral CA, a real
// name needs --ca-allow-real-names and prints its warning, and a
// cert_names entry outside the permits names the up/run flags.
func TestUpEphemeralCAPermits(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	doc := "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1, tls: {client: terminate, cert_names: [api.test]}}\n"
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui", "--ephemeral-ca"); r.code != 1 ||
		!strings.Contains(r.stderr, "proxy web: ") || !strings.Contains(r.stderr, "restart with --ca-permit") {
		t.Fatalf("api.test without a permit: exit %d\n%s", r.code, r.stderr)
	}
	ctx := context.Background()
	_, _, c, stop := upInProcess(t, "-c", cfg, "--ephemeral-ca", "--ca-permit", "test")
	info, err := c.CA(ctx)
	stop()
	if err != nil || !slices.Contains(info.Permitted, "test") || !slices.Contains(info.Permitted, "localhost") {
		t.Fatalf("/v1/ca: %+v, %v", info, err)
	}
	_, errb, c, stop := upInProcess(t, "--ephemeral-ca", "--ca-permit", "local", "--ca-allow-real-names")
	info, err = c.CA(ctx)
	stop()
	if err != nil || !slices.Contains(info.Permitted, "local") {
		t.Fatalf("/v1/ca: %+v, %v", info, err)
	}
	if !strings.Contains(errb.String(), "warning: this CA can sign certificates for local and its subdomains\n") {
		t.Fatalf("no warning:\n%s", errb.String())
	}
}

// TestReportCAEphemeralExpiry: the 30-day warning applies to an
// ephemeral CA too.
func TestReportCAEphemeralExpiry(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	src, err := localca.NewEphemeral(localca.CreateOptions{ValidFor: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var logs, out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := &rules.Config{Version: 1}
	cfg.ApplyDefaults()
	in, err := boot(context.Background(), bootOptions{cfg: cfg, listen: "127.0.0.1:0", token: strings.Repeat("r", 43), logger: logger, ca: src})
	if err != nil {
		t.Fatal(err)
	}
	defer in.close()
	reportCA(&out, in, logger, true)
	info, _ := src.Info()
	if out.String() != "Local CA: sha256 "+info.SHA256+"\n" || !strings.Contains(logs.String(), "local CA expires in less than 30 days") {
		t.Fatalf("out %q\nlogs:\n%s", out.String(), logs.String())
	}
}

// TestRunEphemeralCA: snag run --ephemeral-ca gives its command
// SNAG_CA_CERT, a fresh temporary file holding only the root of the
// in-memory CA, whether or not the config terminates TLS, and removes it
// when the run ends. Nothing persistent is created and no key is written.
func TestRunEphemeralCA(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp) // os.TempDir on Windows
	t.Setenv(envCACert, "/stale/other-ca/root.pem")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "run", "-c", tlsConfigFile(t, true), "--no-expect", "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, noCAHint) {
		t.Fatalf("no CA: exit %d\n%s", r.code, r.stderr)
	}
	// A failed start removes the temporary root too.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	writeFile(t, bad, "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1, tls: {client: terminate, cert_names: [api.test]}}\n")
	if r := runCLI(t, "run", "--ephemeral-ca", "-c", bad, "--no-expect", "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, "restart with --ca-permit") {
		t.Fatalf("api.test: exit %d\n%s", r.code, r.stderr)
	}
	if left := runCATemps(t, tmp); len(left) != 0 {
		t.Fatalf("a failed start left %v", left)
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "ca")); !os.IsNotExist(err) {
		t.Fatalf("a CA directory appeared: %v", err)
	}
	noPrivateKey(t, home)
	// A persistent CA, even a broken one, is not read.
	persistent := createTestCA(t, 0)
	caDir, _ := localca.DefaultDir()
	if err := os.Chmod(filepath.Join(caDir, "ca-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, terminate := range []bool{true, false} {
		childOut := filepath.Join(t.TempDir(), "child.txt")
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, childOut)
		r := runCLI(t, "run", "--log-level", "info", "--ephemeral-ca", "-c", tlsConfigFile(t, terminate), "--no-expect", "--", self, "-test.run=^$")
		if r.code != 0 || strings.Count(r.stderr, "local CA loaded") != 1 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		b, err := os.ReadFile(childOut)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			k, v, _ := strings.Cut(l, "=")
			got[k] = v
		}
		path := got["ca_cert"]
		if filepath.Dir(filepath.Dir(path)) != tmp || !strings.HasPrefix(filepath.Base(filepath.Dir(path)), "snag-run-") || filepath.Base(path) != "ca.pem" {
			t.Fatalf("terminate %v: SNAG_CA_CERT %q not in %s\n%s", terminate, path, tmp, b)
		}
		src, fp, _ := strings.Cut(got["ca_api"], " ")
		modes, rest, _ := strings.Cut(got["ca_file"], " entries=")
		if src != "ephemeral" || len(fp) != 64 || fp == persistent.SHA256 || rest != "[ca.pem] blocks=1 sha256="+fp || got["error"] != "" || !strings.Contains(r.stderr, "sha256="+fp) ||
			(runtime.GOOS != "windows" && modes != "dir=-rwx------ file=-rw-r--r--") {
			t.Fatalf("terminate %v: child saw\n%s", terminate, b)
		}
		if left := runCATemps(t, tmp); len(left) != 0 {
			t.Fatalf("left behind: %v", left)
		}
	}
	noPrivateKey(t, tmp)
}
