//go:build unix

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/localca"
)

// certEnv isolates the state directory and collects every output of the
// snag cert commands run through it, so the test can check at the end
// that the private key never appeared in any of them.
type certEnv struct {
	t     *testing.T
	state string // $XDG_STATE_HOME/snag
	dir   string // the CA dir
	outs  []string
}

func newCertEnv(t *testing.T) *certEnv {
	t.Helper()
	home := isolateHome(t)
	state := filepath.Join(home, "snag")
	return &certEnv{t: t, state: state, dir: filepath.Join(state, "ca")}
}

func (e *certEnv) run(stdin string, args ...string) result {
	e.t.Helper()
	r := runCLIInput(e.t, stdin, append([]string{"cert"}, args...)...)
	e.outs = append(e.outs, r.stdout, r.stderr)
	return r
}

// want runs snag cert args and fails unless it exits code.
func (e *certEnv) want(code int, args ...string) result {
	e.t.Helper()
	r := e.run("", args...)
	if r.code != code {
		e.t.Fatalf("snag cert %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, code, r.stdout, r.stderr)
	}
	return r
}

// status returns the CA's Info as snag cert status --json prints it.
func (e *certEnv) status() localca.Info {
	e.t.Helper()
	r := e.run("", "status", "--json")
	var info localca.Info
	if err := json.Unmarshal([]byte(r.stdout), &info); err != nil {
		e.t.Fatalf("status --json: %v\n%s", err, r.stdout)
	}
	return info
}

// keySecrets returns the ways the CA's private key could show up in
// output: the PEM body (whole and per line) and the scalar in hex.
func keySecrets(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := k.(*ecdsa.PrivateKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "-----") {
			lines = append(lines, l)
		}
	}
	return append(lines, strings.Join(lines, ""), hex.EncodeToString(scalar), strings.ToUpper(hex.EncodeToString(scalar)), "PRIVATE KEY")
}

// noKey fails if any secret appears in any output, newlines removed.
func noKey(t *testing.T, secrets, outs []string) {
	t.Helper()
	for _, o := range outs {
		flat := strings.ReplaceAll(o, "\n", "")
		for _, s := range secrets {
			if strings.Contains(o, s) || strings.Contains(flat, s) {
				t.Fatalf("output contains key material %q:\n%s", s, o)
			}
		}
	}
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// The whole life of a CA: status and rm with nothing, init, init again,
// status, export, ensure, init --force, rm.
func TestCertLifecycle(t *testing.T) {
	e := newCertEnv(t)
	setUmask(t, 0o022)

	r := e.want(1, "status")
	if !strings.Contains(r.stdout, "no local CA in "+e.dir) {
		t.Errorf("status without a CA:\n%s", r.stdout)
	}
	if info := e.status(); info.Source != "none" {
		t.Errorf("status --json without a CA: %+v", info)
	}
	if r := e.want(1, "rm", "--yes"); !strings.Contains(r.stderr, "no local CA in "+e.dir) {
		t.Errorf("rm without a CA: %s", r.stderr)
	}
	if r := e.want(1, "export"); r.stdout != "" || !strings.Contains(r.stderr, "no local CA") {
		t.Errorf("export without a CA: %+v", r)
	}

	r = e.want(0, "init")
	info := e.status()
	if info.Source != "file" || len(info.SHA256) != 64 || info.Error != "" {
		t.Fatalf("status after init: %+v", info)
	}
	flat := strings.Join(strings.Fields(r.stdout), " ")
	for _, want := range []string{
		filepath.Join(e.dir, "root.pem"), info.SHA256, "localhost, 127.0.0.0/8, ::1/128", info.NotAfter.UTC().Format(time.RFC3339),
		`snag does not install this certificate anywhere. Trust it per application (recommended) or system-wide: see "snag cert export --help" and the README section Trusting the local CA.`,
		"curl --cacert snag-ca.pem", "update-ca-certificates",
		"Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root. Do not sync or back up " + e.dir + ".",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("init output lacks %q:\n%s", want, r.stdout)
		}
	}
	if m := modeOf(t, e.dir); m != 0o700 {
		t.Errorf("CA dir mode %v", m)
	}
	for _, f := range []string{"root.pem", "ca.pem", "ca-key.pem"} {
		if m := modeOf(t, filepath.Join(e.dir, f)); m != 0o600 {
			t.Errorf("%s mode %v", f, m)
		}
	}
	secrets := keySecrets(t, e.dir)
	rootPEM, err := os.ReadFile(filepath.Join(e.dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}

	if r := e.want(1, "init"); !strings.Contains(r.stderr, "a local CA already exists in "+e.dir+"; use --force to replace it") {
		t.Errorf("second init: %s", r.stderr)
	}
	if e.status().SHA256 != info.SHA256 {
		t.Fatal("second init without --force replaced the CA")
	}

	r = e.want(0, "status")
	for _, want := range []string{info.SHA256, info.IssuerSHA256, filepath.Join(e.dir, "root.pem"), "localhost, 127.0.0.0/8, ::1/128"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}

	// export: stdout, a new file (0644 minus the umask), a replaced file
	// keeps its mode, and the fingerprint check.
	if r := e.want(0, "export"); r.stdout != string(rootPEM) || r.stdout != info.RootPEM {
		t.Errorf("export printed:\n%s", r.stdout)
	}
	out := filepath.Join(t.TempDir(), "snag-ca.pem")
	if r := e.want(0, "export", "-o", out, "--expect-sha256", strings.ToUpper(info.SHA256)); r.stdout != "" || !strings.Contains(r.stderr, out) {
		t.Errorf("export -o: %+v", r)
	}
	if b, _ := os.ReadFile(out); string(b) != string(rootPEM) {
		t.Errorf("export -o wrote:\n%s", b)
	}
	if m := modeOf(t, out); m != 0o644 {
		t.Errorf("new export file mode %v, want 0644", m)
	}
	e.outs = append(e.outs, string(rootPEM))
	if err := os.Chmod(out, 0o600); err != nil {
		t.Fatal(err)
	}
	e.want(0, "export", "-o", out)
	if m := modeOf(t, out); m != 0o600 {
		t.Errorf("replaced export file mode %v, want 0600 kept", m)
	}
	wrong := strings.Repeat("ab", 32)
	if err := os.WriteFile(out, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(filepath.Dir(out), "fresh.pem")
	for _, target := range []string{out, fresh, "-"} {
		r := e.want(1, "export", "-o", target, "--expect-sha256", wrong)
		if r.stdout != "" || !strings.Contains(r.stderr, "not the expected "+wrong) {
			t.Errorf("export -o %s with a wrong fingerprint: %+v", target, r)
		}
	}
	if b, _ := os.ReadFile(out); string(b) != "old\n" {
		t.Errorf("a fingerprint mismatch changed the file: %q", b)
	}
	if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 1 {
		t.Errorf("a fingerprint mismatch left files: %v", entries)
	}

	// ensure against the existing CA never rotates it.
	for _, args := range [][]string{
		{"ensure"}, {"ensure", "--permit", "LOCALHOST"}, {"ensure", "--permit", "api.localhost"},
		{"ensure", "--permit", "127.0.0.1"}, {"ensure", "--permit", "127.1.0.0/16"}, {"ensure", "--permit", "::1"},
	} {
		if r := e.want(0, args...); !strings.Contains(r.stdout, info.SHA256) {
			t.Errorf("snag cert %s: %s", strings.Join(args, " "), r.stdout)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"ensure", "--permit", "test"}, `does not permit --permit "test"`},
		{[]string{"ensure", "--permit", "10.0.0.0/8", "--allow-real-names"}, `does not permit --permit "10.0.0.0/8"`},
		{[]string{"ensure", "--min-remaining", "9000h", "--valid-for", "10000h"}, "sooner than --min-remaining 9000h"},
		{[]string{"ensure", "--permit", "local"}, `--permit "local": refusing a name that real hosts use`},
		{[]string{"init", "--force", "--permit", "local"}, "Pass --allow-real-names to accept the risk."},
		{[]string{"init", "--force", "--valid-for", "1h"}, "--valid-for: CA lifetime must be between 24h and 43800h"},
		{[]string{"init", "--force", "--valid-for", "0"}, "--valid-for: CA lifetime must be between 24h and 43800h"},
		{[]string{"init", "--permit", "10.0.0.0/8", "--allow-real-names"}, "a local CA already exists"},
	} {
		r := e.want(1, tc.args...)
		if !strings.Contains(r.stderr, tc.want) {
			t.Errorf("snag cert %s: stderr %s, want %q", strings.Join(tc.args, " "), r.stderr, tc.want)
		}
		// No CA was created, so nothing warns about what it can sign.
		if strings.Contains(r.stderr, "this CA can sign") {
			t.Errorf("snag cert %s warns about a CA it did not create: %s", strings.Join(tc.args, " "), r.stderr)
		}
	}
	if e.status().SHA256 != info.SHA256 {
		t.Fatal("a failed ensure or init replaced the CA")
	}

	// init --force rotates and says what happens to the old root.
	r = e.want(0, "init", "--force", "--permit", "Example", "--permit", "10.0.0.0/8", "--allow-real-names")
	rotated := e.status()
	if rotated.SHA256 == info.SHA256 {
		t.Fatal("init --force kept the CA")
	}
	flat = strings.Join(strings.Fields(r.stdout+r.stderr), " ")
	for _, want := range []string{
		"The old root (sha256 " + info.SHA256 + ") stays trusted wherever you added it",
		"running snag instances switch to the new CA at each proxy's next handshake (checked at most once a minute); proxies whose names it no longer permits keep their current certificate (at most 7 days) and report the problem in status",
		"warning: this CA can sign certificates for addresses in 10.0.0.0/8",
		rotated.SHA256, "localhost, example, 127.0.0.0/8, ::1/128, 10.0.0.0/8",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("init --force output lacks %q:\n%s%s", want, r.stdout, r.stderr)
		}
	}
	// The untrust commands name the old root, read before it was replaced.
	oldCN := strings.TrimPrefix(strings.Split(info.Subject, ",")[0], "CN=")
	newCN := strings.TrimPrefix(strings.Split(rotated.Subject, ",")[0], "CN=")
	if !strings.Contains(r.stdout, `delstore Root "`+oldCN+`"`) || strings.Contains(r.stdout, `delstore Root "`+newCN+`"`) {
		t.Errorf("init --force untrust commands do not name the old root %q only:\n%s", oldCN, r.stdout)
	}
	secrets = append(secrets, keySecrets(t, e.dir)...)
	for _, args := range [][]string{
		{"ensure", "--permit", "WWW.EXAMPLE"}, {"ensure", "--permit", "10.1.0.0/16", "--allow-real-names"},
		{"ensure", "--permit", "10.2.3.4", "--allow-real-names"}, {"ensure", "--permit", "example", "--permit", "127.0.0.2"},
	} {
		if r := e.want(0, args...); !strings.Contains(r.stdout, rotated.SHA256) {
			t.Errorf("snag cert %s: %s", strings.Join(args, " "), r.stdout)
		}
	}
	if r := e.want(1, "ensure", "--permit", "11.0.0.0/8", "--allow-real-names"); !strings.Contains(r.stderr, "never replaces a CA") {
		t.Errorf("ensure outside the CA: %s", r.stderr)
	}

	// rm: confirmation, then removal with the untrust steps.
	if r := e.want(2, "rm"); !strings.Contains(r.stderr, "--yes") {
		t.Errorf("rm without --yes on a non-terminal stdin: %s", r.stderr)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	var nullOut, nullErr strings.Builder
	if code := execute(t.Context(), []string{"cert", "rm"}, null, &nullOut, &nullErr); code != codeUsage || !strings.Contains(nullErr.String(), "--yes") {
		t.Errorf("rm with stdin from %s: exit %d %s", os.DevNull, code, nullErr.String())
	}
	e.outs = append(e.outs, nullOut.String(), nullErr.String())
	if _, err := os.Stat(e.dir); err != nil {
		t.Fatalf("rm without --yes removed the CA: %v", err)
	}
	r = e.want(0, "rm", "--yes")
	flat = strings.Join(strings.Fields(r.stdout), " ")
	cn := strings.TrimPrefix(strings.Split(rotated.Subject, ",")[0], "CN=")
	for _, want := range []string{
		"Removed the local CA (sha256 " + rotated.SHA256 + ")",
		"running snag instances stop issuing certificates at each proxy's next handshake (checked at most once a minute); certificates already issued stay valid for at most 7 days; restart snag to stop serving them now",
		"update-ca-certificates --fresh", `certutil -user -delstore Root "` + cn + `"`,
		"Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root;",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("rm output lacks %q:\n%s", want, r.stdout)
		}
	}
	// Fedora/RHEL's removal reads the copy, so deleting copies comes last.
	if f, d := strings.Index(r.stdout, "trust anchor --remove"), strings.Index(r.stdout, "delete your copies"); f < 0 || d < f {
		t.Errorf("rm tells to delete the copies before the removal that needs one:\n%s", r.stdout)
	}
	if _, err := os.Lstat(e.dir); !os.IsNotExist(err) {
		t.Errorf("CA dir after rm: %v", err)
	}
	e.want(1, "rm", "--yes")
	e.want(1, "status")
	noKey(t, secrets, e.outs)
}

// With no CA, ensure creates one exactly as init does.
func TestCertEnsureCreates(t *testing.T) {
	e := newCertEnv(t)
	if r := e.want(1, "ensure", "--permit", "home.arpa"); !strings.Contains(r.stderr, "Pass --allow-real-names") {
		t.Errorf("ensure with a real name: %s", r.stderr)
	}
	if _, err := os.Lstat(e.dir); !os.IsNotExist(err) {
		t.Fatal("a refused ensure created a CA dir")
	}
	r := e.want(0, "ensure", "--permit", "test", "--valid-for", "48h", "--min-remaining", "24h")
	if !strings.Contains(r.stdout, "Created the local CA") || !strings.Contains(r.stdout, "snag does not install this certificate anywhere") {
		t.Errorf("ensure without a CA:\n%s", r.stdout)
	}
	info := e.status()
	if left := time.Until(info.NotAfter); left < 47*time.Hour || left > 48*time.Hour {
		t.Errorf("CA lifetime %v, want 48h", left)
	}
	e.want(0, "ensure", "--permit", "test", "--min-remaining", "24h")
	e.want(1, "ensure", "--permit", "test") // default --min-remaining 720h
	if e.status().SHA256 != info.SHA256 {
		t.Fatal("ensure replaced the CA")
	}
	noKey(t, keySecrets(t, e.dir), e.outs)
}

// A CA that does not load (here a key that does not match the
// intermediate) fails status, ensure and export, and ensure leaves it.
func TestCertBrokenCA(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	secrets := keySecrets(t, e.dir)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(e.dir, "ca-key.pem")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, keySecrets(t, e.dir)...)
	r := e.want(1, "status")
	if !strings.Contains(r.stdout, "error:") || !strings.Contains(r.stdout, "ca-key.pem") {
		t.Errorf("status of a broken CA:\n%s", r.stdout)
	}
	if info := e.status(); info.Error == "" {
		t.Errorf("status --json of a broken CA: %+v", info)
	}
	if r := e.want(1, "ensure"); !strings.Contains(r.stderr, "does not load") || !strings.Contains(r.stderr, "never replaces a CA") {
		t.Errorf("ensure of a broken CA: %s", r.stderr)
	}
	if r := e.want(1, "export"); r.stdout != "" || !strings.Contains(r.stderr, "does not load") {
		t.Errorf("export of a broken CA: %+v", r)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := e.want(1, "status"); !strings.Contains(r.stdout, "chmod 600") {
		t.Errorf("status of a readable key:\n%s", r.stdout)
	}
	e.want(0, "rm", "--yes") // a bad mode never keeps the key on disk
	if _, err := os.Lstat(e.dir); !os.IsNotExist(err) {
		t.Errorf("CA dir after rm: %v", err)
	}
	noKey(t, secrets, e.outs)
}

// Leftover copies of an interrupted init are reported by status, swept by
// init, ensure and rm, and rm with only leftovers exits 0.
func TestCertLeftovers(t *testing.T) {
	e := newCertEnv(t)
	plant := func(name string) string {
		t.Helper()
		p := filepath.Join(e.state, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "ca-key.pem"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := func(p string) {
		t.Helper()
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("leftover %s still there: %v", p, err)
		}
	}

	tmp := plant("ca.tmp-1")
	r := e.want(1, "status")
	if want := "warning: leftover CA copy at " + tmp + " (contains a private key); run snag cert rm or snag cert init to remove it"; !strings.Contains(r.stderr, want) {
		t.Errorf("status with a leftover: %s", r.stderr)
	}
	r = e.run("", "status", "--json")
	var st struct {
		Source    string   `json:"source"`
		Leftovers []string `json:"leftovers"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil || r.code != 1 || st.Source != "none" || len(st.Leftovers) != 1 || st.Leftovers[0] != tmp {
		t.Errorf("status --json with a leftover: exit %d %s (%v)", r.code, r.stdout, err)
	}
	if r := e.want(0, "rm", "--yes"); !strings.Contains(r.stdout, "removed leftover CA copy "+tmp) {
		t.Errorf("rm with only a leftover:\n%s", r.stdout)
	}
	gone(tmp)
	e.want(1, "rm", "--yes")

	prev := plant("ca.prev-2")
	if r := e.want(0, "init"); !strings.Contains(r.stdout, "removed leftover CA copy "+prev) {
		t.Errorf("init with a leftover:\n%s", r.stdout)
	}
	gone(prev)
	prev = plant("ca.prev-3")
	if r := e.want(0, "ensure"); !strings.Contains(r.stdout, "removed leftover CA copy "+prev) {
		t.Errorf("ensure with a leftover:\n%s", r.stdout)
	}
	gone(prev)
	e.want(0, "status")
	noKey(t, keySecrets(t, e.dir), e.outs)
}

// export -o refuses a symbolic link, a FIFO (without waiting for a
// reader), a device and a directory, and writes nothing.
func TestCertExportRefusesSpecialFiles(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	dir := t.TempDir()
	target := filepath.Join(dir, "target.pem")
	if err := os.WriteFile(target, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.pem")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo, os.DevNull, dir} {
		done := make(chan result, 1)
		go func() { done <- runCLI(t, "cert", "export", "-o", p) }()
		select {
		case r := <-done:
			e.outs = append(e.outs, r.stdout, r.stderr)
			if r.code != 1 || !strings.Contains(r.stderr, "not a regular file") {
				t.Errorf("export -o %s: exit %d %s", p, r.code, r.stderr)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("export -o %s blocked", p)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "keep\n" {
		t.Errorf("link target changed: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("files left behind: %v", entries)
	}
	noKey(t, keySecrets(t, e.dir), e.outs)
}

// On a terminal, rm asks first and removes only on an explicit yes.
func TestCertRmConfirm(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	secrets := keySecrets(t, e.dir)
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { stdinIsTerminal = old })
	for _, answer := range []string{"", "n\n", "no\n", "yess\n"} {
		r := e.run(answer, "rm")
		if r.code != 1 || !strings.Contains(r.stderr, "[y/N]") || !strings.Contains(r.stderr, "not removed") {
			t.Errorf("rm answered %q: exit %d %s", answer, r.code, r.stderr)
		}
		if _, err := os.Stat(e.dir); err != nil {
			t.Fatalf("rm answered %q removed the CA", answer)
		}
	}
	if r := e.run("Y\n", "rm"); r.code != 0 || !strings.Contains(r.stdout, "Removed the local CA") {
		t.Errorf("rm answered y: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Lstat(e.dir); !os.IsNotExist(err) {
		t.Errorf("CA dir after a confirmed rm: %v", err)
	}
	noKey(t, secrets, e.outs)
}

// When rm deletes the CA files but then fails (here a stray file keeps the
// directory), it still prints the fingerprint and how to untrust the root,
// because afterwards snag can no longer show them.
func TestCertRmPartial(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	info := e.status()
	secrets := keySecrets(t, e.dir)
	if err := os.WriteFile(filepath.Join(e.dir, "root.pem~"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.want(1, "rm", "--yes")
	flat := strings.Join(strings.Fields(r.stdout), " ")
	cn := strings.TrimPrefix(strings.Split(info.Subject, ",")[0], "CN=")
	for _, want := range []string{
		"(sha256 " + info.SHA256 + ")", `certutil -user -delstore Root "` + cn + `"`, "update-ca-certificates --fresh",
		"running snag instances stop issuing certificates",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("partial rm output lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.Contains(r.stderr, "not the directory") {
		t.Errorf("partial rm error: %s", r.stderr)
	}
	e.want(1, "rm", "--yes")
	noKey(t, secrets, e.outs)
}

// A refusal before anything is deleted prints no untrust steps.
func TestCertRmRefusedPrintsNothing(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	secrets := keySecrets(t, e.dir)
	key := filepath.Join(e.dir, "ca-key.pem")
	moved := filepath.Join(t.TempDir(), "key.pem")
	if err := os.Rename(key, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, key); err != nil {
		t.Fatal(err)
	}
	r := e.want(1, "rm", "--yes")
	if strings.Contains(r.stdout, "Remove the root") || !strings.Contains(r.stderr, "symlink") {
		t.Errorf("refused rm:\nstdout: %s\nstderr: %s", r.stdout, r.stderr)
	}
	noKey(t, secrets, e.outs)
}

// The untrust commands name the root only with a name snag makes: from
// root.pem, else from ca.pem's issuer, else none at all.
func TestCertUntrustName(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	secrets := keySecrets(t, e.dir)
	info := e.status()
	cn := strings.TrimPrefix(strings.Split(info.Subject, ",")[0], "CN=")
	if !strings.HasPrefix(cn, "snag local CA ") {
		t.Fatalf("subject %q", info.Subject)
	}
	// A root.pem whose name would run shell code if pasted.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evil := `x" ; touch pwned ; echo "$(id)` + "`id`"
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: evil}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(e.dir, "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.want(0, "rm", "--yes")
	if strings.Contains(r.stdout, "pwned") || strings.Contains(r.stdout, "$(") || strings.Contains(r.stdout, "`") {
		t.Errorf("rm printed the planted name:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, `certutil -user -delstore Root "`+cn+`"`) {
		t.Errorf("rm did not take the name from ca.pem:\n%s", r.stdout)
	}

	// Without root.pem the name comes from ca.pem; without both it is unknown.
	e.want(0, "init")
	secrets = append(secrets, keySecrets(t, e.dir)...)
	cn = strings.TrimPrefix(strings.Split(e.status().Subject, ",")[0], "CN=")
	if err := os.Remove(filepath.Join(e.dir, "root.pem")); err != nil {
		t.Fatal(err)
	}
	if r := e.want(0, "rm", "--yes"); !strings.Contains(r.stdout, `-c "`+cn+`"`) {
		t.Errorf("rm without root.pem:\n%s", r.stdout)
	}
	e.want(0, "init")
	secrets = append(secrets, keySecrets(t, e.dir)...)
	for _, f := range []string{"root.pem", "ca.pem"} {
		if err := os.Remove(filepath.Join(e.dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	r = e.want(0, "rm", "--yes")
	if strings.Contains(r.stdout, "certutil -user -delstore") || !strings.Contains(r.stdout, `starts with "snag local CA"`) {
		t.Errorf("rm without root.pem and ca.pem:\n%s", r.stdout)
	}
	noKey(t, secrets, e.outs)
}

// ensure checks --min-remaining against --valid-for only when it would
// create a CA, and states a bad --valid-for as init does.
func TestCertEnsureLifetimeFlags(t *testing.T) {
	e := newCertEnv(t)
	for _, v := range []string{"1h", "0", "-5h", "50000h"} {
		if r := e.want(1, "ensure", "--valid-for", v); !strings.Contains(r.stderr, "--valid-for: CA lifetime must be between 24h and 43800h") {
			t.Errorf("ensure --valid-for %s: %s", v, r.stderr)
		}
	}
	e.want(0, "init", "--valid-for", "43800h")
	e.want(0, "ensure", "--min-remaining", "9000h")
	if r := e.want(1, "ensure", "--valid-for", "1h"); !strings.Contains(r.stderr, "--valid-for: CA lifetime") {
		t.Errorf("ensure --valid-for 1h with a CA: %s", r.stderr)
	}
	noKey(t, keySecrets(t, e.dir), e.outs)
}

// A CA dir without CA files is not a CA, whatever its mode: rm with only
// a leftover beside it reports the leftover and no untrust steps.
func TestCertRmEmptyDirWithLeftover(t *testing.T) {
	e := newCertEnv(t)
	for _, d := range []string{e.dir, filepath.Join(e.state, "ca.tmp-1")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(e.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.dir, 0o777); err != nil {
		t.Fatal(err)
	}
	r := e.want(0, "rm", "--yes")
	if !strings.Contains(r.stdout, "removed leftover CA copy") || !strings.Contains(r.stdout, "removed only the leftover copies") ||
		strings.Contains(r.stdout, "Removed the local CA") || strings.Contains(r.stdout, "Remove the root") {
		t.Errorf("rm of an empty CA dir with a leftover:\n%s", r.stdout)
	}
}

// status --json escapes C1 controls and bidi overrides in the user's own
// paths, as every other JSON the CLI prints does.
func TestCertStatusJSONEscapesControls(t *testing.T) {
	e := newCertEnv(t)
	if err := os.MkdirAll(filepath.Join(e.state, "ca.tmp-\u009b‮x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.state, 0o700); err != nil {
		t.Fatal(err)
	}
	r := e.want(1, "status", "--json")
	if strings.ContainsAny(r.stdout, "\u009b‮") {
		t.Errorf("raw control characters in status --json: %q", r.stdout)
	}
	var st struct{ Leftovers []string }
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil || len(st.Leftovers) != 1 || !strings.HasSuffix(st.Leftovers[0], "ca.tmp-\u009b‮x") {
		t.Errorf("status --json: %v %q", err, r.stdout)
	}
}

// When rm deletes the key but a CA file it may not remove stays (here a
// FIFO at ca.pem), it says only part of the CA went, still prints how to
// untrust the root and fails; a second rm has no root left to describe.
func TestCertRmPartFIFO(t *testing.T) {
	e := newCertEnv(t)
	e.want(0, "init")
	info := e.status()
	secrets := keySecrets(t, e.dir)
	ca := filepath.Join(e.dir, "ca.pem")
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(ca, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan result, 1)
	go func() { done <- e.run("", "rm", "--yes") }()
	var r result
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("rm blocked on a FIFO")
	}
	if r.code != 1 || !strings.Contains(r.stdout, "Removed part of the local CA (sha256 "+info.SHA256+")") ||
		!strings.Contains(r.stdout, "Remove the root from everywhere") || !strings.Contains(r.stderr, "not a regular file") {
		t.Errorf("rm with a FIFO at ca.pem: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Lstat(filepath.Join(e.dir, "ca-key.pem")); !os.IsNotExist(err) {
		t.Errorf("key left behind: %v", err)
	}
	if r := e.want(1, "rm", "--yes"); strings.Contains(r.stdout, "Remove the root") {
		t.Errorf("second rm printed untrust steps:\n%s", r.stdout)
	}
	noKey(t, secrets, e.outs)
}

// An empty CA dir, whatever its mode, holds no CA: init --force prints no
// old root to untrust, and ensure still checks --min-remaining against
// the lifetime of the CA it would create.
func TestCertEmptyDirIsNoCA(t *testing.T) {
	e := newCertEnv(t)
	empty := func() {
		if err := os.MkdirAll(e.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.state, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.dir, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	empty()
	if r := e.want(2, "ensure", "--valid-for", "720h", "--min-remaining", "720h"); !strings.Contains(r.stderr, "must be shorter than --valid-for") {
		t.Errorf("ensure on an empty CA dir: %s", r.stderr)
	}
	// Without --yes rm deletes nothing it did not ask about, not even an
	// empty dir.
	if r := e.want(1, "rm"); !strings.Contains(r.stderr, "nothing to remove") {
		t.Errorf("rm on an empty CA dir: %s", r.stderr)
	}
	if _, err := os.Lstat(e.dir); err != nil {
		t.Errorf("rm without --yes removed the empty CA dir: %v", err)
	}
	r := e.want(0, "init", "--force")
	if strings.Contains(r.stdout, "old root") || strings.Contains(r.stdout, "Remove the root") {
		t.Errorf("init --force over an empty CA dir:\n%s", r.stdout)
	}
	secrets := keySecrets(t, e.dir)
	// A regular file where the CA dir belongs holds no CA files either.
	if err := os.RemoveAll(e.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.dir, []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.want(1, "rm"); !strings.Contains(r.stderr, "nothing to remove") {
		t.Errorf("rm on a regular file at the CA dir: %s", r.stderr)
	}
	r = e.run("", "init", "--force")
	if strings.Contains(r.stdout, "old root") || strings.Contains(r.stdout, "Remove the root") || strings.Contains(r.stdout, "switch to the new CA") {
		t.Errorf("init --force over a regular file at the CA dir: exit %d\n%s", r.code, r.stdout)
	}
	noKey(t, secrets, e.outs)
	if r.code == 0 {
		noKey(t, keySecrets(t, e.dir), e.outs)
	}
}

// rm without --yes on a non-terminal stdin never deletes a CA, even one
// that init creates while rm runs.
func TestCertRmRaceWithInitNeedsYes(t *testing.T) {
	e := newCertEnv(t)
	for i := range 200 {
		if err := os.RemoveAll(e.dir); err != nil {
			t.Fatal(err)
		}
		done := make(chan result, 1)
		go func() { done <- runCLIInput(t, "", "cert", "init") }()
		rm := runCLIInput(t, "", "cert", "rm")
		in := <-done
		if in.code != 0 {
			t.Fatalf("iteration %d: init exit %d: %s", i, in.code, in.stderr)
		}
		if rm.code == 0 {
			t.Fatalf("iteration %d: rm without --yes exited 0:\n%s%s", i, rm.stdout, rm.stderr)
		}
		if _, err := os.Lstat(filepath.Join(e.dir, "ca-key.pem")); err != nil {
			t.Fatalf("iteration %d: rm without --yes deleted the CA init created: %v\nrm: %s%s", i, err, rm.stdout, rm.stderr)
		}
	}
}
