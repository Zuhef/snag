package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/pkg/client"
)

// TestCertFromAPI: export and status --from-api read the CA of the running
// instance named by SNAG_API/SNAG_TOKEN, not the local files: they work
// after the local state dir has moved away, and export writes the same
// bytes a local export of that CA wrote.
func TestCertFromAPI(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	info := createTestCA(t, 0)
	local := mustCLI(t, "cert", "export")
	startInstance(t, "version: 1\n")
	t.Setenv("XDG_STATE_HOME", t.TempDir()) // no local CA from here on
	if r := runCLI(t, "cert", "export"); r.code != 1 {
		t.Fatalf("local export without a CA: exit %d", r.code)
	}
	if got := mustCLI(t, "cert", "export", "--from-api"); got != local || got != info.RootPEM {
		t.Fatalf("export --from-api:\n%s\nlocal:\n%s", got, local)
	}
	colons := ""
	for i := 0; i < 64; i += 2 {
		colons += ":" + strings.ToUpper(info.SHA256[i:i+2])
	}
	out := filepath.Join(t.TempDir(), "ca.pem")
	if r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", colons[1:], "-o", out); r.code != 0 || !strings.Contains(r.stderr, info.SHA256) {
		t.Fatalf("export --from-api -o: exit %d\n%s", r.code, r.stderr)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != info.RootPEM {
		t.Fatalf("exported file: %q %v", b, err)
	}

	st := mustCLI(t, "cert", "status", "--from-api")
	for _, s := range []string{"source:        file\n", "sha256:        " + info.SHA256, "root:          " + info.Path, "permitted:     localhost, 127.0.0.0/8, ::1/128"} {
		if !strings.Contains(st, s) {
			t.Fatalf("status --from-api lacks %q:\n%s", s, st)
		}
	}
	var got client.CAInfo
	if err := json.Unmarshal([]byte(mustCLI(t, "cert", "status", "--from-api", "--json")), &got); err != nil || got.SHA256 != info.SHA256 || got.Source != "file" {
		t.Fatalf("status --from-api --json: %+v %v", got, err)
	}
}

// TestCertFromAPIMismatch: a fingerprint other than the instance's root
// fails with exit 1 and writes nothing: no new file, and an existing file
// keeps its contents.
func TestCertFromAPIMismatch(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	info := createTestCA(t, 0)
	startInstance(t, "version: 1\n")
	wrong := strings.Repeat("ab", 32)
	r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", wrong)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, info.SHA256) || !strings.Contains(r.stderr, "nothing written") {
		t.Fatalf("mismatch to stdout: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	dir := t.TempDir()
	fresh := filepath.Join(dir, "new.pem")
	if r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", wrong, "-o", fresh); r.code != 1 {
		t.Fatalf("mismatch to a new file: exit %d", r.code)
	}
	if _, err := os.Lstat(fresh); !os.IsNotExist(err) {
		t.Fatalf("a file was created: %v", err)
	}
	old := filepath.Join(dir, "old.pem")
	if err := os.WriteFile(old, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", wrong, "-o", old); r.code != 1 {
		t.Fatalf("mismatch to an existing file: exit %d", r.code)
	}
	if b, _ := os.ReadFile(old); string(b) != "keep me" {
		t.Fatalf("existing file changed: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("files left behind: %v", entries)
	}
}

// TestCertFromAPINoCA: an instance without a CA makes export and status
// --from-api exit 1 and say so; JSON still describes it.
func TestCertFromAPINoCA(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, "version: 1\n")
	for _, args := range [][]string{{"cert", "export", "--from-api"}, {"cert", "status", "--from-api"}} {
		r := runCLI(t, args...)
		if r.code != 1 || !strings.Contains(r.stdout+r.stderr, "has no local CA") || strings.Contains(r.stdout, "BEGIN") {
			t.Fatalf("snag %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
		}
	}
	r := runCLI(t, "cert", "status", "--from-api", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &got); r.code != 1 || err != nil || len(got) != 1 || got["source"] != "none" {
		t.Fatalf("status --json: exit %d %s", r.code, r.stdout)
	}
}

// TestCertFromAPIUsage: flag mistakes are usage errors found before any
// API call, and without a reachable instance --from-api fails with 1.
func TestCertFromAPIUsage(t *testing.T) {
	isolateHome(t)
	for _, args := range [][]string{
		{"cert", "export", "--from-api", "--expect-sha256", "xyz"},
		{"cert", "status", "--from-api", "--expect-sha256", strings.Repeat("0", 64)},
		{"cert", "export", "--api", "http://127.0.0.1:1"},
		{"cert", "status", "--api-host", "127.0.0.1:1"},
		{"cert", "init", "--from-api"},
	} {
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %s: exit %d, want 2\nstderr: %s", strings.Join(args, " "), r.code, r.stderr)
		}
	}
	t.Setenv(client.EnvAPI, "http://127.0.0.1:1")
	t.Setenv(client.EnvToken, "t0123456789abcdef0123456789abcdef")
	if r := runCLI(t, "cert", "export", "--from-api"); r.code != 1 {
		t.Fatalf("unreachable API: exit %d\n%s", r.code, r.stderr)
	}
}

// TestCertFromAPIHostile: answers that are not one well-formed root with
// its own fingerprint are refused by export without writing anything, and
// status prints remote text without control characters.
func TestCertFromAPIHostile(t *testing.T) {
	isolateHome(t)
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	good, _ := src.Info()
	other, _ := localca.NewEphemeral(localca.CreateOptions{})
	oi, _ := other.Info()
	var answer atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ca" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(answer.Load())
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, "t0123456789abcdef0123456789abcdef")
	out := filepath.Join(t.TempDir(), "ca.pem")
	for name, a := range map[string]localca.Info{
		"two roots":    {Source: "ephemeral", RootPEM: good.RootPEM + oi.RootPEM, SHA256: good.SHA256},
		"wrong sha256": {Source: "ephemeral", RootPEM: oi.RootPEM, SHA256: good.SHA256},
		"no sha256":    {Source: "ephemeral", RootPEM: good.RootPEM},
		"load error":   {Source: "file", RootPEM: good.RootPEM, SHA256: good.SHA256, Error: "bad\x1b[2J"},
	} {
		answer.Store(a)
		r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", good.SHA256, "-o", out)
		if r.code != 1 || strings.Contains(r.stderr, "\x1b") || strings.Contains(r.stderr, "<nil>") {
			t.Errorf("%s: exit %d\n%q", name, r.code, r.stderr)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatalf("%s: a file was written", name)
		}
	}
	// White space around the one certificate is accepted, but what is
	// written is the certificate's canonical PEM, not the padding.
	answer.Store(localca.Info{Source: "ephemeral", RootPEM: "\u0085 \r\v\f" + good.RootPEM + "\r\n\u2028", SHA256: good.SHA256})
	if r := runCLI(t, "cert", "export", "--from-api", "--expect-sha256", good.SHA256, "-o", out); r.code != 0 {
		t.Fatalf("padded root: exit %d\n%s", r.code, r.stderr)
	}
	if got, _ := os.ReadFile(out); string(got) != good.RootPEM {
		t.Fatalf("padded root: wrote %q", got)
	}
	if r := runCLI(t, "cert", "export", "--from-api"); r.code != 0 || r.stdout != good.RootPEM {
		t.Fatalf("padded root to stdout: exit %d\n%q", r.code, r.stdout)
	}
	answer.Store(localca.Info{Source: "ephemeral", RootPEM: good.RootPEM, SHA256: good.SHA256 + "\x1b[31m",
		Permitted: []string{"localhost\x07", "evil\r\n  sha256:        00"}, IssuerSHA256: "\x1b]0;x\x07", Subject: "CN=\x1b[1m"})
	r := runCLI(t, "cert", "status", "--from-api")
	if r.code != 0 || strings.ContainsAny(r.stdout, "\x1b\x07\r") || strings.Contains(r.stdout, "\n  sha256:        00") {
		t.Fatalf("status --from-api: exit %d\n%s", r.code, r.stdout)
	}
}
