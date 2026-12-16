package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/skill"
)

// fence is one fenced block of a Markdown file.
type fence struct {
	tag   string
	lines []string
}

// fences returns the fenced blocks of md.
func fences(md string) []fence {
	var out []fence
	open := false
	for _, l := range strings.Split(md, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "```") {
			if !open {
				out = append(out, fence{tag: strings.TrimSpace(t[3:])})
			}
			open = !open
			continue
		}
		if open {
			out[len(out)-1].lines = append(out[len(out)-1].lines, l)
		}
	}
	return out
}

// shLines returns the command lines of the sh blocks of md, without blank
// lines and comments.
func shLines(md string) []string {
	var out []string
	for _, f := range fences(md) {
		if f.tag != "sh" {
			continue
		}
		for _, l := range f.lines {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
	}
	return out
}

var envAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// snagArgs returns the arguments after "snag" of a command line, skipping
// leading NAME=value assignments and a "docker compose exec snag" prefix.
// Known limit: splits on spaces, no shell quoting; upgrade if the file quotes arguments.
func snagArgs(line string) ([]string, error) {
	w := strings.Fields(line)
	for len(w) > 0 && envAssign.MatchString(w[0]) {
		w = w[1:]
	}
	if len(w) >= 4 && strings.Join(w[:4], " ") == "docker compose exec snag" {
		w = w[4:]
	}
	if len(w) == 0 || w[0] != "snag" {
		return nil, fmt.Errorf("%q does not run snag", line)
	}
	return w[1:], nil
}

// hasFlag reports whether args set --name before a bare "--".
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--"+name || strings.HasPrefix(a, "--"+name+"=") {
			return true
		}
	}
	return false
}

// hasPrefix reports whether args start with the words of p.
func hasPrefix(args []string, p ...string) bool {
	return len(args) >= len(p) && strings.Join(args[:len(p)], " ") == strings.Join(p, " ")
}

// checkCommand fails when line is not a snag command line that the
// command tree accepts: unknown command, subcommand or flag.
func checkCommand(line string) error {
	args, err := snagArgs(line)
	if err != nil {
		return err
	}
	root := newRootCmd()
	cmd, rest, err := root.Find(args)
	if err != nil {
		return fmt.Errorf("%q: %w", line, err)
	}
	if cmd == root {
		return fmt.Errorf("%q: unknown command", line)
	}
	for _, a := range rest {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "--") {
			continue
		}
		name, _, _ := strings.Cut(a[2:], "=")
		if cmd.Flags().Lookup(name) == nil && cmd.InheritedFlags().Lookup(name) == nil {
			return fmt.Errorf("%q: %s has no flag --%s", line, cmd.CommandPath(), name)
		}
	}
	// Leftover words such as a mistyped subcommand fail the command's own
	// argument check.
	if err := cmd.ParseFlags(rest); err != nil {
		return fmt.Errorf("%q: %w", line, err)
	}
	if err := cmd.ValidateArgs(cmd.Flags().Args()); err != nil {
		return fmt.Errorf("%q: %w", line, err)
	}
	return nil
}

// checkTTL returns the lines that add a rule without --ttl or put --ttl on
// an emergency stop.
func checkTTL(lines []string) []string {
	var probs []string
	for _, l := range lines {
		args, err := snagArgs(l)
		if err != nil {
			continue
		}
		adds := hasPrefix(args, "rule", "add") || hasPrefix(args, "preset", "apply")
		if adds && !hasFlag(args, "ttl") {
			probs = append(probs, "no --ttl: "+l)
		}
		if hasPrefix(args, "panic", "on") && hasFlag(args, "ttl") {
			probs = append(probs, "--ttl on panic on: "+l)
		}
	}
	return probs
}

// checkUnsafe returns the fenced lines that open the API to the network or
// leak the token, and the snag up lines without --no-ui.
func checkUnsafe(md string) []string {
	var probs []string
	for _, f := range fences(md) {
		for _, l := range f.lines {
			for _, bad := range []string{"--allow-remote-api", "allow_remote: true", "auth?t="} {
				if strings.Contains(l, bad) {
					probs = append(probs, bad+": "+l)
				}
			}
		}
	}
	for _, l := range shLines(md) {
		if args, err := snagArgs(l); err == nil && hasPrefix(args, "up") && !hasFlag(args, "no-ui") {
			probs = append(probs, "snag up without --no-ui: "+l)
		}
	}
	return probs
}

func TestSkillCommandsExist(t *testing.T) {
	// Only sh fences are checked, so an untagged fence would escape the checks.
	for _, f := range fences(string(skill.Content())) {
		if f.tag != "sh" && f.tag != "yaml" {
			t.Errorf("fence tagged %q: use sh or yaml", f.tag)
		}
	}
	lines := shLines(string(skill.Content()))
	if len(lines) == 0 {
		t.Fatal("no sh command lines in SKILL.md")
	}
	for _, l := range lines {
		if err := checkCommand(l); err != nil {
			t.Error(err)
		}
	}
}

func TestSkillCommandsExistCatchesBadSamples(t *testing.T) {
	for _, good := range []string{
		"snag rule add --name t-a --proxy api --action delay.ms=1 --ttl=10m",
		"SNAG_API=http://127.0.0.1:1 snag rule ls",
		"docker compose exec snag snag rule ls",
		"snag run -c ci.yaml -- go test --whatever ./...",
		"snag rule ls --log-level debug",
	} {
		if err := checkCommand(good); err != nil {
			t.Errorf("good line rejected: %v", err)
		}
	}
	for _, bad := range []string{
		"snag nope",
		"snag rule frobnicate",
		"snag rule add --bogus 1 --ttl 10m",
		"snag rule add --bogus=1",
		"snag log --json --rule x --limitt 20",
		"go test ./...",
		"docker compose exec app snag rule ls",
	} {
		if err := checkCommand(bad); err == nil {
			t.Errorf("not caught: %q", bad)
		}
	}
}

func TestSkillUsesTTL(t *testing.T) {
	for _, p := range checkTTL(shLines(string(skill.Content()))) {
		t.Error(p)
	}
}

func TestSkillUsesTTLCatchesBadSamples(t *testing.T) {
	for _, tc := range []struct {
		md   string
		want int
	}{
		{"```sh\nsnag rule add --name a --proxy p --action delay.ms=1 --ttl 10m\nsnag panic on\n```\n", 0},
		{"```sh\nsnag rule add --name a --proxy p --action delay.ms=1\n```\n", 1},
		{"```sh\nsnag preset apply 3g --proxy p\n```\n", 1},
		{"```sh\nsnag run -c x.yaml -- snag rule add --ttl 1m\nsnag preset apply 3g --proxy p -- --ttl 1m\n```\n", 1},
		{"```sh\nsnag panic on --ttl 30s\n```\n", 1},
		{"```sh\nsnag panic on --ttl=30s\n```\n", 1},
		{"```yaml\nsnag rule add --name a\n```\n", 0},
	} {
		if got := checkTTL(shLines(tc.md)); len(got) != tc.want {
			t.Errorf("%q: %d problems %v, want %d", tc.md, len(got), got, tc.want)
		}
	}
}

func TestSkillNoUnsafe(t *testing.T) {
	for _, p := range checkUnsafe(string(skill.Content())) {
		t.Error(p)
	}
}

func TestSkillNoUnsafeCatchesBadSamples(t *testing.T) {
	for _, tc := range []struct {
		md   string
		want int
	}{
		{"```sh\nsnag up -c snag.yaml --no-ui\n```\nprose --allow-remote-api\n", 0},
		{"```sh\nsnag up -c snag.yaml\n```\n", 1},
		{"```sh\nsnag up --no-ui --allow-remote-api\n```\n", 1},
		{"```yaml\napi:\n  allow_remote: true\n```\n", 1},
		{"```\nhttp://127.0.0.1:8475/?auth?t=abc\n```\n", 1},
	} {
		if got := checkUnsafe(tc.md); len(got) != tc.want {
			t.Errorf("%q: %d problems %v, want %d", tc.md, len(got), got, tc.want)
		}
	}
}

func TestSkillPrint(t *testing.T) {
	isolateHome(t)
	r := runCLI(t, "skill", "print")
	if r.code != 0 || r.stdout != string(skill.Content()) {
		t.Fatalf("exit %d, stdout equal %v, stderr %q", r.code, r.stdout == string(skill.Content()), r.stderr)
	}
}

func TestSkillInstallUsage(t *testing.T) {
	isolateHome(t)
	for _, args := range [][]string{
		{"skill", "install"},
		{"skill", "install", "--dir", ""},
		{"skill", "install", "--dir", t.TempDir(), "extra"},
		{"skill", "install", "--dir"},
	} {
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %q: exit %d, want %d (stderr %q)", args, r.code, codeUsage, r.stderr)
		}
	}
}

// installed is where snag skill install --dir dir writes.
func installed(dir string) string { return filepath.Join(dir, "snag", "SKILL.md") }

func TestSkillInstall(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	r := runCLI(t, "skill", "install", "--dir", dir)
	if r.code != 0 || r.stdout != "installed "+installed(dir)+"\n" {
		t.Fatalf("first install: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	if got, err := os.ReadFile(installed(dir)); err != nil || !bytes.Equal(got, skill.Content()) {
		t.Fatalf("installed file differs (err %v)", err)
	}
	r = runCLI(t, "skill", "install", "--dir", dir)
	if r.code != 0 || r.stdout != "up to date: "+installed(dir)+"\n" {
		t.Fatalf("second install: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "snag"))
	if len(ents) != 1 {
		t.Errorf("snag dir holds %d entries, want 1", len(ents))
	}
}

func TestSkillInstallDifferentFile(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "snag"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("my own notes\n")
	if err := os.WriteFile(installed(dir), old, 0o644); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "skill", "install", "--dir", dir)
	if r.code != 1 || !strings.Contains(r.stderr, installed(dir)+" exists; use --force to replace it") {
		t.Fatalf("without --force: exit %d stderr %q", r.code, r.stderr)
	}
	if got, _ := os.ReadFile(installed(dir)); !bytes.Equal(got, old) {
		t.Fatal("file changed without --force")
	}
	r = runCLI(t, "skill", "install", "--dir", dir, "--force")
	if r.code != 0 || r.stdout != "installed "+installed(dir)+"\n" {
		t.Fatalf("with --force: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	if got, _ := os.ReadFile(installed(dir)); !bytes.Equal(got, skill.Content()) {
		t.Fatal("file not replaced with --force")
	}
}

func TestSkillInstallBadDir(t *testing.T) {
	isolateHome(t)
	tmp := t.TempDir()
	file := filepath.Join(tmp, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(tmp, "missing"), file} {
		if r := runCLI(t, "skill", "install", "--dir", dir, "--force"); r.code != 1 {
			t.Errorf("--dir %s: exit %d, want 1 (stderr %q)", dir, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Error("missing --dir was created")
	}
}

func TestSkillInstallSnagNotDir(t *testing.T) {
	isolateHome(t)
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "snag")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	r := runCLI(t, "skill", "install", "--dir", dir, "--force")
	if r.code != 1 || !strings.Contains(r.stderr, filepath.Join(dir, "snag")+" exists and is not a directory") {
		t.Fatalf("snag symlink: exit %d stderr %q", r.code, r.stderr)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("wrote %d entries outside --dir", len(ents))
	}

	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "snag"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "skill", "install", "--dir", dir); r.code != 1 || !strings.Contains(r.stderr, "exists and is not a directory") {
		t.Fatalf("snag file: exit %d stderr %q", r.code, r.stderr)
	}
}

func TestSkillInstallFileNotRegular(t *testing.T) {
	isolateHome(t)
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "SKILL.md")
	if err := os.WriteFile(outsideFile, skill.Content(), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		target func(dir string) string
	}{
		{"in-root identical", func(dir string) string {
			p := filepath.Join(dir, "same.md")
			if err := os.WriteFile(p, skill.Content(), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"dangling", func(dir string) string { return filepath.Join(dir, "nothing") }},
		{"outside", func(string) string { return outsideFile }},
	} {
		for _, force := range []bool{false, true} {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "snag"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target(dir), installed(dir)); err != nil {
				t.Skipf("symlink: %v", err)
			}
			args := []string{"skill", "install", "--dir", dir}
			if force {
				args = append(args, "--force")
			}
			r := runCLI(t, args...)
			if r.code != 1 || !strings.Contains(r.stderr, "not a regular file") {
				t.Errorf("%s link, force %v: exit %d stdout %q stderr %q", tc.name, force, r.code, r.stdout, r.stderr)
			}
			if fi, err := os.Lstat(installed(dir)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("%s link, force %v: link replaced", tc.name, force)
			}
		}
	}
	if got, _ := os.ReadFile(outsideFile); !bytes.Equal(got, skill.Content()) {
		t.Error("file outside --dir changed")
	}

	dir := t.TempDir()
	if err := os.MkdirAll(installed(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "skill", "install", "--dir", dir, "--force"); r.code != 1 || !strings.Contains(r.stderr, "not a regular file") {
		t.Errorf("directory: exit %d stderr %q", r.code, r.stderr)
	}
}

func TestSkillWriteRemovesTempOnError(t *testing.T) {
	sub := t.TempDir()
	// A non-empty directory at the target makes both the link and the
	// rename fail.
	if err := os.MkdirAll(filepath.Join(sub, "SKILL.md", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, replace := range []bool{false, true} {
		if err := writeSkill(root, "SKILL.md", skill.Content(), replace); err == nil {
			t.Fatalf("replace=%v: writeSkill over a directory succeeded", replace)
		}
		assertNoTemp(t, sub)
	}
}

// A file created after the existence check is kept without --force.
func TestSkillWriteKeepsNewFileWithoutForce(t *testing.T) {
	sub := t.TempDir()
	target := filepath.Join(sub, "SKILL.md")
	if err := os.WriteFile(target, []byte("user file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := writeSkill(root, "SKILL.md", skill.Content(), false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("err = %v, want fs.ErrExist", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "user file\n" {
		t.Fatalf("file replaced: %q", b)
	}
	assertNoTemp(t, sub)
	if err := writeSkill(root, "SKILL.md", skill.Content(), true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); !bytes.Equal(b, skill.Content()) {
		t.Fatal("replace=true did not replace the file")
	}
	assertNoTemp(t, sub)
}

func assertNoTemp(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".SKILL.md-") {
			t.Errorf("temporary file %s left behind", e.Name())
		}
	}
}

func TestSkillInstallHugeFile(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "snag"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(installed(dir))
	if err != nil {
		t.Fatal(err)
	}
	// Sparse: no disk space or write time.
	if err := f.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := filepath.Join("snag", "SKILL.md")
	lfi, err := root.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	n := int64(len(skill.Content())) + 1
	got, err := readExisting(root, name, lfi, n)
	if err != nil || int64(len(got)) != n {
		t.Fatalf("readExisting read %d bytes (err %v), want %d", len(got), err, n)
	}

	if r := runCLI(t, "skill", "install", "--dir", dir); r.code != 1 {
		t.Fatalf("without --force: exit %d stderr %q", r.code, r.stderr)
	}
	if r := runCLI(t, "skill", "install", "--dir", dir, "--force"); r.code != 0 {
		t.Fatalf("with --force: exit %d stderr %q", r.code, r.stderr)
	}
	if got, _ := os.ReadFile(installed(dir)); !bytes.Equal(got, skill.Content()) {
		t.Fatal("huge file not replaced")
	}
}
