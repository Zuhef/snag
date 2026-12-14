package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/har/harcheck"
)

// harRunCfg has an upstream-less http proxy "api" answering /a with "ok"
// and a capture of it. The comment takes runWithExpect's upstream.
const harRunCfg = `# %s
version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    mock:
      routes:
        - {name: a, match: {path: /a}, responses: [{body: ok}]}
captures:
  - {name: c, proxy: api}
`

// harEntries reads the HAR file at path, checks it, and returns its
// entries.
func harEntries(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(b); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var doc struct {
		Log struct {
			Entries []map[string]any `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Log.Entries
}

// TestRunHAR checks snag run --har: the file holds every request of the
// run, also when the command replaced the config, failed or was refused
// bodies; it is created readable by its owner only, holds no query
// secret, and the report describes it and the config's captures.
func TestRunHAR(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	const secret = "s3cr3t-query-token"
	for _, tc := range []struct {
		name   string
		flags  []string
		exit   string
		bodies bool
	}{
		{"ok", nil, "0", false},
		{"failed command", nil, "3", false},
		{"bodies", []string{"--har-bodies", "--har-max-bytes", "1048576"}, "0", true},
	} {
		file := filepath.Join(t.TempDir(), "run.har")
		flags := append([]string{"--har", file}, tc.flags...)
		r := runWithExpect(t, "", harRunCfg, flags, map[string]string{
			envChildHTTP: "api:3:/a?token=" + secret, envChildPut: "1", envChildExit: tc.exit,
		})
		if want := map[string]int{"0": 0, "3": 3}[tc.exit]; r.code != want {
			t.Fatalf("%s: exit %d\nstderr %s", tc.name, r.code, r.stderr)
		}
		if !strings.Contains(r.child, "put=ok") {
			t.Fatalf("%s: child did not replace the config:\n%s", tc.name, r.child)
		}
		if runtime.GOOS != "windows" {
			if fi, err := os.Stat(file); err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Fatalf("%s: HAR file mode: %v %v", tc.name, fi.Mode(), err)
			}
		}
		raw, _ := os.ReadFile(file)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("%s: HAR holds the query secret", tc.name)
		}
		entries := harEntries(t, file)
		if len(entries) != 3 {
			t.Fatalf("%s: %d entries", tc.name, len(entries))
		}
		content := entries[0]["response"].(map[string]any)["content"].(map[string]any)
		if text, _ := content["text"].(string); (text == "ok") != tc.bodies {
			t.Fatalf("%s: response text %q", tc.name, text)
		}
		var rep struct {
			ExitCode int `json:"exit_code"`
			HAR      struct {
				File    string         `json:"file"`
				Entries int            `json:"entries"`
				Evicted uint64         `json:"evicted"`
				Dropped map[string]int `json:"dropped"`
			} `json:"har"`
			Captures map[string]struct {
				Entries int   `json:"entries"`
				Bytes   int64 `json:"bytes"`
			} `json:"captures"`
		}
		if b, err := json.Marshal(r.report); err != nil || json.Unmarshal(b, &rep) != nil {
			t.Fatalf("%s: report %v", tc.name, r.report)
		}
		if rep.HAR.File != file || rep.HAR.Entries != 3 || rep.HAR.Evicted != 0 || len(rep.HAR.Dropped) != 3 {
			t.Fatalf("%s: report har: %+v", tc.name, rep.HAR)
		}
		if len(rep.Captures) != 1 || rep.Captures["c"].Entries != 3 || rep.Captures["c"].Bytes == 0 {
			t.Fatalf("%s: report captures: %+v", tc.name, rep.Captures)
		}
	}

	// Without --har the report has neither member, and without captures
	// no captures member.
	r := runWithExpect(t, "", "# %s\nversion: 1\n", nil, nil)
	if _, ok := r.report["har"]; ok || r.code != 0 {
		t.Fatalf("report without --har: %d %v", r.code, r.report)
	}
	if _, ok := r.report["captures"]; ok {
		t.Fatalf("report without captures: %v", r.report)
	}
}

// TestRunHARFailures checks that a HAR file that cannot be written fails
// the run with 125, which the reports also say, and that conflicting or
// out-of-range --har flags and a config leaving no room for the recorder
// fail before the command runs.
func TestRunHARFailures(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	missing := filepath.Join(t.TempDir(), "missing", "run.har")
	r := runWithExpect(t, "", harRunCfg, []string{"--har", missing}, map[string]string{envChildHTTP: "api:1:/a"})
	if r.code != codeRunFailure || !strings.Contains(r.stderr, "write HAR file") {
		t.Fatalf("unwritable HAR: exit %d %q", r.code, r.stderr)
	}
	if code, _ := r.report["exit_code"].(float64); code != codeRunFailure {
		t.Fatalf("report exit_code %v, want 125", r.report["exit_code"])
	}
	if _, ok := r.report["har"]; ok {
		t.Fatalf("report describes a HAR file that was not written: %v", r.report["har"])
	}
	if len(r.junit.Cases) == 0 {
		t.Fatalf("JUnit report not written: %+v", r.junit)
	}

	dir := t.TempDir()
	same := filepath.Join(dir, "x.json")
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{[]string{"--har-bodies"}, "need --har"},
		{[]string{"--har-max-bytes", "2097152"}, "need --har"},
		{[]string{"--har", "x.har", "--har-max-bytes", "1048575"}, "--har-max-bytes must be 1048576..134217728"},
		{[]string{"--har", "x.har", "--har-max-bytes", "134217729"}, "--har-max-bytes must be"},
		{[]string{"--har", same, "--report", same}, "--har cannot name the file of --report or --junit"},
		{[]string{"--har", "./" + filepath.Base(same), "--junit", filepath.Base(same)}, "--har cannot name"},
	} {
		args := append([]string{"run"}, tc.flags...)
		args = append(args, "--", "snag-no-such-command-xyz")
		if r := runCLI(t, args...); r.code != codeRunFailure || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%v: exit %d %q, want 125 and %q", tc.flags, r.code, r.stderr, tc.want)
		}
	}
	if _, err := os.Stat(same); !os.IsNotExist(err) {
		t.Fatalf("a refused run wrote %s: %v", same, err)
	}

	// The same file under another name: absolute against relative, through
	// a linked directory, a symbolic link or a hard link.
	t.Chdir(dir)
	writeFile(t, "r.json", "old")
	aliases := [][]string{{"--har", filepath.Join(dir, "r.json"), "--report", "r.json"},
		{"--har", filepath.Join(dir, "new.json"), "--junit", "new.json"}}
	if os.Symlink(dir, "linkdir") == nil {
		aliases = append(aliases, []string{"--har", filepath.Join("linkdir", "new.json"), "--report", "new.json"})
	}
	if os.Symlink("r.json", "link.json") == nil {
		aliases = append(aliases, []string{"--har", "link.json", "--report", "r.json"})
	}
	if os.Link("r.json", "hard.json") == nil {
		aliases = append(aliases, []string{"--har", "hard.json", "--junit", "r.json"})
	}
	for _, flags := range aliases {
		args := append(append([]string{"run"}, flags...), "--", "snag-no-such-command-xyz")
		if r := runCLI(t, args...); r.code != codeRunFailure || !strings.Contains(r.stderr, "--har cannot name") {
			t.Errorf("%v: exit %d %q, want the same-file refusal", flags, r.code, r.stderr)
		}
	}
	if b, _ := os.ReadFile("r.json"); string(b) != "old" {
		t.Fatalf("a refused run wrote r.json: %q", b)
	}
	if _, err := os.Stat("new.json"); !os.IsNotExist(err) {
		t.Fatalf("a refused run wrote new.json: %v", err)
	}

	// A dangling link names the file only once the HAR exists: the run is
	// refused after the HAR is written, and the HAR is kept.
	if os.Symlink("late.json", "dangling.json") == nil {
		r := runWithExpect(t, "", harRunCfg, []string{"--har", "late.json", "--report", "dangling.json"}, nil)
		if r.code != codeRunFailure || !strings.Contains(r.stderr, "--har cannot name") {
			t.Fatalf("dangling --report link: exit %d %q", r.code, r.stderr)
		}
		if b, _ := os.ReadFile("late.json"); !strings.HasPrefix(string(b), `{"log":`) {
			t.Fatalf("the HAR was not kept: %.40q", b)
		}
	}
	if os.Symlink("late3.json", "dangling3.xml") == nil {
		r := runWithExpect(t, "", harRunCfg, []string{"--har", "late3.json", "--junit", "dangling3.xml"}, nil)
		if r.code != codeRunFailure || !strings.Contains(r.stderr, "--har cannot name") {
			t.Fatalf("dangling --junit link: exit %d %q", r.code, r.stderr)
		}
		if b, _ := os.ReadFile("late3.json"); !strings.HasPrefix(string(b), `{"log":`) {
			t.Fatalf("the HAR was not kept: %.40q", b)
		}
	}
	// A dangling --har link is not followed: the HAR write fails.
	if os.Symlink("late2.json", "dangling2.json") == nil {
		r := runWithExpect(t, "", harRunCfg, []string{"--har", "dangling2.json", "--junit", "late2.json"}, nil)
		if r.code != codeRunFailure || !strings.Contains(r.stderr, "write HAR file") {
			t.Fatalf("dangling --har link: exit %d %q", r.code, r.stderr)
		}
	}

	// Two captures of 128 MiB fill the total: fine without --har, refused
	// with it.
	full := "# %s\nversion: 1\nproxies:\n  - {name: api, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}\n" +
		"captures:\n  - {name: a, proxy: api, max_bytes: 134217728}\n  - {name: b, proxy: api, max_bytes: 134217728}\n"
	if r := runWithExpect(t, "", full, nil, nil); r.code != 0 {
		t.Fatalf("full captures without --har: exit %d %q", r.code, r.stderr)
	}
	r = runWithExpect(t, "", full, []string{"--har", filepath.Join(dir, "r.har")}, nil)
	if r.code != codeRunFailure || !strings.Contains(r.stderr, "captures: total max_bytes exceeds 268435456 bytes (16777216 reserved by snag run --har)") {
		t.Fatalf("reserve refusal: exit %d %q", r.code, r.stderr)
	}
}
