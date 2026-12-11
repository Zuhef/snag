package main

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func TestReportJUnitEscaping(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cfg := &rules.Config{Rules: []rules.Rule{{Name: "a", Proxy: "p"}, {Name: "b", Proxy: "p"}}}
	snap := events.Snapshot{
		Rules: map[string]events.RuleStats{
			"a":    {Fired: 3, ByAction: map[string]uint64{"latency": 2, "bandwidth": 1}},
			"gone": {Fired: 1, ByAction: map[string]uint64{"drop": 1}},
		},
		SinkDropped: 4,
	}
	rep := buildReport(reportInput{
		seed: 5, started: start, finished: start.Add(1500 * time.Millisecond),
		command:  []string{"sh", "-c", "echo \"<&>\x01\" ']]>' $HOME"},
		exitCode: 2, commandExit: intp(2), snapshot: snap, lifetime: snap, enabled: []string{"a", "b"}, config: cfg,
	})
	if rep.DurationMS != 1500 || rep.EventsDropped != 4 || rep.Seed != 5 || rep.ExitCode != 2 {
		t.Fatalf("report %+v", rep)
	}
	if len(rep.Rules) != 3 || rep.Rules[0].Name != "a" || rep.Rules[1].Name != "b" || rep.Rules[2].Name != "gone" ||
		rep.Rules[1].ByAction == nil || rep.Rules[0].ByAction["latency"] != 2 {
		t.Fatalf("rules %+v", rep.Rules)
	}
	b, err := rep.marshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back runReport
	if err := json.Unmarshal(b, &back); err != nil || back.Command[2] != rep.Command[2] || back.Proxies == nil {
		t.Fatalf("json round trip: %v %+v", err, back)
	}

	x, err := rep.marshalJUnit()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(x), xml.Header) {
		t.Fatalf("no XML header:\n%s", x)
	}
	var j junitDoc
	if err := xml.Unmarshal(x, &j); err != nil {
		t.Fatalf("junit not well-formed: %v\n%s", err, x)
	}
	if j.Tests != 4 || j.Failures != 1 || j.Skipped != 1 {
		t.Fatalf("junit counts:\n%s", x)
	}
	if j.Cases[0].Failure == nil || !strings.Contains(j.Cases[0].Failure.Message, "status 2") {
		t.Fatalf("command case:\n%s", x)
	}
	if j.Cases[2].Name != "b" || j.Cases[2].Skipped == nil {
		t.Fatalf("rule b:\n%s", x)
	}
	// Every byte must be parseable by a strict decoder too.
	dec := xml.NewDecoder(strings.NewReader(string(x)))
	dec.Strict = true
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("strict decode: %v", err)
			}
			break
		}
	}
}

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"go", "test", "./...", "-run", "A B", "it's", ""})
	want := `go test ./... -run 'A B' 'it'\''s' ''`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestChildEnv(t *testing.T) {
	env := childEnv([]string{"A=1", "SNAG_API=old", "SNAG_TOKEN=old", "SNAG_APIX=keep", "SNAG_API_HOST=127.0.0.1:8475", "SNAG_API_HOSTX=keep"}, "http://x", "tok")
	got := strings.Join(env, ",")
	if got != "A=1,SNAG_APIX=keep,SNAG_API_HOSTX=keep,SNAG_API=http://x,SNAG_TOKEN=tok,SNAG_API_HOST=" {
		t.Fatalf("env %s", got)
	}
}

func TestWriteFileAtomicKeepsSpecialTargets(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("old contents that are longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writeFileAtomic(link, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new" {
		t.Fatalf("target %q", b)
	}
	if err := writeFileAtomic(dir, []byte("x"), 0o644); err == nil {
		t.Fatal("wrote over a directory")
	}
	plain := filepath.Join(dir, "plain.json")
	if err := writeFileAtomic(plain, []byte("a"), 0o640); err != nil {
		t.Fatal(err)
	}
	// The umask applies to a new file; filemode_unix_test.go checks exact modes.
	if fi, err := os.Stat(plain); err != nil || fi.Mode().Perm()&^0o640 != 0 && runtime.GOOS != "windows" {
		t.Fatalf("plain file: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
