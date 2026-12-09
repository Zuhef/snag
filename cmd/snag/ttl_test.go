package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// ruleDeadline returns the rule's expires_at in the running instance.
func ruleDeadline(t *testing.T, in *instance, name string) *rules.Timestamp {
	t.Helper()
	for _, r := range in.eng.Config().Rules {
		if r.Name == name {
			return r.ExpiresAt
		}
	}
	t.Fatalf("rule %s missing", name)
	return nil
}

func near(t *testing.T, ts *rules.Timestamp, d time.Duration) {
	t.Helper()
	if ts == nil {
		t.Fatal("no deadline")
	}
	if got := time.Until(ts.Time()); got < d-5*time.Second || got > d+time.Second {
		t.Fatalf("deadline %v is %v away, want about %v", ts.Time(), got, d)
	}
}

func TestTTLFlags(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)

	out := mustCLI(t, "rule", "add", "--name", "f", "--proxy", "web", "--action", "delay.ms=1", "--ttl", "10m")
	if !strings.Contains(out, "added rule f on web") || !strings.Contains(out, ", expires 20") {
		t.Fatalf("rule add --ttl: %q", out)
	}
	near(t, ruleDeadline(t, in, "f"), 10*time.Minute)

	mustCLI(t, "rule", "add", "--preset", "http-500", "--proxy", "web", "--name", "p", "--ttl", "5m")
	near(t, ruleDeadline(t, in, "p"), 5*time.Minute)

	// -f: --ttl sets the ttl of every rule of the file and wins over
	// expires_at.
	file := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(file, []byte("- {name: a, proxy: web, actions: [drop]}\n- {name: b, proxy: web, expires_at: \"2000-01-01T00:00:00Z\", actions: [drop]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, "rule", "add", "-f", file, "--ttl", "1h")
	near(t, ruleDeadline(t, in, "a"), time.Hour)
	near(t, ruleDeadline(t, in, "b"), time.Hour)

	mustCLI(t, "preset", "apply", "http-500", "--proxy", "web", "--name", "q", "--ttl", "2m")
	near(t, ruleDeadline(t, in, "q"), 2*time.Minute)

	for _, args := range [][]string{
		{"rule", "add", "--name", "x", "--proxy", "web", "--action", "delay.ms=1", "--ttl", "soon"},
		{"preset", "apply", "http-500", "--proxy", "web", "--ttl", "-1s"},
		{"panic", "on", "--ttl", "x"},
		{"panic", "off", "--ttl", "1m"},
		{"panic", "--ttl", "1m"},
	} {
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %v: exit %d, want %d (stderr %q)", args, r.code, codeUsage, r.stderr)
		}
	}
	// Out-of-range values are the server's call.
	if r := runCLI(t, "rule", "add", "--name", "x", "--proxy", "web", "--action", "delay.ms=1", "--ttl", "200h"); r.code != 1 || !strings.Contains(r.stderr, "ttl") {
		t.Errorf("ttl 200h: exit %d %q", r.code, r.stderr)
	}
}

func TestRuleSetDeadlines(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)

	mustCLI(t, "rule", "set", "slow", "ttl=10m")
	near(t, ruleDeadline(t, in, "slow"), 10*time.Minute)
	// Shorter works too.
	mustCLI(t, "rule", "set", "slow", "ttl=1m")
	near(t, ruleDeadline(t, in, "slow"), time.Minute)

	at := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Second)
	mustCLI(t, "rule", "set", "slow", "expires_at="+at.Format(time.RFC3339))
	if got := ruleDeadline(t, in, "slow"); got == nil || !got.Time().Equal(at) {
		t.Fatalf("expires_at = %v, want %v", got, at)
	}
	// An unrelated change keeps it.
	mustCLI(t, "rule", "set", "slow", "trigger.every_nth=3")
	if got := ruleDeadline(t, in, "slow"); got == nil || !got.Time().Equal(at) {
		t.Fatalf("unrelated set changed the deadline: %v", got)
	}
	mustCLI(t, "rule", "set", "slow", "expires_at=null")
	if got := ruleDeadline(t, in, "slow"); got != nil {
		t.Fatalf("expires_at=null kept %v", got)
	}

	r := runCLI(t, "rule", "set", "slow", "ttl=null")
	if r.code != codeUsage || !strings.Contains(r.stderr, "ttl is not stored; use expires_at=null to remove the expiry") {
		t.Fatalf("ttl=null: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "rule", "set", "slow", "expires_at=tomorrow"); r.code != 1 || !strings.Contains(r.stderr, "expires_at") {
		t.Fatalf("bad timestamp: exit %d %q", r.code, r.stderr)
	}
	// A refused deadline reads like any other validation failure.
	if r := runCLI(t, "rule", "set", "slow", "expires_at=2001-01-01T00:00:00Z"); r.code != 1 || r.stderr != "snag: validation failed\n  expires_at: is in the past\n" {
		t.Fatalf("past timestamp: exit %d %q", r.code, r.stderr)
	}
	help := mustCLI(t, "rule", "set", "--help")
	for _, want := range []string{"ttl=10m", "expires_at="} {
		if !strings.Contains(help, want) {
			t.Errorf("rule set help lacks %q", want)
		}
	}
}

func TestRuleLsExpiresColumn(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, baseConfig)
	mustCLI(t, "rule", "add", "--name", "t", "--proxy", "web", "--action", "delay.ms=1", "--ttl", "10m")
	out := mustCLI(t, "rule", "ls")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	header := strings.Fields(lines[0])
	if header[len(header)-1] != "EXPIRES" {
		t.Fatalf("EXPIRES is not the last column: %q", lines[0])
	}
	cols := map[string]string{}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		cols[f[0]] = f[len(f)-1]
	}
	if cols["slow"] != "-" {
		t.Fatalf("permanent rule shows %q", cols["slow"])
	}
	if !regexp.MustCompile(`^(9m5\d|10m0)s$`).MatchString(cols["t"]) {
		t.Fatalf("expiring rule shows %q:\n%s", cols["t"], out)
	}
	var list []client.Rule
	if err := json.Unmarshal([]byte(mustCLI(t, "rule", "ls", "--json")), &list); err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Name == "t" && r.ExpiresAt == nil {
			t.Fatal("--json lacks expires_at")
		}
	}
}

func TestPanicTTLCommand(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	out := mustCLI(t, "panic", "on", "--ttl", "30s")
	if !regexp.MustCompile(`^panic: on \(auto-off in (30|29)s\)\n$`).MatchString(out) {
		t.Fatalf("panic on --ttl: %q", out)
	}
	if _, ok := in.eng.PanicExpiresAt(); !ok || !in.eng.Panic() {
		t.Fatal("engine not in timed panic")
	}
	out = mustCLI(t, "panic")
	if !regexp.MustCompile(`^panic: on \(auto-off in (30|29|28)s\)\n$`).MatchString(out) {
		t.Fatalf("panic status: %q", out)
	}
	if out := mustCLI(t, "panic", "on"); out != "panic: on\n" {
		t.Fatalf("panic on: %q", out)
	}
	if _, ok := in.eng.PanicExpiresAt(); ok {
		t.Fatal("plain panic on kept the deadline")
	}
	if out := mustCLI(t, "panic"); out != "panic: on\n" {
		t.Fatalf("indefinite status: %q", out)
	}
	// A ttl under a second is shown as given, not rounded to 0s.
	if out := mustCLI(t, "panic", "on", "--ttl", "200ms"); out != "panic: on (auto-off in 200ms)\n" {
		t.Fatalf("panic on --ttl 200ms: %q", out)
	}
	// Out of range reads like any other validation failure.
	if r := runCLI(t, "panic", "on", "--ttl", "25h"); r.code != 1 || r.stderr != "snag: validation failed\n  ttl: must be 10ms..24h\n" {
		t.Fatalf("panic on --ttl 25h: exit %d %q", r.code, r.stderr)
	}
}

func TestRemaining(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second:                           "0s",
		0:                                      "0s",
		200 * time.Millisecond:                 "200ms",
		999 * time.Millisecond:                 "999ms",
		time.Second:                            "1s",
		1499 * time.Millisecond:                "1s",
		4*time.Minute + 12400*time.Millisecond: "4m12s",
	} {
		if got := remaining(d); got != want {
			t.Errorf("remaining(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestValidateWarnsAboutPastDeadlines(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "c.yaml")
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	doc := baseConfig + `  - {name: old, proxy: web, expires_at: "2001-01-01T00:00:00Z", actions: [drop]}
  - {name: later, proxy: web, expires_at: "` + later + `", actions: [drop]}
  - {name: far, proxy: web, expires_at: "9999-01-01T00:00:00Z", actions: [drop]}
  - {name: ttl, proxy: web, ttl: 1m, expires_at: "9999-01-01T00:00:00Z", actions: [drop]}
`
	if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "validate", "-c", f)
	if r.code != 0 {
		t.Fatalf("exit %d: %q %q", r.code, r.stdout, r.stderr)
	}
	want := "warning: rules[1].expires_at: already past; the rule would be dropped at start\n" +
		"warning: rules[3].expires_at: more than 168h ahead; snag up and snag import would refuse it\n"
	if r.stderr != want {
		t.Fatalf("stderr %q, want %q", r.stderr, want)
	}
	if strings.Contains(r.stdout, "warning") || !strings.Contains(r.stdout, "ok (2 proxies, 5 rules)") {
		t.Fatalf("stdout %q", r.stdout)
	}
}

func TestImportPrintsExpired(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, baseConfig)
	f := filepath.Join(t.TempDir(), "c.yaml")
	doc := baseConfig + `  - {name: old1, proxy: web, expires_at: "2001-01-01T00:00:00Z", actions: [drop]}
  - {name: old2, proxy: web, expires_at: "2002-01-01T00:00:00Z", actions: [drop]}
`
	if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	out := mustCLI(t, "import", "-f", f)
	if !strings.Contains(out, "expired: old1,old2 (dropped)\n") || !strings.Contains(out, "imported ") {
		t.Fatalf("import: %q", out)
	}
	out = mustCLI(t, "import", "-f", f)
	if !strings.Contains(out, "expired:") {
		t.Fatal("second import lost the expired list")
	}
	// A JSON file too.
	jf := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(jf, []byte(`{"version":1,"rules":[{"name":"old","proxy":"*","expires_at":"2001-01-01T00:00:00Z","actions":["refuse"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustCLI(t, "import", "-f", jf); !strings.Contains(out, "expired: old (dropped)") {
		t.Fatalf("json import: %q", out)
	}
}

func TestRuleExpiresLive(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	mustCLI(t, "rule", "add", "--name", "short", "--proxy", "web", "--action", "delay.ms=1", "--ttl", "200ms")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if !strings.Contains(mustCLI(t, "rule", "ls"), "short") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rule still listed 3s after its ttl")
		}
		time.Sleep(50 * time.Millisecond)
	}
	out := mustCLI(t, "log", "--json", "--rule", "short")
	if !strings.Contains(out, `"action":"expire"`) {
		t.Fatalf("log lacks the expiry: %s", out)
	}
	_ = in
}
