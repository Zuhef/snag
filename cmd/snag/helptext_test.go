package main

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// The --name default described by help matches what rules.PresetRule
// does: the preset name with "_" replaced by "-".
func TestPresetNameHelp(t *testing.T) {
	r, err := rules.PresetRule("too_many_connections", "*", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "too-many-connections" {
		t.Fatalf("PresetRule name %q", r.Name)
	}
	for _, args := range [][]string{{"preset", "apply", "--help"}, {"rule", "add", "--help"}} {
		out := mustCLI(t, args...)
		var line string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "--name string") {
				line = l
				break
			}
		}
		if !strings.Contains(line, `"_" replaced by "-"`) {
			t.Errorf("snag %s: --name line %q does not say how the default is derived", strings.Join(args, " "), line)
		}
	}
}

// snag run --help states every exit status the command can return.
func TestRunHelpExitCodes(t *testing.T) {
	out := mustCLI(t, "run", "--help")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"the command's own status", "128+N", "killed by signal N", "125 when snag itself failed",
		"122 when the command exited 0 and at least one expectation FAILED",
		"121 when the command exited 0 and the expectations were INCONCLUSIVE", "--fail-unfired", "--inconclusive", "--no-expect"} {
		if !strings.Contains(flat, want) {
			t.Errorf("run --help does not mention %q:\n%s", want, out)
		}
	}
	if codeRunFailure != 125 || codeExpectFailed != 122 || codeExpectInconclusive != 121 {
		t.Errorf("exit codes %d/%d/%d, help says 125/122/121", codeRunFailure, codeExpectFailed, codeExpectInconclusive)
	}
}

// snag validate --help says that it runs the expect checks snag run makes
// against the proxies of the file.
func TestValidateHelpExpect(t *testing.T) {
	out := mustCLI(t, "validate", "--help")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"expect check that a proxy of the file cannot measure", "proxies that are not in the file are not checked"} {
		if !strings.Contains(flat, want) {
			t.Errorf("validate --help does not mention %q:\n%s", want, out)
		}
	}
}

// snag proxy add --help lists every protocol a proxy can speak.
func TestProxyAddHelpProtocols(t *testing.T) {
	out := mustCLI(t, "proxy", "add", "--help")
	if !strings.Contains(out, "--protocol tcp|http|grpc|pg|redis|mysql --listen") || !strings.Contains(out, "protocol: tcp, http, grpc, pg, redis or mysql") {
		t.Fatalf("proxy add --help:\n%s", out)
	}
	for _, p := range rules.Protocols {
		if !strings.Contains(out, string(p)) {
			t.Errorf("proxy add --help does not mention %s", p)
		}
	}
}

// snag rule add --help says that --match replaces a preset's suggested match.
func TestRuleAddHelpPresetMatch(t *testing.T) {
	out := mustCLI(t, "rule", "add", "--help")
	if flat := strings.Join(strings.Fields(out), " "); !strings.Contains(flat, "A preset's suggested match (snag preset ls, MATCH column) is used only when no --match is given.") {
		t.Errorf("rule add --help does not explain the preset match:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 80 && l[0] != ' ' { // the unindented description, not examples or flags
			t.Errorf("rule add --help line of %d columns: %q", len(l), l)
		}
	}
}
