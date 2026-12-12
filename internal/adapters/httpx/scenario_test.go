package httpx

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// phaseRules compiles rules (YAML list items) for proxy "web", plus a
// retry_after block ("" for none), with the rules named in managed set by
// scenario s in phase.
func phaseRules(t testing.TB, upstream, rulesYAML, raBlock, phase string, prev *rules.RuleSet, managed ...string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: %s\nrules:\n%s", upstream, rulesYAML)
	if raBlock != "" {
		doc += "retry_after: " + raBlock + "\n"
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	ov := rules.Overlay{}
	for _, m := range managed {
		ov[m] = rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: phase}
	}
	rs, err := rules.CompileOverlay(cfg, ov, 1, prev)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// TestScenarioAttributionHTTP: a request decided in phase a that completes
// after the switch to phase b is attributed to a, for an ordinary step and
// an event-stream step alike; an unmanaged rule has no scenario.
func TestScenarioAttributionHTTP(t *testing.T) {
	release := make(chan struct{})
	up := sseUpstream(t, func(_ http.ResponseWriter, _ *http.Request, send func(string)) {
		send("data: 1\n\n")
		<-release
		send("data: 2\n\n")
	})
	const rulesYAML = "  - {name: m, proxy: web, actions: [{delay: {ms: 1}}, {sse_delay: {first_ms: 1}}]}\n" +
		"  - {name: u, proxy: web, actions: [{delay: {ms: 1}}]}\n"
	hs := newHarness(t, addrOf(up), "")
	hs.rs.Store(phaseRules(t, addrOf(up), rulesYAML, "", "a", nil, "m"))

	resp, err := hs.client.Get(hs.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("first event: %v", err)
		}
		if strings.HasPrefix(line, "data: 1") {
			break
		}
	}
	hs.rs.Store(phaseRules(t, addrOf(up), rulesYAML, "", "b", hs.rs.Load(), "m"))
	close(release)
	if rest, _ := io.ReadAll(br); !strings.Contains(string(rest), "data: 2") {
		t.Fatalf("rest of stream %q", rest)
	}

	ev := oneTerminal(t, hs)
	want := []events.Applied{
		{Rule: "m", Action: "delay", Scenario: "s", ScenarioPhase: "a"},
		{Rule: "m", Action: "sse_delay", Scenario: "s", ScenarioPhase: "a"},
		{Rule: "u", Action: "delay"},
	}
	if fmt.Sprint(ev.Applied) != fmt.Sprint(want) {
		t.Fatalf("applied %+v, want %+v", ev.Applied, want)
	}
	if ev.Rule != "m" || ev.Scenario != "s" || ev.ScenarioPhase != "a" {
		t.Fatalf("event %+v", ev)
	}
}

// TestScenarioAttributionRetryAfter: the 429 of a scenario-managed rule
// carries its owner; the refault of the early retry has none.
func TestScenarioAttributionRetryAfter(t *testing.T) {
	up := newRAUpstream(t)
	hs := newHarness(t, up.addr(), "")
	const rulesYAML = "  - {name: lim, proxy: web, trigger: {first_n: 2}, actions: [{abort: {status: 429, retry_after_s: 1}}]}\n"
	hs.rs.Store(phaseRules(t, up.addr(), rulesYAML, "{source: injected, refault: true}", "a", nil, "lim"))
	hs.getRA(t, "/a")
	hs.getRA(t, "/a")
	ts := exactlyOneTerminal(t, hs.rec, 2)
	if e := ts[0]; e.Scenario != "s" || e.ScenarioPhase != "a" ||
		len(e.Applied) != 1 || e.Applied[0] != (events.Applied{Rule: "lim", Action: "abort", Scenario: "s", ScenarioPhase: "a"}) {
		t.Fatalf("429 event %+v", e)
	}
	if e := ts[1]; e.Rule != rules.RetryAfterRule || e.Scenario != "" || e.ScenarioPhase != "" ||
		len(e.Applied) != 1 || e.Applied[0] != (events.Applied{Rule: rules.RetryAfterRule, Action: rules.ActionRetryAfterRefault}) {
		t.Fatalf("refault event %+v", e)
	}
}
