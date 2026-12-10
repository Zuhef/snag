package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestFormatEventSSE(t *testing.T) {
	for _, tc := range []struct {
		info *client.SSEInfo
		want string
	}{
		{&client.SSEInfo{EventsIn: 12, EventsOut: 9, Dropped: 3, Cut: "events", End: "abort"}, " sse=in:12,out:9,dropped:3,cut:events,end:abort note"},
		{&client.SSEInfo{}, " sse=in:0,out:0 note"},
		{&client.SSEInfo{Passthrough: "encoded"}, " sse=in:0,out:0,passthrough:encoded note"},
		{&client.SSEInfo{EventsIn: 3, EventsOut: 5, Duplicated: 1, Stripped: 1, DelayedMS: 5250.04, ErrorInjected: "anthropic/overloaded_error", Cut: "error", End: "clean"},
			" sse=in:3,out:5,duplicated:1,stripped:1,delayed:5250ms,error:anthropic/overloaded_error,cut:error,end:clean note"},
	} {
		e := &client.Event{Kind: "fault", Proxy: "web", ReqID: 2, Status: 200, SSE: tc.info, Detail: "note"}
		if got := formatEvent(e); !strings.HasSuffix(got, tc.want) {
			t.Errorf("formatEvent(%+v) = %q, want suffix %q", tc.info, got, tc.want)
		}
	}
	if got := formatEvent(&client.Event{Kind: "pass", Proxy: "web", ReqID: 2}); strings.Contains(got, "sse=") {
		t.Fatalf("no field: %q", got)
	}
}

// --action and rule set write sse_* parameters with their types; an
// after_events of 0 is kept, not dropped as empty.
func TestCoerceSSEAction(t *testing.T) {
	for _, n := range []int{5, 0} {
		arg := "sse_truncate.after_events=" + strconv.Itoa(n)
		r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{arg}})
		if err != nil {
			t.Fatalf("--action %s: %v", arg, err)
		}
		if a := r.Actions[0].SSETruncate; a == nil || a.AfterEvents == nil || *a.AfterEvents != n {
			t.Fatalf("--action %s: %+v", arg, r.Actions[0])
		}
	}
	r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{`sse_strip_done.markers=["done"]`, "sse_error.provider=anthropic"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Actions[0].SSEStripDone.Markers, []string{"done"}) || r.Actions[1].SSEError.Provider != "anthropic" {
		t.Fatalf("rule %+v", r.Actions)
	}
	zero := 0
	base := rules.Rule{Name: "r", Proxy: "p", Enabled: true, Actions: []rules.Action{{SSETruncate: &rules.SSETruncateAction{AfterEvents: &zero}}}}
	got, err := patchedRule(t, base, "actions[0].sse_truncate.end=clean")
	if err != nil {
		t.Fatal(err)
	}
	if a := got.Actions[0].SSETruncate; a.AfterEvents == nil || *a.AfterEvents != 0 || a.End != rules.SSEEndClean {
		t.Fatalf("rule set kept %+v", a)
	}
}

// An explicitly empty sse_strip_done.markers list is rejected by rule add
// (file and --action) as it is by rule set; it is never stored as the
// default markers.
func TestRuleAddStripDoneEmptyMarkers(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	const want = "sse_strip_done.markers: must not be empty"
	ruleFile := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(ruleFile, []byte("- {name: f, proxy: web, actions: [{sse_strip_done: {markers: []}}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"rule", "add", "-f", ruleFile},
		{"rule", "add", "--name", "a", "--proxy", "web", "--action", "sse_strip_done.markers=[]"},
	} {
		if r := runCLI(t, args...); r.code != 1 || !strings.Contains(r.stderr, want) {
			t.Fatalf("%v: exit %d %q", args, r.code, r.stderr)
		}
	}
	for _, r := range in.eng.Config().Rules {
		if r.Name == "f" || r.Name == "a" {
			t.Fatalf("rule stored: %+v", r)
		}
	}
	mustCLI(t, "rule", "add", "--name", "a", "--proxy", "web", "--action", "sse_strip_done")
	if r := runCLI(t, "rule", "set", "a", "actions[0].sse_strip_done.markers=[]"); r.code != 1 || !strings.Contains(r.stderr, want) {
		t.Fatalf("rule set: exit %d %q", r.code, r.stderr)
	}
}
