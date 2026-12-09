package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/api"
)

const currentRule = `{"name":"r","proxy":"web","enabled":true,
"trigger":{"every_nth":4},
"match":{"method":"GET","headers":{"x-a":"1"}},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`

func TestBuildRulePatch(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"scalar", []string{"enabled=false"}, `{"enabled":false}`},
		{"nested", []string{"match.path=/v1/*"}, `{"match":{"path":"/v1/*"}}`},
		{"string fallback", []string{"match.method=POST"}, `{"match":{"method":"POST"}}`},
		{"quoted number stays string", []string{`actions[1].abort.body="300"`},
			`{"actions":[{"latency":{"jitter_ms":5,"ms":100}},{"abort":{"body":"300","status":503}}]}`},
		{"delete member", []string{"match.headers=null"}, `{"match":{"headers":null}}`},
		{"array element", []string{"actions[0].latency.ms=300"},
			`{"actions":[{"latency":{"jitter_ms":5,"ms":300}},{"abort":{"body":"x","status":503}}]}`},
		{"array twice", []string{"actions[0].latency.ms=300", "actions[1].abort.status=502"},
			`{"actions":[{"latency":{"jitter_ms":5,"ms":300}},{"abort":{"body":"x","status":502}}]}`},
		{"array delete inside element", []string{"actions[0].latency.jitter_ms=null"},
			`{"actions":[{"latency":{"ms":100}},{"abort":{"body":"x","status":503}}]}`},
		{"array remove element", []string{"actions[0]=null"},
			`{"actions":[{"abort":{"body":"x","status":503}}]}`},
		{"array append", []string{"actions[2].drop={}"},
			`{"actions":[{"latency":{"jitter_ms":5,"ms":100}},{"abort":{"body":"x","status":503}},{"drop":{}}]}`},
		{"trigger switch", []string{"trigger.percent=5"}, `{"trigger":{"every_nth":null,"percent":5}}`},
		{"trigger same kind", []string{"trigger.every_nth=2"}, `{"trigger":{"every_nth":2}}`},
		{"object value", []string{`trigger={"percent":1}`}, `{"trigger":{"every_nth":null,"percent":1}}`},
		{"object replaces", []string{`match={"path":"/x"}`}, `{"match":{"method":null,"headers":null,"path":"/x"}}`},
		{"unchanged", []string{"enabled=true"}, `{}`},
		{"exact numbers", []string{"actions[0].latency.ms=0.1000000000000000055511151231257827"},
			`{"actions":[{"latency":{"jitter_ms":5,"ms":0.1000000000000000055511151231257827}},{"abort":{"body":"x","status":503}}]}`},
		{"value with equals", []string{"match.headers.x-q=a=b"}, `{"match":{"headers":{"x-q":"a=b"}}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildRulePatch([]byte(currentRule), tc.args)
			if err != nil {
				t.Fatal(err)
			}
			if !jsonEqual(t, got, []byte(tc.want)) {
				t.Fatalf("patch\n got %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestBuildRulePatchErrors(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{nil, "nothing to set"},
		{[]string{"enabled"}, "key.path=value"},
		{[]string{"=1"}, "key.path=value"},
		{[]string{"[0]=1"}, "field name"},
		{[]string{"actions[3].drop={}"}, "out of range"},
		{[]string{"actions.x=1"}, "not an object"},
		{[]string{"match[0]=1"}, "not a list"},
		{[]string{"name=other"}, "cannot be changed"},
		{[]string{"a..b=1"}, `"a..b"`},
	}
	for _, tc := range tests {
		_, err := buildRulePatch([]byte(currentRule), tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: error %v, want %q", tc.args, err, tc.want)
		}
	}
	if _, err := buildRulePatch([]byte(`[1]`), []string{"a=1"}); err == nil {
		t.Error("non-object rule accepted")
	}
}

func TestBuildRuleDoc(t *testing.T) {
	doc, err := buildRuleDoc(nil, ruleSpec{
		name: "r", proxy: "web", scope: "route",
		actions:  []string{"delay.ms=300", "abort.status=503", "delay.jitter_ms=20", "drop", `set_headers={"response":{"x":"1"}}`},
		triggers: []string{"window.on=30s", "window.off=1m"},
		matches:  []string{"method=POST", "path=123", "headers.x-user=alice"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(doc)
	want := `{"name":"r","proxy":"web","scope":"route","enabled":true,
"actions":[{"delay":{"ms":300,"jitter_ms":20}},{"abort":{"status":503}},{"drop":{}},{"set_headers":{"response":{"x":"1"}}}],
"trigger":{"window":{"on":"30s","off":"1m"}},
"match":{"method":"POST","path":"123","headers":{"x-user":"alice"}}}`
	if !jsonEqual(t, b, []byte(want)) {
		t.Fatalf("doc\n got %s\nwant %s", b, want)
	}

	doc, err = buildRuleDoc(nil, ruleSpec{name: "r", proxy: "*", disabled: true, actions: []string{"refuse"}, triggers: []string{"always"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(doc)
	if !jsonEqual(t, b, []byte(`{"name":"r","proxy":"*","enabled":false,"actions":[{"refuse":{}}],"trigger":{"always":true}}`)) {
		t.Fatalf("doc %s", b)
	}

	for _, bad := range []ruleSpec{
		{actions: []string{".ms=1"}},
		{actions: []string{"delay.=1"}},
		{triggers: []string{"=1"}},
		{matches: []string{"method"}},
	} {
		if _, err := buildRuleDoc(nil, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestRuleFromDocStrict(t *testing.T) {
	if _, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{"delay.msec=1"}}); err == nil {
		t.Fatal("unknown action parameter accepted")
	}
	r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{"delay.ms=5"}, triggers: []string{"percent=2.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Enabled || r.Actions[0].Delay == nil || r.Actions[0].Delay.MS != 5 || r.Trigger.Percent == nil || *r.Trigger.Percent != 2.5 {
		t.Fatalf("rule %+v", r)
	}
}

func TestDecodeRules(t *testing.T) {
	for _, doc := range []string{
		"name: a\nproxy: web\nactions: [drop]\n",
		"{name: a, proxy: web, actions: [drop]}\n",
		`{"name":"a","proxy":"web","actions":["drop"]}`,
	} {
		rs, err := decodeRules([]byte(doc))
		if err != nil || len(rs) != 1 || rs[0].Name != "a" {
			t.Errorf("%q: %v %+v", doc, err, rs)
		}
	}
	for _, doc := range []string{
		"# rules\n- {name: a, proxy: web, actions: [drop]}\n- {name: b, proxy: web, actions: [drop]}\n",
		` [{"name":"a","proxy":"web","actions":["drop"]},{"name":"b","proxy":"web","actions":["drop"]}]`,
		"[{name: a, proxy: web, actions: [drop]}, {name: b, proxy: web, actions: [drop]}]",
	} {
		rs, err := decodeRules([]byte(doc))
		if err != nil || len(rs) != 2 || rs[1].Name != "b" {
			t.Errorf("%q: %v %+v", doc, err, rs)
		}
	}
	for _, doc := range []string{"[]", "name: a\nbogus: 1\n", "{", ": :"} {
		if _, err := decodeRules([]byte(doc)); err == nil {
			t.Errorf("%q accepted", doc)
		}
	}
}

func TestParseJSONValue(t *testing.T) {
	for in, want := range map[string]any{
		"300":      json.Number("300"),
		"true":     true,
		"null":     nil,
		`"x"`:      "x",
		" 5 ":      json.Number("5"),
		"3g":       "3g",
		"":         "",
		"[1] [2]":  "[1] [2]",
		"/v1/*":    "/v1/*",
		"1e3":      json.Number("1e3"),
		"{\"a\":1": "{\"a\":1",
	} {
		a, err := parseAssignment("k="+in, true)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a.value, want) {
			t.Errorf("%q: got %#v, want %#v", in, a.value, want)
		}
		if a.del != (in == "null") {
			t.Errorf("%q: del %v", in, a.del)
		}
	}
}

// jsonEqual compares two JSON documents structurally.
func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	ga, err := decodeGeneric(a)
	if err != nil {
		t.Fatalf("decode %s: %v", a, err)
	}
	gb, err := decodeGeneric(b)
	if err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return reflect.DeepEqual(ga, gb)
}

// TestBuildRulePatchResult applies each patch to the current rule with the
// server's RFC 7396 implementation and checks the resulting rule: setting
// an object replaces it (members it lacks are deleted), as "key=value"
// promises.
func TestBuildRulePatchResult(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string // the rule after the patch
	}{
		{"trigger object replaces the kind", []string{`trigger={"every_nth":3}`},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"every_nth":3},
"match":{"method":"GET","headers":{"x-a":"1"}},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"trigger object with a new kind", []string{`trigger={"percent":1}`},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"percent":1},
"match":{"method":"GET","headers":{"x-a":"1"}},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"match object replaces match", []string{`match={"path":"/x"}`},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"every_nth":4},
"match":{"path":"/x"},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"nested object replaces nested", []string{`match.headers={"x-b":"2"}`},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"every_nth":4},
"match":{"method":"GET","headers":{"x-b":"2"}},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"object then member", []string{`match={"path":"/x"}`, "match.method=PUT"},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"every_nth":4},
"match":{"path":"/x","method":"PUT"},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"trigger kind switch", []string{"trigger.percent=5", "actions[0].latency.ms=7"},
			`{"name":"r","proxy":"web","enabled":true,"trigger":{"percent":5},
"match":{"method":"GET","headers":{"x-a":"1"}},
"actions":[{"latency":{"ms":7,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
		{"delete", []string{"match=null", "enabled=false"},
			`{"name":"r","proxy":"web","enabled":false,"trigger":{"every_nth":4},
"actions":[{"latency":{"ms":100,"jitter_ms":5}},{"abort":{"status":503,"body":"x"}}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			patch, err := buildRulePatch([]byte(currentRule), tc.args)
			if err != nil {
				t.Fatal(err)
			}
			got, err := api.MergePatch([]byte(currentRule), patch)
			if err != nil {
				t.Fatalf("merge %s: %v", patch, err)
			}
			if !jsonEqual(t, got, []byte(tc.want)) {
				t.Fatalf("patch %s gives\n %s\nwant %s", patch, got, tc.want)
			}
		})
	}
}

// FuzzBuildRulePatch checks that arbitrary "key=value" arguments never
// panic and always give a merge patch the server can apply.
func FuzzBuildRulePatch(f *testing.F) {
	for _, s := range []string{"enabled=false", "actions[0].latency.ms=300", `trigger={"percent":1}`,
		"actions[2].drop={}", "match.headers.x=null", "a[0][1].b=[1,{}]", "trigger.window.on=1s",
		"actions[1].abort.headers.x-id=42", "actions[2]=drop", "actions[0].latency.ms=null", "scope=\"route\"",
		"ttl=10m", "ttl=null", "expires_at=2026-12-10T00:00:00Z", "expires_at=null", "expires_at= null "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, arg string) {
		patch, err := buildRulePatch([]byte(currentRule), []string{arg})
		if err != nil {
			return
		}
		if !json.Valid(patch) {
			t.Fatalf("invalid patch %q", patch)
		}
		if _, err := api.MergePatch([]byte(currentRule), patch); err != nil {
			t.Fatalf("patch %s does not apply: %v", patch, err)
		}
	})
}

// TestBuildRuleDocBareTrigger checks that a trigger kind written without
// a value is refused with a message about what was typed, unless the kind
// is a true/false one (always).
func TestBuildRuleDocBareTrigger(t *testing.T) {
	for _, kind := range []string{"percent", "every_nth", "header", "window"} {
		_, err := buildRuleDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{"drop"}, triggers: []string{kind}})
		if err == nil {
			t.Fatalf("--trigger %s accepted", kind)
		}
		msg := err.Error()
		if strings.Contains(msg, "true") || !strings.Contains(msg, `--trigger "`+kind+`"`) || !strings.Contains(msg, kind+"=") {
			t.Errorf("--trigger %s: %v", kind, err)
		}
	}
	doc, err := buildRuleDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{"drop"}, triggers: []string{"always"}})
	if err != nil {
		t.Fatal(err)
	}
	if trig, _ := json.Marshal(doc["trigger"]); string(trig) != `{"always":true}` {
		t.Fatalf("trigger %s", trig)
	}
	if _, err := buildRuleDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{"drop"}, triggers: []string{"bogus"}}); err == nil || !strings.Contains(err.Error(), `unknown field "bogus"`) {
		t.Fatalf("bogus: %v", err)
	}
}

// TestJSONMutateSetPathKeys checks that the keys of json_mutate.set, which
// are JSON paths themselves, are taken whole from key=value arguments:
// json_mutate.set.user.name=bob sets the path "user.name", it does not
// replace "user" with the object {"name":"bob"}.
func TestJSONMutateSetPathKeys(t *testing.T) {
	doc, err := buildRuleDoc(nil, ruleSpec{name: "r", proxy: "web", actions: []string{
		"json_mutate.set.user.name=bob", "json_mutate.set.items[0].id=7", "json_mutate.set.plain=1",
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(doc["actions"])
	if want := `[{"json_mutate":{"set":{"items[0].id":7,"plain":1,"user.name":"bob"}}}]`; string(got) != want {
		t.Fatalf("actions %s, want %s", got, want)
	}
	cur := []byte(`{"name":"r","proxy":"web","enabled":true,"actions":[{"json_mutate":{"set":{"x":1}}}]}`)
	patch, err := buildRulePatch(cur, []string{"actions[0].json_mutate.set.a.b[0].c=2"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"actions":[{"json_mutate":{"set":{"a.b[0].c":2,"x":1}}}]}`; string(patch) != want {
		t.Fatalf("patch %s, want %s", patch, want)
	}
}
