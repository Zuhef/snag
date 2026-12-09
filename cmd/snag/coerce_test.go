package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/rules"
)

// typedSample is one value written on the command line and what the
// decoded rule must hold for it.
type typedSample struct {
	// suffix follows the field path: "=v", ".k=v" or "[0]=v".
	suffix string
	// check verifies the decoded field (pointers already removed).
	check func(v reflect.Value) error
}

// wantScalar checks a decoded scalar against want.
func wantScalar(want any) func(reflect.Value) error {
	return func(v reflect.Value) error {
		var got any
		switch v.Kind() {
		case reflect.String:
			got = v.String()
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			got = v.Int()
		case reflect.Float32, reflect.Float64:
			got = v.Float()
		case reflect.Bool:
			got = v.Bool()
		default:
			return fmt.Errorf("unexpected kind %s", v.Kind())
		}
		if got != want {
			return fmt.Errorf("got %#v, want %#v", got, want)
		}
		return nil
	}
}

// wantJSON checks the JSON encoding of a decoded value.
func wantJSON(want string) func(reflect.Value) error {
	return func(v reflect.Value) error {
		b, err := json.Marshal(v.Interface())
		if err != nil {
			return err
		}
		if string(b) != want {
			return fmt.Errorf("got %s, want %s", b, want)
		}
		return nil
	}
}

// samplesFor returns command-line values for a field of type t, and bad
// values that must be rejected. A type the coercer does not know fails
// the test, so a new schema type cannot slip through untested.
func samplesFor(t *testing.T, where string, ft reflect.Type) (good []typedSample, bad []string) {
	t.Helper()
	ft = deref(ft)
	if ft == durationType {
		return []typedSample{
			{"=1m30s", wantScalar(int64(90 * time.Second))},
			{`="250ms"`, wantScalar(int64(250 * time.Millisecond))},
		}, []string{"=5", "=soon", "=true"}
	}
	switch ft.Kind() {
	case reflect.String:
		return []typedSample{
			{"=40001", wantScalar("40001")},
			{"=true", wantScalar("true")},
			{"=null", wantScalar("null")},
			{"=3.5e2", wantScalar("3.5e2")},
			{`="quoted"`, wantScalar("quoted")},
			{"=a b=c", wantScalar("a b=c")},
		}, nil
	case reflect.Int, reflect.Int64:
		return []typedSample{
			{"=7", wantScalar(int64(7))},
			{"= 12 ", wantScalar(int64(12))},
		}, []string{"=abc", "=1.5", `="7"`, "=true", "=3s", "=1e3", "=99999999999999999999", "=007", "=+5", "=-0x1"}
	case reflect.Float64:
		return []typedSample{
			{"=2.5", wantScalar(2.5)},
			{"=3", wantScalar(3.0)},
		}, []string{"=abc", `="2"`, "=true", "=1e999", "=3s", "=+1", "=.5", "=01"}
	case reflect.Bool:
		return []typedSample{
			{"=true", wantScalar(true)},
			{"=false", wantScalar(false)},
		}, []string{"=yes", "=1", `="true"`}
	case reflect.Map:
		switch ft.Elem().Kind() {
		case reflect.String:
			return []typedSample{
				{".x-id=42", wantJSON(`{"x-id":"42"}`)},
				{".x-on=true", wantJSON(`{"x-on":"true"}`)},
				{".x-n=null", wantJSON(`{"x-n":"null"}`)},
				{`={"a":"b"}`, wantJSON(`{"a":"b"}`)},
			}, []string{"=a", "=[1]", ".x.y=1"}
		case reflect.Interface:
			return []typedSample{
				{".a=5", wantJSON(`{"a":5}`)},
				{".b=text", wantJSON(`{"b":"text"}`)},
				{`={"c":[1,true]}`, wantJSON(`{"c":[1,true]}`)},
			}, []string{"=a", "=5"}
		}
	case reflect.Slice:
		if ft.Elem().Kind() == reflect.String {
			return []typedSample{
				{"[0]=42", wantJSON(`["42"]`)},
				{`=["a","true"]`, wantJSON(`["a","true"]`)},
			}, []string{"=a", `={"a":1}`, "[1]=x"}
		}
	case reflect.Struct:
		if ft.NumField() == 0 {
			return nil, nil
		}
	}
	t.Fatalf("%s: no command-line samples for type %s; teach coerceValue and this test about it", where, ft)
	return nil, nil
}

// fieldByJSON returns the field of struct value v named name in JSON,
// pointers removed. ok is false when the pointer is nil.
func fieldByJSON(v reflect.Value, name string) (reflect.Value, bool) {
	v = reflect.Indirect(v)
	for i := 0; i < v.NumField(); i++ {
		tag, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		if tag != name {
			continue
		}
		f := v.Field(i)
		for f.Kind() == reflect.Pointer {
			if f.IsNil() {
				return f, false
			}
			f = f.Elem()
		}
		return f, true
	}
	return reflect.Value{}, false
}

// patchedRule applies "rule set" arguments to current the way the server
// does and decodes the result.
func patchedRule(t *testing.T, current rules.Rule, args ...string) (rules.Rule, error) {
	t.Helper()
	cur, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := buildRulePatch(cur, args)
	if err != nil {
		return rules.Rule{}, err
	}
	merged, err := api.MergePatch(cur, patch)
	if err != nil {
		t.Fatalf("patch %s does not apply: %v", patch, err)
	}
	var r rules.Rule
	if err := rules.DecodeJSON(merged, &r); err != nil {
		return rules.Rule{}, fmt.Errorf("patched rule %s does not decode: %w", merged, err)
	}
	return r, nil
}

// patchRejected reports whether buildRulePatch itself refuses args with a
// message about the value.
func patchRejected(t *testing.T, current rules.Rule, args ...string) bool {
	t.Helper()
	cur, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	_, err = buildRulePatch(cur, args)
	return rejectedClearly(err)
}

// rejectedClearly reports whether err refuses a value with a message that
// says what is wrong with it (not, say, a JSON encoding failure).
func rejectedClearly(err error) bool {
	if err == nil {
		return false
	}
	for _, w := range []string{" must be ", ", not an object", ", not a list", "out of range"} {
		if strings.Contains(err.Error(), w) {
			return true
		}
	}
	return false
}

// TestTypedValuesEveryActionField sets every parameter of every action
// kind (enumerated from the schema) through --action and through rule set,
// and checks the decoded rule holds the value with the field's type:
// strings stay strings even when they look like numbers, booleans or null,
// and numbers, booleans and durations are checked.
func TestTypedValuesEveryActionField(t *testing.T) {
	kinds := 0
	for kind, af := range jsonFields(actionType) {
		kinds++
		params := deref(af.typ)
		base := rules.Rule{Name: "r", Proxy: "p", Enabled: true,
			Actions: []rules.Action{mustAction(t, `{"`+kind+`":{}}`)}}

		// The bare kind works in both forms.
		if _, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{kind}}); err != nil {
			t.Errorf("--action %s: %v", kind, err)
		}
		for name, pf := range jsonFields(params) {
			where := kind + "." + name
			good, bad := samplesFor(t, where, pf.typ)
			for _, s := range good {
				arg := where + s.suffix
				r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{arg}})
				if err != nil {
					t.Errorf("--action %s: %v", arg, err)
				} else if f, ok := fieldByJSON(reflect.ValueOf(r.Actions[0].Params()), name); !ok {
					t.Errorf("--action %s: field not set", arg)
				} else if err := s.check(f); err != nil {
					t.Errorf("--action %s: %v", arg, err)
				}

				set := "actions[0]." + arg
				r, err = patchedRule(t, base, set)
				if err != nil {
					t.Errorf("rule set %s: %v", set, err)
				} else if f, ok := fieldByJSON(reflect.ValueOf(r.Actions[0].Params()), name); !ok {
					t.Errorf("rule set %s: field not set", set)
				} else if err := s.check(f); err != nil {
					t.Errorf("rule set %s: %v", set, err)
				}
			}
			for _, s := range bad {
				arg := where + s
				if _, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{arg}}); !rejectedClearly(err) {
					t.Errorf("--action %s: error %v, want the value refused", arg, err)
				}
				if !patchRejected(t, base, "actions[0]."+arg) {
					t.Errorf("rule set actions[0].%s: not refused", arg)
				}
			}
		}
		// Unknown parameters name the valid ones.
		_, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{kind + ".bogus=1"}})
		if err == nil || !strings.Contains(err.Error(), `unknown field "bogus"`) {
			t.Errorf("--action %s.bogus=1: %v", kind, err)
		}
	}
	if kinds != len(rules.ActionKinds()) {
		t.Fatalf("walked %d action kinds, the schema has %d", kinds, len(rules.ActionKinds()))
	}
}

// TestTypedValuesTriggerAndMatch covers every trigger and match field,
// enumerated from the schema, through --trigger/--match and rule set.
func TestTypedValuesTriggerAndMatch(t *testing.T) {
	base := rules.Rule{Name: "r", Proxy: "p", Enabled: true, Actions: []rules.Action{mustAction(t, `"drop"`)}}
	for _, part := range []struct {
		name string
		typ  reflect.Type
		spec func(arg string) ruleSpec
		get  func(r rules.Rule) reflect.Value
	}{
		{"trigger", triggerType,
			func(arg string) ruleSpec {
				return ruleSpec{name: "r", proxy: "p", actions: []string{"drop"}, triggers: []string{arg}}
			},
			func(r rules.Rule) reflect.Value { return reflect.ValueOf(r.Trigger) }},
		{"match", matchType,
			func(arg string) ruleSpec {
				return ruleSpec{name: "r", proxy: "p", actions: []string{"drop"}, matches: []string{arg}}
			},
			func(r rules.Rule) reflect.Value { return reflect.ValueOf(r.Match) }},
	} {
		for name, f := range jsonFields(part.typ) {
			ft := deref(f.typ)
			type entry struct {
				path string
				leaf string
				typ  reflect.Type
			}
			entries := []entry{{name, name, f.typ}}
			if ft.Kind() == reflect.Struct && ft != durationType {
				// window: its own fields.
				entries = nil
				for sub, sf := range jsonFields(ft) {
					entries = append(entries, entry{name + "." + sub, sub, sf.typ})
				}
			}
			for _, e := range entries {
				good, bad := samplesFor(t, part.name+"."+e.path, e.typ)
				for _, s := range good {
					arg := e.path + s.suffix
					get := func(r rules.Rule) (reflect.Value, bool) {
						v, ok := fieldByJSON(part.get(r), name)
						if ok && e.path != name {
							v, ok = fieldByJSON(v, e.leaf)
						}
						return v, ok
					}
					r, err := ruleFromDoc(nil, part.spec(arg))
					if err != nil {
						t.Errorf("--%s %s: %v", part.name, arg, err)
					} else if v, ok := get(r); !ok {
						t.Errorf("--%s %s: field not set", part.name, arg)
					} else if err := s.check(v); err != nil {
						t.Errorf("--%s %s: %v", part.name, arg, err)
					}
					set := part.name + "." + arg
					r, err = patchedRule(t, base, set)
					if err != nil {
						t.Errorf("rule set %s: %v", set, err)
					} else if v, ok := get(r); !ok {
						t.Errorf("rule set %s: field not set", set)
					} else if err := s.check(v); err != nil {
						t.Errorf("rule set %s: %v", set, err)
					}
				}
				for _, s := range bad {
					arg := e.path + s
					if _, err := ruleFromDoc(nil, part.spec(arg)); !rejectedClearly(err) {
						t.Errorf("--%s %s: error %v, want the value refused", part.name, arg, err)
					}
					if !patchRejected(t, base, part.name+"."+arg) {
						t.Errorf("rule set %s.%s: not refused", part.name, arg)
					}
				}
			}
		}
	}
}

// TestTypedValuesReported covers the commands from the bug report and the
// rule-level fields.
func TestTypedValuesReported(t *testing.T) {
	r, err := ruleFromDoc(nil, ruleSpec{name: "pgfail", proxy: "pg", actions: []string{"pg_error.sqlstate=40001"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Actions[0].PGError == nil || r.Actions[0].PGError.SQLState != "40001" {
		t.Fatalf("pg_error %+v", r.Actions[0].PGError)
	}
	base := rules.Rule{Name: "r", Proxy: "pg", Enabled: true,
		Actions: []rules.Action{mustAction(t, `{"pg_error":{"sqlstate":"57P01"}}`)},
		Match:   rules.Match{Headers: map[string]string{"x-a": "1"}}}
	r, err = patchedRule(t, base, "actions[0].pg_error.sqlstate=40001", "match.path=123", "match.headers.x-id=42",
		"scope=connection", "enabled=false", "proxy=true")
	if err != nil {
		t.Fatal(err)
	}
	if r.Actions[0].PGError.SQLState != "40001" || r.Match.Path != "123" || r.Match.Headers["x-id"] != "42" ||
		r.Match.Headers["x-a"] != "1" || r.Scope != rules.ScopeConnection || r.Enabled || r.Proxy != "true" {
		t.Fatalf("rule %+v", r)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"enabled=yes"}, "enabled must be true or false"},
		{[]string{"enabled=null"}, "enabled is required"},
		{[]string{"actions=null"}, "actions is required"},
		{[]string{"actions[0].pg_error.bogus=1"}, `unknown field "bogus" in actions[0].pg_error (valid: message, phase, preset, severity, sqlstate)`},
		{[]string{"bogus=1"}, `unknown field "bogus" (valid: actions, enabled, expires_at, match, name, proxy, scope, trigger, ttl)`},
		{[]string{"match=foo"}, "match must be a JSON object"},
		{[]string{"actions={}"}, "actions must be a JSON list"},
		{[]string{"actions[0].pg_error.sqlstate.x=1"}, "actions[0].pg_error.sqlstate is a string, not an object"},
		{[]string{"enabled[0]=1"}, "enabled is true or false, not a list"},
		{[]string{"trigger.window.on=5"}, "trigger.window.on must be a duration"},
		{[]string{"trigger.every_nth=3s"}, "trigger.every_nth must be an integer"},
	} {
		cur, _ := json.Marshal(base)
		_, err := buildRulePatch(cur, tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: error %v, want %q", tc.args, err, tc.want)
		}
	}

	// Null clears optional fields only.
	r, err = patchedRule(t, base, "match.headers=null", "trigger.percent=5", "trigger.percent=null")
	if err != nil {
		t.Fatal(err)
	}
	if r.Match.Headers != nil || r.Trigger.Percent != nil {
		t.Fatalf("after null: %+v", r)
	}
	// An empty value clears an optional text field; null is text there.
	withPath := base
	withPath.Match.Path = "/x"
	r, err = patchedRule(t, withPath, "match.path=")
	if err != nil {
		t.Fatal(err)
	}
	if r.Match.Path != "" {
		t.Fatalf("match.path= left %q", r.Match.Path)
	}
	b, err := json.Marshal(r.Match)
	if err != nil || strings.Contains(string(b), "path") {
		t.Fatalf("match after clearing path: %s %v", b, err)
	}
	if r, err = patchedRule(t, withPath, "match.path=null"); err != nil || r.Match.Path != "null" {
		t.Fatalf("match.path=null: %q %v", r.Match.Path, err)
	}
	// A whole action can still be given as JSON, or as its bare kind.
	r, err = patchedRule(t, base, `actions[1]={"delay":{"ms":5}}`, "actions[2]=drop")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Actions) != 3 || r.Actions[1].Delay == nil || r.Actions[1].Delay.MS != 5 || r.Actions[2].Drop == nil {
		t.Fatalf("actions %+v", r.Actions)
	}
	if _, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "p", actions: []string{"nope"}}); err == nil ||
		!strings.Contains(err.Error(), `unknown action "nope" (valid: abort, accept_delay,`) {
		t.Fatalf("unknown kind: %v", err)
	}
}

// mustAction decodes one action.
func mustAction(t *testing.T, doc string) rules.Action {
	t.Helper()
	var a rules.Action
	if err := json.Unmarshal([]byte(doc), &a); err != nil {
		t.Fatal(err)
	}
	return a
}
