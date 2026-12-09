package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"github.com/zuhef/snag/internal/rules"
)

// assignment is one "key.path=value" argument.
type assignment struct {
	// key is the path as written.
	key string
	// path is the parsed path; path[0] is always an object key.
	path []rules.PathElem
	// value is the decoded value; nil with del set means JSON null.
	value any
	// del is set when value is JSON null (delete the member).
	del bool
}

// parseAssignment parses "key.path=value". With jsonValues the value is
// decoded as JSON when it is valid JSON and taken as a string otherwise;
// without, it is always a string.
func parseAssignment(s string, jsonValues bool) (assignment, error) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return assignment{}, fmt.Errorf("%q: want key.path=value", s)
	}
	key, raw := s[:i], s[i+1:]
	path, err := rules.ParseJSONPath(key)
	if err != nil {
		return assignment{}, fmt.Errorf("%q: %w", key, err)
	}
	if len(path) == 0 || path[0].IsIndex {
		return assignment{}, fmt.Errorf("%q: the path must start with a field name", key)
	}
	a := assignment{key: key, path: path, value: raw}
	if jsonValues {
		if v, ok := parseJSONValue(raw); ok {
			a.value = v
			a.del = v == nil
		}
	}
	return a, nil
}

// parseJSONValue decodes s as one JSON value (numbers kept exact). ok is
// false when s is not exactly one valid JSON value.
func parseJSONValue(s string) (v any, ok bool) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return v, true
}

// decodeGeneric decodes a JSON document into maps, slices and json.Number.
func decodeGeneric(doc []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// pathString formats path[:n] for messages.
func pathString(path []rules.PathElem) string {
	var b strings.Builder
	for i, e := range path {
		if e.IsIndex {
			b.WriteString("[" + strconv.Itoa(e.Index) + "]")
			continue
		}
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(e.Key)
	}
	return b.String()
}

// setIn sets (or, with del, removes) the value at path inside node and
// returns the updated node. Missing objects and lists are created; a list
// index may be at most the list's length (equal appends).
func setIn(node any, path []rules.PathElem, value any, del bool, done []rules.PathElem) (any, error) {
	if len(path) == 0 {
		return value, nil
	}
	e := path[0]
	here := done[:len(done):len(done)]
	here = append(here, e)
	if e.IsIndex {
		var arr []any
		if node != nil {
			a, ok := node.([]any)
			if !ok {
				return nil, fmt.Errorf("%s is not a list", pathString(done))
			}
			arr = a
		}
		if e.Index > len(arr) {
			return nil, fmt.Errorf("%s: index out of range (the list has %d item(s))", pathString(here), len(arr))
		}
		if len(path) == 1 && del {
			if e.Index < len(arr) {
				arr = append(arr[:e.Index:e.Index], arr[e.Index+1:]...)
			}
			return arr, nil
		}
		if e.Index == len(arr) {
			arr = append(arr, nil)
		}
		child, err := setIn(arr[e.Index], path[1:], value, del, here)
		if err != nil {
			return nil, err
		}
		arr[e.Index] = child
		return arr, nil
	}
	var m map[string]any
	if node != nil {
		o, ok := node.(map[string]any)
		if !ok {
			if len(done) == 0 {
				return nil, errors.New("the document is not an object")
			}
			return nil, fmt.Errorf("%s is not an object", pathString(done))
		}
		m = o
	} else {
		m = map[string]any{}
	}
	if len(path) == 1 && del {
		delete(m, e.Key)
		return m, nil
	}
	child, err := setIn(m[e.Key], path[1:], value, del, here)
	if err != nil {
		return nil, err
	}
	m[e.Key] = child
	return m, nil
}

// mergeDiff returns the RFC 7396 merge patch that turns from into to, and
// whether they differ at all. Objects are compared member by member
// (members missing from to become null); anything else, lists included,
// is replaced whole.
func mergeDiff(from, to any) (any, bool) {
	fm, fok := from.(map[string]any)
	tm, tok := to.(map[string]any)
	if !fok || !tok {
		if reflect.DeepEqual(from, to) {
			return nil, false
		}
		return to, true
	}
	patch := map[string]any{}
	for k, fv := range fm {
		if _, ok := tm[k]; !ok {
			patch[k] = nil
			continue
		}
		if d, changed := mergeDiff(fv, tm[k]); changed {
			patch[k] = d
		}
	}
	for k, tv := range tm {
		if _, ok := fm[k]; !ok && tv != nil {
			patch[k] = tv
		}
	}
	return patch, len(patch) > 0
}

// buildRulePatch turns "key.path=value" arguments into an RFC 7396 merge
// patch for the rule whose current JSON is current.
//
// Each value is converted to the type the rule schema has at its path (see
// coerceValue): ms=300 is a number, sqlstate=40001 a string, x=null clears
// an optional field. Every assignment is applied, in order, to a copy of
// the current rule, and the patch is the difference between the two:
// setting an object replaces it (members it lacks are deleted), and since
// merge patch replaces lists whole, a path through a list index
// (actions[0].latency.ms=300) sends the whole edited list. Setting
// trigger.<kind> also deletes the trigger kind currently set, since a
// trigger holds exactly one kind.
func buildRulePatch(current []byte, args []string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("nothing to set: give at least one key.path=value")
	}
	orig, err := decodeGeneric(current)
	if err != nil {
		return nil, fmt.Errorf("decode rule: %w", err)
	}
	if _, ok := orig.(map[string]any); !ok {
		return nil, errors.New("decode rule: not a JSON object")
	}
	// A second decode is the working copy (setIn edits in place).
	doc, err := decodeGeneric(current)
	if err != nil {
		return nil, fmt.Errorf("decode rule: %w", err)
	}
	setTrigger := map[string]bool{}
	for _, arg := range args {
		a, err := parseTypedAssignment(arg, ruleType)
		if err != nil {
			return nil, err
		}
		if a.path[0].Key == "name" {
			return nil, errors.New("the rule name cannot be changed (add a new rule and remove this one)")
		}
		if len(a.path) == 1 && a.path[0].Key == "ttl" && a.del {
			return nil, errors.New("ttl is not stored; use expires_at=null to remove the expiry")
		}
		if doc, err = setIn(doc, a.path, a.value, a.del, nil); err != nil {
			return nil, err
		}
		if len(a.path) >= 2 && a.path[0].Key == "trigger" && !a.path[1].IsIndex {
			setTrigger[a.path[1].Key] = true
		}
	}
	if len(setTrigger) > 0 {
		if t, ok := doc.(map[string]any)["trigger"].(map[string]any); ok {
			if ot, ok := orig.(map[string]any)["trigger"].(map[string]any); ok {
				for k := range ot {
					if !setTrigger[k] {
						delete(t, k)
					}
				}
			}
		}
	}
	patch, changed := mergeDiff(orig, doc)
	if !changed {
		patch = map[string]any{}
	}
	return json.Marshal(patch)
}

// ruleSpec is the flag form of a rule for "snag rule add".
type ruleSpec struct {
	name, proxy, scope string
	disabled           bool
	actions            []string
	triggers           []string
	matches            []string
}

// buildRuleDoc builds the JSON document of a rule from flags, starting
// from base (a preset rule, or nil). Each --action is "kind",
// "kind.param=value" or "kind={json}"; arguments naming the same kind fill
// one action, in order of first appearance. --trigger is "always" or
// "kind=value" (window.on=30s for nested fields), and --match
// "field=value" (headers.NAME=glob for headers). Values are converted to
// the schema type of their field (see coerceValue).
func buildRuleDoc(base map[string]any, s ruleSpec) (map[string]any, error) {
	doc := base
	if doc == nil {
		doc = map[string]any{}
	}
	if s.name != "" {
		doc["name"] = s.name
	}
	if s.proxy != "" {
		doc["proxy"] = s.proxy
	}
	if s.scope != "" {
		doc["scope"] = s.scope
	}
	doc["enabled"] = !s.disabled

	if len(s.actions) > 0 {
		var (
			actions []any
			kinds   []string
		)
		for _, spec := range s.actions {
			kind, param, hasParam := strings.Cut(spec, ".")
			whole := false
			if eq := strings.IndexByte(kind, '='); eq >= 0 {
				// "kind={json}" sets every parameter at once.
				kind, param, hasParam, whole = spec[:eq], spec[eq+1:], true, true
			}
			if kind == "" {
				return nil, fmt.Errorf("--action %q: missing action kind", spec)
			}
			if _, known := jsonFields(actionType)[kind]; !known {
				return nil, fmt.Errorf("--action %q: unknown action %q (%s)", spec, kind, validKeys(actionType))
			}
			i := indexOf(kinds, kind)
			if i < 0 {
				kinds = append(kinds, kind)
				actions = append(actions, map[string]any{kind: map[string]any{}})
				i = len(actions) - 1
			}
			if !hasParam {
				continue
			}
			key := kind + "." + param
			if whole {
				key = kind + "=" + param
			}
			a, err := parseTypedAssignment(key, actionType)
			if err != nil {
				return nil, fmt.Errorf("--action %q: %w", spec, err)
			}
			next, err := setIn(actions[i], a.path, a.value, a.del, nil)
			if err != nil {
				return nil, fmt.Errorf("--action %q: %w", spec, err)
			}
			actions[i] = next
		}
		doc["actions"] = actions
	}

	if len(s.triggers) > 0 {
		trig := map[string]any{}
		var node any = trig
		for _, spec := range s.triggers {
			arg := spec
			if !strings.Contains(spec, "=") {
				// Only a true/false kind (always) may be written bare;
				// any other kind needs its value.
				if path, err := rules.ParseJSONPath(spec); err == nil && len(path) > 0 && !path[0].IsIndex {
					if sl, err := resolveSlot(triggerType, path); err == nil && sl.kind != slotBool {
						return nil, fmt.Errorf("--trigger %q: give a value, as in %s=VALUE", spec, spec)
					}
				}
				arg += "=true"
			}
			a, err := parseTypedAssignment(arg, triggerType)
			if err != nil {
				return nil, fmt.Errorf("--trigger %q: %w", spec, err)
			}
			if node, err = setIn(node, a.path, a.value, a.del, nil); err != nil {
				return nil, fmt.Errorf("--trigger %q: %w", spec, err)
			}
		}
		doc["trigger"] = node
	}

	if len(s.matches) > 0 {
		var node any
		if m, ok := doc["match"].(map[string]any); ok {
			node = m
		}
		for _, spec := range s.matches {
			a, err := parseTypedAssignment(spec, matchType)
			if err != nil {
				return nil, fmt.Errorf("--match %q: %w", spec, err)
			}
			if node, err = setIn(node, a.path, a.value, a.del, nil); err != nil {
				return nil, fmt.Errorf("--match %q: %w", spec, err)
			}
		}
		doc["match"] = node
	}
	return doc, nil
}

// indexOf returns the index of s in list, or -1.
func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}
