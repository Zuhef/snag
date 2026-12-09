package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// Schema roots that "key.path=value" arguments are typed against.
var (
	ruleType     = reflect.TypeFor[rules.Rule]()
	actionType   = reflect.TypeFor[rules.Action]()
	triggerType  = reflect.TypeFor[rules.Trigger]()
	matchType    = reflect.TypeFor[rules.Match]()
	durationType = reflect.TypeFor[rules.Duration]()
	// timestampType is a text slot: the server checks the RFC 3339 format.
	timestampType = reflect.TypeFor[rules.Timestamp]()
	rawJSONType   = reflect.TypeFor[json.RawMessage]()
)

// slotKind is the shape of the value a schema position holds.
type slotKind int

// Value shapes. slotAny is a position with no schema type (map[string]any
// values, json.RawMessage), which takes any JSON value.
const (
	slotString slotKind = iota
	slotInt
	slotUint
	slotFloat
	slotBool
	slotDuration
	slotObject
	slotList
	slotAny
)

// slot is the schema type at the end of a path.
type slot struct {
	kind slotKind
	// typ is the Go type, pointers removed (nil for slotAny).
	typ reflect.Type
	// optional reports that the position may be cleared with null: an
	// omitempty/omitzero field, a map entry, a list element (null removes
	// the element) or a position without a schema type.
	optional bool
}

// describe names the shape for messages.
func (s slot) describe() string {
	switch s.kind {
	case slotString:
		return "a string"
	case slotInt, slotUint:
		return "an integer"
	case slotFloat:
		return "a number"
	case slotBool:
		return "true or false"
	case slotDuration:
		return "a duration"
	case slotObject:
		return "an object"
	case slotList:
		return "a list"
	}
	return "any JSON value"
}

// slotOf classifies t (pointers already removed).
func slotOf(t reflect.Type) (slot, error) {
	if t == nil {
		return slot{kind: slotAny}, nil
	}
	if t == durationType {
		return slot{kind: slotDuration, typ: t}, nil
	}
	if t == rawJSONType {
		return slot{kind: slotAny, typ: t}, nil
	}
	if t == timestampType {
		return slot{kind: slotString, typ: t}, nil
	}
	switch t.Kind() {
	case reflect.String:
		return slot{kind: slotString, typ: t}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return slot{kind: slotInt, typ: t}, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return slot{kind: slotUint, typ: t}, nil
	case reflect.Float32, reflect.Float64:
		return slot{kind: slotFloat, typ: t}, nil
	case reflect.Bool:
		return slot{kind: slotBool, typ: t}, nil
	case reflect.Struct, reflect.Map:
		return slot{kind: slotObject, typ: t}, nil
	case reflect.Slice, reflect.Array:
		return slot{kind: slotList, typ: t}, nil
	case reflect.Interface:
		return slot{kind: slotAny, typ: t}, nil
	}
	return slot{}, fmt.Errorf("unsupported schema type %s", t)
}

// jsonField is a struct field as JSON sees it.
type jsonField struct {
	name      string
	typ       reflect.Type
	omittable bool
}

// jsonFields lists the JSON members of struct type t, by name.
func jsonFields(t reflect.Type) map[string]jsonField {
	out := map[string]jsonField{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" && f.Anonymous {
			if et := deref(f.Type); et.Kind() == reflect.Struct {
				// encoding/json promotes the members of an untagged
				// embedded struct; outer fields win.
				for n, ef := range jsonFields(et) {
					if _, dup := out[n]; !dup {
						out[n] = ef
					}
				}
				continue
			}
		}
		if name == "" {
			name = f.Name
		}
		omit := false
		for _, o := range strings.Split(opts, ",") {
			if o == "omitempty" || o == "omitzero" {
				omit = true
			}
		}
		out[name] = jsonField{name: name, typ: f.Type, omittable: omit}
	}
	return out
}

// validKeys lists the JSON member names of struct type t, sorted.
func validKeys(t reflect.Type) string {
	fs := jsonFields(t)
	if len(fs) == 0 {
		return "it takes no fields"
	}
	names := make([]string, 0, len(fs))
	for n := range fs {
		names = append(names, n)
	}
	sort.Strings(names)
	return "valid: " + strings.Join(names, ", ")
}

// deref removes pointer levels from t.
func deref(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// resolveSlot walks path from root by JSON member names and returns the
// schema slot at its end. Unknown members are errors that list the valid
// ones; a path that steps into a scalar, or uses an index on an object (or
// a key on a list), is an error too.
func resolveSlot(root reflect.Type, path []rules.PathElem) (slot, error) {
	cur := deref(root)
	optional := false
	for i, e := range path {
		here := pathString(path[:i])
		s, err := slotOf(cur)
		if err != nil {
			return slot{}, err
		}
		if s.kind == slotAny {
			// No schema below this point.
			return slot{kind: slotAny, optional: true}, nil
		}
		if e.IsIndex {
			if s.kind != slotList {
				if here == "" {
					return slot{}, errors.New("the document is not a list")
				}
				return slot{}, fmt.Errorf("%s is %s, not a list", here, s.describe())
			}
			cur = deref(cur.Elem())
			optional = true
			continue
		}
		switch {
		case s.kind == slotObject && cur.Kind() == reflect.Map:
			if cur.Key().Kind() != reflect.String {
				return slot{}, fmt.Errorf("unsupported schema type %s", cur)
			}
			cur = deref(cur.Elem())
			optional = true
		case s.kind == slotObject:
			f, ok := jsonFields(cur)[e.Key]
			if !ok {
				if here == "" {
					return slot{}, fmt.Errorf("unknown field %q (%s)", e.Key, validKeys(cur))
				}
				return slot{}, fmt.Errorf("unknown field %q in %s (%s)", e.Key, here, validKeys(cur))
			}
			optional = f.omittable
			cur = deref(f.typ)
		default:
			return slot{}, fmt.Errorf("%s is %s, not an object", here, s.describe())
		}
	}
	s, err := slotOf(cur)
	if err != nil {
		return slot{}, err
	}
	s.optional = optional || s.kind == slotAny
	return s, nil
}

// coerceValue converts the raw text of an assignment to the JSON value its
// slot holds. del is set when the value is null and the slot may be
// cleared.
//
//   - Strings (and string-typed enums) take the text verbatim, so 40001,
//     true and null are strings; a JSON-quoted value ("\"x\"") is unquoted.
//   - Numbers must be JSON numbers (integers for integer fields); they are
//     kept exact as json.Number.
//   - Booleans must be true or false.
//   - Durations are Go durations such as 500ms or 30s.
//   - Objects and lists must be JSON of that shape.
//   - Positions without a schema type take JSON when valid, else a string.
//
// null clears an optional non-string position and is an error elsewhere.
func coerceValue(s slot, raw string, where string) (value any, del bool, err error) {
	if s.typ == timestampType && strings.TrimSpace(raw) == "null" {
		// A timestamp is never the text "null": it clears the field.
		if !s.optional {
			return nil, false, fmt.Errorf("%s is required and cannot be cleared with null", where)
		}
		return nil, true, nil
	}
	if s.kind == slotString {
		if len(raw) >= 2 && raw[0] == '"' {
			if v, ok := parseJSONValue(raw); ok {
				if str, ok := v.(string); ok {
					return str, false, nil
				}
			}
		}
		return raw, false, nil
	}
	if s.kind == slotAny {
		if v, ok := parseJSONValue(raw); ok {
			return v, v == nil, nil
		}
		return raw, false, nil
	}
	t := strings.TrimSpace(raw)
	if t == "null" {
		if !s.optional {
			return nil, false, fmt.Errorf("%s is required and cannot be cleared with null", where)
		}
		return nil, true, nil
	}
	bad := func() error {
		return fmt.Errorf("%s must be %s, got %q", where, s.describe(), truncateForMessage(raw))
	}
	// num is t as a JSON number token ("" when it is not one), so that
	// forms such as 007 or +5, which strconv accepts, are refused.
	num := ""
	if v, ok := parseJSONValue(t); ok {
		if n, isNum := v.(json.Number); isNum {
			num = string(n)
		}
	}
	switch s.kind {
	case slotInt:
		if _, err := strconv.ParseInt(num, 10, s.typ.Bits()); num == "" || err != nil {
			return nil, false, bad()
		}
		return json.Number(num), false, nil
	case slotUint:
		if _, err := strconv.ParseUint(num, 10, s.typ.Bits()); num == "" || err != nil {
			return nil, false, bad()
		}
		return json.Number(num), false, nil
	case slotFloat:
		if num == "" {
			return nil, false, bad()
		}
		n := json.Number(num)
		f, err := strconv.ParseFloat(num, s.typ.Bits())
		if err != nil || math.IsInf(f, 0) {
			return nil, false, bad()
		}
		return n, false, nil
	case slotBool:
		switch t {
		case "true":
			return true, false, nil
		case "false":
			return false, false, nil
		}
		return nil, false, bad()
	case slotDuration:
		d := t
		if v, ok := parseJSONValue(t); ok {
			if str, ok := v.(string); ok {
				d = str
			}
		}
		if _, err := time.ParseDuration(d); err != nil {
			return nil, false, fmt.Errorf("%s must be a duration such as 500ms or 30s, got %q", where, truncateForMessage(raw))
		}
		return d, false, nil
	case slotObject:
		v, ok := parseJSONValue(t)
		if _, isObj := v.(map[string]any); ok && isObj {
			return v, false, nil
		}
		// An action may be written as its bare kind.
		if s.typ == actionType {
			if str, isStr := v.(string); ok && isStr {
				return str, false, nil
			}
			if !ok && t != "" && !strings.ContainsAny(t, "{}[]\" ") {
				return t, false, nil
			}
		}
		return nil, false, fmt.Errorf("%s must be a JSON object, got %q", where, truncateForMessage(raw))
	case slotList:
		v, ok := parseJSONValue(t)
		if _, isList := v.([]any); ok && isList {
			return v, false, nil
		}
		return nil, false, fmt.Errorf("%s must be a JSON list, got %q", where, truncateForMessage(raw))
	}
	return nil, false, bad()
}

// truncateForMessage shortens s for an error message.
func truncateForMessage(s string) string {
	const max = 64
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// parseTypedAssignment parses "key.path=value" and converts the value to
// the type the schema rooted at root holds at that path (see coerceValue).
func parseTypedAssignment(s string, root reflect.Type) (assignment, error) {
	a, err := parseAssignment(s, false)
	if err != nil {
		return assignment{}, err
	}
	a.path = joinPathKeys(root, a.path)
	sl, err := resolveSlot(root, a.path)
	if err != nil {
		return assignment{}, err
	}
	raw, _ := a.value.(string)
	if a.value, a.del, err = coerceValue(sl, raw, pathString(a.path)); err != nil {
		return assignment{}, err
	}
	return a, nil
}

// joinPathKeys joins the path elements that follow the key of a map with
// untyped values into that one key. The only such map in the schema is
// json_mutate.set, whose keys are JSON paths themselves: so
// json_mutate.set.user.name=x sets the path "user.name" rather than
// replacing "user" with the object {"name": x}. Other paths are returned
// unchanged (resolveSlot reports what is wrong with them).
func joinPathKeys(root reflect.Type, path []rules.PathElem) []rules.PathElem {
	cur := deref(root)
	for i, e := range path {
		switch {
		case cur == nil:
			return path
		case e.IsIndex:
			if k := cur.Kind(); k != reflect.Slice && k != reflect.Array {
				return path
			}
			cur = deref(cur.Elem())
		case cur.Kind() == reflect.Map:
			if cur.Elem().Kind() == reflect.Interface && i+1 < len(path) {
				return append(path[:i:i], rules.PathElem{Key: pathString(path[i:])})
			}
			cur = deref(cur.Elem())
		case cur.Kind() == reflect.Struct && cur != durationType:
			f, ok := jsonFields(cur)[e.Key]
			if !ok {
				return path
			}
			cur = deref(f.typ)
		default:
			return path
		}
	}
	return path
}
