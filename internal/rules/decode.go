package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Decoding limits. They bound the work done on hostile input.
const (
	// MaxConfigBytes is the largest config document Load/LoadJSON accept.
	MaxConfigBytes = 8 << 20
	// maxTreeNodes bounds the number of values after YAML alias expansion.
	// CheckYAMLSize enforces it for YAML before yaml.v3 builds a node tree.
	maxTreeNodes = 200_000
	// maxTreeDepth bounds nesting depth.
	maxTreeDepth = 64
	// maxDecodeErrorBytes bounds the field paths and messages of the
	// errors one decode collects. Every error under a key repeats the key
	// in its path, so without it a long key above many bad values would
	// retain key length times error count bytes.
	maxDecodeErrorBytes = 1 << 20
	// maxExpandedBytes bounds the bytes of all keys and scalar values
	// after YAML alias expansion. A document without aliases holds at
	// most about 1.5 times its own length (escapes such as \L decode to
	// more bytes than their source), so only alias amplification can
	// reach it.
	maxExpandedBytes = 16 << 20
)

// Load parses a YAML config, applies defaults and validates it. Any error
// is a ValidationErrors.
func Load(data []byte) (*Config, error) {
	c, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadJSON is Load for a JSON document.
func LoadJSON(data []byte) (*Config, error) {
	c, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Parse decodes a YAML config strictly (unknown fields and type mismatches
// are errors with field paths) and applies defaults, without validating.
// Any error is a ValidationErrors.
func Parse(data []byte) (*Config, error) {
	c := &Config{}
	if err := DecodeYAML(data, c); err != nil {
		return nil, err
	}
	c.ApplyDefaults()
	return c, nil
}

// ParseJSON is Parse for a JSON document.
func ParseJSON(data []byte) (*Config, error) {
	c := &Config{}
	if err := DecodeJSON(data, c); err != nil {
		return nil, err
	}
	c.ApplyDefaults()
	return c, nil
}

// DecodeYAML strictly decodes a YAML document into v, which must be a
// pointer to a schema type (*Config, *Rule, *ProxySpec, *Action, ...).
// Unknown fields and type mismatches are reported as ValidationErrors with
// field paths relative to v. Defaults are not applied.
func DecodeYAML(data []byte, v any) (err error) {
	if err := CheckYAMLSize(data); err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			err = fieldErr("", fmt.Sprintf("yaml: malformed document (%v)", r))
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return decodeTree(nil, v)
		}
		return fieldErr("", err.Error())
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return fieldErr("", err.Error())
		}
		return fieldErr("", "multiple YAML documents are not supported")
	}
	return decodeYAMLNode(&doc, v)
}

// DecodeJSON strictly decodes a JSON document into v. See DecodeYAML.
func DecodeJSON(data []byte, v any) error {
	if len(data) > MaxConfigBytes {
		return fieldErr("", fmt.Sprintf("document exceeds %d bytes", MaxConfigBytes))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	b := &treeBuilder{}
	tree, err := b.fromJSON(dec, nil, 0)
	if err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fieldErr("", "unexpected data after the JSON value")
	}
	return decodeTree(tree, v)
}

func decodeYAMLNode(n *yaml.Node, v any) error {
	b := &treeBuilder{}
	tree, err := b.fromYAML(n, nil, 0)
	if err != nil {
		return err
	}
	return decodeTree(tree, v)
}

// decodeYAMLInto implements UnmarshalYAML for schema types so that
// yaml.Unmarshal into them is as strict as Load.
func decodeYAMLInto(n *yaml.Node, v any) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fieldErr("", fmt.Sprintf("yaml: malformed document (%v)", r))
		}
	}()
	return decodeYAMLNode(n, v)
}

// decodeTree checks tree against the Go type of v, then decodes it via
// encoding/json (which runs the schema types' UnmarshalJSON defaults).
func decodeTree(tree any, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fieldErr("", "decode target must be a non-nil pointer")
	}
	var errs decodeErrs
	out, present := conform(nil, tree, rv.Type().Elem(), 0, &errs)
	if errs.list != nil {
		return errs.result()
	}
	if !present {
		out = map[string]any{}
		if rv.Type().Elem().Kind() != reflect.Struct {
			return fieldErr("", "document is empty")
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fieldErr("", err.Error())
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fieldErr("", err.Error())
	}
	return nil
}

// decodeErrs collects the errors of one decode, up to maxDecodeErrorBytes
// of field paths and messages; later errors are only counted. Paths are
// rendered only for errors that are kept.
type decodeErrs struct {
	list    ValidationErrors
	bytes   int
	omitted int
}

func (e *decodeErrs) add(path *fpath, msg string) {
	if e.omitted > 0 {
		e.omitted++
		return
	}
	field := path.String()
	if n := len(field) + len(msg); len(e.list) == 0 || e.bytes+n <= maxDecodeErrorBytes {
		e.bytes += n
		e.list = append(e.list, FieldError{Field: field, Message: msg})
		return
	}
	e.omitted = 1
}

// result returns the kept errors, followed by one entry counting the
// omitted ones.
func (e *decodeErrs) result() ValidationErrors {
	if e.omitted == 0 {
		return e.list
	}
	return append(e.list, FieldError{Message: fmt.Sprintf("%d more errors not shown (error output is limited to %d bytes)", e.omitted, maxDecodeErrorBytes)})
}

// --- generic tree ---------------------------------------------------------

// tObj is an ordered mapping.
type tObj struct {
	keys []string
	m    map[string]any
}

// yScalar is a YAML scalar: val is the resolved value (nil, bool, int,
// int64, uint64, float64 or string) and raw the source text. tag is the
// explicit core tag written in the document ("!!str", "!!int", "!!float",
// "!!bool" or "!!null"), or "" when the scalar is untagged.
type yScalar struct {
	raw string
	val any
	tag string
}

type treeBuilder struct {
	nodes int
	bytes int
}

func (b *treeBuilder) count(path *fpath) error {
	b.nodes++
	if b.nodes > maxTreeNodes {
		return fieldErr(path.String(), fmt.Sprintf("document too large (more than %d values after alias expansion)", maxTreeNodes))
	}
	return nil
}

// countBytes adds n scalar bytes (a key or a value) to the expanded size.
func (b *treeBuilder) countBytes(path *fpath, n int) error {
	b.bytes += n
	if b.bytes > maxExpandedBytes {
		return fieldErr(path.String(), fmt.Sprintf("document too large after alias expansion (more than %d bytes of keys and values)", maxExpandedBytes))
	}
	return nil
}

// explicitTag returns the tag written in the document for n, or "" when n
// carries none (yaml.v3 also fills Tag with the resolved tag of untagged
// nodes, which must not count as explicit).
func explicitTag(n *yaml.Node) string {
	if n.Style&yaml.TaggedStyle == 0 {
		return ""
	}
	return n.Tag
}

// tagErr reports a tag that is not allowed at path.
func tagErr(path *fpath, n *yaml.Node, tag, want string) error {
	return fieldErr(path.String(), fmt.Sprintf("line %d: YAML tag %s is not allowed here (%s)", n.Line, tag, want))
}

// scalarTagTypes lists the core scalar tags a document may write and the
// Go types their value must resolve to.
var scalarTagTypes = map[string]func(v any) bool{
	"!!str":   func(v any) bool { _, ok := v.(string); return ok },
	"!!int":   func(v any) bool { return isIntValue(v) },
	"!!float": func(v any) bool { _, ok := v.(float64); return ok || isIntValue(v) },
	"!!bool":  func(v any) bool { _, ok := v.(bool); return ok },
	"!!null":  func(v any) bool { return v == nil },
}

const scalarTagsHint = "only !!str, !!int, !!float, !!bool and !!null are supported on values"

func isIntValue(v any) bool {
	switch v.(type) {
	case int, int64, uint64:
		return true
	}
	return false
}

func (b *treeBuilder) fromYAML(n *yaml.Node, path *fpath, depth int) (any, error) {
	if depth > maxTreeDepth {
		return nil, fieldErr(path.String(), "document nested too deeply")
	}
	if err := b.count(path); err != nil {
		return nil, err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return b.fromYAML(n.Content[0], path, depth+1)
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, fieldErr(path.String(), "unresolved alias")
		}
		return b.fromYAML(n.Alias, path, depth+1)
	case yaml.MappingNode:
		if tag := explicitTag(n); tag != "" && tag != "!!map" {
			return nil, tagErr(path, n, tag, "only !!map is supported on mappings")
		}
		o := &tObj{m: make(map[string]any, len(n.Content)/2)}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, val := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return nil, fieldErr(path.String(), fmt.Sprintf("line %d: mapping keys must be scalars", k.Line))
			}
			if tag := explicitTag(k); tag != "" && tag != "!!str" {
				return nil, tagErr(path, k, tag, "only !!str is supported on keys")
			}
			if k.Tag == "!!merge" {
				return nil, fieldErr(path.String(), fmt.Sprintf("line %d: YAML merge keys (<<) are not supported", k.Line))
			}
			key := k.Value
			if err := b.countBytes(path, len(key)); err != nil {
				return nil, err
			}
			if _, dup := o.m[key]; dup {
				return nil, fieldErr(path.key(key).String(), fmt.Sprintf("line %d: duplicate key", k.Line))
			}
			cv, err := b.fromYAML(val, path.key(key), depth+1)
			if err != nil {
				return nil, err
			}
			o.keys = append(o.keys, key)
			o.m[key] = cv
		}
		return o, nil
	case yaml.SequenceNode:
		if tag := explicitTag(n); tag != "" && tag != "!!seq" {
			return nil, tagErr(path, n, tag, "only !!seq is supported on lists")
		}
		out := make([]any, 0, len(n.Content))
		for i, c := range n.Content {
			cv, err := b.fromYAML(c, path.index(i), depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, cv)
		}
		return out, nil
	case yaml.ScalarNode:
		if err := b.countBytes(path, len(n.Value)); err != nil {
			return nil, err
		}
		if tag := explicitTag(n); tag != "" {
			return taggedScalar(n, tag, path)
		}
		var v any
		switch n.Tag {
		case "!!null":
			return nil, nil
		case "!!str", "!!timestamp", "!!binary", "":
			v = n.Value
		default:
			if err := n.Decode(&v); err != nil {
				v = n.Value
			}
			switch v.(type) {
			case nil, bool, int, int64, uint64, float64, string:
			default:
				v = n.Value
			}
		}
		return yScalar{raw: n.Value, val: v}, nil
	}
	return nil, fieldErr(path.String(), "unsupported YAML node")
}

// taggedScalar resolves a scalar with an explicit tag. Only core scalar
// tags are accepted, and the value must be valid for its tag: "!!int n8"
// or "!!null x" are errors rather than strings.
func taggedScalar(n *yaml.Node, tag string, path *fpath) (any, error) {
	match, ok := scalarTagTypes[tag]
	if !ok {
		return nil, tagErr(path, n, tag, scalarTagsHint)
	}
	var v any
	if tag == "!!str" {
		v = n.Value
	} else if err := n.Decode(&v); err != nil || !match(v) {
		return nil, fieldErr(path.String(), fmt.Sprintf("line %d: %q is not a valid value for YAML tag %s", n.Line, n.Value, tag))
	}
	if tag == "!!null" {
		return nil, nil
	}
	if tag == "!!float" && isIntValue(v) {
		f, _ := floatValue(yScalar{val: v})
		v = f
	}
	return yScalar{raw: n.Value, val: v, tag: tag}, nil
}

func (b *treeBuilder) fromJSON(dec *json.Decoder, path *fpath, depth int) (any, error) {
	if depth > maxTreeDepth {
		return nil, fieldErr(path.String(), "document nested too deeply")
	}
	if err := b.count(path); err != nil {
		return nil, err
	}
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			if depth == 0 {
				return nil, nil
			}
			return nil, fieldErr(path.String(), "unexpected end of JSON input")
		}
		return nil, fieldErr(path.String(), "json: "+err.Error())
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := &tObj{m: map[string]any{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, fieldErr(path.String(), "json: "+err.Error())
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fieldErr(path.String(), "json: object key must be a string")
				}
				if _, dup := o.m[key]; dup {
					return nil, fieldErr(path.key(key).String(), "duplicate key")
				}
				v, err := b.fromJSON(dec, path.key(key), depth+1)
				if err != nil {
					return nil, err
				}
				o.keys = append(o.keys, key)
				o.m[key] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, fieldErr(path.String(), "json: "+err.Error())
			}
			return o, nil
		case '[':
			var out []any
			for i := 0; dec.More(); i++ {
				v, err := b.fromJSON(dec, path.index(i), depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, fieldErr(path.String(), "json: "+err.Error())
			}
			if out == nil {
				out = []any{}
			}
			return out, nil
		}
		return nil, fieldErr(path.String(), "json: unexpected delimiter")
	case string, json.Number, bool, nil:
		return t, nil
	}
	return nil, fieldErr(path.String(), "json: unexpected token")
}

// --- conformance against Go types -----------------------------------------

var (
	durationType  = reflect.TypeFor[Duration]()
	timestampType = reflect.TypeFor[Timestamp]()
	actionType    = reflect.TypeFor[Action]()
	overrideType  = reflect.TypeFor[RuleOverride]()
	fieldCache    sync.Map // reflect.Type -> *structInfo
)

// structInfo is the cached JSON field layout of a struct type.
type structInfo struct {
	types map[string]reflect.Type
	order []string
}

func structFieldInfo(t reflect.Type) *structInfo {
	if v, ok := fieldCache.Load(t); ok {
		return v.(*structInfo)
	}
	info := &structInfo{types: map[string]reflect.Type{}}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		info.types[name] = f.Type
		info.order = append(info.order, name)
	}
	v, _ := fieldCache.LoadOrStore(t, info)
	return v.(*structInfo)
}

func structFields(t reflect.Type) map[string]reflect.Type { return structFieldInfo(t).types }

func knownFieldsHint(t reflect.Type) string {
	names := structFieldInfo(t).order
	if len(names) == 0 {
		return "this object takes no fields"
	}
	return "known fields: " + strings.Join(names, ", ")
}

// emptyCollection reports whether a conformed value is an empty list or
// object. Struct fields holding one are treated as absent so that decoding
// is canonical: an explicit "headers: {}" decodes to the same nil map as an
// omitted field, and encoding (which omits empty collections) round-trips.
// Empty values inside free-form JSON (json_mutate.set values) are kept.
func emptyCollection(v any) bool {
	switch x := v.(type) {
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// conform validates the shape of tree value v against type t and returns a
// JSON-ready value. present is false for null/absent values.
func conform(path *fpath, v any, t reflect.Type, depth int, errs *decodeErrs) (out any, present bool) {
	if v == nil {
		return nil, false
	}
	if ys, ok := v.(yScalar); ok && ys.val == nil {
		return nil, false
	}
	if depth > maxTreeDepth {
		errs.add(path, "nested too deeply")
		return nil, false
	}
	switch t {
	case durationType:
		s, ok := scalarString(v, false)
		if !ok {
			errs.add(path, `must be a duration string like "30s"`)
			return nil, false
		}
		if _, err := parseDuration(s); err != nil {
			errs.add(path, err.Error())
			return nil, false
		}
		return s, true
	case timestampType:
		s, ok := scalarString(v, false)
		if !ok {
			errs.add(path, `must be an RFC 3339 timestamp string like "2026-12-09T17:30:00Z"`)
			return nil, false
		}
		if _, err := ParseTimestamp(s); err != nil {
			errs.add(path, err.Error())
			return nil, false
		}
		return s, true
	case actionType:
		return conformAction(path, v, depth, errs)
	}
	switch t.Kind() {
	case reflect.Pointer:
		return conform(path, v, t.Elem(), depth, errs)
	case reflect.Struct:
		o, ok := v.(*tObj)
		if !ok {
			errs.add(path, "must be an object")
			return nil, false
		}
		fields := structFields(t)
		res := make(map[string]any, len(o.keys))
		for _, k := range o.keys {
			ft, known := fields[k]
			if !known {
				errs.add(path.key(k), "unknown field ("+knownFieldsHint(t)+")")
				continue
			}
			cv, ok := conform(path.key(k), o.m[k], ft, depth+1, errs)
			if !ok {
				continue
			}
			if kind := ft.Kind(); (kind == reflect.Map || kind == reflect.Slice) && emptyCollection(cv) && !keepEmptyField(t, k) {
				continue
			}
			res[k] = cv
		}
		return res, true
	case reflect.Map:
		o, ok := v.(*tObj)
		if !ok {
			errs.add(path, "must be an object")
			return nil, false
		}
		res := make(map[string]any, len(o.keys))
		for _, k := range o.keys {
			// A null override would be dropped unseen, skipping its rule check.
			if t.Elem() == overrideType && isNull(o.m[k]) {
				errs.add(path.key(k), "must not be null")
				continue
			}
			if cv, ok := conform(path.key(k), o.m[k], t.Elem(), depth+1, errs); ok {
				res[k] = cv
			} else if t.Elem().Kind() == reflect.Interface {
				res[k] = nil
			}
		}
		return res, true
	case reflect.Slice:
		l, ok := v.([]any)
		if !ok {
			errs.add(path, "must be a list")
			return nil, false
		}
		res := make([]any, 0, len(l))
		for i, e := range l {
			if isNull(e) {
				if t.Elem().Kind() == reflect.Interface {
					res = append(res, nil)
				} else {
					errs.add(path.index(i), "must not be null")
				}
				continue
			}
			if cv, ok := conform(path.index(i), e, t.Elem(), depth+1, errs); ok {
				res = append(res, cv)
			}
		}
		return res, true
	case reflect.Interface:
		return plainValue(path, v, depth, errs), true
	case reflect.String:
		if ys, ok := v.(yScalar); ok && ys.tag != "" && ys.tag != "!!str" {
			errs.add(path, fmt.Sprintf("must be a string (YAML tag %s does not match; use !!str or no tag)", ys.tag))
			return nil, false
		}
		s, ok := scalarString(v, true)
		if !ok {
			errs.add(path, "must be a string")
			return nil, false
		}
		return s, true
	case reflect.Bool:
		switch b := v.(type) {
		case bool:
			return b, true
		case yScalar:
			if bv, ok := b.val.(bool); ok {
				return bv, true
			}
		}
		errs.add(path, "must be true or false")
		return nil, false
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, ok := integerValue(v, t)
		if !ok {
			errs.add(path, integerMessage(t))
			return nil, false
		}
		return n, true
	case reflect.Float32, reflect.Float64:
		f, ok := floatValue(v)
		if !ok {
			errs.add(path, "must be a finite number")
			return nil, false
		}
		return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), true
	}
	errs.add(path, "unsupported field type")
	return nil, false
}

func conformAction(path *fpath, v any, depth int, errs *decodeErrs) (any, bool) {
	if s, ok := scalarString(v, false); ok {
		if _, known := actionByKind[ActionKind(s)]; !known {
			errs.add(path, fmt.Sprintf("unknown action %q (known: %s)", s, strings.Join(actionKindSet, ", ")))
			return nil, false
		}
		return map[string]any{s: map[string]any{}}, true
	}
	o, ok := v.(*tObj)
	if !ok {
		errs.add(path, "action must be an object with exactly one key")
		return nil, false
	}
	if len(o.keys) != 1 {
		errs.add(path, fmt.Sprintf("action must have exactly one key, got %d (%s)", len(o.keys), strings.Join(o.keys, ", ")))
		return nil, false
	}
	k := o.keys[0]
	f, known := actionByKind[ActionKind(k)]
	if !known {
		errs.add(path.key(k), fmt.Sprintf("unknown action (known: %s)", strings.Join(actionKindSet, ", ")))
		return nil, false
	}
	cv, present := conform(path.key(k), o.m[k], f.typ, depth+1, errs)
	if !present {
		cv = map[string]any{}
	}
	return map[string]any{k: cv}, true
}

func isNull(v any) bool {
	if v == nil {
		return true
	}
	ys, ok := v.(yScalar)
	return ok && ys.val == nil
}

func scalarString(v any, lenient bool) (string, bool) {
	switch s := v.(type) {
	case string:
		return s, true
	case yScalar:
		if str, ok := s.val.(string); ok {
			return str, true
		}
		if lenient && s.val != nil {
			return s.raw, true
		}
	}
	return "", false
}

func integerMessage(t reflect.Type) string {
	if t.Kind() >= reflect.Uint && t.Kind() <= reflect.Uint64 {
		return "must be a non-negative integer"
	}
	return "must be an integer"
}

func integerValue(v any, t reflect.Type) (json.Number, bool) {
	unsigned := t.Kind() >= reflect.Uint && t.Kind() <= reflect.Uint64
	bits := t.Bits()
	fromInt := func(i int64) (json.Number, bool) {
		if unsigned {
			if i < 0 {
				return "", false
			}
			return fromUint(uint64(i), bits)
		}
		if bits < 64 && (i < -(1<<(bits-1)) || i > 1<<(bits-1)-1) {
			return "", false
		}
		return json.Number(strconv.FormatInt(i, 10)), true
	}
	fromU := func(u uint64) (json.Number, bool) {
		if unsigned {
			return fromUint(u, bits)
		}
		if u > math.MaxInt64 {
			return "", false
		}
		return fromInt(int64(u))
	}
	fromF := func(f float64) (json.Number, bool) {
		if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < -9.2e18 || f > 1.8e19 {
			return "", false
		}
		if f < 0 {
			return fromInt(int64(f))
		}
		return fromU(uint64(f))
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
			return fromInt(i)
		}
		if u, err := strconv.ParseUint(string(n), 10, 64); err == nil {
			return fromU(u)
		}
		if f, err := strconv.ParseFloat(string(n), 64); err == nil {
			return fromF(f)
		}
	case yScalar:
		switch x := n.val.(type) {
		case int:
			return fromInt(int64(x))
		case int64:
			return fromInt(x)
		case uint64:
			return fromU(x)
		case float64:
			return fromF(x)
		}
	}
	return "", false
}

func fromUint(u uint64, bits int) (json.Number, bool) {
	if bits < 64 && u > 1<<bits-1 {
		return "", false
	}
	return json.Number(strconv.FormatUint(u, 10)), true
}

func floatValue(v any) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case json.Number:
		x, err := strconv.ParseFloat(string(n), 64)
		if err != nil {
			return 0, false
		}
		f = x
	case yScalar:
		switch x := n.val.(type) {
		case int:
			f = float64(x)
		case int64:
			f = float64(x)
		case uint64:
			f = float64(x)
		case float64:
			f = x
		default:
			return 0, false
		}
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// plainValue converts an arbitrary tree value into a JSON-ready value.
func plainValue(path *fpath, v any, depth int, errs *decodeErrs) any {
	if depth > maxTreeDepth {
		errs.add(path, "nested too deeply")
		return nil
	}
	switch x := v.(type) {
	case nil, string, bool, json.Number:
		return x
	case yScalar:
		switch y := x.val.(type) {
		case nil, bool, string:
			return y
		case int:
			return json.Number(strconv.Itoa(y))
		case int64:
			return json.Number(strconv.FormatInt(y, 10))
		case uint64:
			return json.Number(strconv.FormatUint(y, 10))
		case float64:
			if math.IsNaN(y) || math.IsInf(y, 0) {
				errs.add(path, "must be a finite number")
				return nil
			}
			return json.Number(strconv.FormatFloat(y, 'g', -1, 64))
		}
		return x.raw
	case *tObj:
		m := make(map[string]any, len(x.keys))
		for _, k := range x.keys {
			m[k] = plainValue(path.key(k), x.m[k], depth+1, errs)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plainValue(path.index(i), e, depth+1, errs)
		}
		return out
	}
	return nil
}

// --- field paths ----------------------------------------------------------

// fpath is a field path built while decoding but rendered (with the
// joinKey and joinIndex rules) only when an error is reported, so a long
// key costs one small node per child instead of a copy of the key per
// value below it. The nil *fpath is the document root.
type fpath struct {
	parent *fpath
	name   string
	idx    int
	isIdx  bool
}

func (p *fpath) key(k string) *fpath { return &fpath{parent: p, name: k} }
func (p *fpath) index(i int) *fpath  { return &fpath{parent: p, idx: i, isIdx: true} }

// String renders the path, e.g. rules[2].actions[0].abort.status, in one
// buffer: the result is the same as folding joinKey and joinIndex from
// the root, without building each ancestor's path.
func (p *fpath) String() string {
	if p == nil {
		return ""
	}
	var chain []*fpath
	n := 0
	for q := p; q != nil; q = q.parent {
		chain = append(chain, q)
		n += len(q.name) + 8
	}
	var b strings.Builder
	b.Grow(n)
	for i := len(chain) - 1; i >= 0; i-- {
		q := chain[i]
		switch {
		case q.isIdx:
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(q.idx))
			b.WriteByte(']')
		case !identKey.MatchString(q.name):
			b.WriteByte('[')
			b.WriteString(strconv.Quote(q.name))
			b.WriteByte(']')
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(q.name)
		}
	}
	return b.String()
}

var identKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

func joinKey(path, key string) string {
	if !identKey.MatchString(key) {
		return path + "[" + strconv.Quote(key) + "]"
	}
	if path == "" {
		return key
	}
	return path + "." + key
}

func joinIndex(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}

// --- strict JSON entry points and YAML hooks --------------------------------

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

// UnmarshalJSON decodes a Config strictly (unknown fields are errors).
// Defaults are not applied; call ApplyDefaults or use LoadJSON. Empty
// lists and objects in typed fields decode as nil, as with DecodeJSON.
func (c *Config) UnmarshalJSON(b []byte) error {
	type plain Config
	var p plain
	if err := strictJSON(b, &p); err != nil {
		return err
	}
	if len(p.Proxies) == 0 {
		p.Proxies = nil
	}
	if len(p.Rules) == 0 {
		p.Rules = nil
	}
	*c = Config(p)
	return nil
}

// UnmarshalYAML decodes a Config with the same strictness as Load.
func (c *Config) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, c) }

// UnmarshalJSON decodes a ProxySpec strictly. Enabled defaults to true and
// a bare ":port" listen address becomes "127.0.0.1:port".
func (p *ProxySpec) UnmarshalJSON(b []byte) error {
	type plain ProxySpec
	v := plain{Enabled: true}
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	v.Listen = NormalizeListen(v.Listen)
	*p = ProxySpec(v)
	return nil
}

// UnmarshalYAML decodes a ProxySpec with the same strictness as Load.
func (p *ProxySpec) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, p) }

// UnmarshalJSON decodes a Rule strictly. Enabled defaults to true.
func (r *Rule) UnmarshalJSON(b []byte) error {
	type plain Rule
	v := plain{Enabled: true}
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	if len(v.Match.Headers) == 0 {
		v.Match.Headers = nil
	}
	if len(v.Actions) == 0 {
		v.Actions = nil
	}
	*r = Rule(v)
	return nil
}

// UnmarshalYAML decodes a Rule with the same strictness as Load.
func (r *Rule) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, r) }

// UnmarshalJSON decodes the API section, normalizing a bare ":port".
func (a *APIConfig) UnmarshalJSON(b []byte) error {
	type plain APIConfig
	var v plain
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	v.Listen = NormalizeListen(v.Listen)
	*a = APIConfig(v)
	return nil
}

// MarshalYAML encodes the config as YAML (2-space indent). The output
// round-trips through Load. Because the signature differs from
// yaml.Marshaler, yaml.Marshal(cfg) also works and uses the struct tags.
func (c *Config) MarshalYAML() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
