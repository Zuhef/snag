package rules

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// yamlNonce returns the random part of the tokens encodeYAML uses; a test
// replaces it to force a clash.
var yamlNonce = func() string { return fmt.Sprintf("%016x", rand.Uint64()) }

// encodeYAML encodes v at indent 2, working around yaml.v3 writing some
// multi-line strings as block scalars that do not load back (a leading line
// break is dropped, a tab before a line break fails to parse). Each such
// string, map keys included, is encoded as a unique plain token in a copy
// of v, then the tokens in the output become double-quoted strings. A
// value without such strings, and with at most maxYAMLProbes distinct
// multi-line strings, encodes exactly as yaml.v3 encodes it. Restyling a
// yaml.Node tree cannot replace this: Node.Encode writes text and parses
// it back, losing the same strings.
func encodeYAML(v any) ([]byte, error) {
	safe := yamlProbes(v)
	if !slices.Contains(slices.Collect(maps.Values(safe)), false) {
		return yamlIndent2(v)
	}
	for range 4 {
		q := &yamlQuoter{nonce: yamlNonce(), safe: safe}
		w := q.walk(reflect.ValueOf(v))
		out, err := yamlIndent2(w.Interface())
		if err != nil {
			return nil, err
		}
		// Every token holds the nonce once and is written once, so any other
		// occurrence could be mistaken for a token: pick another nonce.
		if bytes.Count(out, []byte(q.nonce)) == len(q.pairs)/2 {
			return []byte(strings.NewReplacer(q.pairs...).Replace(string(out))), nil
		}
	}
	return nil, errors.New("yaml: no unique token for quoting")
}

func yamlIndent2(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type yamlQuoter struct {
	nonce   string
	pairs   []string // token, quoted value, ...
	safe    map[string]bool
	collect bool // only record the multi-line strings in safe
}

// maxYAMLProbes is the most distinct multi-line strings yamlProbes tests;
// past it every one is quoted, which loads back just as well.
const maxYAMLProbes = 4096

// yamlProbes returns whether each multi-line string of v survives the
// encoder and a decode.
func yamlProbes(v any) map[string]bool {
	q := &yamlQuoter{safe: map[string]bool{}, collect: true}
	q.walk(reflect.ValueOf(v))
	if len(q.safe) <= maxYAMLProbes {
		probeYAML(slices.Sorted(maps.Keys(q.safe)), q.safe)
	}
	return q.safe
}

// fragile reports whether s, a map key or a value, needs a token. A map
// key gets the value test: yaml.v3 writes a multi-line key as "? " and
// then like a value.
func (q *yamlQuoter) fragile(s string) bool {
	if !strings.Contains(s, "\n") || !utf8.ValidString(s) {
		return false
	}
	if q.collect {
		q.safe[s] = false
		return false
	}
	return !q.safe[s]
}

// token records s and returns its token. Go quoting of valid UTF-8 is also
// valid YAML double quoting.
func (q *yamlQuoter) token(tok, s string) string {
	q.pairs = append(q.pairs, tok, strconv.Quote(s))
	return tok
}

// walk returns v, rebuilt where it holds a fragile string; v itself is
// never modified. Unexported fields are copied as they are: yaml skips them.
func (q *yamlQuoter) walk(v reflect.Value) reflect.Value {
	if v.IsValid() && v.CanInterface() {
		switch v.Interface().(type) {
		case yaml.Marshaler, encoding.TextMarshaler, yaml.Node, *yaml.Node, time.Time, *time.Time:
			return v // yaml.v3 encodes these through their own hook, not their fields
		}
	}
	switch v.Kind() {
	case reflect.String:
		if s := v.String(); q.fragile(s) {
			out := reflect.New(v.Type()).Elem()
			out.SetString(q.token("snagq"+q.nonce+"n"+strconv.Itoa(len(q.pairs)/2)+"z", s))
			return out
		}
	case reflect.Pointer:
		if !v.IsNil() {
			out := reflect.New(v.Type().Elem())
			out.Elem().Set(q.walk(v.Elem()))
			return out
		}
	case reflect.Interface:
		if !v.IsNil() {
			out := reflect.New(v.Type()).Elem()
			out.Set(q.walk(v.Elem()))
			return out
		}
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := range v.NumField() {
			if f := out.Field(i); f.CanSet() {
				f.Set(q.walk(v.Field(i)))
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			break
		}
		out := reflect.New(v.Type()).Elem()
		if v.Kind() == reflect.Slice {
			out = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		}
		for i := range v.Len() {
			out.Index(i).Set(q.walk(v.Index(i)))
		}
		return out
	case reflect.Map:
		if !v.IsNil() {
			return q.walkMap(v)
		}
	}
	return v
}

// walkMap rebuilds map v. A fragile string key becomes a token that sorts
// where the token prefix does, in the order of the fragile keys, whatever
// the nonce: the prefix is no normal key's prefix. A key whose quoted form
// is longer than the 128 bytes of a simple key gets a token longer than
// that too, so the encoder writes it as "? key", which loads back at any
// length; short tokens keep the keys yaml.v3 sorts short.
func (q *yamlQuoter) walkMap(v reflect.Value) reflect.Value {
	var fragile []string
	if v.Type().Key().Kind() == reflect.String {
		for _, k := range v.MapKeys() {
			if q.fragile(k.String()) {
				fragile = append(fragile, k.String())
			}
		}
		slices.Sort(fragile)
	}
	prefix := "snagqk"
	if len(fragile) > 0 {
		prefix = tokenPrefix(v.MapKeys())
	}
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	for it := v.MapRange(); it.Next(); {
		k := it.Key()
		if i, ok := slices.BinarySearch(fragile, k.String()); ok {
			// The pair count keeps tokens of different maps apart.
			pad := ""
			if len(strconv.Quote(fragile[i])) > 128 {
				pad = strings.Repeat("k", 128)
			}
			tok := fmt.Sprintf("%s%dz%sn%dz%s", prefix, i, q.nonce, len(q.pairs)/2, pad)
			k = reflect.New(v.Type().Key()).Elem()
			k.SetString(q.token(tok, fragile[i]))
		}
		out.SetMapIndex(k, q.walk(it.Value()))
	}
	return out
}

// tokenPrefix returns "snagqk", extended until it is no key's prefix. Each
// step adds the first letter that no remaining key has next, else "k", so
// the prefix stays short however long the keys are: a step that adds "k"
// needs 26 keys longer than the prefix, so crafted keys grow it by about
// one byte per 26 keys (a crafted 1 MiB body: about 200 bytes, an export
// about 6x a plain encode).
func tokenPrefix(keys []reflect.Value) string {
	p := "snagqk"
	var rest []string
	for _, k := range keys {
		if strings.HasPrefix(k.String(), p) {
			rest = append(rest, k.String())
		}
	}
	for len(rest) > 0 {
		var next [256]bool
		for _, k := range rest {
			if len(k) > len(p) {
				next[k[len(p)]] = true
			}
		}
		c := byte('k')
		if i := strings.IndexFunc("klmnopqrstuvwxyzabcdefghij", func(r rune) bool { return !next[r] }); i >= 0 {
			c = "klmnopqrstuvwxyzabcdefghij"[i]
		}
		p += string(c)
		rest = slices.DeleteFunc(rest, func(k string) bool { return !strings.HasPrefix(k, p) })
	}
	return p
}

// probeYAML records in safe whether each string of ps survives the
// encoder (nested at indent 2) and a decode unchanged. One document holds
// them all, to save the per-document cost. A document that fails to load
// is retried in chunks of 32, then string by string: halving would encode
// every string about log2(len(ps)) times when many fail.
func probeYAML(ps []string, safe map[string]bool) {
	items := make([]map[string]string, len(ps))
	for i, s := range ps {
		items[i] = map[string]string{"b": s}
	}
	var back map[string][]map[string]string
	out, err := yamlIndent2(map[string][]map[string]string{"a": items})
	if err == nil && yaml.Unmarshal(out, &back) == nil && len(back["a"]) == len(ps) {
		for i, s := range ps {
			safe[s] = maps.Equal(back["a"][i], items[i])
		}
	} else if len(ps) > 1 {
		// Known limit: maxYAMLProbes strings that each break the document cost
		// about 0.2s here, 0.7s at 2 KiB each (each is encoded up to three
		// times, about 4x a plain encode); locate the failing string from the
		// error line if such exports must be faster.
		n := 1
		if len(ps) > 32 {
			n = 32
		}
		for c := range slices.Chunk(ps, n) {
			probeYAML(c, safe)
		}
	}
}
