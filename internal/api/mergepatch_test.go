package api

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func jsonEqual(t testing.TB, a, b []byte) bool {
	t.Helper()
	// Decode numbers as json.Number: MergePatch keeps number text exactly,
	// and float64 cannot hold every valid JSON number (e.g. 1e400).
	decode := func(d []byte) any {
		dec := json.NewDecoder(bytes.NewReader(d))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("unmarshal %s: %v", d, err)
		}
		return v
	}
	return reflect.DeepEqual(decode(a), decode(b))
}

// TestMergePatchRFC7396 runs the examples of RFC 7396 Appendix A.
func TestMergePatchRFC7396(t *testing.T) {
	cases := []struct{ target, patch, want string }{
		{`{"a":"b"}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"b"}`, `{"b":"c"}`, `{"a":"b","b":"c"}`},
		{`{"a":"b"}`, `{"a":null}`, `{}`},
		{`{"a":"b","b":"c"}`, `{"a":null}`, `{"b":"c"}`},
		{`{"a":["b"]}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"c"}`, `{"a":["b"]}`, `{"a":["b"]}`},
		{`{"a":{"b":"c"}}`, `{"a":{"b":"d","c":null}}`, `{"a":{"b":"d"}}`},
		{`{"a":[{"b":"c"}]}`, `{"a":[1]}`, `{"a":[1]}`},
		{`["a","b"]`, `["c","d"]`, `["c","d"]`},
		{`{"a":"b"}`, `["c"]`, `["c"]`},
		{`{"a":"foo"}`, `null`, `null`},
		{`{"a":"foo"}`, `"bar"`, `"bar"`},
		{`{"e":null}`, `{"a":1}`, `{"e":null,"a":1}`},
		{`[1,2]`, `{"a":"b","c":null}`, `{"a":"b"}`},
		{`{}`, `{"a":{"bb":{"ccc":null}}}`, `{"a":{"bb":{}}}`},
	}
	for _, c := range cases {
		got, err := MergePatch([]byte(c.target), []byte(c.patch))
		if err != nil {
			t.Errorf("%s + %s: %v", c.target, c.patch, err)
			continue
		}
		if !jsonEqual(t, got, []byte(c.want)) {
			t.Errorf("%s + %s = %s, want %s", c.target, c.patch, got, c.want)
		}
	}
}

func TestMergePatchErrors(t *testing.T) {
	deep := strings.Repeat("[", MaxMergePatchDepth+1) + strings.Repeat("]", MaxMergePatchDepth+1)
	ok := strings.Repeat("[", MaxMergePatchDepth) + strings.Repeat("]", MaxMergePatchDepth)
	for _, c := range []struct{ target, patch string }{
		{`{}`, ``},
		{`{}`, `{`},
		{`{}`, `{} {}`},
		{`{}`, deep},
		{deep, `{}`},
		{`nope`, `{}`},
	} {
		if _, err := MergePatch([]byte(c.target), []byte(c.patch)); err == nil {
			t.Errorf("%.40q + %.40q accepted", c.target, c.patch)
		}
	}
	if _, err := MergePatch([]byte(`{}`), []byte(ok)); err != nil {
		t.Errorf("depth %d rejected: %v", MaxMergePatchDepth, err)
	}
	// Brackets inside strings do not count towards the depth.
	if _, err := MergePatch([]byte(`{}`), []byte(`{"a":"`+strings.Repeat("[", 200)+`\"["}`)); err != nil {
		t.Errorf("brackets in strings: %v", err)
	}
	// Numbers keep their text.
	got, err := MergePatch([]byte(`{"a":1.50,"big":12345678901234567890}`), []byte(`{"b":1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`1.50`, `12345678901234567890`, `1e3`} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("%s lacks %s", got, want)
		}
	}
}

func FuzzMergePatch(f *testing.F) {
	f.Add([]byte(`{"a":"b"}`), []byte(`{"a":null,"c":{"d":1}}`))
	f.Add([]byte(`{"name":"r","actions":[{"latency":{"ms":1}}]}`), []byte(`{"actions":[{"latency":{"ms":2}}]}`))
	f.Add([]byte(`[1,2]`), []byte(`{"a":{"b":null}}`))
	f.Add([]byte(`null`), []byte(`"x"`))
	f.Add([]byte(`{"a":{"b":{"c":[]}}}`), []byte(`{"a":{"b":{"c":null,"d":"\u0000"}}}`))
	f.Fuzz(func(t *testing.T, target, patch []byte) {
		got, err := MergePatch(target, patch)
		if err != nil {
			return
		}
		if !json.Valid(got) {
			t.Fatalf("invalid result %q", got)
		}
		// Applying the same patch again changes nothing (RFC 7396 is
		// idempotent).
		again, err := MergePatch(got, patch)
		if err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		if !jsonEqual(t, got, again) {
			t.Fatalf("not idempotent: %s then %s", got, again)
		}
		// A non-object patch is the result.
		dec := json.NewDecoder(bytes.NewReader(patch))
		dec.UseNumber()
		var p any
		if err := dec.Decode(&p); err == nil {
			if _, isObj := p.(map[string]any); !isObj && !jsonEqual(t, got, patch) {
				t.Fatalf("non-object patch %s gave %s", patch, got)
			}
		}
	})
}
