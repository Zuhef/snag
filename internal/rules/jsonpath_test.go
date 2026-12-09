package rules

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestParseJSONPath(t *testing.T) {
	k := func(s string) PathElem { return PathElem{Key: s} }
	ix := func(n int) PathElem { return PathElem{Index: n, IsIndex: true} }
	good := []struct {
		in   string
		want []PathElem
	}{
		{"a", []PathElem{k("a")}},
		{"a.b.c", []PathElem{k("a"), k("b"), k("c")}},
		{"a.b[0].c", []PathElem{k("a"), k("b"), ix(0), k("c")}},
		{"[2].name", []PathElem{ix(2), k("name")}},
		{"a[1][2]", []PathElem{k("a"), ix(1), ix(2)}},
		{"[0]", []PathElem{ix(0)}},
		{"a-b_c.$x", []PathElem{k("a-b_c"), k("$x")}},
		{"a[10]", []PathElem{k("a"), ix(10)}},
		{"a[" + strconv.Itoa(maxJSONPathIndex) + "]", []PathElem{k("a"), ix(maxJSONPathIndex)}},
	}
	for _, tc := range good {
		got, err := ParseJSONPath(tc.in)
		if err != nil {
			t.Errorf("ParseJSONPath(%q): %v", tc.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseJSONPath(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
	bad := []string{
		"", ".", "a.", ".a", "a..b", "a]", "]", "[", "a[", "a[]", "a[01]", "a[-1]", "a[+1]",
		"a[x]", "[0]a", "a[0]b", "a[1 ]", "a[" + strconv.Itoa(maxJSONPathIndex+1) + "]",
		"a[99999999999999999999]", strings.Repeat("a", maxJSONPathLen+1),
		strings.TrimSuffix(strings.Repeat("a.", maxJSONPathElems+1), "."),
	}
	for _, in := range bad {
		if got, err := ParseJSONPath(in); err == nil {
			t.Errorf("ParseJSONPath(%q) = %+v, want error", in, got)
		}
	}
	// Exactly the element cap is accepted.
	if _, err := ParseJSONPath(strings.TrimSuffix(strings.Repeat("a.", maxJSONPathElems), ".")); err != nil {
		t.Errorf("%d elements rejected: %v", maxJSONPathElems, err)
	}
}
