package mysql

import (
	"math"
	"testing"
)

func TestReadLenenc(t *testing.T) {
	cases := []struct {
		in []byte
		v  uint64
		n  int
		ok bool
	}{
		{[]byte{0x00}, 0, 1, true},
		{[]byte{0xFA, 9}, 250, 1, true},
		{[]byte{0xFB}, 0, 0, false},            // NULL, not an integer
		{[]byte{0xFC, 0x01, 0x00}, 1, 3, true}, // non-minimal, still read
		{[]byte{0xFC, 0xFF, 0xFF}, 65535, 3, true},
		{[]byte{0xFD, 1, 2, 3}, 0x030201, 4, true},
		{[]byte{0xFE, 1, 2, 3, 4, 5, 6, 7, 8}, 0x0807060504030201, 9, true},
		{[]byte{0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, math.MaxUint64, 9, true},
		{[]byte{0xFF, 0, 0}, 0, 0, false}, // ERR marker, not an integer
		{nil, 0, 0, false},
		{[]byte{0xFC, 1}, 0, 0, false},
		{[]byte{0xFD, 1, 2}, 0, 0, false},
		{[]byte{0xFE, 1, 2, 3, 4, 5, 6, 7}, 0, 0, false},
	}
	for _, c := range cases {
		v, n, ok := readLenenc(c.in)
		if v != c.v || n != c.n || ok != c.ok {
			t.Errorf("readLenenc(% x) = %d, %d, %v; want %d, %d, %v", c.in, v, n, ok, c.v, c.n, c.ok)
		}
	}
}

func TestAppendLenenc(t *testing.T) {
	for _, c := range []struct {
		v uint64
		n int
	}{{0, 1}, {250, 1}, {251, 3}, {65535, 3}, {65536, 4}, {1<<24 - 1, 4}, {1 << 24, 9}, {math.MaxUint64, 9}} {
		b := appendLenenc([]byte{0xAA}, c.v)
		if len(b) != 1+c.n || b[0] != 0xAA {
			t.Errorf("appendLenenc(%d) = % x, want %d bytes after the prefix", c.v, b, c.n)
			continue
		}
		if v, n, ok := readLenenc(b[1:]); !ok || v != c.v || n != c.n {
			t.Errorf("round trip %d: %d, %d, %v", c.v, v, n, ok)
		}
	}
}

func TestReadLenencString(t *testing.T) {
	in := append([]byte{3}, "abcdef"...)
	s, rest, ok := readLenencString(in, 3)
	if !ok || string(s) != "abc" || string(rest) != "def" {
		t.Fatalf("got %q %q %v", s, rest, ok)
	}
	if &s[0] != &in[1] {
		t.Fatal("string was copied")
	}
	for name, c := range map[string]struct {
		in  []byte
		max int
	}{
		"over max":       {in, 2},
		"past the end":   {[]byte{5, 'a'}, 100},
		"null":           {[]byte{0xFB}, 100},
		"no length":      {nil, 100},
		"huge 8-byte":    {[]byte{0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 'a'}, math.MaxInt},
		"above maxint":   {[]byte{0xFE, 0, 0, 0, 0, 0, 0, 0, 0x80}, math.MaxInt},
		"truncated size": {[]byte{0xFD, 1}, 100},
	} {
		if s, rest, ok := readLenencString(c.in, c.max); ok || s != nil || rest != nil {
			t.Errorf("%s: got %q %q %v, want refusal", name, s, rest, ok)
		}
	}
	if s, rest, ok := readLenencString([]byte{0}, 0); !ok || len(s) != 0 || len(rest) != 0 {
		t.Fatalf("empty string: %q %q %v", s, rest, ok)
	}
}
