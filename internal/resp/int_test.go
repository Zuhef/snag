package resp

import (
	"math"
	"regexp"
	"strconv"
	"testing"
)

func TestParseInt(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"0", 0, true},
		{"1", 1, true},
		{"-1", -1, true},
		{"-5", -5, true},
		{"42", 42, true},
		{"536870912", 512 << 20, true},
		{"2147483647", math.MaxInt32, true},
		{"9223372036854775807", math.MaxInt64, true},
		{"-9223372036854775808", math.MinInt64, true}, // 20 bytes with the sign
		{"01", 0, false},
		{"04", 0, false},
		{"00", 0, false},
		{"+1", 0, false},
		{"-0", 0, false},
		{"-01", 0, false},
		{"-", 0, false},
		{"", 0, false},
		{" 1", 0, false},
		{"1 ", 0, false},
		{"1\r", 0, false},
		{"0x1", 0, false},
		{"1e3", 0, false},
		{"12345678901234567890", 0, false},  // 20 digits, overflows
		{"123456789012345678901", 0, false}, // 21 digits
		{"-92233720368547758080", 0, false}, // 21 bytes
		{"9223372036854775808", 0, false},   // MaxInt64 + 1
		{"-9223372036854775809", 0, false},  // MinInt64 - 1
		{"99999999999999999999", 0, false},  // 20 bytes, overflow
		{"18446744073709551616", 0, false},  // 2^64
		{"-18446744073709551615", 0, false}, // would wrap in uint64
	}
	for _, c := range cases {
		got, ok := ParseInt([]byte(c.in))
		if ok != c.ok || got != c.want {
			t.Errorf("ParseInt(%q) = %d, %v; want %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// intOracle is an independent statement of the grammar: 0, or an optional
// minus followed by a non-zero digit and more digits; at most 20 bytes; the
// value fits in int64.
var intGrammar = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

func intOracle(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 20 || !intGrammar.Match(b) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func FuzzParseInt(f *testing.F) {
	for _, s := range []string{"0", "-0", "01", "+1", "-", "", "9223372036854775807", "-9223372036854775808", "9223372036854775808", "123456789012345678901"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got, ok := ParseInt(b)
		want, wok := intOracle(b)
		if ok != wok || got != want {
			t.Fatalf("ParseInt(%q) = %d, %v; oracle %d, %v", b, got, ok, want, wok)
		}
	})
}
