package otel

import (
	"strings"
	"testing"
)

const (
	tpTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	tpParent = "00f067aa0ba902b7"
	tpValid  = "00-" + tpTrace + "-" + tpParent + "-01"
)

var tpWant = SpanContext{
	TraceID: [16]byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
	SpanID:  [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
	Flags:   1,
	Valid:   true,
}

func TestParseTraceparent(t *testing.T) {
	// A future version may carry more fields: 512 bytes in all is the most
	// snag reads.
	future := func(n int) string {
		v := "cc" + tpValid[2:] + "-"
		return v + strings.Repeat("z", n-len(v))
	}
	for _, c := range []struct {
		name   string
		values []string
		want   Result
		flags  byte
	}{
		{"absent", nil, Absent, 0},
		{"valid", []string{tpValid}, Valid, 1},
		{"unsampled", []string{tpValid[:53] + "00"}, Valid, 0},
		{"other flag bits kept", []string{tpValid[:53] + "ff"}, Valid, 0xff},
		{"uppercase trace id", []string{"00-" + strings.ToUpper(tpTrace) + "-" + tpParent + "-01"}, Invalid, 0},
		{"uppercase parent id", []string{"00-" + tpTrace + "-00F067AA0BA902B7-01"}, Invalid, 0},
		{"uppercase flags", []string{tpValid[:53] + "0A"}, Invalid, 0},
		{"uppercase version", []string{"0A" + tpValid[2:]}, Invalid, 0},
		{"zero trace id", []string{"00-" + strings.Repeat("0", 32) + "-" + tpParent + "-01"}, Invalid, 0},
		{"zero parent id", []string{"00-" + tpTrace + "-" + strings.Repeat("0", 16) + "-01"}, Invalid, 0},
		{"version ff", []string{"ff" + tpValid[2:]}, Invalid, 0},
		{"future version", []string{"cc" + tpValid[2:]}, Valid, 1},
		{"future version with a field", []string{"cc" + tpValid[2:] + "-what-ever"}, Valid, 1},
		{"future version bad separator", []string{"cc" + tpValid[2:] + "x-what"}, Invalid, 0},
		{"future version 512 bytes", []string{future(512)}, Valid, 1},
		{"future version 513 bytes", []string{future(513)}, Invalid, 0},
		{"comma past 512 bytes", []string{future(600)[:599] + ","}, Invalid, 0},
		{"version 00 extra field", []string{tpValid + "-x"}, Invalid, 0},
		{"54 bytes", []string{tpValid[:54]}, Invalid, 0},
		{"56 bytes", []string{tpValid + "1"}, Invalid, 0},
		{"bad dash", []string{strings.Replace(tpValid, "-", "_", 1)}, Invalid, 0},
		{"bad dash after the trace id", []string{tpValid[:35] + "x" + tpValid[36:]}, Invalid, 0},
		{"bad dash before the flags", []string{tpValid[:52] + "x" + tpValid[53:]}, Invalid, 0},
		{"non-hex", []string{"00-" + tpTrace[:31] + "g-" + tpParent + "-01"}, Invalid, 0},
		{"empty", []string{""}, Invalid, 0},
		{"two values", []string{tpValid, tpValid}, Multiple, 0},
		{"comma", []string{tpValid + "," + tpValid}, Multiple, 0},
		{"trailing comma", []string{tpValid + ","}, Multiple, 0},
	} {
		sc, res := ParseTraceparent(c.values)
		if res != c.want {
			t.Errorf("%s: %v, want %v", c.name, res, c.want)
			continue
		}
		if res != Valid {
			if sc != (SpanContext{}) {
				t.Errorf("%s: %+v, want zero", c.name, sc)
			}
			continue
		}
		want := tpWant
		want.Flags = c.flags
		if sc != want {
			t.Errorf("%s: %+v, want %+v", c.name, sc, want)
		}
	}
}

func TestTraceparent(t *testing.T) {
	if got := Traceparent(tpWant.TraceID, tpWant.SpanID, 1); got != tpValid {
		t.Fatalf("%q, want %q", got, tpValid)
	}
	if got := Traceparent([16]byte{0: 0xab}, [8]byte{7: 0xcd}, 0xfe); got != "00-ab000000000000000000000000000000-00000000000000cd-fe" {
		t.Fatalf("%q", got)
	}
}

func TestParseTraceparentNoAlloc(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	for _, v := range [][]string{{tpValid}, {"cc" + tpValid[2:] + "-x"}, {strings.Repeat("a", 600)}, {tpValid, tpValid}, nil} {
		if n := testing.AllocsPerRun(100, func() { ParseTraceparent(v) }); n != 0 {
			t.Errorf("%.20q: %v allocations", v, n)
		}
	}
}

func FuzzParseTraceparent(f *testing.F) {
	for _, s := range []string{tpValid, "cc" + tpValid[2:] + "-x", "ff" + tpValid[2:], tpValid + ",", strings.ToUpper(tpValid)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		sc, res := ParseTraceparent([]string{v})
		if (res == Valid) != sc.Valid {
			t.Fatalf("result %v with Valid=%v", res, sc.Valid)
		}
		if res != Valid {
			return
		}
		// A valid value is the version 00 form of its first 55 bytes.
		out := Traceparent(sc.TraceID, sc.SpanID, sc.Flags)
		if len(v) > MaxTraceparentBytes || out != "00"+v[2:tpLen] {
			t.Fatalf("%q parsed as %q", v, out)
		}
		if sc2, res2 := ParseTraceparent([]string{out}); res2 != Valid || sc2 != sc {
			t.Fatalf("%q does not round-trip: %v %+v", out, res2, sc2)
		}
	})
}
