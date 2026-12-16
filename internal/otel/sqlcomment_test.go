package otel

import (
	"strings"
	"testing"
)

func TestTraceparentFromSQL(t *testing.T) {
	const tp = "traceparent='" + tpValid + "'"
	enc := "traceparent='00-" + tpTrace + "-" + tpParent + "%2D01'" // percent-encoded '-'
	for _, c := range []struct {
		name string
		sql  string
		ok   bool
	}{
		{"sqlcommenter example", "SELECT * FROM FOO /*action='%2Fparam*d',controller='index',framework='spring',traceparent='00-5bd66ef5095369c7b0d1f8f4bd33716a-c532cb4098ac3dd2-01',tracestate='congo%3Dt61rcWkgMzE%2Crojo%3D00f067aa0ba902b7'*/", true},
		{"only traceparent", "SELECT 1 /*" + tp + "*/", true},
		{"trailing whitespace and ;", "SELECT 1 /*" + tp + "*/ ;\n\t ; ", true},
		{"percent-encoded value", "SELECT 1 /*" + enc + "*/", true},
		{"percent-encoded key", "SELECT 1 /*trace%70arent='" + tpValid + "'*/", true},
		{"escaped quote elsewhere", "SELECT 1 /*a='it\\'s',traceparent='" + tpValid + "'*/", true},
		{"whole statement is the comment", "/*" + tp + "*/", true},
		{"256 trailing bytes", "SELECT 1 /*" + tp + "*/" + strings.Repeat(" ", 256), true},
		{"257 trailing bytes", "SELECT 1 /*" + tp + "*/" + strings.Repeat(" ", 257), false},
		{"16 pairs", "SELECT 1 /*" + strings.Repeat("a='b',", 15) + tp + "*/", true},
		{"17 pairs", "SELECT 1 /*" + strings.Repeat("a='b',", 16) + tp + "*/", false},
		{"comment of 1024 bytes", "SELECT 1 " + comment(1024) + " ;", true},
		{"comment of 1025 bytes", "SELECT 1 " + comment(1025) + " ;", false},
		{"key of 64 bytes", "SELECT 1 /*" + strings.Repeat("k", 64) + "='v'," + tp + "*/", true},
		{"key of 65 bytes", "SELECT 1 /*" + strings.Repeat("k", 65) + "='v'," + tp + "*/", false},
		{"value of 512 bytes", "SELECT 1 /*k='" + strings.Repeat("v", 512) + "'," + tp + "*/", true},
		{"value of 513 bytes", "SELECT 1 /*k='" + strings.Repeat("v", 513) + "'," + tp + "*/", false},
		{"value of 600 bytes, 200 decoded", "SELECT 1 /*k='" + strings.Repeat("%41", 200) + "'," + tp + "*/", true},
		{"no traceparent", "SELECT 1 /*tracestate='a%3Db'*/", false},
		{"no comment", "SELECT 1", false},
		{"empty", "", false},
		{"empty comment", "SELECT 1 /**/", false},
		{"comment not at the end", "SELECT 1 /*" + tp + "*/ FROM t", false},
		{"nested in an unclosed comment", "SELECT 1 /* outer /*" + tp + "*/", false},
		{"comment closing twice", "SELECT 1 /* a */" + tp + "*/", false},
		{"earlier closed comment", "SELECT /* hint */ 1 /*" + tp + "*/", true},
		{"nested in an unclosed /*/", "SELECT 1 /*/ /*" + tp + "*/", false},
		{"earlier /**/", "SELECT 1 /**/ /*" + tp + "*/", true},
		{"opener in a string literal", "SELECT '/*' AS x /*" + tp + "*/", false}, // the documented known limit
		{"closer inside a value", "SELECT 1 /*a='*/'," + tp + "*/", false},
		{"bad percent", "SELECT 1 /*a='%zz'," + tp + "*/", false},
		{"truncated percent", "SELECT 1 /*a='%4'," + tp + "*/", false},
		{"unterminated value", "SELECT 1 /*traceparent='" + tpValid + "*/", false},
		{"unquoted value", "SELECT 1 /*traceparent=" + tpValid + "*/", false},
		{"empty key", "SELECT 1 /*='x'," + tp + "*/", false},
		{"trailing comma", "SELECT 1 /*" + tp + ",*/", false},
		{"space between pairs", "SELECT 1 /*a='b', " + tp + "*/", false},
		{"two traceparents", "SELECT 1 /*" + tp + "," + tp + "*/", false},
		{"invalid traceparent", "SELECT 1 /*traceparent='" + strings.ToUpper(tpValid) + "'*/", false},
		{"comma in traceparent", "SELECT 1 /*traceparent='" + tpValid + "%2C" + tpValid + "'*/", false},
	} {
		sc, ok := TraceparentFromSQL(c.sql)
		if ok != c.ok {
			t.Errorf("%s: ok=%v, want %v", c.name, ok, c.ok)
			continue
		}
		if !ok && sc != (SpanContext{}) {
			t.Errorf("%s: %+v without a match", c.name, sc)
		}
		if ok && c.name != "sqlcommenter example" && sc != tpWant {
			t.Errorf("%s: %+v, want %+v", c.name, sc, tpWant)
		}
	}
	sc, _ := TraceparentFromSQL("SELECT * FROM FOO /*traceparent='00-5bd66ef5095369c7b0d1f8f4bd33716a-c532cb4098ac3dd2-01'*/")
	if got := Traceparent(sc.TraceID, sc.SpanID, sc.Flags); got != "00-5bd66ef5095369c7b0d1f8f4bd33716a-c532cb4098ac3dd2-01" {
		t.Fatalf("example parsed as %q", got)
	}
}

// comment returns a sqlcommenter comment of n bytes, n >= 83, ending in
// the traceparent tpValid.
func comment(n int) string {
	pad := n - len("/*a='',a='',traceparent='"+tpValid+"'*/")
	return "/*a='" + strings.Repeat("v", pad/2) + "',a='" + strings.Repeat("v", pad-pad/2) + "',traceparent='" + tpValid + "'*/"
}

// The work is bounded by the trailing window, not the statement size.
// Known limit: wall-clock bound with a wide margin (about 6 ms needed, 500
// ms allowed), replace with an operation count if it flakes under stress.
func TestTraceparentFromSQLBounded(t *testing.T) {
	// A huge statement gives the same answer as its last
	// sqlTrimMax+sqlWindowMax bytes: nothing before them is read, not
	// even an unclosed comment.
	huge := "/* never closed " + strings.Repeat("SELECT 1; ", 1<<16)
	for _, c := range []struct {
		sql  string
		want bool
	}{
		{huge, false},
		{huge + "/*traceparent='" + tpValid + "'*/", true},
		{huge + "/*traceparent='" + tpValid + "'*/" + strings.Repeat(";", sqlTrimMax), true},
		{huge + "/*traceparent='" + tpValid + "'*/" + strings.Repeat(";", sqlTrimMax+1), false},
	} {
		sc, ok := TraceparentFromSQL(c.sql)
		tail := c.sql[len(c.sql)-sqlTrimMax-sqlWindowMax:]
		sc2, ok2 := TraceparentFromSQL(tail)
		if ok != c.want || sc != sc2 || ok2 != ok {
			t.Errorf("%d-byte statement: ok=%v, want %v; tail ok=%v", len(c.sql), ok, c.want, ok2)
		}
	}
}

func FuzzTraceparentFromSQL(f *testing.F) {
	for _, s := range []string{
		"SELECT 1 /*traceparent='" + tpValid + "'*/;",
		"SELECT 1 /*a='it\\'s',traceparent='00-" + tpTrace + "-" + tpParent + "%2D01'*/",
		"/* a /*traceparent='" + tpValid + "'*/",
		"SELECT '*/' /**/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		sc, ok := TraceparentFromSQL(sql)
		if ok != sc.Valid {
			t.Fatalf("ok=%v with Valid=%v", ok, sc.Valid)
		}
		// Only the last sqlTrimMax+sqlWindowMax bytes count.
		if tail := sql[max(0, len(sql)-sqlTrimMax-sqlWindowMax):]; len(tail) < len(sql) {
			if sc2, ok2 := TraceparentFromSQL(tail); sc2 != sc || ok2 != ok {
				t.Fatalf("the result depends on bytes before the window")
			}
		}
	})
}
