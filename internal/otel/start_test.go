package otel

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func TestStart(t *testing.T) {
	parentBased := &rules.TraceSettings{Sampler: "parent_based", Propagate: true}
	alwaysOn := &rules.TraceSettings{Sampler: "always_on", Propagate: true}
	const tid, pid = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
	sampled, _ := ParseTraceparent([]string{"00-" + tid + "-" + pid + "-01"})
	unsampled, _ := ParseTraceparent([]string{"00-" + tid + "-" + pid + "-00"})
	for _, tc := range []struct {
		name                   string
		ts                     *rules.TraceSettings
		in                     SpanContext
		res                    Result
		continued, wantSampled bool
	}{
		{"absent", parentBased, SpanContext{}, Absent, false, true},
		{"absent always_on", alwaysOn, SpanContext{}, Absent, false, true},
		{"invalid", parentBased, SpanContext{}, Invalid, false, true},
		{"multiple", alwaysOn, SpanContext{}, Multiple, false, true},
		{"sampled parent", parentBased, sampled, Valid, true, true},
		{"unsampled parent", parentBased, unsampled, Valid, true, false},
		{"unsampled parent always_on", alwaysOn, unsampled, Valid, true, true},
		{"sampled parent always_on", alwaysOn, sampled, Valid, true, true},
	} {
		d := Start(tc.ts, tc.in, tc.res)
		if d.SpanID == ([8]byte{}) || d.TraceID == ([16]byte{}) {
			t.Errorf("%s: zero ID %+v", tc.name, d)
		}
		if d.Sampled != tc.wantSampled {
			t.Errorf("%s: sampled = %v", tc.name, d.Sampled)
		}
		if tc.continued {
			if d.TraceID != tc.in.TraceID || d.Parent != tc.in.SpanID || !d.Remote || d.SpanID == tc.in.SpanID {
				t.Errorf("%s: %+v does not continue %+v", tc.name, d, tc.in)
			}
		} else if d.Parent != ([8]byte{}) || d.Remote || d.TraceID == sampled.TraceID {
			t.Errorf("%s: not a new root: %+v", tc.name, d)
		}
	}
	// Two starts never share a span ID, sampled or not.
	if a, b := Start(parentBased, unsampled, Valid), Start(parentBased, unsampled, Valid); a.SpanID == b.SpanID {
		t.Error("span ID reused")
	}
}

// always_on turns a caller's unsampled "-00" into a sampled "-01" for the
// upstream; parent_based keeps "-00".
func TestStartAlwaysOnDownstream(t *testing.T) {
	in, res := ParseTraceparent([]string{"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00"})
	out := func(sampler string) string {
		d := Start(&rules.TraceSettings{Sampler: sampler}, in, res)
		var flags byte
		if d.Sampled {
			flags = 0x01
		}
		return Traceparent(d.TraceID, d.SpanID, flags)
	}
	if got := out("always_on"); !strings.HasPrefix(got, "00-0af7651916cd43dd8448eb211c80319c-") || !strings.HasSuffix(got, "-01") {
		t.Errorf("always_on: %s", got)
	}
	if got := out("parent_based"); !strings.HasSuffix(got, "-00") {
		t.Errorf("parent_based: %s", got)
	}
}

func TestInject(t *testing.T) {
	d := Decision{TraceID: [16]byte{0x0a, 15: 0x9c}, SpanID: [8]byte{0xb7, 7: 0x31}, Sampled: true}
	for _, tc := range []struct {
		in      Result
		sampled bool
		want    string
		state   []string
	}{
		{Absent, true, "00-0a00000000000000000000000000009c-b700000000000031-01", nil},
		{Valid, false, "00-0a00000000000000000000000000009c-b700000000000031-00", []string{"k=v"}},
		{Invalid, true, "00-0a00000000000000000000000000009c-b700000000000031-01", nil},
		{Multiple, true, "00-0a00000000000000000000000000009c-b700000000000031-01", nil},
	} {
		h := http.Header{"Traceparent": {"a", "b"}, "Tracestate": {"k=v"}}
		d.Sampled = tc.sampled
		d.Inject(h, tc.in)
		if got := h["Traceparent"]; len(got) != 1 || got[0] != tc.want || !slices.Equal(h["Tracestate"], tc.state) {
			t.Errorf("%v: %v", tc.in, h)
		}
	}
}

func TestSetIDs(t *testing.T) {
	var e events.Event
	(&Decision{}).SetIDs(&e)
	(&Decision{SpanID: [8]byte{1}}).SetIDs(&e)
	if e.TraceID != "" || e.SpanID != "" {
		t.Fatalf("unsampled IDs %+v", e)
	}
	d := Decision{TraceID: [16]byte{0x0a, 15: 0x9c}, SpanID: [8]byte{0xb7, 7: 0x31}, Sampled: true}
	d.SetIDs(&e)
	if e.TraceID != "0a00000000000000000000000000009c" || e.SpanID != "b700000000000031" || e.ParentSpanID != "" {
		t.Fatalf("root IDs %+v", e)
	}
	d.Parent, d.Remote = [8]byte{7: 1}, true
	d.SetIDs(&e)
	if e.ParentSpanID != "0000000000000001" {
		t.Fatalf("parent %q", e.ParentSpanID)
	}
}

func TestStartSQL(t *testing.T) {
	const tid, pid = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
	sql := "select 1 /*traceparent='00-" + tid + "-" + pid + "-01'*/;"
	on := &rules.TraceSettings{Sampler: "parent_based", SQLCommenter: true}
	if d := StartSQL(on, sql); hex.EncodeToString(d.TraceID[:]) != tid || hex.EncodeToString(d.Parent[:]) != pid || !d.Remote || !d.Sampled {
		t.Fatalf("continued %+v", d)
	}
	off := &rules.TraceSettings{Sampler: "parent_based"}
	if d := StartSQL(off, sql); hex.EncodeToString(d.TraceID[:]) == tid || d.Remote || !d.Sampled {
		t.Fatalf("commenter off %+v", d)
	}
	if d := StartSQL(on, "select 1"); d.Remote || !d.Sampled {
		t.Fatalf("no comment %+v", d)
	}
}
