package otel

import (
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
)

// Attribute names, span names, kinds and status codes are written out as
// literals here, so a typo in the mapper cannot also be in the test.

const (
	tTrace  = "0af7651916cd43dd8448eb211c80319c"
	tSpan   = "b7ad6b7169203331"
	tParent = "00f067aa0ba902b7"
)

var tTime = time.Date(2026, 12, 9, 17, 30, 0, 0, time.UTC)

func baseEvent(proto, kind string) events.Event {
	return events.Event{Seq: 9, Time: tTime, Kind: kind, Proxy: "web", Protocol: proto, ConnID: 3, ReqID: 7,
		DurMS: 250, TraceID: tTrace, SpanID: tSpan}
}

func attrMap(t *testing.T, kvs []KeyValue) map[string]Value {
	t.Helper()
	m := make(map[string]Value, len(kvs))
	for _, kv := range kvs {
		if _, dup := m[kv.Key]; dup {
			t.Fatalf("attribute %s twice", kv.Key)
		}
		m[kv.Key] = kv.Value
	}
	return m
}

func str(v string) Value     { return Value{Type: TypeString, Str: v} }
func boolV(v bool) Value     { return Value{Type: TypeBool, Bool: v} }
func intV(v int64) Value     { return Value{Type: TypeInt, Int: v} }
func dbl(v float64) Value    { return Value{Type: TypeDouble, Double: v} }
func strs(v ...string) Value { return Value{Type: TypeStrings, Strs: v} }

// checkAttrs compares the span's attributes with want exactly.
func checkAttrs(t *testing.T, name string, s Span, want map[string]Value) {
	t.Helper()
	if got := attrMap(t, s.Attributes); !reflect.DeepEqual(got, want) {
		for k, v := range want {
			if !reflect.DeepEqual(got[k], v) {
				t.Errorf("%s: %s = %+v, want %+v", name, k, got[k], v)
			}
		}
		for k, v := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("%s: unexpected %s = %+v", name, k, v)
			}
		}
	}
}

func common(proto string, extra map[string]Value) map[string]Value {
	m := map[string]Value{
		"snag.proxy": str("web"), "snag.protocol": str(proto), "snag.conn_id": intV(3), "snag.req_id": intV(7),
		"snag.event_seq": intV(9), "snag.fault.injected": boolV(false),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestSpanHTTP(t *testing.T) {
	end := uint64(tTime.UnixNano())
	for _, tc := range []struct {
		name     string
		method   string
		status   int
		spanName string
		code     int32
		attrs    map[string]Value
	}{
		{name: "200", method: "GET", status: 200, spanName: "GET", attrs: map[string]Value{
			"http.request.method": str("GET"), "http.response.status_code": intV(200)}},
		{name: "404 stays unset", method: "POST", status: 404, spanName: "POST", attrs: map[string]Value{
			"http.request.method": str("POST"), "http.response.status_code": intV(404)}},
		{name: "499", method: "QUERY", status: 499, spanName: "QUERY", attrs: map[string]Value{
			"http.request.method": str("QUERY"), "http.response.status_code": intV(499)}},
		{name: "500", method: "PUT", status: 500, spanName: "PUT", code: 2, attrs: map[string]Value{
			"http.request.method": str("PUT"), "http.response.status_code": intV(500), "error.type": str("500")}},
		{name: "503", method: "DELETE", status: 503, spanName: "DELETE", code: 2, attrs: map[string]Value{
			"http.request.method": str("DELETE"), "http.response.status_code": intV(503), "error.type": str("503")}},
		{name: "websocket 101", method: "GET", status: 101, spanName: "GET", attrs: map[string]Value{
			"http.request.method": str("GET"), "http.response.status_code": intV(101)}},
		{name: "client gone", method: "GET", status: 0, spanName: "GET", attrs: map[string]Value{
			"http.request.method": str("GET")}},
		{name: "unknown method", method: "FOO", status: 200, spanName: "HTTP", attrs: map[string]Value{
			"http.request.method": str("_OTHER"), "http.request.method_original": str("FOO"), "http.response.status_code": intV(200)}},
		{name: "lower-case method", method: "get", status: 200, spanName: "HTTP", attrs: map[string]Value{
			"http.request.method": str("_OTHER"), "http.request.method_original": str("get"), "http.response.status_code": intV(200)}},
	} {
		e := baseEvent("http", "pass")
		e.Method, e.Status, e.Path = tc.method, tc.status, "/v1/items"
		s := toSpan(&e)
		if s.Name != tc.spanName || s.Kind != 2 || s.Status.Code != tc.code || s.Status.Message != "" {
			t.Errorf("%s: name %q kind %d status %+v", tc.name, s.Name, s.Kind, s.Status)
		}
		if s.End != end || s.Start != end-250_000_000 || s.Flags != 0x101 || s.ParentSpanID != ([8]byte{}) {
			t.Errorf("%s: start %d end %d flags %#x", tc.name, s.Start, s.End, s.Flags)
		}
		if s.TraceID != [16]byte{0x0a, 0xf7, 0x65, 0x19, 0x16, 0xcd, 0x43, 0xdd, 0x84, 0x48, 0xeb, 0x21, 0x1c, 0x80, 0x31, 0x9c} ||
			s.SpanID != [8]byte{0xb7, 0xad, 0x6b, 0x71, 0x69, 0x20, 0x33, 0x31} {
			t.Errorf("%s: IDs %x %x", tc.name, s.TraceID, s.SpanID)
		}
		tc.attrs["url.path"], tc.attrs["url.scheme"] = str("/v1/items"), str("http")
		checkAttrs(t, tc.name, s, common("http", tc.attrs))
		if s.Events != nil {
			t.Errorf("%s: events %+v", tc.name, s.Events)
		}
	}

	// An effective drop answers nothing: an error with type _OTHER.
	e := baseEvent("http", "fault")
	e.Method, e.Path, e.Rule, e.Action = "GET", "/", "cut", "drop"
	e.Applied = []events.Applied{{Rule: "cut", Action: "drop"}}
	s := toSpan(&e)
	if s.Status.Code != 2 {
		t.Errorf("drop: status %+v", s.Status)
	}
	checkAttrs(t, "drop", s, common("http", map[string]Value{
		"snag.fault.injected": boolV(true), "snag.rule": str("cut"), "snag.action": str("drop"),
		"snag.fault.rules": strs("cut"), "snag.fault.actions": strs("drop"),
		"http.request.method": str("GET"), "url.path": str("/"), "url.scheme": str("http"), "error.type": str("_OTHER"),
	}))
	if len(s.Events) != 1 || s.Events[0].Name != "snag.fault" || s.Events[0].Time != s.Start {
		t.Errorf("drop events: %+v", s.Events)
	}
	// A drop after other actions still answers nothing.
	e.Action = "delay"
	e.Applied = []events.Applied{{Rule: "cut", Action: "delay"}, {Rule: "cut", Action: "drop"}}
	s = toSpan(&e)
	if got := attrMap(t, s.Attributes)["error.type"]; s.Status.Code != 2 || !reflect.DeepEqual(got, str("_OTHER")) {
		t.Errorf("later drop: status %+v, error.type %+v", s.Status, got)
	}
}

// TestSemconvTables pins every HTTP method the semantic conventions name
// and every grpc status code's canonical name and status.
func TestSemconvTables(t *testing.T) {
	for _, m := range []string{"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE"} {
		e := baseEvent("http", "pass")
		e.Method, e.Status = m, 200
		s := toSpan(&e)
		if got := attrMap(t, s.Attributes)["http.request.method"]; s.Name != m || !reflect.DeepEqual(got, str(m)) {
			t.Errorf("%s: name %q, method %+v", m, s.Name, got)
		}
	}
	names := []string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
		"ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED",
		"OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}
	for c, name := range names {
		e := baseEvent("grpc", "pass")
		e.Path, e.Status = "/a/b", c
		s := toSpan(&e)
		a := attrMap(t, s.Attributes)
		isErr := c == 2 || c == 4 || c == 12 || c == 13 || c == 14 || c == 15
		if !reflect.DeepEqual(a["rpc.status_code"], str(name)) || (s.Status.Code == 2) != isErr {
			t.Errorf("code %d: rpc.status_code %+v, status %+v", c, a["rpc.status_code"], s.Status)
		}
		if et, ok := a["error.type"]; ok != isErr || ok && !reflect.DeepEqual(et, str(name)) {
			t.Errorf("code %d: error.type %+v", c, et)
		}
	}
}

func TestSpanGRPC(t *testing.T) {
	for _, tc := range []struct {
		path     string
		status   int
		spanName string
		code     int32
		attrs    map[string]Value
	}{
		{"/pkg.Svc/Get", 0, "pkg.Svc/Get", 0, map[string]Value{"rpc.method": str("pkg.Svc/Get"), "rpc.status_code": str("OK")}},
		{"/pkg.Svc/Get", 14, "pkg.Svc/Get", 2, map[string]Value{"rpc.method": str("pkg.Svc/Get"), "rpc.status_code": str("UNAVAILABLE"), "error.type": str("UNAVAILABLE")}},
		{"/a/b", 2, "a/b", 2, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("UNKNOWN"), "error.type": str("UNKNOWN")}},
		{"/a/b", 4, "a/b", 2, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("DEADLINE_EXCEEDED"), "error.type": str("DEADLINE_EXCEEDED")}},
		{"/a/b", 12, "a/b", 2, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("UNIMPLEMENTED"), "error.type": str("UNIMPLEMENTED")}},
		{"/a/b", 13, "a/b", 2, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("INTERNAL"), "error.type": str("INTERNAL")}},
		{"/a/b", 15, "a/b", 2, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("DATA_LOSS"), "error.type": str("DATA_LOSS")}},
		{"/a/b", 8, "a/b", 0, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("RESOURCE_EXHAUSTED")}},
		{"/a/b", 16, "a/b", 0, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("UNAUTHENTICATED")}},
		{"/a/b", 1, "a/b", 0, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("CANCELLED")}},
		{"/a/b", 17, "a/b", 0, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("17")}},
		{"/a/b", -1, "a/b", 0, map[string]Value{"rpc.method": str("a/b"), "rpc.status_code": str("-1")}},
		{"/healthz", 0, "grpc", 0, map[string]Value{"rpc.status_code": str("OK")}},
		{"/a/", 0, "grpc", 0, map[string]Value{"rpc.status_code": str("OK")}},
		{"//b", 0, "grpc", 0, map[string]Value{"rpc.status_code": str("OK")}},
		{"a/b/c", 0, "grpc", 0, map[string]Value{"rpc.status_code": str("OK")}},
	} {
		e := baseEvent("grpc", "pass")
		e.Path, e.Status, e.Method, e.Detail = tc.path, tc.status, "POST", "upstream: request failed"
		s := toSpan(&e)
		if s.Name != tc.spanName || s.Status.Code != tc.code || s.Kind != 2 {
			t.Errorf("%s %d: name %q status %+v", tc.path, tc.status, s.Name, s.Status)
		}
		tc.attrs["rpc.system.name"], tc.attrs["snag.detail"] = str("grpc"), str("upstream: request failed")
		checkAttrs(t, tc.path, s, common("grpc", tc.attrs))
	}
}

func TestSpanPG(t *testing.T) {
	start := uint64(tTime.UnixNano())
	for _, tc := range []struct {
		sqlstate, detail string
		code             int32
		attrs            map[string]Value
	}{
		{"", "", 0, map[string]Value{}},
		{"40P01", "select ? from t", 2, map[string]Value{"db.response.status_code": str("40P01"), "error.type": str("40P01"), "db.query.text": str("select ? from t")}},
		{"02000", "", 2, map[string]Value{"db.response.status_code": str("02000"), "error.type": str("02000")}},
		{"01000", "", 0, map[string]Value{"db.response.status_code": str("01000")}},
		{"00000", "", 0, map[string]Value{"db.response.status_code": str("00000")}},
	} {
		e := baseEvent("pg", "fault")
		e.SQLState, e.Detail = tc.sqlstate, tc.detail
		s := toSpan(&e)
		// pg events fire at the decision: the span starts at the event.
		if s.Name != "postgresql" || s.Status.Code != tc.code || s.Start != start || s.End != start+250_000_000 {
			t.Errorf("%q: name %q status %+v start %d end %d", tc.sqlstate, s.Name, s.Status, s.Start, s.End)
		}
		tc.attrs["db.system.name"], tc.attrs["snag.fault.injected"] = str("postgresql"), boolV(true)
		checkAttrs(t, tc.sqlstate, s, common("pg", tc.attrs))
	}
}

func TestSpanMySQL(t *testing.T) {
	end := uint64(tTime.UnixNano())
	e := baseEvent("mysql", "fault")
	e.Detail, e.SQLState = "insert into t values (?)", "40001"
	e.MySQL = &events.MySQLInfo{Command: "query", Errno: 1213, Rollback: true}
	s := toSpan(&e)
	if s.Name != "mysql" || s.Status.Code != 2 || s.End != end || s.Start != end-250_000_000 {
		t.Errorf("name %q status %+v start %d end %d", s.Name, s.Status, s.Start, s.End)
	}
	checkAttrs(t, "errno", s, common("mysql", map[string]Value{"snag.fault.injected": boolV(true),
		"db.system.name": str("mysql"), "db.response.status_code": str("1213"), "error.type": str("1213"),
		"db.query.text": str("insert into t values (?)")}))
	e = baseEvent("mysql", "pass")
	e.MySQL = &events.MySQLInfo{Command: "execute"}
	s = toSpan(&e)
	if s.Status.Code != 0 {
		t.Errorf("pass: status %+v", s.Status)
	}
	checkAttrs(t, "pass", s, common("mysql", map[string]Value{"db.system.name": str("mysql")}))
	// The server's own error, no rule involved: any errno is an error.
	e.MySQL.Errno, e.SQLState = 1146, "42S02"
	s = toSpan(&e)
	if s.Status.Code != 2 {
		t.Errorf("server error: status %+v", s.Status)
	}
	checkAttrs(t, "server error", s, common("mysql", map[string]Value{"db.system.name": str("mysql"),
		"db.response.status_code": str("1146"), "error.type": str("1146")}))
}

func TestSpanAllFields(t *testing.T) {
	e := baseEvent("http", "fault")
	e.ParentSpanID = tParent
	e.Method, e.Path, e.Status, e.Bytes, e.Detail = "GET", "/s", 200, 4096, "sse: cut events"
	e.Rule, e.Action, e.Scenario, e.ScenarioPhase = "r0", "delay", "brownout", "storm"
	e.Mock, e.MockMiss, e.UpstreamError = "users", true, true
	e.RetryAfter = &events.RetryAfterInfo{ArmedMS: 2000, Violation: true, EarlyMS: 1.5, Honored: true, WaitedMS: 2.5, ArmedReqID: math.MaxUint64, Refaulted: true}
	e.SSE = &events.SSEInfo{EventsIn: 10, EventsOut: 12, Dropped: 1, Duplicated: 2, Stripped: 3, DelayedMS: 4.5,
		ErrorInjected: "openai/server_error", Cut: "events", End: "abort", Passthrough: "budget"}
	for i := range 70 {
		a := events.Applied{Rule: "r" + string(rune('a'+i%26)), Action: "delay"}
		if i == 0 {
			a.Rule, a.Scenario, a.ScenarioPhase = "r0", "brownout", "storm"
		}
		e.Applied = append(e.Applied, a)
	}
	e.AppliedOmitted = 2 // as if Publish had already cut some
	s := toSpan(&e)
	if s.Flags != 0x301 || s.ParentSpanID != [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7} {
		t.Errorf("flags %#x parent %x", s.Flags, s.ParentSpanID)
	}
	var rs, as []string
	for _, a := range e.Applied[:64] {
		rs, as = append(rs, a.Rule), append(as, a.Action)
	}
	checkAttrs(t, "all", s, map[string]Value{
		"snag.proxy": str("web"), "snag.protocol": str("http"), "snag.conn_id": intV(3), "snag.req_id": intV(7),
		"snag.event_seq": intV(9), "snag.fault.injected": boolV(true), "snag.rule": str("r0"), "snag.action": str("delay"),
		"snag.fault.rules": strs(rs...), "snag.fault.actions": strs(as...), "snag.fault.applied_omitted": intV(8),
		"snag.detail": str("sse: cut events"), "snag.bytes": intV(4096), "snag.upstream_error": boolV(true),
		"snag.scenario": str("brownout"), "snag.scenario_phase": str("storm"),
		"snag.mock.route": str("users"), "snag.mock.miss": boolV(true),
		"snag.retry_after.armed_ms": intV(2000), "snag.retry_after.violation": boolV(true), "snag.retry_after.honored": boolV(true),
		"snag.retry_after.refaulted": boolV(true), "snag.retry_after.early_ms": dbl(1.5), "snag.retry_after.waited_ms": dbl(2.5),
		"snag.retry_after.armed_req_id": intV(math.MaxInt64),
		"snag.sse.events_in":            intV(10), "snag.sse.events_out": intV(12), "snag.sse.dropped": intV(1), "snag.sse.duplicated": intV(2),
		"snag.sse.stripped": intV(3), "snag.sse.delayed_ms": dbl(4.5), "snag.sse.error_injected": str("openai/server_error"),
		"snag.sse.cut": str("events"), "snag.sse.end": str("abort"), "snag.sse.passthrough": str("budget"),
		"http.request.method": str("GET"), "url.path": str("/s"), "url.scheme": str("http"), "http.response.status_code": intV(200),
	})
	if len(s.Events) != 65 {
		t.Fatalf("%d events", len(s.Events))
	}
	if ev := s.Events[0]; ev.Name != "snag.fault" || ev.Time != s.Start || !reflect.DeepEqual(attrMap(t, ev.Attributes), map[string]Value{
		"snag.rule": str("r0"), "snag.action": str("delay"), "snag.scenario": str("brownout"), "snag.scenario_phase": str("storm")}) {
		t.Errorf("first event %+v", ev)
	}
	if ev := s.Events[1]; !reflect.DeepEqual(attrMap(t, ev.Attributes), map[string]Value{"snag.rule": str("rb"), "snag.action": str("delay")}) {
		t.Errorf("second event %+v", ev)
	}
	if ev := s.Events[64]; ev.Name != "snag.retry_after.violation" || ev.Time != s.Start || ev.Attributes != nil {
		t.Errorf("violation event %+v", ev)
	}
	// Zero values of the optional records add nothing but the two SSE counts.
	e2 := baseEvent("http", "pass")
	e2.Method = "GET"
	e2.RetryAfter, e2.SSE = &events.RetryAfterInfo{EarlyMS: math.NaN()}, &events.SSEInfo{DelayedMS: math.Inf(1)}
	checkAttrs(t, "zero records", toSpan(&e2), common("http", map[string]Value{
		"http.request.method": str("GET"), "url.path": str(""), "url.scheme": str("http"),
		"snag.sse.events_in": intV(0), "snag.sse.events_out": intV(0)}))
	checkRoundTrip(t, &Request{Spans: []Span{s, toSpan(&e2)}})
}

func TestSpanTimes(t *testing.T) {
	for _, tc := range []struct {
		proto      string
		at         time.Time
		dur        float64
		start, end uint64
	}{
		{"http", time.Time{}, 5, 0, 0},
		{"http", time.Unix(0, 1_000_000), 5, 0, 1_000_000},
		{"http", time.Unix(0, 9_000_000), math.NaN(), 9_000_000, 9_000_000},
		{"grpc", time.Unix(0, 9_000_000), -1, 9_000_000, 9_000_000},
		{"pg", time.Unix(0, 9_000_000), 2, 9_000_000, 11_000_000},
		{"pg", time.Time{}, 2, 0, 2_000_000},
		{"mysql", time.Unix(0, 9_000_000), 2, 7_000_000, 9_000_000},
		{"http", time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC), 0, math.MaxInt64, math.MaxInt64},
		{"pg", time.Unix(0, 1), math.Inf(1), 1, 1 + uint64(events.MaxDurMS*1e6)},
	} {
		e := baseEvent(tc.proto, "pass")
		e.Time, e.DurMS = tc.at, tc.dur
		if s := toSpan(&e); s.Start != tc.start || s.End != tc.end {
			t.Errorf("%s %v %v: start %d end %d, want %d %d", tc.proto, tc.at, tc.dur, s.Start, s.End, tc.start, tc.end)
		}
	}
}

func TestAccept(t *testing.T) {
	for _, tc := range []struct {
		mod  func(*events.Event)
		want bool
	}{
		{func(*events.Event) {}, true},
		{func(e *events.Event) { e.Kind = "fault" }, true},
		{func(e *events.Event) { e.Protocol = "grpc" }, true},
		{func(e *events.Event) { e.Protocol = "pg" }, true},
		{func(e *events.Event) { e.Protocol = "mysql" }, true},
		{func(e *events.Event) { e.Protocol = "redis" }, false},
		{func(e *events.Event) { e.Protocol = "tcp" }, false},
		{func(e *events.Event) { e.Protocol = "" }, false},
		{func(e *events.Event) { e.Kind = "error" }, false},
		{func(e *events.Event) { e.Kind = "conn_open" }, false},
		{func(e *events.Event) { e.Kind = "conn_close" }, false},
		{func(e *events.Event) { e.Kind = "config" }, false},
		{func(e *events.Event) { e.ReqID = 0 }, false},
		{func(e *events.Event) { e.TraceID = "" }, false},
	} {
		e := baseEvent("http", "pass")
		tc.mod(&e)
		if got := Accept(&e); got != tc.want {
			t.Errorf("%+v: Accept = %v", e, got)
		}
	}
}

// kindTap records the kind of every event the bus offers, and which of
// them Accept takes.
type kindTap struct{ kinds, accepted []string }

func (k *kindTap) Offer(e *events.Event) {
	k.kinds = append(k.kinds, e.Kind)
	if Accept(e) {
		k.accepted = append(k.accepted, e.Kind)
	}
}

// The error event of a traced request reaches the tap with its IDs and
// is not a span; the terminal events are.
func TestTapAcceptsTerminalEventsOnly(t *testing.T) {
	b, err := events.NewBus(events.Options{RingSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	tap := &kindTap{}
	if err := b.SetTap(tap); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"error", "pass", "fault", "conn_open"} {
		e := baseEvent("http", kind)
		e.Seq, e.Time = 0, time.Time{}
		b.Publish(e)
	}
	if want := []string{"error", "pass", "fault", "conn_open"}; !reflect.DeepEqual(tap.kinds, want) {
		t.Fatalf("offered %v", tap.kinds)
	}
	if want := []string{"pass", "fault"}; !reflect.DeepEqual(tap.accepted, want) {
		t.Fatalf("accepted %v", tap.accepted)
	}
	if got := b.Recent(events.Query{TraceID: tTrace}); len(got) != 4 || got[0].Kind != "error" {
		t.Fatalf("log lookup by trace: %+v", got)
	}
}

func TestNewRequest(t *testing.T) {
	r := newRequest(&Resource{ServiceName: "svc", Version: "1.2.3", InstanceID: strings.Repeat("ab", 16), Seed: math.MaxUint64}, nil)
	if !reflect.DeepEqual(r.Resource, []KeyValue{
		{"service.name", str("svc")}, {"service.version", str("1.2.3")},
		{"service.instance.id", str("abababababababababababababababab")}, {"snag.seed", str("18446744073709551615")},
	}) {
		t.Errorf("resource %+v", r.Resource)
	}
	if r.ScopeName != "github.com/zuhef/snag" || r.ScopeVersion != "1.2.3" ||
		r.ScopeSchemaURL != "https://opentelemetry.io/schemas/1.45.0" || r.ResourceSchemaURL != "https://opentelemetry.io/schemas/1.45.0" {
		t.Errorf("scope %+v", r)
	}
	e := baseEvent("http", "pass")
	r.Spans = []Span{toSpan(&e)}
	checkRoundTrip(t, &r)
}

// maxEvent is an event of proto with every optional field set and every
// string at the most bytes snag's limits allow, filled from fill: path
// 2048, detail 512, method and SQLSTATE 256, rule names 63, actions 32,
// scenario names 64, 64 Applied entries.
func maxEvent(proto string, fill func(n int) string) events.Event {
	e := events.Event{Seq: math.MaxUint64, Time: tTime, Kind: "fault", Proxy: fill(63), Protocol: proto,
		ConnID: math.MaxUint64, ReqID: math.MaxUint64, Rule: fill(63), Action: fill(32),
		Scenario: fill(64), ScenarioPhase: fill(64), Detail: fill(512), Method: fill(256),
		Path: "/" + fill(1000) + "/" + fill(1046), Status: math.MinInt64, SQLState: fill(256), DurMS: math.MaxFloat64,
		Bytes: math.MaxInt64, AppliedOmitted: math.MaxInt32, UpstreamError: true, Mock: fill(63), MockMiss: true,
		RetryAfter: &events.RetryAfterInfo{ArmedMS: math.MaxInt64, Violation: true, EarlyMS: math.MaxFloat64, Honored: true,
			WaitedMS: math.MaxFloat64, ArmedReqID: math.MaxUint64, Refaulted: true},
		SSE: &events.SSEInfo{EventsIn: math.MinInt64, EventsOut: math.MaxInt64, Dropped: math.MaxInt64, Duplicated: math.MaxInt64,
			Stripped: math.MaxInt64, DelayedMS: math.MaxFloat64, ErrorInjected: fill(64), Cut: fill(16), End: fill(16), Passthrough: fill(16)},
		MySQL:   &events.MySQLInfo{Command: fill(256), Errno: math.MinInt64, Rollback: true, Skipped: fill(256)},
		TLS:     &events.TLSInfo{Version: fill(16), ALPN: fill(32), SNI: fill(253), ClientCert: fill(64)},
		TraceID: tTrace, SpanID: tSpan, ParentSpanID: tParent,
	}
	for range events.MaxApplied {
		e.Applied = append(e.Applied, events.Applied{Rule: fill(63), Action: fill(32), Scenario: fill(64), ScenarioPhase: fill(64)})
	}
	return e
}

// capture is a tap that keeps the last offered event.
type capture struct{ e events.Event }

func (c *capture) Offer(e *events.Event) { c.e = *e }

// published returns e as the tap sees it after Publish.
func published(t testing.TB, e events.Event) events.Event {
	b, err := events.NewBus(events.Options{RingSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c := &capture{}
	if err := b.SetTap(c); err != nil {
		t.Fatal(err)
	}
	b.Publish(e)
	return c.e
}

// checkBound encodes e's span and checks it against encBound, and that
// every string reads back as valid UTF-8.
func checkBound(t *testing.T, e *events.Event) int {
	t.Helper()
	s := toSpan(e)
	n, bound := len(appendSpan(nil, &s)), encBound(e)
	if n > bound {
		t.Fatalf("%s: encoded %d bytes, bound %d", e.Protocol, n, bound)
	}
	checkRoundTrip(t, &Request{Spans: []Span{s}})
	return bound
}

func TestEncBound(t *testing.T) {
	fills := map[string]func(int) string{
		// ToValidUTF8 turns each run of bad bytes into one U+FFFD, so
		// alternating bad and good bytes grows a string the most.
		"alternating": func(n int) string { return strings.Repeat("\xffa", n/2) + strings.Repeat("\xff", n%2) },
		"invalid":     func(n int) string { return strings.Repeat("\xff", n) },
		"truncated":   func(n int) string { return strings.Repeat("\xe6\x97", n/2) + strings.Repeat("x", n%2) },
		"ascii":       func(n int) string { return strings.Repeat("a", n) },
		"empty":       func(int) string { return "" },
	}
	for name, fill := range fills {
		for _, proto := range []string{"http", "grpc", "pg", "mysql"} {
			raw := maxEvent(proto, fill)
			checkBound(t, &raw)
			pub := published(t, raw)
			if !Accept(&pub) {
				t.Fatalf("%s %s: not accepted after Publish", name, proto)
			}
			bound := checkBound(t, &pub)
			// The worst case stays within what one batch is sized for.
			if bound > 128<<10 {
				t.Errorf("%s %s: bound %d", name, proto, bound)
			}
			held := len(pub.Proxy) + len(pub.Rule) + len(pub.Action) + len(pub.Scenario) + len(pub.ScenarioPhase) +
				len(pub.Detail) + len(pub.Method) + len(pub.Path) + len(pub.SQLState) + len(pub.Mock) +
				len(pub.SSE.ErrorInjected) + len(pub.SSE.Cut) + len(pub.SSE.End) + len(pub.SSE.Passthrough) +
				len(pub.MySQL.Command) + len(pub.MySQL.Skipped) +
				len(pub.TLS.Version) + len(pub.TLS.ALPN) + len(pub.TLS.SNI) + len(pub.TLS.ClientCert)
			for _, a := range pub.Applied {
				held += len(a.Rule) + len(a.Action) + len(a.Scenario) + len(a.ScenarioPhase)
			}
			if m := mem(&pub); m > 32<<10 || m < held {
				t.Errorf("%s %s: mem %d, strings %d", name, proto, m, held)
			}
		}
	}
	// A typical span bounds under 6 KiB, so 512 of them fit a 4 MiB batch.
	e := baseEvent("http", "fault")
	e.Method, e.Path, e.Status, e.Rule, e.Action = "GET", "/api/v1/users/42", 503, "shed", "abort"
	e.Applied = []events.Applied{{Rule: "shed", Action: "abort"}}
	if b := checkBound(t, &e); b > 6<<10 {
		t.Errorf("typical bound %d", b)
	}
}

func TestMem(t *testing.T) {
	e := baseEvent("http", "pass")
	base := mem(&e)
	e.Path = strings.Repeat("p", 100)
	if mem(&e) != base+100 {
		t.Errorf("path not counted: %d", mem(&e)-base)
	}
	e.Applied = []events.Applied{{Rule: "abc", Action: "de"}}
	if d := mem(&e) - base - 100; d <= 5 {
		t.Errorf("applied adds %d", d)
	}
	e.SSE = &events.SSEInfo{Cut: "events"}
	e.RetryAfter = &events.RetryAfterInfo{}
	e.MySQL = &events.MySQLInfo{Command: "query"}
	e.Redis = &events.RedisInfo{}
	e.TLS = &events.TLSInfo{}
	if mem(&e) <= base+100+len("events")+len("query") {
		t.Error("pointed-to records not counted")
	}
	// Every string the queued copy keeps alive counts byte for byte.
	for name, set := range map[string]func(*events.Event, string){
		"transition":             func(e *events.Event, v string) { e.Transition = v },
		"sse.error_injected":     func(e *events.Event, v string) { e.SSE.ErrorInjected = v },
		"sse.cut":                func(e *events.Event, v string) { e.SSE.Cut = v },
		"sse.end":                func(e *events.Event, v string) { e.SSE.End = v },
		"sse.passthrough":        func(e *events.Event, v string) { e.SSE.Passthrough = v },
		"mysql.command":          func(e *events.Event, v string) { e.MySQL.Command = v },
		"mysql.skipped":          func(e *events.Event, v string) { e.MySQL.Skipped = v },
		"redis.key":              func(e *events.Event, v string) { e.Redis.Key = v },
		"redis.error":            func(e *events.Event, v string) { e.Redis.Error = v },
		"redis.reply":            func(e *events.Event, v string) { e.Redis.Reply = v },
		"redis.passthrough":      func(e *events.Event, v string) { e.Redis.Passthrough = v },
		"tls.version":            func(e *events.Event, v string) { e.TLS.Version = v },
		"tls.alpn":               func(e *events.Event, v string) { e.TLS.ALPN = v },
		"tls.sni":                func(e *events.Event, v string) { e.TLS.SNI = v },
		"tls.client_cert":        func(e *events.Event, v string) { e.TLS.ClientCert = v },
		"applied.scenario":       func(e *events.Event, v string) { e.Applied[0].Scenario = v },
		"applied.scenario_phase": func(e *events.Event, v string) { e.Applied[0].ScenarioPhase = v },
	} {
		set(&e, "")
		before := mem(&e)
		set(&e, strings.Repeat("x", 37))
		if d := mem(&e) - before; d != 37 {
			t.Errorf("%s: mem grows by %d for 37 bytes", name, d)
		}
		set(&e, "")
	}
}

// genEvent builds an event from r with every string field drawn from
// genStrings plus extra (invalid UTF-8 included), the optional records set
// at random and up to applied Applied entries.
func genEvent(r *rand.Rand, applied int, extra ...string) events.Event {
	pool := append(append([]string(nil), genStrings...), extra...)
	s := func() string { return pool[r.IntN(len(pool))] }
	f := func() float64 {
		return []float64{0, -1, math.NaN(), math.Inf(1), math.MaxFloat64, r.Float64() * 1e4}[r.IntN(6)]
	}
	i64 := func() int64 { return []int64{0, -1, math.MinInt64, math.MaxInt64, r.Int64()}[r.IntN(5)] }
	u64 := func() uint64 { return []uint64{0, 1, math.MaxUint64, r.Uint64()}[r.IntN(4)] }
	e := events.Event{
		Seq: u64(), Time: time.Unix(0, r.Int64()), Kind: []string{"pass", "fault", "error"}[r.IntN(3)], Proxy: s(),
		Protocol: []string{"http", "grpc", "pg", "mysql", "redis"}[r.IntN(5)], ConnID: u64(), ReqID: u64() | 1,
		Rule: s(), Action: s(), Scenario: s(), ScenarioPhase: s(), Detail: s(), Method: s(),
		Path: []string{s(), "/" + s() + "/" + s()}[r.IntN(2)], Status: int(i64()), SQLState: s(), DurMS: f(),
		Bytes: i64(), AppliedOmitted: r.IntN(3), UpstreamError: r.IntN(2) == 0, Mock: s(), MockMiss: r.IntN(2) == 0,
		TraceID: tTrace, SpanID: tSpan, ParentSpanID: []string{"", tParent, s()}[r.IntN(3)],
	}
	if r.IntN(2) == 0 {
		e.RetryAfter = &events.RetryAfterInfo{ArmedMS: i64(), Violation: r.IntN(2) == 0, EarlyMS: f(), Honored: r.IntN(2) == 0,
			WaitedMS: f(), ArmedReqID: u64(), Refaulted: r.IntN(2) == 0}
	}
	if r.IntN(2) == 0 {
		e.SSE = &events.SSEInfo{EventsIn: i64(), EventsOut: i64(), Dropped: i64(), Duplicated: i64(), Stripped: i64(),
			DelayedMS: f(), ErrorInjected: s(), Cut: s(), End: s(), Passthrough: s()}
	}
	if r.IntN(2) == 0 {
		e.MySQL = &events.MySQLInfo{Command: s(), Errno: int(i64()), Rollback: r.IntN(2) == 0, Skipped: s()}
	}
	for range applied {
		e.Applied = append(e.Applied, events.Applied{Rule: s(), Action: s(), Scenario: s(), ScenarioPhase: s()})
	}
	return e
}

func TestEncBoundRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 300 {
		e := genEvent(r, r.IntN(events.MaxApplied+8), strings.Repeat("\xffa", 1100), strings.Repeat("\xe6\x97", 300))
		checkBound(t, &e)
		if pub := published(t, e); Accept(&pub) {
			checkBound(t, &pub)
		}
	}
}
