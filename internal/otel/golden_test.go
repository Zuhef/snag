package otel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var (
	update     = flag.Bool("update", false, "rewrite the OTLP goldens and their .expect.json files")
	goldensDir = flag.String("goldens", filepath.Join("testdata", "otlp"), "directory of the OTLP goldens")
)

// The invalid UTF-8 the utf8 golden puts in every string slot, and what
// the encoder must turn it into: one U+FFFD per invalid run.
const (
	utf8Bad   = "x\xff\xfey"
	utf8Fixed = "x\uFFFDy"
)

type goldenCase struct {
	name string
	req  *Request
}

// goldenCases are the encoder's goldens. Their inputs are fixed, so the
// encodings are byte-for-byte stable; modules/otlpcheck decodes each with
// the official OTLP types and compares it with its .expect.json.
func goldenCases() []goldenCase {
	return []goldenCase{
		{"empty", &Request{ScopeName: "github.com/zuhef/snag"}},
		{"minimal", &Request{
			Resource:  []KeyValue{String("service.name", "snag")},
			ScopeName: "github.com/zuhef/snag",
			Spans: []Span{{
				TraceID: [16]byte{0x5b, 0xd6, 0x6e, 0xf5, 0x09, 0x53, 0x69, 0xc7, 0xb0, 0xd1, 0xf8, 0xf4, 0xbd, 0x33, 0x71, 0x6a},
				SpanID:  [8]byte{0xc5, 0x32, 0xcb, 0x40, 0x98, 0xac, 0x3d, 0xd2},
				Name:    "GET",
				Kind:    KindServer,
				Start:   1_765_000_000_000_000_000,
				End:     1_765_000_000_250_000_000,
			}},
		}},
		{"full", fullCase()},
		{"utf8", utf8Case()},
		// Known limit: relies on math/rand/v2's PCG and Rand outputs staying
		// the same, rerun -update if a Go release changes them.
		{"random", genRequest(rand.New(rand.NewPCG(1, 2)), 8)},
	}
}

// fullCase uses every field, every attribute type and the zero value of
// each, which must still be sent because AnyValue is a oneof.
func fullCase() *Request {
	trace := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return &Request{
		Resource: []KeyValue{
			String("service.name", "snag"),
			String("service.version", "1.2.3"),
			String("service.instance.id", "0123456789abcdef0123456789abcdef"),
			String("snag.seed", "42"),
		},
		ResourceSchemaURL: "https://opentelemetry.io/schemas/1.45.0",
		ScopeName:         "github.com/zuhef/snag",
		ScopeVersion:      "1.2.3",
		ScopeSchemaURL:    "https://opentelemetry.io/schemas/1.45.0",
		Spans: []Span{
			{
				TraceID:      trace,
				SpanID:       [8]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8},
				ParentSpanID: [8]byte{0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8},
				Flags:        0x01 | FlagHasIsRemote | FlagIsRemote,
				Name:         "POST",
				Kind:         KindServer,
				Start:        1_765_000_000_000_000_000,
				End:          1_765_000_000_500_000_000,
				Attributes: []KeyValue{
					String("http.request.method", "POST"),
					String("url.path", "/v1/orders/"+strings.Repeat("x", 200)),
					Int("http.response.status_code", 503),
					Int("snag.req_id", math.MaxInt64),
					Int("negative", -7),
					Int("zero", 0),
					Bool("snag.fault.injected", true),
					Bool("false", false),
					Double("snag.retry_after.early_ms", 12.5),
					Double("zero.double", 0),
					String("empty", ""),
					Strings("snag.fault.rules", []string{"slow", "boom"}),
					Strings("empty.array", nil),
				},
				Events: []Event{
					{Time: 1_765_000_000_000_000_000, Name: "snag.fault", Attributes: []KeyValue{String("snag.rule", "slow"), String("snag.action", "delay")}},
					{Time: 1_765_000_000_000_000_000, Name: "snag.fault"},
				},
				Status: Status{Code: StatusError, Message: "503"},
			},
			{
				TraceID: trace,
				SpanID:  [8]byte{0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8},
				Flags:   0x01 | FlagHasIsRemote,
				Name:    "grpc",
				Kind:    KindServer,
				Start:   1_765_000_000_000_000_000,
				End:     1_765_000_000_000_000_000,
				Status:  Status{Code: StatusOK},
			},
		},
	}
}

// utf8Case puts utf8Bad in every string slot the encoder has.
func utf8Case() *Request {
	b := utf8Bad
	return &Request{
		Resource:          []KeyValue{String(b, b)},
		ResourceSchemaURL: b,
		ScopeName:         b,
		ScopeVersion:      b,
		ScopeSchemaURL:    b,
		Spans: []Span{{
			TraceID:    [16]byte{15: 1},
			SpanID:     [8]byte{7: 1},
			Name:       b,
			Kind:       KindServer,
			Attributes: []KeyValue{String(b, b), Strings(b, []string{b})},
			Events:     []Event{{Name: b, Attributes: []KeyValue{String(b, b)}}},
			Status:     Status{Code: StatusError, Message: b},
		}},
	}
}

// TestGoldens regenerates every golden and its .expect.json and compares
// them with the committed files; -update rewrites them. The .expect.json
// is protojson of the expected ExportTraceServiceRequest, built from the
// inputs (not from the encoding), so modules/otlpcheck catches an
// encoding that decodes but differs.
func TestGoldens(t *testing.T) {
	if *update {
		if err := os.MkdirAll(*goldensDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range goldenCases() {
		t.Run(c.name, func(t *testing.T) {
			bin := AppendRequest(nil, c.req)
			js, err := json.MarshalIndent(expectJSON(c.req), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			js = append(js, '\n')
			for name, got := range map[string][]byte{c.name + ".binpb": bin, c.name + ".expect.json": js} {
				path := filepath.Join(*goldensDir, name)
				if *update {
					if err := os.WriteFile(path, got, 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run go test -run TestGoldens -update)", err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%s differs from the committed file (run go test -run TestGoldens -update if the change is intended)", path)
				}
			}
		})
	}
}

// expectJSON maps a request to protojson (proto field names, 64-bit
// integers as strings, bytes as base64), with strings made valid UTF-8 the
// way the encoder must make them.
func expectJSON(r *Request) map[string]any {
	str := func(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
	b64 := base64.StdEncoding.EncodeToString
	u64 := func(x uint64) string { return strconv.FormatUint(x, 10) }
	kvs := func(in []KeyValue) []any {
		out := []any{}
		for _, kv := range in {
			var v map[string]any
			switch kv.Value.Type {
			case TypeString:
				v = map[string]any{"string_value": str(kv.Value.Str)}
			case TypeBool:
				v = map[string]any{"bool_value": kv.Value.Bool}
			case TypeInt:
				v = map[string]any{"int_value": strconv.FormatInt(kv.Value.Int, 10)}
			case TypeDouble:
				v = map[string]any{"double_value": kv.Value.Double}
			case TypeStrings:
				vals := []any{}
				for _, s := range kv.Value.Strs {
					vals = append(vals, map[string]any{"string_value": str(s)})
				}
				v = map[string]any{"array_value": map[string]any{"values": vals}}
			}
			out = append(out, map[string]any{"key": str(kv.Key), "value": v})
		}
		return out
	}
	spans := []any{}
	for _, s := range r.Spans {
		events := []any{}
		for _, e := range s.Events {
			events = append(events, map[string]any{
				"time_unix_nano": u64(e.Time),
				"name":           str(e.Name),
				"attributes":     kvs(e.Attributes),
			})
		}
		span := map[string]any{
			"trace_id":             b64(s.TraceID[:]),
			"span_id":              b64(s.SpanID[:]),
			"name":                 str(s.Name),
			"kind":                 s.Kind,
			"start_time_unix_nano": u64(s.Start),
			"end_time_unix_nano":   u64(s.End),
			"attributes":           kvs(s.Attributes),
			"events":               events,
			"status":               map[string]any{"code": s.Status.Code, "message": str(s.Status.Message)},
			"flags":                s.Flags,
		}
		if s.ParentSpanID != [8]byte{} {
			span["parent_span_id"] = b64(s.ParentSpanID[:])
		}
		spans = append(spans, span)
	}
	return map[string]any{"resource_spans": []any{map[string]any{
		"resource": map[string]any{"attributes": kvs(r.Resource)},
		"scope_spans": []any{map[string]any{
			"scope":      map[string]any{"name": str(r.ScopeName), "version": str(r.ScopeVersion)},
			"spans":      spans,
			"schema_url": str(r.ScopeSchemaURL),
		}},
		"schema_url": str(r.ResourceSchemaURL),
	}}}
}
