package otlpcheck_test

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var goldens = flag.String("goldens", filepath.Join("..", "..", "internal", "otel", "testdata", "otlp"), "directory of the OTLP goldens")

// Every golden decodes with the official types, with protobuf's UTF-8
// validation on, and equals its .expect.json field by field (unknown
// fields included).
func TestGoldens(t *testing.T) {
	bins, err := filepath.Glob(filepath.Join(*goldens, "*.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	jsons, err := filepath.Glob(filepath.Join(*goldens, "*.expect.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bins) < 5 || len(bins) != len(jsons) {
		t.Fatalf("%d goldens and %d .expect.json files in %s", len(bins), len(jsons), *goldens)
	}
	for _, bin := range bins {
		name := strings.TrimSuffix(filepath.Base(bin), ".binpb")
		t.Run(name, func(t *testing.T) {
			got := decode(t, bin)
			js, err := os.ReadFile(strings.TrimSuffix(bin, ".binpb") + ".expect.json")
			if err != nil {
				t.Fatal(err)
			}
			want := &coltrace.ExportTraceServiceRequest{}
			if err := protojson.Unmarshal(js, want); err != nil {
				t.Fatalf("expect.json: %v", err)
			}
			if !proto.Equal(got, want) {
				t.Fatalf("decoded golden differs from its .expect.json\n got: %v\nwant: %v", format(got), format(want))
			}
		})
	}
}

// The .expect.json files take enum and flag values from the encoder's own
// constants, so the full golden's are checked here against the official
// ones: a wrong constant in the encoder fails even after the goldens are
// regenerated.
func TestEnumsAndFlags(t *testing.T) {
	m := decode(t, filepath.Join(*goldens, "full.binpb"))
	spans := m.GetResourceSpans()[0].GetScopeSpans()[0].GetSpans()
	if len(spans) != 2 {
		t.Fatalf("%d spans in the full golden, want 2", len(spans))
	}
	has := uint32(tracepb.SpanFlags_SPAN_FLAGS_CONTEXT_HAS_IS_REMOTE_MASK)
	remote := uint32(tracepb.SpanFlags_SPAN_FLAGS_CONTEXT_IS_REMOTE_MASK)
	for i, want := range []struct {
		code  tracepb.Status_StatusCode
		flags uint32
	}{
		{tracepb.Status_STATUS_CODE_ERROR, 0x01 | has | remote},
		{tracepb.Status_STATUS_CODE_OK, 0x01 | has},
	} {
		s := spans[i]
		if s.GetKind() != tracepb.Span_SPAN_KIND_SERVER {
			t.Errorf("span %d: kind %v, want SPAN_KIND_SERVER", i, s.GetKind())
		}
		if s.GetStatus().GetCode() != want.code {
			t.Errorf("span %d: status %v, want %v", i, s.GetStatus().GetCode(), want.code)
		}
		if s.GetFlags() != want.flags {
			t.Errorf("span %d: flags %#x, want %#x", i, s.GetFlags(), want.flags)
		}
	}
}

func decode(t *testing.T, path string) *coltrace.ExportTraceServiceRequest {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := &coltrace.ExportTraceServiceRequest{}
	if err := proto.Unmarshal(b, m); err != nil {
		t.Fatalf("official decoder: %v", err)
	}
	return m
}

func format(m proto.Message) string {
	return protojson.MarshalOptions{UseProtoNames: true}.Format(m)
}

// The official decoder rejects invalid UTF-8 in a string field, so the
// encoder's guard is what keeps one bad string from losing a whole batch.
// The utf8 golden had invalid UTF-8 in every string slot of its input; it
// decodes, and each slot holds the replacement the encoder promises.
func TestUTF8Guard(t *testing.T) {
	span := protowire.AppendTag(nil, 5, protowire.BytesType) // Span.name
	span = protowire.AppendString(span, "x\xffy")
	ss := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), span) // ScopeSpans.spans
	rs := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), ss)   // ResourceSpans.scope_spans
	req := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), rs)  // ExportTraceServiceRequest.resource_spans
	if err := proto.Unmarshal(req, &coltrace.ExportTraceServiceRequest{}); err == nil {
		t.Fatal("the official decoder accepted invalid UTF-8 in Span.name")
	}

	m := decode(t, filepath.Join(*goldens, "utf8.binpb"))
	const fixed = "x\uFFFDy" // "x\xff\xfey" with its invalid run replaced
	rspans := m.GetResourceSpans()[0]
	sspans := rspans.GetScopeSpans()[0]
	s := sspans.GetSpans()[0]
	kv := rspans.GetResource().GetAttributes()[0]
	got := []string{
		rspans.GetSchemaUrl(), sspans.GetSchemaUrl(),
		sspans.GetScope().GetName(), sspans.GetScope().GetVersion(),
		kv.GetKey(), kv.GetValue().GetStringValue(),
		s.GetName(), s.GetStatus().GetMessage(),
		s.GetAttributes()[0].GetKey(), s.GetAttributes()[0].GetValue().GetStringValue(),
		s.GetAttributes()[1].GetKey(), s.GetAttributes()[1].GetValue().GetArrayValue().GetValues()[0].GetStringValue(),
		s.GetEvents()[0].GetName(),
		s.GetEvents()[0].GetAttributes()[0].GetKey(), s.GetEvents()[0].GetAttributes()[0].GetValue().GetStringValue(),
	}
	for i, g := range got {
		if g != fixed {
			t.Errorf("slot %d: %q, want %q", i, g, fixed)
		}
	}
}
