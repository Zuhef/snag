package otel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/events"
)

// decodeRequest is an independent reader for the encoder's output. It
// spells out the OTLP field numbers itself instead of sharing pb.go's
// constants, rejects any field or wire type the encoder does not write,
// and rejects invalid UTF-8 in any string.
func decodeRequest(b []byte) (*Request, error) {
	r := &Request{}
	var nRS int
	err := fields(b, func(f field) error {
		if f.num != 1 || f.wire != 2 {
			return f.unexpected("ExportTraceServiceRequest")
		}
		if nRS++; nRS > 1 {
			return errors.New("more than one ResourceSpans")
		}
		var nSS int
		return fields(f.data, func(f field) error {
			switch {
			case f.num == 1 && f.wire == 2: // resource
				return fields(f.data, func(f field) error {
					if f.num != 1 || f.wire != 2 {
						return f.unexpected("Resource")
					}
					kv, err := decodeKV(f.data)
					r.Resource = append(r.Resource, kv)
					return err
				})
			case f.num == 2 && f.wire == 2: // scope_spans
				if nSS++; nSS > 1 {
					return errors.New("more than one ScopeSpans")
				}
				return fields(f.data, func(f field) error {
					switch {
					case f.num == 1 && f.wire == 2: // scope
						return fields(f.data, func(f field) error {
							switch {
							case f.num == 1 && f.wire == 2:
								return f.str(&r.ScopeName)
							case f.num == 2 && f.wire == 2:
								return f.str(&r.ScopeVersion)
							}
							return f.unexpected("InstrumentationScope")
						})
					case f.num == 2 && f.wire == 2: // spans
						s, err := decodeSpan(f.data)
						r.Spans = append(r.Spans, s)
						return err
					case f.num == 3 && f.wire == 2:
						return f.str(&r.ScopeSchemaURL)
					}
					return f.unexpected("ScopeSpans")
				})
			case f.num == 3 && f.wire == 2:
				return f.str(&r.ResourceSchemaURL)
			}
			return f.unexpected("ResourceSpans")
		})
	})
	return r, err
}

func decodeSpan(b []byte) (s Span, err error) {
	err = fields(b, func(f field) error {
		switch {
		case f.num == 1 && f.wire == 2 && len(f.data) == 16:
			copy(s.TraceID[:], f.data)
		case f.num == 2 && f.wire == 2 && len(f.data) == 8:
			copy(s.SpanID[:], f.data)
		case f.num == 4 && f.wire == 2 && len(f.data) == 8:
			copy(s.ParentSpanID[:], f.data)
		case f.num == 5 && f.wire == 2:
			return f.str(&s.Name)
		case f.num == 6 && f.wire == 0:
			s.Kind = SpanKind(f.v)
		case f.num == 7 && f.wire == 1:
			s.Start = f.v
		case f.num == 8 && f.wire == 1:
			s.End = f.v
		case f.num == 9 && f.wire == 2:
			kv, err := decodeKV(f.data)
			s.Attributes = append(s.Attributes, kv)
			return err
		case f.num == 11 && f.wire == 2:
			var e Event
			s.Events = append(s.Events, e)
			ep := &s.Events[len(s.Events)-1]
			return fields(f.data, func(f field) error {
				switch {
				case f.num == 1 && f.wire == 1:
					ep.Time = f.v
				case f.num == 2 && f.wire == 2:
					return f.str(&ep.Name)
				case f.num == 3 && f.wire == 2:
					kv, err := decodeKV(f.data)
					ep.Attributes = append(ep.Attributes, kv)
					return err
				default:
					return f.unexpected("Event")
				}
				return nil
			})
		case f.num == 15 && f.wire == 2:
			return fields(f.data, func(f field) error {
				switch {
				case f.num == 2 && f.wire == 2:
					return f.str(&s.Status.Message)
				case f.num == 3 && f.wire == 0:
					s.Status.Code = int32(f.v)
				default:
					return f.unexpected("Status")
				}
				return nil
			})
		case f.num == 16 && f.wire == 5:
			s.Flags = uint32(f.v)
		default:
			return f.unexpected("Span")
		}
		return nil
	})
	return s, err
}

func decodeKV(b []byte) (kv KeyValue, err error) {
	var n int
	err = fields(b, func(f field) error {
		switch {
		case f.num == 1 && f.wire == 2:
			return f.str(&kv.Key)
		case f.num == 2 && f.wire == 2:
			return fields(f.data, func(f field) error {
				if n++; n > 1 {
					return errors.New("AnyValue with two values")
				}
				switch {
				case f.num == 1 && f.wire == 2:
					kv.Value.Type = TypeString
					return f.str(&kv.Value.Str)
				case f.num == 2 && f.wire == 0 && f.v <= 1:
					kv.Value = Value{Type: TypeBool, Bool: f.v == 1}
				case f.num == 3 && f.wire == 0:
					kv.Value = Value{Type: TypeInt, Int: int64(f.v)}
				case f.num == 4 && f.wire == 1:
					kv.Value = Value{Type: TypeDouble, Double: math.Float64frombits(f.v)}
				case f.num == 5 && f.wire == 2:
					kv.Value.Type = TypeStrings
					return fields(f.data, func(f field) error {
						if f.num != 1 || f.wire != 2 {
							return f.unexpected("ArrayValue")
						}
						return fields(f.data, func(f field) error {
							if f.num != 1 || f.wire != 2 {
								return f.unexpected("AnyValue in array")
							}
							var s string
							err := f.str(&s)
							kv.Value.Strs = append(kv.Value.Strs, s)
							return err
						})
					})
				default:
					return f.unexpected("AnyValue")
				}
				return nil
			})
		}
		return f.unexpected("KeyValue")
	})
	if err == nil && n != 1 {
		err = errors.New("KeyValue without a value")
	}
	return kv, err
}

type field struct {
	num, wire int
	v         uint64
	data      []byte
}

func (f field) unexpected(msg string) error {
	return fmt.Errorf("%s: unexpected field %d wire type %d", msg, f.num, f.wire)
}

func (f field) str(dst *string) error {
	if !utf8.Valid(f.data) {
		return fmt.Errorf("field %d: invalid UTF-8 %q", f.num, f.data)
	}
	*dst = string(f.data)
	return nil
}

// fields walks one message with the package's own wire reader.
func fields(b []byte, fn func(field) error) error {
	var err error
	if !forEachField(b, func(num, wire int, v uint64, data []byte) bool {
		err = fn(field{num, wire, v, data})
		return err == nil
	}) && err == nil {
		err = errors.New("malformed protobuf")
	}
	return err
}

// sanitized is what the encoder must produce from r: valid UTF-8
// everywhere (each invalid run replaced by one U+FFFD) and nil for empty
// slices, as decodeRequest returns them.
func sanitized(r *Request) *Request {
	s := func(x string) string { return strings.ToValidUTF8(x, "\uFFFD") }
	kvs := func(in []KeyValue) []KeyValue {
		var out []KeyValue
		for _, kv := range in {
			kv.Key = s(kv.Key)
			kv.Value.Str = s(kv.Value.Str)
			var strs []string
			for _, x := range kv.Value.Strs {
				strs = append(strs, s(x))
			}
			kv.Value.Strs = strs
			out = append(out, kv)
		}
		return out
	}
	out := &Request{
		Resource:          kvs(r.Resource),
		ResourceSchemaURL: s(r.ResourceSchemaURL),
		ScopeName:         s(r.ScopeName),
		ScopeVersion:      s(r.ScopeVersion),
		ScopeSchemaURL:    s(r.ScopeSchemaURL),
	}
	for _, sp := range r.Spans {
		sp.Name = s(sp.Name)
		sp.Attributes = kvs(sp.Attributes)
		sp.Status.Message = s(sp.Status.Message)
		var evs []Event
		for _, e := range sp.Events {
			e.Name = s(e.Name)
			e.Attributes = kvs(e.Attributes)
			evs = append(evs, e)
		}
		sp.Events = evs
		out.Spans = append(out.Spans, sp)
	}
	return out
}

// genStrings are the strings genRequest draws from: empty, ASCII,
// multi-byte, invalid UTF-8 of several kinds, and one long enough to need
// a two-byte length.
var genStrings = []string{
	"", "a", "GET", "snag.rule", "é", "日本語", "\U0001F600",
	"\xff", "a\xffb", "\xc3", "\xed\xa0\x80", "x\xf0\x9f\x98", "\xff\xfe\xfd",
	strings.Repeat("long", 40),
}

// genRequest builds a request from r, drawing strings from genStrings
// plus extra. Doubles are never NaN, which JSON cannot carry.
func genRequest(r *rand.Rand, spans int, extra ...string) *Request {
	pool := append(append([]string(nil), genStrings...), extra...)
	str := func() string { return pool[r.IntN(len(pool))] }
	u64 := func() uint64 { return []uint64{0, 1, math.MaxUint64, r.Uint64()}[r.IntN(4)] }
	attrs := func(max int) []KeyValue {
		var kvs []KeyValue
		for range r.IntN(max + 1) {
			k := str()
			switch r.IntN(5) {
			case 0:
				kvs = append(kvs, String(k, str()))
			case 1:
				kvs = append(kvs, Bool(k, r.IntN(2) == 1))
			case 2:
				kvs = append(kvs, Int(k, []int64{0, -1, math.MinInt64, math.MaxInt64, r.Int64()}[r.IntN(5)]))
			case 3:
				kvs = append(kvs, Double(k, []float64{0, -1.5, 1e300, math.SmallestNonzeroFloat64, r.Float64()}[r.IntN(5)]))
			default:
				var ss []string
				for range r.IntN(4) {
					ss = append(ss, str())
				}
				kvs = append(kvs, Strings(k, ss))
			}
		}
		return kvs
	}
	req := &Request{
		Resource:          attrs(4),
		ResourceSchemaURL: str(),
		ScopeName:         str(),
		ScopeVersion:      str(),
		ScopeSchemaURL:    str(),
	}
	for range spans {
		s := Span{
			Flags:      []uint32{0, 1, 0x101, 0x301, r.Uint32()}[r.IntN(5)],
			Name:       str(),
			Kind:       SpanKind(r.IntN(6)),
			Start:      u64(),
			End:        u64(),
			Attributes: attrs(8),
			Status:     Status{Code: int32(r.IntN(3)), Message: str()},
		}
		binary.BigEndian.PutUint64(s.TraceID[:8], r.Uint64())
		binary.BigEndian.PutUint64(s.TraceID[8:], r.Uint64())
		binary.BigEndian.PutUint64(s.SpanID[:], r.Uint64())
		if r.IntN(2) == 0 {
			binary.BigEndian.PutUint64(s.ParentSpanID[:], r.Uint64()|1)
		}
		for range r.IntN(4) {
			s.Events = append(s.Events, Event{Time: u64(), Name: str(), Attributes: attrs(3)})
		}
		req.Spans = append(req.Spans, s)
	}
	return req
}

// checkRoundTrip encodes r and reads it back with the test reader.
func checkRoundTrip(t *testing.T, r *Request) []byte {
	t.Helper()
	b := AppendRequest(nil, r)
	got, err := decodeRequest(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if want := sanitized(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, want)
	}
	return b
}

func TestEncodeRoundTrip(t *testing.T) {
	for _, c := range goldenCases() {
		t.Run(c.name, func(t *testing.T) { checkRoundTrip(t, c.req) })
	}
	r := rand.New(rand.NewPCG(7, 7))
	for range 200 {
		checkRoundTrip(t, genRequest(r, r.IntN(6)))
	}
}

// Every string slot holding invalid UTF-8 comes out valid, with each
// invalid run replaced by one U+FFFD.
func TestEncodeUTF8Guard(t *testing.T) {
	got, err := decodeRequest(AppendRequest(nil, utf8Case()))
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	collect := func(kvs []KeyValue) {
		for _, kv := range kvs {
			all = append(all, kv.Key)
			if kv.Value.Type == TypeString {
				all = append(all, kv.Value.Str)
			}
			all = append(all, kv.Value.Strs...)
		}
	}
	all = append(all, got.ResourceSchemaURL, got.ScopeName, got.ScopeVersion, got.ScopeSchemaURL)
	collect(got.Resource)
	for _, s := range got.Spans {
		all = append(all, s.Name, s.Status.Message)
		collect(s.Attributes)
		for _, e := range s.Events {
			all = append(all, e.Name)
			collect(e.Attributes)
		}
	}
	if len(all) != 15 {
		t.Fatalf("%d string slots, want 15", len(all))
	}
	for i, s := range all {
		if s != utf8Fixed {
			t.Errorf("slot %d: %q, want %q", i, s, utf8Fixed)
		}
	}
}

// endMsg grows the one reserved length byte for messages of 128 bytes and
// more, keeping the content intact.
func TestEncodeNestedLengths(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 129, 16383, 16384, 1 << 21} {
		b := []byte{0xAA}
		m := beginMsg(&b, 9)
		b = append(b, bytes.Repeat([]byte{'z'}, n)...)
		endMsg(&b, m)
		want := binary.AppendUvarint([]byte{0xAA, 9<<3 | 2}, uint64(n))
		want = append(want, bytes.Repeat([]byte{'z'}, n)...)
		if !bytes.Equal(b, want) {
			t.Fatalf("n=%d: encoding differs", n)
		}
	}
}

// Fixed encodings of each primitive, written out by hand.
func TestEncodePrimitives(t *testing.T) {
	for _, c := range []struct {
		name string
		got  []byte
		want []byte
	}{
		{"varint 300", appendVarintField(nil, 6, 300), []byte{0x30, 0xac, 0x02}},
		{"negative int", appendVarintField(nil, 3, math.MaxUint64), []byte{0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
		{"fixed64", appendFixed64Field(nil, 7, 0x0102030405060708), []byte{0x39, 8, 7, 6, 5, 4, 3, 2, 1}},
		{"double 1", appendFixed64Field(nil, 4, math.Float64bits(1)), []byte{0x21, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f}},
		{"string", appendString(nil, 5, "GET"), []byte{0x2a, 3, 'G', 'E', 'T'}},
		{"empty oneof string", appendString(nil, 1, ""), []byte{0x0a, 0}},
		{"omitted empty field", appendStringField(nil, 5, ""), nil},
		{"tag 16", appendTag(nil, 16, wireI32), []byte{0x85, 0x01}},
		{"bool false", appendKV(nil, 9, &KeyValue{"k", Value{Type: TypeBool}}), []byte{0x4a, 7, 0x0a, 1, 'k', 0x12, 2, 0x10, 0}},
		{"empty array", appendKV(nil, 9, &KeyValue{"k", Value{Type: TypeStrings}}), []byte{0x4a, 7, 0x0a, 1, 'k', 0x12, 2, 0x2a, 0}},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s: % x, want % x", c.name, c.got, c.want)
		}
	}
}

// The guard allocates nothing for valid strings: encoding a request into
// a buffer with room allocates nothing at all.
func TestEncodeNoAlloc(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	req := fullCase()
	buf := make([]byte, 0, 64<<10)
	if n := testing.AllocsPerRun(100, func() { AppendRequest(buf[:0], req) }); n != 0 {
		t.Fatalf("%v allocations per encode", n)
	}
}

func FuzzOTLPEncode(f *testing.F) {
	f.Add(uint64(0), 1, "", []byte(nil))
	f.Add(uint64(1), 3, "\xff", []byte("a\xc3"))
	f.Add(uint64(2), 5, "日本\xed\xa0\x80", []byte(strings.Repeat("\xfe", 300)))
	f.Fuzz(func(t *testing.T, seed uint64, spans int, s string, b []byte) {
		r := rand.New(rand.NewPCG(seed, uint64(len(s))))
		req := genRequest(r, int(uint(spans)%8), s, string(b))
		checkRoundTrip(t, req)
		// Events mapped to spans stay within encBound, raw and as the
		// tap sees them after Publish, and encode to valid UTF-8.
		e := genEvent(r, int(uint(spans)%(events.MaxApplied+8)), s, string(b))
		checkBound(t, &e)
		if pub := published(t, e); Accept(&pub) {
			checkBound(t, &pub)
		}
	})
}
