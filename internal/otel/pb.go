package otel

import (
	"encoding/binary"
	"math"
	"strings"
	"unicode/utf8"
)

// The encoder's input. It mirrors the subset of the OTLP trace messages
// snag sends: one resource, one instrumentation scope, no links and no
// trace_state.

// Request is one ExportTraceServiceRequest.
type Request struct {
	Resource          []KeyValue
	ResourceSchemaURL string
	ScopeName         string
	ScopeVersion      string
	ScopeSchemaURL    string
	Spans             []Span
}

// Span is one span. A zero ParentSpanID means a root span. Times are Unix
// nanoseconds.
type Span struct {
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte
	Flags        uint32 // W3C flags in bits 0-7, plus the SpanFlags is-remote bits
	Name         string
	Kind         SpanKind
	Start, End   uint64
	Attributes   []KeyValue
	Events       []Event
	Status       Status
}

// SpanKind is the OTLP Span.SpanKind.
type SpanKind int32

// KindServer is the only kind snag's spans use.
const KindServer SpanKind = 2

// SpanFlags bits above the W3C trace flags.
const (
	FlagHasIsRemote uint32 = 0x100
	FlagIsRemote    uint32 = 0x200
)

// Event is one span event.
type Event struct {
	Time       uint64
	Name       string
	Attributes []KeyValue
}

// Status is the span status. Code is 0 (unset), 1 (ok) or 2 (error).
type Status struct {
	Code    int32
	Message string
}

const (
	StatusOK    int32 = 1
	StatusError int32 = 2
)

// KeyValue is one attribute. Build it with String, Bool, Int, Double or
// Strings.
type KeyValue struct {
	Key   string
	Value Value
}

// Value is an attribute value; Type says which field holds it.
type Value struct {
	Type   ValueType
	Str    string
	Bool   bool
	Int    int64
	Double float64
	Strs   []string
}

// ValueType selects the AnyValue field a Value encodes to.
type ValueType uint8

const (
	TypeString ValueType = iota
	TypeBool
	TypeInt
	TypeDouble
	TypeStrings
)

func String(k, v string) KeyValue         { return KeyValue{k, Value{Type: TypeString, Str: v}} }
func Bool(k string, v bool) KeyValue      { return KeyValue{k, Value{Type: TypeBool, Bool: v}} }
func Int(k string, v int64) KeyValue      { return KeyValue{k, Value{Type: TypeInt, Int: v}} }
func Double(k string, v float64) KeyValue { return KeyValue{k, Value{Type: TypeDouble, Double: v}} }
func Strings(k string, v []string) KeyValue {
	return KeyValue{k, Value{Type: TypeStrings, Strs: v}}
}

// Field numbers from opentelemetry-proto (collector/trace/v1,
// trace/v1, common/v1, resource/v1).
const (
	fReqResourceSpans = 1

	fRSResource   = 1
	fRSScopeSpans = 2
	fRSSchemaURL  = 3

	fResourceAttributes = 1

	fSSScope     = 1
	fSSSpans     = 2
	fSSSchemaURL = 3

	fScopeName    = 1
	fScopeVersion = 2

	fSpanTraceID      = 1
	fSpanSpanID       = 2
	fSpanParentSpanID = 4
	fSpanName         = 5
	fSpanKind         = 6
	fSpanStart        = 7
	fSpanEnd          = 8
	fSpanAttributes   = 9
	fSpanEvents       = 11
	fSpanStatus       = 15
	fSpanFlags        = 16

	fEventTime       = 1
	fEventName       = 2
	fEventAttributes = 3

	fStatusMessage = 2
	fStatusCode    = 3

	fKVKey   = 1
	fKVValue = 2

	fAnyString = 1
	fAnyBool   = 2
	fAnyInt    = 3
	fAnyDouble = 4
	fAnyArray  = 5

	fArrayValues = 1
)

// Wire types.
const (
	wireVarint = 0
	wireI64    = 1
	wireLen    = 2
	wireI32    = 5
)

// AppendRequest appends the protobuf encoding of r to b. Every string is
// made valid UTF-8 first (invalid runs become U+FFFD), as protobuf
// requires and receivers check.
func AppendRequest(b []byte, r *Request) []byte {
	m := beginMsg(&b, fReqResourceSpans)
	{
		res := beginMsg(&b, fRSResource)
		for i := range r.Resource {
			b = appendKV(b, fResourceAttributes, &r.Resource[i])
		}
		endMsg(&b, res)

		ss := beginMsg(&b, fRSScopeSpans)
		sc := beginMsg(&b, fSSScope)
		b = appendStringField(b, fScopeName, r.ScopeName)
		b = appendStringField(b, fScopeVersion, r.ScopeVersion)
		endMsg(&b, sc)
		for i := range r.Spans {
			b = appendSpan(b, &r.Spans[i])
		}
		b = appendStringField(b, fSSSchemaURL, r.ScopeSchemaURL)
		endMsg(&b, ss)

		b = appendStringField(b, fRSSchemaURL, r.ResourceSchemaURL)
	}
	endMsg(&b, m)
	return b
}

func appendSpan(b []byte, s *Span) []byte {
	m := beginMsg(&b, fSSSpans)
	b = appendBytes(b, fSpanTraceID, s.TraceID[:])
	b = appendBytes(b, fSpanSpanID, s.SpanID[:])
	if s.ParentSpanID != [8]byte{} {
		b = appendBytes(b, fSpanParentSpanID, s.ParentSpanID[:])
	}
	b = appendStringField(b, fSpanName, s.Name)
	if s.Kind != 0 {
		b = appendVarintField(b, fSpanKind, uint64(s.Kind))
	}
	if s.Start != 0 {
		b = appendFixed64Field(b, fSpanStart, s.Start)
	}
	if s.End != 0 {
		b = appendFixed64Field(b, fSpanEnd, s.End)
	}
	for i := range s.Attributes {
		b = appendKV(b, fSpanAttributes, &s.Attributes[i])
	}
	for i := range s.Events {
		e := &s.Events[i]
		em := beginMsg(&b, fSpanEvents)
		if e.Time != 0 {
			b = appendFixed64Field(b, fEventTime, e.Time)
		}
		b = appendStringField(b, fEventName, e.Name)
		for j := range e.Attributes {
			b = appendKV(b, fEventAttributes, &e.Attributes[j])
		}
		endMsg(&b, em)
	}
	// The status is always sent, so receivers see an explicit unset.
	st := beginMsg(&b, fSpanStatus)
	b = appendStringField(b, fStatusMessage, s.Status.Message)
	if s.Status.Code != 0 {
		b = appendVarintField(b, fStatusCode, uint64(s.Status.Code))
	}
	endMsg(&b, st)
	if s.Flags != 0 {
		b = appendTag(b, fSpanFlags, wireI32)
		b = binary.LittleEndian.AppendUint32(b, s.Flags)
	}
	endMsg(&b, m)
	return b
}

func appendKV(b []byte, field int, kv *KeyValue) []byte {
	m := beginMsg(&b, field)
	b = appendStringField(b, fKVKey, kv.Key)
	v := beginMsg(&b, fKVValue)
	// AnyValue is a oneof: its field is written even when zero.
	switch kv.Value.Type {
	case TypeString:
		b = appendString(b, fAnyString, kv.Value.Str)
	case TypeBool:
		x := uint64(0)
		if kv.Value.Bool {
			x = 1
		}
		b = appendVarintField(b, fAnyBool, x)
	case TypeInt:
		b = appendVarintField(b, fAnyInt, uint64(kv.Value.Int))
	case TypeDouble:
		b = appendFixed64Field(b, fAnyDouble, math.Float64bits(kv.Value.Double))
	case TypeStrings:
		a := beginMsg(&b, fAnyArray)
		for _, s := range kv.Value.Strs {
			e := beginMsg(&b, fArrayValues)
			b = appendString(b, fAnyString, s)
			endMsg(&b, e)
		}
		endMsg(&b, a)
	}
	endMsg(&b, v)
	endMsg(&b, m)
	return b
}

// appendStringField writes a non-oneof string field, omitted when empty
// as proto3 does.
func appendStringField(b []byte, field int, s string) []byte {
	if s == "" {
		return b
	}
	return appendString(b, field, s)
}

// appendString is the UTF-8 guard: every string the encoder writes
// passes through it. It allocates only for invalid input.
func appendString(b []byte, field int, s string) []byte {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	b = appendTag(b, field, wireLen)
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func appendBytes(b []byte, field int, p []byte) []byte {
	b = appendTag(b, field, wireLen)
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

func appendVarintField(b []byte, field int, x uint64) []byte {
	return binary.AppendUvarint(appendTag(b, field, wireVarint), x)
}

func appendFixed64Field(b []byte, field int, x uint64) []byte {
	return binary.LittleEndian.AppendUint64(appendTag(b, field, wireI64), x)
}

func appendTag(b []byte, field, wire int) []byte {
	return binary.AppendUvarint(b, uint64(field)<<3|uint64(wire))
}

// beginMsg writes the tag of a nested message and reserves one byte for
// its length, enough for most attributes; endMsg makes room when the
// message is longer.
func beginMsg(b *[]byte, field int) int {
	*b = append(appendTag(*b, field, wireLen), 0)
	return len(*b)
}

func endMsg(b *[]byte, start int) {
	n := len(*b) - start
	if n < 0x80 {
		(*b)[start-1] = byte(n)
		return
	}
	var tmp [binary.MaxVarintLen64]byte
	l := binary.PutUvarint(tmp[:], uint64(n))
	*b = append(*b, tmp[:l-1]...)
	copy((*b)[start-1+l:], (*b)[start:start+n])
	copy((*b)[start-1:], tmp[:l])
}
