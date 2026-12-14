package otel

// SpanContext is the part of an incoming traceparent snag uses.
type SpanContext struct {
	TraceID [16]byte
	SpanID  [8]byte // the caller's span: the parent of snag's span
	Flags   byte
	Valid   bool
}

// Result says what ParseTraceparent found.
type Result uint8

const (
	Absent   Result = iota // no traceparent
	Valid                  // one well-formed traceparent
	Invalid                // one malformed traceparent
	Multiple               // several values, or a comma in one; restart like Invalid
)

// MaxTraceparentBytes bounds the value ParseTraceparent looks at.
const MaxTraceparentBytes = 512

// tpLen is the length of a version 00 traceparent.
const tpLen = len("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")

// ParseTraceparent parses all values of the traceparent header field. It
// never allocates and never reads past MaxTraceparentBytes of a value.
// Versions 01 to fe are read as version 00 when the field after the
// flags, if any, starts with '-'; their other fields are ignored.
func ParseTraceparent(values []string) (SpanContext, Result) {
	switch len(values) {
	case 0:
		return SpanContext{}, Absent
	case 1:
		return parseTraceparent(values[0])
	}
	return SpanContext{}, Multiple
}

// parseTraceparent takes a string or the bytes decoded from a SQL
// comment, so neither caller copies.
func parseTraceparent[T string | []byte](v T) (SpanContext, Result) {
	if len(v) > MaxTraceparentBytes {
		return SpanContext{}, Invalid
	}
	for i := range len(v) {
		if v[i] == ',' {
			return SpanContext{}, Multiple
		}
	}
	if len(v) < tpLen || v[2] != '-' || v[35] != '-' || v[52] != '-' {
		return SpanContext{}, Invalid
	}
	ver, ok := hexByte(v[0], v[1])
	if !ok || ver == 0xff || ver == 0 && len(v) != tpLen || len(v) > tpLen && v[tpLen] != '-' {
		return SpanContext{}, Invalid
	}
	var sc SpanContext
	var nz1, nz2 byte
	for i := range sc.TraceID {
		if sc.TraceID[i], ok = hexByte(v[3+2*i], v[4+2*i]); !ok {
			return SpanContext{}, Invalid
		}
		nz1 |= sc.TraceID[i]
	}
	for i := range sc.SpanID {
		if sc.SpanID[i], ok = hexByte(v[36+2*i], v[37+2*i]); !ok {
			return SpanContext{}, Invalid
		}
		nz2 |= sc.SpanID[i]
	}
	if sc.Flags, ok = hexByte(v[53], v[54]); !ok || nz1 == 0 || nz2 == 0 {
		return SpanContext{}, Invalid
	}
	sc.Valid = true
	return sc, Valid
}

// hexByte decodes two lowercase hex digits; uppercase is not allowed.
func hexByte(hi, lo byte) (byte, bool) {
	h, ok1 := unhex(hi)
	l, ok2 := unhex(lo)
	return h<<4 | l, ok1 && ok2
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

const hexDigits = "0123456789abcdef"

// Traceparent formats a version 00 traceparent value.
func Traceparent(traceID [16]byte, spanID [8]byte, flags byte) string {
	var b [tpLen]byte
	b[0], b[1], b[2], b[35], b[52] = '0', '0', '-', '-', '-'
	for i, x := range traceID {
		b[3+2*i], b[4+2*i] = hexDigits[x>>4], hexDigits[x&15]
	}
	for i, x := range spanID {
		b[36+2*i], b[37+2*i] = hexDigits[x>>4], hexDigits[x&15]
	}
	b[53], b[54] = hexDigits[flags>>4], hexDigits[flags&15]
	return string(b[:])
}
