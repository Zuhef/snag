package otel

import (
	"encoding/binary"
	"unicode/utf8"
)

// Bounds on a collector's ExportTraceServiceResponse.
const (
	MaxResponseBytes = 64 << 10
	maxMessageBytes  = 256 // of partial_success.error_message kept
)

// decodePartialSuccess reads partial_success from an
// ExportTraceServiceResponse. ok is false for malformed or oversized
// input. msg is valid UTF-8 and at most maxMessageBytes long. Unknown
// fields are skipped; like protobuf, a repeated field's last value wins.
func decodePartialSuccess(b []byte) (rejected int64, msg string, ok bool) {
	if len(b) > MaxResponseBytes {
		return 0, "", false
	}
	var raw []byte // last error_message seen, not yet copied
	ok = forEachField(b, func(num, wire int, v uint64, data []byte) bool {
		if num != 1 || wire != wireLen {
			return true
		}
		return forEachField(data, func(num, wire int, v uint64, data []byte) bool {
			switch {
			case num == 1 && wire == wireVarint:
				rejected = int64(v)
			case num == 2 && wire == wireLen:
				raw = data
			}
			return true
		})
	})
	if !ok {
		return 0, "", false
	}
	return rejected, clipUTF8(raw), true
}

// clipUTF8 returns the longest prefix of b, with each run of invalid UTF-8
// replaced by U+FFFD, that ends on a rune and fits maxMessageBytes. It
// allocates only the returned string.
func clipUTF8(b []byte) string {
	var buf [maxMessageBytes]byte
	out := buf[:0]
	inRun := false
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		i += size
		bad := r == utf8.RuneError && size == 1
		if bad && inRun {
			continue
		}
		inRun = bad
		if len(out)+utf8.RuneLen(r) > len(buf) {
			break
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out)
}

// forEachField walks the fields of one message, calling fn with the
// varint or fixed value or the length-delimited bytes. It fails on groups,
// unknown wire types, varints over 10 bytes and lengths past the input.
func forEachField(b []byte, fn func(num, wire int, v uint64, data []byte) bool) bool {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 {
			return false
		}
		b = b[n:]
		num, wire := int(tag>>3), int(tag&7)
		var v uint64
		var data []byte
		switch wire {
		case wireVarint:
			if v, n = binary.Uvarint(b); n <= 0 {
				return false
			}
			b = b[n:]
		case wireI64:
			if len(b) < 8 {
				return false
			}
			v, b = binary.LittleEndian.Uint64(b), b[8:]
		case wireI32:
			if len(b) < 4 {
				return false
			}
			v, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		case wireLen:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return false
			}
			data, b = b[n:n+int(l)], b[n+int(l):]
		default:
			return false
		}
		if !fn(num, wire, v, data) {
			return false
		}
	}
	return true
}
