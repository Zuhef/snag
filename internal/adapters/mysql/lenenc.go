package mysql

import "encoding/binary"

// readLenenc decodes the length-encoded integer at the start of b and
// returns it with the number of bytes it took. ok is false when b is too
// short or starts with 0xFB (NULL in a row) or 0xFF (an ERR marker), which
// are not integers. Non-minimal encodings are accepted, as servers do.
func readLenenc(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xFB, 0xFF:
		return 0, 0, false
	case 0xFC:
		n = 3
	case 0xFD:
		n = 4
	case 0xFE:
		n = 9
	default:
		return uint64(b[0]), 1, true
	}
	if len(b) < n {
		return 0, 0, false
	}
	var le [8]byte
	copy(le[:], b[1:n])
	return binary.LittleEndian.Uint64(le[:]), n, true
}

// appendLenenc appends v as a minimal length-encoded integer.
func appendLenenc(b []byte, v uint64) []byte {
	switch {
	case v < 0xFB:
		return append(b, byte(v))
	case v <= 0xFFFF:
		return append(b, 0xFC, byte(v), byte(v>>8))
	case v <= 0xFFFFFF:
		return append(b, 0xFD, byte(v), byte(v>>8), byte(v>>16))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xFE), v)
}

// readLenencString returns the length-encoded string at the start of b
// and the bytes after it, without copying. ok is false when the length is
// not an integer, exceeds limit, or runs past the end of b.
func readLenencString(b []byte, limit int) (s, rest []byte, ok bool) {
	v, n, ok := readLenenc(b)
	if !ok || limit < 0 || v > uint64(len(b)-n) || v > uint64(limit) {
		return nil, nil, false
	}
	end := n + int(v)
	return b[n:end:end], b[end:], true
}
