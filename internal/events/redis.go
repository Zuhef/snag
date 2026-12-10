package events

// EscapeKey renders a Redis key for an event: printable ASCII other than
// the backslash is kept, every other byte becomes \xNN (lower-case hex),
// so the result is unambiguous and safe on a terminal. The result is cut
// before the first piece that would take it past MaxRedisKeyBytes, never
// inside an escape, and the work stops there, however long the key.
func EscapeKey(key []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, min(len(key)*4, MaxRedisKeyBytes))
	for _, c := range key {
		if c >= 0x20 && c <= 0x7e && c != '\\' {
			if len(out)+1 > MaxRedisKeyBytes {
				break
			}
			out = append(out, c)
			continue
		}
		if len(out)+4 > MaxRedisKeyBytes {
			break
		}
		out = append(out, '\\', 'x', hex[c>>4], hex[c&0xf])
	}
	return string(out)
}

// EscapeToken writes each space, comma and byte outside printable ASCII of
// s as \xNN, the notation of EscapeKey (which already escapes a backslash),
// so a Redis key or error text stays one field of one line when rendered.
func EscapeToken(s string) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c > ' ' && c < 0x7f && c != ',' {
			out = append(out, c)
		} else {
			out = append(out, '\\', 'x', hex[c>>4], hex[c&0xf])
		}
	}
	return string(out)
}
