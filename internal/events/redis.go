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
