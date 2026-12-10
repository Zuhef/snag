package resp

import (
	"encoding/hex"
	"strconv"
)

// Fixed lines the relay writes.
const (
	// NullArray is RESP2's reply to EXEC after a WATCH conflict.
	NullArray = "*-1\r\n"
	// Null is RESP3's reply to EXEC after a WATCH conflict.
	Null = "_\r\n"
	// ExecWithoutMulti is Redis's reply to EXEC outside a transaction.
	ExecWithoutMulti = "-ERR EXEC without MULTI\r\n"
	// DiscardCommand ends the client's transaction in place of EXEC or
	// DISCARD.
	DiscardCommand = "*1\r\n$7\r\nDISCARD\r\n"
)

// ErrorLine renders an error reply: '-', code, a space and message when
// message is not empty, CRLF. Callers pass validated text without CR or LF.
func ErrorLine(code, message string) []byte {
	b := make([]byte, 0, len(code)+len(message)+4)
	b = append(b, '-')
	b = append(b, code...)
	if message != "" {
		b = append(b, ' ')
		b = append(b, message...)
	}
	return append(b, "\r\n"...)
}

// AppendBulkHeader appends the header of a bulk string of n bytes.
func AppendBulkHeader(dst []byte, n int) []byte {
	dst = append(dst, '$')
	dst = strconv.AppendInt(dst, int64(n), 10)
	return append(dst, "\r\n"...)
}

// Nonce is a connection's random tag. It names the unknown command sent in
// place of a faulted one, so the server's error echoing the name shows the
// reply is the one expected at that position.
type Nonce [8]byte

// Hex returns the nonce as 16 lower-case hex digits.
func (n Nonce) Hex() string { return hex.EncodeToString(n[:]) }

// Command returns the request for the unknown command "snag.<hex>". The
// server rejects it before running anything, in every connection state.
func (n Nonce) Command() []byte {
	return []byte("*1\r\n$21\r\nsnag." + n.Hex() + "\r\n")
}

// MissSuffix returns the 27 bytes appended to each key of a read-only
// command so that it names keys that cannot exist.
func (n Nonce) MissSuffix() string { return "\x00snag-miss:" + n.Hex() }
