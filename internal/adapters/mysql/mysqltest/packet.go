// Package mysqltest provides MySQL wire-protocol fakes for tests: a
// scripted Server, a scripted Client and a Recorder that relays a TCP
// connection and keeps the bytes of each direction. It uses only the
// standard library and shares no code with the relay, so each side checks
// the other's encodings.
package mysqltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Capability flags used by the fakes (mysql_com.h).
const (
	CapLongPassword     uint32 = 1 << 0 // CLIENT_MYSQL in MariaDB greetings
	CapConnectWithDB    uint32 = 1 << 3
	CapLocalFiles       uint32 = 1 << 7
	CapProtocol41       uint32 = 1 << 9
	CapSSL              uint32 = 1 << 11
	CapTransactions     uint32 = 1 << 13
	CapSecureConnection uint32 = 1 << 15
	CapMultiStatements  uint32 = 1 << 16
	CapMultiResults     uint32 = 1 << 17
	CapPSMultiResults   uint32 = 1 << 18
	CapPluginAuth       uint32 = 1 << 19
	CapConnectAttrs     uint32 = 1 << 20
	CapPluginAuthLenenc uint32 = 1 << 21
	CapDeprecateEOF     uint32 = 1 << 24
	CapQueryAttributes  uint32 = 1 << 27

	// ServerCaps is what mysqld 8.0.46 offers in its greeting.
	ServerCaps uint32 = 0xdfffffff
	// DefaultCaps is what the Client asks for by default.
	DefaultCaps = CapLongPassword | CapProtocol41 | CapTransactions | CapSecureConnection |
		CapMultiStatements | CapMultiResults | CapPSMultiResults | CapPluginAuth |
		CapPluginAuthLenenc | CapDeprecateEOF | CapQueryAttributes
)

// Server status flags.
const (
	StatusInTrans     uint16 = 1
	StatusAutocommit  uint16 = 2
	StatusMoreResults uint16 = 8
)

// Column types used by the builders and the Client's parameters.
const (
	TypeDouble    byte = 0x05
	TypeNull      byte = 0x06
	TypeLongLong  byte = 0x08
	TypeBlob      byte = 0xFC
	TypeVarString byte = 0xFD
)

const (
	maxFragment = 0xFFFFFF
	// MaxPacket is the largest logical packet the fakes read: mysqld's
	// default max_allowed_packet.
	MaxPacket = 64 << 20
	// bodyChunk bounds what a fragment header can make the fakes allocate
	// before its bytes arrive.
	bodyChunk = 64 << 10
)

var (
	errSequence = errors.New("mysqltest: fragment sequence id out of order")
	errTooLarge = errors.New("mysqltest: packet larger than the limit")
)

// ReadPacket reads one logical packet of at most MaxPacket bytes, joining
// continuation fragments. seq is the id of its first fragment.
func ReadPacket(r io.Reader) (seq byte, payload []byte, err error) {
	return readPacket(r, MaxPacket)
}

func readPacket(r io.Reader, limit int) (seq byte, payload []byte, err error) {
	var h [4]byte
	for i := 0; ; i++ {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			if i > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
		n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
		if i == 0 {
			seq = h[3]
		} else if h[3] != seq+byte(i) {
			return 0, nil, fmt.Errorf("%w: %d after %d", errSequence, h[3], seq+byte(i-1))
		}
		if len(payload)+n > limit {
			return 0, nil, fmt.Errorf("%w: %d bytes", errTooLarge, len(payload)+n)
		}
		// Grow with the bytes that arrive, a chunk at a time.
		for want := len(payload) + n; len(payload) < want; {
			m := min(want-len(payload), bodyChunk)
			payload = append(payload, make([]byte, m)...)
			if _, err := io.ReadFull(r, payload[len(payload)-m:]); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return 0, nil, err
			}
		}
		if n < maxFragment {
			return seq, payload, nil
		}
	}
}

// WritePacket writes payload as one logical packet starting at seq and
// returns the next sequence id.
func WritePacket(w io.Writer, seq byte, payload []byte) (byte, error) {
	for {
		n := min(len(payload), maxFragment)
		if _, err := w.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload[:n]...)); err != nil {
			return seq, err
		}
		seq++
		if n < maxFragment {
			return seq, nil
		}
		payload = payload[n:]
	}
}

// Packets returns the wire bytes of payloads sent as consecutive packets
// from sequence id seq.
func Packets(seq byte, payloads ...[]byte) []byte {
	var b bytes.Buffer
	for _, p := range payloads {
		seq, _ = WritePacket(&b, seq, p)
	}
	return b.Bytes()
}

// AppendLenenc appends v as a length-encoded integer.
func AppendLenenc(b []byte, v uint64) []byte {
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

// lenenc decodes a length-encoded integer; ok is false for NULL, an ERR
// marker or short input.
func lenenc(b []byte) (v uint64, rest []byte, ok bool) {
	if len(b) == 0 || b[0] == 0xFB || b[0] == 0xFF {
		return 0, nil, false
	}
	n := 1
	switch b[0] {
	case 0xFC:
		n = 3
	case 0xFD:
		n = 4
	case 0xFE:
		n = 9
	default:
		return uint64(b[0]), b[1:], true
	}
	if len(b) < n {
		return 0, nil, false
	}
	var le [8]byte
	copy(le[:], b[1:n])
	return binary.LittleEndian.Uint64(le[:]), b[n:], true
}

// lenencString splits a length-encoded string off the front of b.
func lenencString(b []byte) (s, rest []byte, ok bool) {
	v, rest, ok := lenenc(b)
	if !ok || v > uint64(len(rest)) {
		return nil, nil, false
	}
	return rest[:v], rest[v:], true
}

func appendLenencString(b []byte, s string) []byte {
	return append(AppendLenenc(b, uint64(len(s))), s...)
}

// cstring splits a NUL-terminated string off the front of b.
func cstring(b []byte) (s string, rest []byte, ok bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// OK returns an OK packet payload (CLIENT_PROTOCOL_41 layout).
func OK(affected, insertID uint64, status, warnings uint16) []byte {
	b := AppendLenenc(AppendLenenc([]byte{0}, affected), insertID)
	return binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(b, status), warnings)
}

// OKTerm returns the OK packet with a 0xFE header that ends a result set
// under CLIENT_DEPRECATE_EOF.
func OKTerm(status, warnings uint16) []byte {
	b := OK(0, 0, status, warnings)
	b[0] = 0xFE
	return b
}

// Err returns an ERR packet payload with a SQLSTATE.
func Err(code uint16, state, msg string) []byte {
	return append(binary.LittleEndian.AppendUint16([]byte{0xFF}, code), "#"+state+msg...)
}

// EOF returns an EOF packet payload; the wire order is warnings, status.
func EOF(status, warnings uint16) []byte {
	return binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16([]byte{0xFE}, warnings), status)
}

// PrepareOK returns a COM_STMT_PREPARE_OK payload.
func PrepareOK(id uint32, cols, params uint16) []byte {
	b := binary.LittleEndian.AppendUint32([]byte{0}, id)
	b = binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(b, cols), params)
	return append(b, 0, 0, 0)
}

// Column returns a column definition (Protocol::ColumnDefinition41).
func Column(name string, typ byte) []byte {
	b := appendLenencString(nil, "def")
	for _, s := range []string{"", "", "", name, ""} {
		b = appendLenencString(b, s)
	}
	b = append(b, 0x0c, 45, 0, 0xff, 0xff, 0, 0, typ, 0, 0, 0, 0, 0)
	return b
}

// parseColumn reads the name and type of a column definition.
func parseColumn(b []byte) (name string, typ byte, ok bool) {
	var s []byte
	for i := range 5 {
		if s, b, ok = lenencString(b); !ok {
			return "", 0, false
		}
		if i == 4 {
			name = string(s)
		}
	}
	if _, b, ok = lenencString(b); !ok || len(b) < 12 { // org_name, then the fixed fields
		return "", 0, false
	}
	return name, b[7], true
}

// TextRow returns a text-protocol row of non-NULL values.
func TextRow(vals ...string) []byte {
	var b []byte
	for _, v := range vals {
		b = appendLenencString(b, v)
	}
	return b
}

// ServerError is an ERR packet received from the server.
type ServerError struct {
	Code    uint16
	State   string // empty in a first-packet ERR
	Message string
}

func (e *ServerError) Error() string {
	if e.State == "" {
		return fmt.Sprintf("ERROR %d: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("ERROR %d (%s): %s", e.Code, e.State, e.Message)
}

func parseErr(p []byte) *ServerError {
	if len(p) < 3 {
		return &ServerError{Message: "truncated ERR packet"}
	}
	e := &ServerError{Code: binary.LittleEndian.Uint16(p[1:])}
	msg := p[3:]
	if len(msg) >= 6 && msg[0] == '#' {
		e.State, msg = string(msg[1:6]), msg[6:]
	}
	e.Message = string(msg)
	return e
}
