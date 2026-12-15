package pg

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Message framing limits. A regular message is a 1-byte type, a 4-byte
// big-endian length that counts itself, and the body. Startup-phase packets
// have no type byte.
const (
	// minMessageLen is the smallest legal length field (an empty body).
	minMessageLen = 4
	// maxMessageLen is the largest length field accepted (1 GiB), matching
	// PostgreSQL's own limit for a single protocol message.
	maxMessageLen = 1 << 30
	// minStartupLen is the smallest legal startup packet: length + code.
	minStartupLen = 8
	// maxStartupLen matches PostgreSQL's MAX_STARTUP_PACKET_LENGTH.
	maxStartupLen = 10000
	// initialBodyChunk is the largest body allocated up front. Larger
	// bodies grow as bytes actually arrive, so a lying length field cannot
	// force a large allocation.
	initialBodyChunk = 64 << 10
)

// errFrameLength reports a length field outside the accepted bounds.
var errFrameLength = errors.New("pg: message length out of bounds")

// frameReader reads PostgreSQL protocol frames from a buffered stream. It
// never trusts the length field for allocation.
type frameReader struct {
	br  *bufio.Reader
	hdr [5]byte
}

func newFrameReader(br *bufio.Reader) *frameReader { return &frameReader{br: br} }

// next reads a regular message header and returns the type byte and the
// body length. The body must then be consumed with readBody, discard or
// copyBody before calling next again.
func (f *frameReader) next() (typ byte, bodyLen int, err error) {
	if _, err := io.ReadFull(f.br, f.hdr[:]); err != nil {
		return 0, 0, err
	}
	n := binary.BigEndian.Uint32(f.hdr[1:])
	if n < minMessageLen || n > maxMessageLen {
		return f.hdr[0], 0, fmt.Errorf("%w: type %q length %d", errFrameLength, f.hdr[0], n)
	}
	return f.hdr[0], int(n) - 4, nil
}

// readStartup reads one untyped startup-phase packet and returns its body
// (everything after the length field).
func (f *frameReader) readStartup() ([]byte, error) {
	if _, err := io.ReadFull(f.br, f.hdr[:4]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(f.hdr[:4])
	if n < minStartupLen || n > maxStartupLen {
		return nil, fmt.Errorf("%w: startup packet length %d", errFrameLength, n)
	}
	return f.readBody(int(n) - 4)
}

// readBody reads exactly n body bytes. Memory grows with the bytes that
// actually arrive, never with the declared length alone.
func (f *frameReader) readBody(n int) ([]byte, error) {
	if n <= initialBodyChunk {
		buf := make([]byte, n)
		if _, err := io.ReadFull(f.br, buf); err != nil {
			return nil, unexpected(err)
		}
		return buf, nil
	}
	buf := make([]byte, 0, initialBodyChunk)
	for len(buf) < n {
		if len(buf) == cap(buf) {
			nb := make([]byte, len(buf), min(n, 2*cap(buf)))
			copy(nb, buf)
			buf = nb
		}
		m, err := io.ReadFull(f.br, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+m]
		if err != nil {
			return nil, unexpected(err)
		}
	}
	return buf, nil
}

// discard skips n body bytes.
func (f *frameReader) discard(n int) error {
	_, err := f.br.Discard(n)
	return unexpected(err)
}

// copyBody streams n body bytes to w without buffering the whole body.
func (f *frameReader) copyBody(w io.Writer, n int) error {
	_, err := io.CopyN(w, f.br, int64(n))
	return unexpected(err)
}

// buffered reports whether more input is already buffered; writers flush
// when it is false so batching never adds latency.
func (f *frameReader) buffered() bool { return f.br.Buffered() > 0 }

// peek returns the next n bytes without consuming them.
func (f *frameReader) peek(n int) ([]byte, error) { return f.br.Peek(n) }

// pending returns the bytes already buffered, without consuming them.
func (f *frameReader) pending() []byte { b, _ := f.br.Peek(f.br.Buffered()); return b }

// unexpected turns a mid-message EOF into io.ErrUnexpectedEOF.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// writeHeader writes a message header for a body of bodyLen bytes.
func writeHeader(w *bufio.Writer, typ byte, bodyLen int) error {
	var h [5]byte
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(bodyLen+4))
	_, err := w.Write(h[:])
	return err
}

// writeMessage writes a complete message.
func writeMessage(w *bufio.Writer, typ byte, body []byte) error {
	if err := writeHeader(w, typ, len(body)); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// cstring splits a NUL-terminated string off the front of b.
func cstring(b []byte) (s string, rest []byte, ok bool) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], true
		}
	}
	return "", nil, false
}
