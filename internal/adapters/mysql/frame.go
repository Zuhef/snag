package mysql

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

const (
	// maxFragment is the largest fragment length; a fragment this long is
	// continued by the next one.
	maxFragment = 0xFFFFFF
	// initialBodyChunk is the largest body allocated up front. Larger
	// bodies grow as bytes actually arrive, so a lying length field cannot
	// force a large allocation.
	initialBodyChunk = 64 << 10
)

// ErrProtocol reports a protocol violation; errors wrap it with the
// specific reason.
var ErrProtocol = errors.New("protocol violation")

// frameReader reads MySQL packet fragments from a buffered stream. It
// never trusts the length field for allocation.
type frameReader struct {
	br  *bufio.Reader
	hdr [4]byte
	seq byte
	// chainContinues is true when the last fragment read was full, so the
	// next fragment belongs to the same logical packet.
	chainContinues bool
}

func newFrameReader(br *bufio.Reader) *frameReader { return &frameReader{br: br} }

// readHeader reads the next fragment header. Inside a chain the sequence
// id must follow the previous fragment's; the first fragment's id is the
// caller's to check. The body must then be consumed with readBody,
// discard or copyBody before calling readHeader again.
func (f *frameReader) readHeader() (n int, seq byte, err error) {
	if _, err := io.ReadFull(f.br, f.hdr[:]); err != nil {
		if f.chainContinues {
			err = unexpected(err)
		}
		return 0, 0, err
	}
	n, seq = int(f.hdr[0])|int(f.hdr[1])<<8|int(f.hdr[2])<<16, f.hdr[3]
	if f.chainContinues && seq != f.seq+1 {
		return 0, seq, fmt.Errorf("%w: fragment sequence id %d after %d", ErrProtocol, seq, f.seq)
	}
	f.seq, f.chainContinues = seq, n == maxFragment
	return n, seq, nil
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
// It writes straight from the reader's buffer: io.CopyN into a
// bufio.Writer reads into the writer's buffer, which the reader's source
// may flush before it reads, corrupting the copy.
func (f *frameReader) copyBody(w io.Writer, n int) error {
	for n > 0 {
		if f.br.Buffered() == 0 {
			if _, err := f.br.Peek(1); err != nil {
				return unexpected(err)
			}
		}
		b, _ := f.br.Peek(min(n, f.br.Buffered()))
		if _, err := w.Write(b); err != nil {
			return err
		}
		_, _ = f.br.Discard(len(b))
		n -= len(b)
	}
	return nil
}

// unexpected turns a mid-packet EOF into io.ErrUnexpectedEOF.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// writeHeader writes a fragment header for a body of n bytes.
func writeHeader(w io.Writer, n int, seq byte) error {
	if n < 0 || n > maxFragment {
		return fmt.Errorf("fragment length %d out of range", n)
	}
	_, err := w.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq})
	return err
}

// writePacket writes payload as one logical packet starting at seq,
// splitting it into full fragments and ending a payload that fills its
// last fragment with an empty one. It returns the next sequence id.
func writePacket(w io.Writer, seq byte, payload []byte) (byte, error) {
	for {
		n := min(len(payload), maxFragment)
		if err := writeHeader(w, n, seq); err != nil {
			return seq, err
		}
		if _, err := w.Write(payload[:n]); err != nil {
			return seq, err
		}
		seq++
		if n < maxFragment {
			return seq, nil
		}
		payload = payload[n:]
	}
}
