package resp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
)

// BufferSize is the size of the bufio.Reader each reader reads through.
const BufferSize = 16 << 10

// maxHeader bounds a count or length line, type byte and CRLF included.
const maxHeader = 32

// ParseInt parses a RESP count or length with Redis 7.0's grammar: 0, or an
// optional '-' followed by a digit 1-9 and more digits; at most 20 bytes;
// the value fits in int64. A leading '+', leading zeros and "-0" are
// rejected.
func ParseInt(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	if len(b) == 1 && b[0] == '0' {
		return 0, true
	}
	neg := b[0] == '-'
	if neg {
		b = b[1:]
	}
	if len(b) == 0 || b[0] < '1' || b[0] > '9' {
		return 0, false
	}
	limit := uint64(math.MaxInt64)
	if neg {
		limit++ // the magnitude of MinInt64
	}
	var v uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if v > (limit-d)/10 {
			return 0, false
		}
		v = v*10 + d
	}
	if neg {
		return int64(-v), true // two's complement also covers MinInt64
	}
	return int64(v), true
}

// newBufReader returns a reader of at least BufferSize bytes over rd.
func newBufReader(rd io.Reader) *bufio.Reader {
	return bufio.NewReaderSize(rd, BufferSize)
}

// errLine reports that no CR came within the scanned bytes.
var errLine = errors.New("resp: line too long")

// peekLine returns the line at the head of br, from its first byte through
// CRLF, without consuming it. The CR must come before index limit. It
// waits only for bytes the line needs. errLine means no CR within limit.
// errCRLF means a CR followed by another byte; the bytes before the CR are
// then returned so callers can check them first.
func peekLine(br *bufio.Reader, limit int) ([]byte, error) {
	cr, err := scanCR(br, 1, limit)
	if err != nil {
		return nil, err
	}
	if cr < 0 {
		return nil, errLine
	}
	b, err := br.Peek(cr + 2)
	if err != nil {
		return nil, unexpected(err)
	}
	if b[cr+1] != '\n' {
		return b[:cr], errCRLF
	}
	return b, nil
}

// errCRLF reports a CR not followed by LF.
var errCRLF = errors.New("resp: CR without LF")

// scanCR returns the index of the first CR in br's stream at or after from
// and before limit, or -1 if there is none, without consuming anything. It
// blocks only while every byte before limit that has arrived is not a CR.
func scanCR(br *bufio.Reader, from, limit int) (int, error) {
	for i := from; i < limit; {
		if br.Buffered() <= i {
			if _, err := br.Peek(i + 1); err != nil {
				return -1, unexpected(err)
			}
		}
		b, _ := br.Peek(min(br.Buffered(), limit))
		if j := bytes.IndexByte(b[i:], '\r'); j >= 0 {
			return i + j, nil
		}
		i = len(b)
	}
	return -1, nil
}

// copyN streams n bytes from br to w without allocating.
func copyN(w io.Writer, br *bufio.Reader, n int64) error {
	for n > 0 {
		if br.Buffered() == 0 {
			if _, err := br.Peek(1); err != nil {
				return unexpected(err)
			}
		}
		b, _ := br.Peek(int(min(int64(br.Buffered()), n)))
		if _, err := w.Write(b); err != nil {
			return err
		}
		_, _ = br.Discard(len(b))
		n -= int64(len(b))
	}
	return nil
}

// relay writes the next n bytes of br, which have already arrived, to w and
// consumes them.
func relay(w io.Writer, br *bufio.Reader, n int) error {
	b, _ := br.Peek(n)
	if _, err := w.Write(b); err != nil {
		return err
	}
	_, _ = br.Discard(n)
	return nil
}

// unexpected turns an EOF inside a frame into io.ErrUnexpectedEOF.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
