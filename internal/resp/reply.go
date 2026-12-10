package resp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
)

// MaxErrorText bounds the text of a top-level simple string or error that
// Next exposes.
const MaxErrorText = 4 << 10

// maxPending bounds the counter of elements still to read.
const maxPending = 1 << 62

// FrameError is a server reply the reader cannot frame.
type FrameError struct{ Reason string }

func (e *FrameError) Error() string { return e.Reason }

const (
	reasonStreamed = "streamed RESP3 types are not supported"
	reasonType     = "unknown type byte"
	reasonLength   = "invalid length"
	reasonCRLF     = "expected CRLF"
	reasonTooMany  = "too many elements"
)

var (
	errReplyOpen = errors.New("resp: previous reply not finished")
	errNoReply   = errors.New("resp: no reply to copy")
)

// Reply describes the top-level frame at the head of the stream.
type Reply struct {
	// Type is the frame's type byte. '>' is a push and '|' an attribute
	// that decorates the frame after it; neither is the answer to a
	// command.
	Type byte
	// Text holds up to MaxErrorText bytes of the text of a simple string
	// ('+') or error ('-' or '!'). It is valid until Copy.
	Text []byte
}

// IsError reports whether the frame is an error reply.
func (r Reply) IsError() bool { return r.Type == '-' || r.Type == '!' }

// ReplyReader frames server replies. Its state is one counter, so nested
// replies cost no memory. It is not safe for concurrent use.
type ReplyReader struct {
	br      *bufio.Reader
	pending int64 // elements of the current frame still to read
	typ     byte  // type of the frame Next returned
	open    bool  // Next returned a frame that Copy has not consumed
	err     error // sticky: the stream can no longer be framed
}

// NewReplyReader returns a reader of the replies in rd, through a buffer of
// BufferSize bytes (rd itself if it is a large enough bufio.Reader).
func NewReplyReader(rd io.Reader) *ReplyReader {
	return &ReplyReader{br: newBufReader(rd)}
}

// Reader returns the buffered reader the replies are read from. After a
// framing error it holds every byte not yet consumed, starting with the
// one that could not be framed, so the caller can relay the rest verbatim.
func (r *ReplyReader) Reader() *bufio.Reader { return r.br }

// Next describes the next top-level frame without consuming it. Copy must
// follow before the next Next. It returns io.EOF when the stream ends
// between frames and a *FrameError for bytes it cannot frame.
func (r *ReplyReader) Next() (Reply, error) {
	if r.err != nil {
		return Reply{}, r.err
	}
	if r.open {
		return Reply{}, errReplyOpen
	}
	b, err := r.br.Peek(1)
	if err != nil {
		return Reply{}, r.fail(err)
	}
	rep := Reply{Type: b[0]}
	switch rep.Type {
	case '+', '-':
		rep.Text, err = r.lineText()
	case '!':
		rep.Text, err = r.bulkText()
	default:
		_, _, _, err = r.header()
	}
	if err != nil {
		return Reply{}, r.fail(err)
	}
	r.typ, r.open = rep.Type, true
	return rep, nil
}

// lineText peeks the text of the simple line at the head of the stream, up
// to MaxErrorText bytes.
func (r *ReplyReader) lineText() ([]byte, error) {
	cr, err := scanCR(r.br, 1, 1+MaxErrorText)
	if err != nil {
		return nil, err
	}
	if cr < 0 {
		cr = 1 + MaxErrorText
	}
	b, _ := r.br.Peek(cr)
	if bytes.IndexByte(b, '\n') >= 0 {
		return nil, &FrameError{reasonCRLF}
	}
	return b[1:], nil
}

// bulkText peeks up to MaxErrorText bytes of the payload of the bulk error
// at the head of the stream.
func (r *ReplyReader) bulkText() ([]byte, error) {
	_, line, n, err := r.header()
	if err != nil {
		return nil, err
	}
	b, err := r.br.Peek(len(line) + int(min(n, MaxErrorText)))
	if err != nil {
		return nil, unexpected(err)
	}
	return b[len(line):], nil
}

// header validates the header of the element at the head of the stream
// without consuming it. For bulk and aggregate types it returns the header
// line and its count or length; simple types have no header line.
func (r *ReplyReader) header() (typ byte, line []byte, n int64, err error) {
	b, err := r.br.Peek(1)
	if err != nil {
		return 0, nil, 0, unexpected(err)
	}
	typ = b[0]
	var lo, hi int64
	switch typ {
	case '+', '-', ':', '_', ',', '#', '(':
		return typ, nil, 0, nil
	case '$':
		lo, hi = -1, math.MaxInt64
	case '!', '=':
		lo, hi = 0, math.MaxInt64
	case '*':
		lo, hi = -1, math.MaxInt32
	case '%', '~', '>', '|':
		lo, hi = 0, math.MaxInt32
	case ';', '.':
		return 0, nil, 0, &FrameError{reasonStreamed}
	default:
		return 0, nil, 0, &FrameError{reasonType}
	}
	line, err = peekLine(r.br, maxHeader-1)
	switch {
	case err == errLine:
		return 0, nil, 0, &FrameError{reasonLength}
	case err == errCRLF:
		if string(line[1:]) == "?" {
			return 0, nil, 0, &FrameError{reasonStreamed}
		}
		if _, ok := ParseInt(line[1:]); !ok {
			return 0, nil, 0, &FrameError{reasonLength}
		}
		return 0, nil, 0, &FrameError{reasonCRLF}
	case err != nil:
		return 0, nil, 0, err
	}
	num := line[1 : len(line)-2]
	if string(num) == "?" {
		return 0, nil, 0, &FrameError{reasonStreamed}
	}
	n, ok := ParseInt(num)
	if !ok || n < lo || n > hi {
		return 0, nil, 0, &FrameError{reasonLength}
	}
	return typ, line, n, nil
}

// Copy consumes the frame Next described and writes it to w. Pass
// io.Discard to drop it. Every byte consumed is written, also when an
// element inside the frame cannot be framed.
func (r *ReplyReader) Copy(w io.Writer) error {
	if r.err != nil {
		return r.err
	}
	if !r.open {
		return errNoReply
	}
	r.open = false
	r.pending = 1
	if r.typ == '|' {
		// A top-level attribute is a frame of its own: the element it
		// decorates is the next frame.
		_, line, n, err := r.header()
		if err != nil {
			return r.fail(err)
		}
		if err := relay(w, r.br, len(line)); err != nil {
			return r.fail(err)
		}
		r.pending = 2 * n
	}
	if err := r.stream(w); err != nil {
		return r.fail(err)
	}
	return nil
}

// stream writes elements to w until pending reaches zero. An aggregate
// replaces the element it is with its members; an attribute adds its
// members without standing for an element.
func (r *ReplyReader) stream(w io.Writer) error {
	for r.pending > 0 {
		typ, line, n, err := r.header()
		if err != nil {
			return err
		}
		next := r.pending
		switch typ {
		case '*', '~', '>':
			next += max(n, 0) - 1
		case '%':
			next += 2*n - 1
		case '|':
			next += 2 * n
		default:
			next--
		}
		if next > maxPending {
			return &FrameError{reasonTooMany}
		}
		r.pending = next
		if line == nil {
			err = r.line(w)
		} else {
			err = relay(w, r.br, len(line))
			if err == nil && (typ == '$' || typ == '!' || typ == '=') && n >= 0 {
				err = r.payload(w, n)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// line streams a simple line through its CRLF.
func (r *ReplyReader) line(w io.Writer) error {
	for {
		if r.br.Buffered() == 0 {
			if _, err := r.br.Peek(1); err != nil {
				return unexpected(err)
			}
		}
		b, _ := r.br.Peek(r.br.Buffered())
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			if err := relay(w, r.br, len(b)); err != nil {
				return err
			}
			continue
		}
		if err := relay(w, r.br, i); err != nil {
			return err
		}
		if b[i] == '\n' {
			return &FrameError{reasonCRLF}
		}
		return r.crlf(w)
	}
}

// payload streams a bulk payload of n bytes and its CRLF.
func (r *ReplyReader) payload(w io.Writer, n int64) error {
	if err := copyN(w, r.br, n); err != nil {
		return err
	}
	return r.crlf(w)
}

// crlf relays the CRLF at the head of the stream.
func (r *ReplyReader) crlf(w io.Writer) error {
	b, err := r.br.Peek(2)
	if err != nil {
		return unexpected(err)
	}
	if string(b) != "\r\n" {
		return &FrameError{reasonCRLF}
	}
	return relay(w, r.br, 2)
}

func (r *ReplyReader) fail(err error) error {
	r.err = err
	return err
}
