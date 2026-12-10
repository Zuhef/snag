package resp

import (
	"bufio"
	"errors"
	"io"
	"math"
)

// Request framing limits.
const (
	// MaxBulkLen is the largest request argument accepted, Redis's default
	// proto-max-bulk-len.
	MaxBulkLen = 512 << 20
	// MaxWindow bounds the inspect window: the count line plus the
	// arguments read with ReadArg, headers and CRLFs included.
	MaxWindow = 64 << 10
	// baseWindow is the window's size between requests.
	baseWindow = 4 << 10
	// baseArgs is the argument index's capacity kept between requests.
	baseArgs = 512
	// maxBlank bounds the scan for a blank line.
	maxBlank = 1 << 10
)

// Kind classifies a request.
type Kind uint8

const (
	// Multibulk is a framed command. Read its arguments with ReadArg and
	// finish it with WriteRest.
	Multibulk Kind = iota + 1
	// Empty is a request Redis answers with nothing: a count <= 0 or a line
	// of spaces, tabs and CRs. It has been consumed.
	Empty
	// Inline is any other line. Nothing of it has been consumed; the caller
	// relays the rest of the stream uninspected from Reader.
	Inline
)

// ProtocolError is a client request Redis would refuse. Error returns the
// text Redis puts after "-ERR "; the client's bytes are never part of it.
type ProtocolError struct{ Reason string }

func (e *ProtocolError) Error() string { return "Protocol error: " + e.Reason }

// The protocol errors a request can produce.
var (
	ErrMultibulkLength = &ProtocolError{"invalid multibulk length"}
	ErrBulkLength      = &ProtocolError{"invalid bulk length"}
	ErrExpectedDollar  = &ProtocolError{"expected '$'"}
	// ErrExpectedCRLF is stricter than Redis, which skips the byte after a
	// CR unchecked and does not check the CRLF after a payload.
	ErrExpectedCRLF = &ProtocolError{"expected CRLF"}
)

var errRequestOpen = errors.New("resp: previous request not finished")

// CommandReader frames client requests. Its decisions depend only on the
// bytes, never on how they were split into reads. It is not safe for
// concurrent use.
type CommandReader struct {
	br   *bufio.Reader
	win  []byte   // count line and complete arguments of the current request
	offs []uint16 // window offset of each windowed argument's header
	argc int      // declared argument count
	done int      // arguments consumed so far, windowed or streamed
	full bool     // the next argument does not fit in the window
	open bool     // a multibulk request awaits WriteRest
	err  error    // sticky: the stream can no longer be framed
}

// NewCommandReader returns a reader of the requests in rd, through a
// buffer of BufferSize bytes (rd itself if it is a large enough
// bufio.Reader).
func NewCommandReader(rd io.Reader) *CommandReader {
	return &CommandReader{br: newBufReader(rd), win: make([]byte, 0, baseWindow)}
}

// Reader returns the buffered reader the requests are read from. After an
// Inline request, or once the caller relays the connection uninspected, it
// holds the bytes not yet consumed.
func (r *CommandReader) Reader() *bufio.Reader { return r.br }

// Next frames the start of the next request. For Multibulk it consumes the
// count line; the arguments follow through ReadArg and WriteRest, which
// must be called before the next Next. It returns io.EOF when the stream
// ends between requests, io.ErrUnexpectedEOF inside one, and a
// *ProtocolError for framing Redis would refuse.
func (r *CommandReader) Next() (Kind, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.open {
		return 0, errRequestOpen
	}
	r.reset()
	b, err := r.br.Peek(1)
	if err != nil {
		return 0, err
	}
	if b[0] != '*' {
		return r.blank()
	}
	line, n, err := r.header(ErrMultibulkLength)
	if err != nil {
		return 0, r.fail(err)
	}
	if n > math.MaxInt32 {
		return 0, r.fail(ErrMultibulkLength)
	}
	_, _ = r.br.Discard(len(line))
	if n <= 0 {
		return Empty, nil
	}
	r.win = append(r.win, line...)
	r.argc, r.open = int(n), true
	return Multibulk, nil
}

// blank consumes a blank line or reports an inline request.
func (r *CommandReader) blank() (Kind, error) {
	for i := range maxBlank {
		b, err := r.br.Peek(i + 1)
		if err != nil {
			return 0, err // the stream ended inside blanks: no request
		}
		switch b[i] {
		case ' ', '\t', '\r':
		case '\n':
			_, _ = r.br.Discard(i + 1)
			return Empty, nil
		default:
			return Inline, nil
		}
	}
	return Inline, nil
}

// header peeks a count or length line and returns it whole with its value.
// lenErr is the error for a line that holds no valid integer.
func (r *CommandReader) header(lenErr error) ([]byte, int64, error) {
	line, err := peekLine(r.br, maxHeader-1)
	switch {
	case err == errLine:
		return nil, 0, lenErr
	case err == errCRLF:
		if _, ok := ParseInt(line[1:]); !ok {
			return nil, 0, lenErr
		}
		return nil, 0, ErrExpectedCRLF
	case err != nil:
		return nil, 0, err
	}
	n, ok := ParseInt(line[1 : len(line)-2])
	if !ok {
		return nil, 0, lenErr
	}
	return line, n, nil
}

// bulkHeader peeks the next argument's header and returns it with the
// payload length.
func (r *CommandReader) bulkHeader() ([]byte, int, error) {
	b, err := r.br.Peek(1)
	if err != nil {
		return nil, 0, unexpected(err)
	}
	if b[0] != '$' {
		return nil, 0, ErrExpectedDollar
	}
	line, n, err := r.header(ErrBulkLength)
	if err != nil {
		return nil, 0, err
	}
	if n < 0 || n > MaxBulkLen {
		return nil, 0, ErrBulkLength
	}
	return line, int(n), nil
}

// Argc returns the declared argument count of the current request.
func (r *CommandReader) Argc() int { return r.argc }

// NArgs returns the number of arguments held in the window.
func (r *CommandReader) NArgs() int { return len(r.offs) }

// ReadArg reads the next argument into the window. It returns false, with
// nothing consumed, when every argument has been read or the next one would
// take the window past MaxWindow; later arguments are then left to
// WriteRest. Whether an argument fits depends only on its declared length,
// but memory grows only as its bytes arrive.
func (r *CommandReader) ReadArg() (bool, error) {
	if r.err != nil {
		return false, r.err
	}
	if !r.open || r.full || r.done == r.argc {
		return false, nil
	}
	line, n, err := r.bulkHeader()
	if err != nil {
		return false, r.fail(err)
	}
	if len(line)+n+2 > MaxWindow-len(r.win) {
		r.full = true
		return false, nil
	}
	hdr := len(r.win)
	if err := r.fill(len(line) + n + 2); err != nil {
		return false, r.fail(err)
	}
	if string(r.win[len(r.win)-2:]) != "\r\n" {
		return false, r.fail(ErrExpectedCRLF)
	}
	r.offs = append(r.offs, uint16(hdr))
	r.done++
	return true, nil
}

// peekArg returns up to n leading payload bytes of the next argument when
// ReadArg left it out of the window, consuming nothing.
func (r *CommandReader) peekArg(n int) ([]byte, bool, error) {
	if r.err != nil {
		return nil, false, r.err
	}
	if !r.open || !r.full || r.done == r.argc {
		return nil, false, nil
	}
	line, size, err := r.bulkHeader()
	if err != nil {
		return nil, false, r.fail(err)
	}
	b, err := r.br.Peek(len(line) + min(n, size))
	if err != nil {
		return nil, false, r.fail(unexpected(err))
	}
	return b[len(line):], true, nil
}

// fill appends the next n bytes of the stream to the window. The window
// doubles only once it is full of bytes that arrived.
func (r *CommandReader) fill(n int) error {
	need := len(r.win) + n
	for len(r.win) < need {
		if len(r.win) == cap(r.win) {
			nw := make([]byte, len(r.win), min(2*cap(r.win), MaxWindow))
			copy(nw, r.win)
			r.win = nw
		}
		m, err := io.ReadFull(r.br, r.win[len(r.win):min(cap(r.win), need)])
		r.win = r.win[:len(r.win)+m]
		if err != nil {
			return unexpected(err)
		}
	}
	return nil
}

// Window returns the bytes of the current request read so far: the count
// line followed by the windowed arguments, exactly as received. It is valid
// until WriteRest.
func (r *CommandReader) Window() []byte { return r.win[:len(r.win):len(r.win)] }

// Arg returns the payload of windowed argument i (i < NArgs). It is valid
// until WriteRest.
func (r *CommandReader) Arg(i int) []byte {
	_, start, end := r.ArgOffsets(i)
	return r.win[start:end:end]
}

// ArgOffsets returns where windowed argument i (i < NArgs) lies in Window:
// its header starts at hdr and its payload is Window()[start:end], followed
// by CRLF.
func (r *CommandReader) ArgOffsets(i int) (hdr, start, end int) {
	hdr = int(r.offs[i])
	next := len(r.win)
	if i+1 < len(r.offs) {
		next = int(r.offs[i+1])
	}
	start = hdr + 1
	for r.win[start-1] != '\n' {
		start++
	}
	return hdr, start, next - 2
}

// WriteRest streams the arguments that are not in the window to w,
// validating them as they pass, and ends the request. Pass io.Discard to
// drop them. On a protocol error the bytes before the bad one have been
// written. The window is shrunk back to its base size.
func (r *CommandReader) WriteRest(w io.Writer) error {
	if r.err != nil {
		return r.err
	}
	if !r.open {
		return nil
	}
	for r.done < r.argc {
		line, n, err := r.bulkHeader()
		if err != nil {
			return r.fail(err)
		}
		if err := relay(w, r.br, len(line)); err != nil {
			return r.fail(err)
		}
		if err := copyN(w, r.br, int64(n)); err != nil {
			return r.fail(err)
		}
		b, err := r.br.Peek(2)
		if err != nil {
			return r.fail(unexpected(err))
		}
		if string(b) != "\r\n" {
			return r.fail(ErrExpectedCRLF)
		}
		if err := relay(w, r.br, 2); err != nil {
			return r.fail(err)
		}
		r.done++
	}
	r.open = false
	r.reset()
	return nil
}

// reset clears the request state and shrinks the window and index back to
// their base sizes.
func (r *CommandReader) reset() {
	if cap(r.win) > baseWindow {
		r.win = make([]byte, 0, baseWindow)
	}
	if cap(r.offs) > baseArgs {
		r.offs = nil
	}
	r.win, r.offs = r.win[:0], r.offs[:0]
	r.argc, r.done, r.full = 0, 0, false
}

func (r *CommandReader) fail(err error) error {
	r.err = err
	return err
}
