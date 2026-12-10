// Package sse splits a text/event-stream body into event blocks without
// changing a byte: each block is returned verbatim with the few facts an
// event-stream fault needs (whether it carries data, its event name and
// whether it is a "[DONE]" marker). Parsing follows the WHATWG
// server-sent events grammar.
//
// The splitter is incremental: it keeps its scan position and line state
// across reads, so every input byte is inspected once however the stream
// is chunked, and block boundaries depend only on the content. Its buffer
// starts small, grows geometrically up to MaxEventBytes plus one read and
// reserves every growth from a Budget shared by all splitters of the
// process; an event over MaxEventBytes or a budget that is used up ends
// splitting, and Rest returns the remaining bytes untouched.
package sse

import (
	"errors"
	"io"
	"sync/atomic"
)

// MaxEventBytes bounds one block, line terminators included.
const MaxEventBytes = 1 << 20

// minBuf is the first buffer size.
const minBuf = 4 << 10

// maxEventName bounds Block.Event.
const maxEventName = 64

// maxEmptyReads is how many reads in a row may return no bytes and no
// error before Next gives up with io.ErrNoProgress.
const maxEmptyReads = 100

// Errors of Next. After either, Rest returns the unsplit remainder.
var (
	// ErrOversize: a block is longer than MaxEventBytes.
	ErrOversize = errors.New("sse: event larger than the per-event limit")
	// ErrBudget: the buffer could not grow within the Budget.
	ErrBudget = errors.New("sse: event buffer budget exhausted")
)

var errReleased = errors.New("sse: splitter released")

// Block is one event block: its lines up to and including the blank line
// that ends it.
type Block struct {
	// Raw is the block's bytes as received, including a leading byte
	// order mark and the terminating blank line. It is a slice of the
	// splitter's buffer, valid until the next call of Next or Release.
	Raw []byte
	// HasData reports at least one "data" field (an event without data
	// is not dispatched by clients). A partial block at the end of the
	// stream never has data.
	HasData bool
	// Event is the value of the last "event" field, at most 64 bytes;
	// "" means the default type, message.
	Event string
	// Done reports exactly one data line whose value is exactly "[DONE]".
	Done bool
}

// Budget is a byte budget shared by splitters. It is safe for concurrent
// use.
type Budget struct {
	limit int64
	used  atomic.Int64
}

// NewBudget returns a budget of limit bytes.
func NewBudget(limit int64) *Budget { return &Budget{limit: limit} }

// Used returns the bytes currently reserved.
func (b *Budget) Used() int64 { return b.used.Load() }

func (b *Budget) reserve(n int64) bool {
	if b == nil {
		return true
	}
	for {
		u := b.used.Load()
		if u+n > b.limit {
			return false
		}
		if b.used.CompareAndSwap(u, u+n) {
			return true
		}
	}
}

func (b *Budget) release(n int64) {
	if b != nil && n != 0 {
		b.used.Add(-n)
	}
}

// Splitter splits an event stream into blocks. It is not safe for
// concurrent use.
type Splitter struct {
	r        io.Reader
	readSize int
	budget   *Budget

	buf        []byte // len == cap
	reserved   int64
	start, end int // unconsumed bytes are buf[start:end]
	scan       int // next byte to inspect
	ready      int // end of a complete block at buf[start:ready], or -1
	err        error
	failed     error // ErrOversize or ErrBudget, sticky
	emptyReads int
	bomDone    bool
	released   bool
	inspected  int64 // bytes inspected by the scanner (tests)

	// Line state.
	pendingCR bool // the last byte was a CR: an LF right after it is part of the same line end
	blockEnd  bool // that CR ended a blank line: the block ends after the optional LF
	lineLen   int
	phase     uint8 // phaseName, phaseValueStart, phaseValue, phaseComment
	nameLen   int
	nameData  bool
	nameEvent bool
	valLen    int
	valDone   bool
	lineEvent [maxEventName]byte

	// Block state.
	hasData   bool
	dataLines int
	firstDone bool
	event     [maxEventName]byte
	eventLen  int
}

const (
	phaseName uint8 = iota
	phaseValueStart
	phaseValue
	phaseComment
)

// NewSplitter returns a splitter reading r in reads of at most readSize
// bytes (at least 1). budget may be nil (no limit).
func NewSplitter(r io.Reader, readSize int, budget *Budget) *Splitter {
	s := &Splitter{r: r, readSize: max(readSize, 1), budget: budget, ready: -1}
	s.resetLine()
	return s
}

func (s *Splitter) maxCap() int { return MaxEventBytes + max(s.readSize, minBuf) }

// Next returns the next block. It returns io.EOF at the end of the
// stream, ErrOversize or ErrBudget when splitting cannot go on (see
// Rest), and the reader's error after the bytes read before it.
func (s *Splitter) Next() (Block, error) {
	if s.released {
		return Block{}, errReleased
	}
	if s.failed != nil {
		return Block{}, s.failed
	}
	for {
		if !s.bomDone {
			if s.end-s.start >= 3 || s.err != nil {
				s.checkBOM()
				continue
			}
		} else if s.scanBuffered() {
			if s.ready-s.start > MaxEventBytes {
				s.failed = ErrOversize
				return Block{}, s.failed
			}
			return s.take(), nil
		}
		if s.end-s.start > MaxEventBytes {
			s.failed = ErrOversize
			return Block{}, s.failed
		}
		if s.err != nil && s.bomDone {
			if s.start < s.end {
				// A partial block at the end: passed on, never data.
				b := Block{Raw: s.buf[s.start:s.end:s.end]}
				s.start, s.scan = s.end, s.end
				s.resetBlock()
				s.resetLine()
				s.pendingCR, s.blockEnd = false, false
				return b, nil
			}
			return Block{}, s.err
		}
		if err := s.fill(); err != nil {
			s.failed = err
			return Block{}, err
		}
	}
}

// Buffered reports whether Next can return without reading from the
// underlying reader: a complete block is buffered, or Next would end with
// an error.
func (s *Splitter) Buffered() bool {
	if s.released || s.failed != nil {
		return true
	}
	if !s.bomDone {
		if s.end-s.start < 3 && s.err == nil {
			return false
		}
		s.checkBOM()
	}
	return s.scanBuffered() || s.end-s.start > MaxEventBytes || s.err != nil
}

// More reports whether bytes follow the blocks Next returned so far. It
// reads from the underlying reader only when nothing is buffered, and
// never returns a block: what follows still comes out of Next (or Rest).
// When no byte follows it returns the reader's error (io.EOF at the end),
// or ErrBudget when the first buffer could not be reserved.
func (s *Splitter) More() (bool, error) {
	if s.released {
		return false, errReleased
	}
	for {
		if s.start < s.end {
			return true, nil
		}
		if s.failed != nil {
			return false, s.failed
		}
		if s.err != nil {
			return false, s.err
		}
		if err := s.fill(); err != nil {
			s.failed = err
			return false, err
		}
	}
}

// Parse reads raw, one block as Next returns it, as the start of a
// stream: one leading byte order mark is skipped for parsing. It returns
// the first block of that stream, whose Raw is a prefix of raw: all of
// raw, unless raw starts with a mark alone on its line and more bytes
// follow that line's end (in the middle of a stream an ignored field, at
// the start a blank line that ends a block of its own; Raw is then the
// mark and its line end). A block without its terminating blank line has
// no data. It
// does not allocate (but for an event name).
func Parse(raw []byte) Block {
	s := Splitter{buf: raw, end: len(raw), ready: -1, err: io.EOF}
	s.resetLine()
	s.checkBOM()
	if !s.scanBuffered() {
		return Block{Raw: raw}
	}
	return s.take()
}

// checkBOM skips a leading byte order mark for parsing (it stays in Raw).
func (s *Splitter) checkBOM() {
	s.bomDone = true
	if s.end-s.start >= 3 && s.buf[s.start] == 0xEF && s.buf[s.start+1] == 0xBB && s.buf[s.start+2] == 0xBF {
		s.scan = s.start + 3
	}
}

// take returns the ready block and resets the block state.
func (s *Splitter) take() Block {
	b := Block{
		Raw:     s.buf[s.start:s.ready:s.ready],
		HasData: s.hasData,
		Done:    s.hasData && s.dataLines == 1 && s.firstDone,
	}
	if s.eventLen > 0 {
		b.Event = string(s.event[:s.eventLen])
	}
	s.start = s.ready
	s.ready = -1
	s.resetBlock()
	return b
}

func (s *Splitter) resetBlock() {
	s.hasData = false
	s.dataLines = 0
	s.firstDone = false
	s.eventLen = 0
}

func (s *Splitter) resetLine() {
	s.lineLen = 0
	s.phase = phaseName
	s.nameLen = 0
	s.nameData = true
	s.nameEvent = true
	s.valLen = 0
	s.valDone = true
}

// scanBuffered inspects the buffered bytes not yet scanned and reports
// whether a complete block is ready (s.ready set). Each byte is inspected
// once, except the byte after a blank line that ended with CR, which is
// looked at to see whether it is that line's LF.
func (s *Splitter) scanBuffered() bool {
	if s.ready >= 0 {
		return true
	}
	for s.scan < s.end {
		c := s.buf[s.scan]
		s.inspected++
		if s.pendingCR {
			s.pendingCR = false
			if c == '\n' {
				s.scan++
				if s.blockEnd {
					s.blockEnd = false
					s.ready = s.scan
					return true
				}
				continue
			}
			if s.blockEnd {
				s.blockEnd = false
				s.ready = s.scan
				return true
			}
		}
		s.scan++
		switch c {
		case '\n', '\r':
			blank := s.lineLen == 0
			s.endLine()
			if c == '\r' {
				s.pendingCR = true
				if blank {
					s.blockEnd = true
				}
				continue
			}
			if blank {
				s.ready = s.scan
				return true
			}
		default:
			s.lineByte(c)
		}
	}
	if s.blockEnd && s.err != nil {
		// The stream ended right after the CR of a blank line.
		s.blockEnd, s.pendingCR = false, false
		s.ready = s.scan
		return true
	}
	return false
}

func (s *Splitter) lineByte(c byte) {
	s.lineLen++
	switch s.phase {
	case phaseName:
		if c == ':' {
			if s.lineLen == 1 {
				s.phase = phaseComment
			} else {
				s.phase = phaseValueStart
			}
			return
		}
		i := s.nameLen
		s.nameData = s.nameData && i < 4 && c == "data"[i]
		s.nameEvent = s.nameEvent && i < 5 && c == "event"[i]
		s.nameLen++
	case phaseValueStart:
		s.phase = phaseValue
		if c == ' ' {
			return
		}
		s.valueByte(c)
	case phaseValue:
		s.valueByte(c)
	}
}

func (s *Splitter) isData() bool  { return s.nameData && s.nameLen == 4 }
func (s *Splitter) isEvent() bool { return s.nameEvent && s.nameLen == 5 }

func (s *Splitter) valueByte(c byte) {
	switch {
	case s.isData():
		s.valDone = s.valDone && s.valLen < 6 && c == "[DONE]"[s.valLen]
	case s.isEvent():
		if s.valLen < maxEventName {
			s.lineEvent[s.valLen] = c
		}
	}
	s.valLen++
}

func (s *Splitter) endLine() {
	if s.lineLen > 0 && s.phase != phaseComment {
		switch {
		case s.isData():
			s.hasData = true
			s.dataLines++
			if s.dataLines == 1 {
				s.firstDone = s.valDone && s.valLen == 6
			}
		case s.isEvent():
			s.eventLen = copy(s.event[:], s.lineEvent[:min(s.valLen, maxEventName)])
		}
	}
	s.resetLine()
}

// fill reads more bytes, compacting or growing the buffer first when it
// is full. A read error is kept in s.err; the returned error is ErrBudget
// or ErrOversize.
func (s *Splitter) fill() error {
	if s.end == len(s.buf) {
		switch {
		case s.buf == nil:
			if !s.grow(min(minBuf, s.maxCap())) {
				return ErrBudget
			}
		case s.start > 0 && (s.start >= len(s.buf)/2 || len(s.buf) >= s.maxCap()):
			s.compact()
		case len(s.buf) < s.maxCap():
			if !s.grow(min(2*len(s.buf), s.maxCap())) {
				return ErrBudget
			}
		default:
			return ErrOversize
		}
	}
	n := min(len(s.buf)-s.end, s.readSize)
	k, err := s.r.Read(s.buf[s.end : s.end+n])
	if k < 0 || k > n {
		k, err = 0, io.ErrShortBuffer
	}
	s.end += k
	switch {
	case err != nil:
		s.err = err
	case k == 0:
		s.emptyReads++
		if s.emptyReads >= maxEmptyReads {
			s.err = io.ErrNoProgress
		}
	default:
		s.emptyReads = 0
	}
	return nil
}

// grow replaces the buffer by one of n bytes holding the unconsumed
// bytes, after reserving the extra bytes from the budget.
func (s *Splitter) grow(n int) bool {
	delta := int64(n) - s.reserved
	if !s.budget.reserve(delta) {
		return false
	}
	s.reserved = int64(n)
	nb := make([]byte, n)
	copy(nb, s.buf[s.start:s.end])
	s.shift(s.start)
	s.buf = nb
	return true
}

// compact moves the unconsumed bytes to the front of the buffer.
func (s *Splitter) compact() {
	copy(s.buf, s.buf[s.start:s.end])
	s.shift(s.start)
}

func (s *Splitter) shift(d int) {
	s.end -= d
	s.scan -= d
	if s.ready >= 0 {
		s.ready -= d
	}
	s.start = 0
}

// Release drops the buffer and returns its budget. It is idempotent;
// after it Next fails and Rest reads the underlying reader directly.
func (s *Splitter) Release() {
	if s.released {
		return
	}
	s.released = true
	s.budget.release(s.reserved)
	s.reserved = 0
	s.buf = nil
	s.start, s.end, s.scan, s.ready = 0, 0, 0, -1
}

// Rest returns the bytes not yet returned as blocks (the buffered ones,
// then the rest of the stream). Once the buffered bytes are read the
// buffer is released.
func (s *Splitter) Rest() io.Reader { return &rest{s: s} }

type rest struct{ s *Splitter }

func (r *rest) Read(p []byte) (int, error) {
	s := r.s
	if !s.released && s.start < s.end {
		n := copy(p, s.buf[s.start:s.end])
		s.start += n
		if s.start == s.end {
			s.Release()
		}
		return n, nil
	}
	if !s.released {
		s.Release()
	}
	if s.err != nil {
		return 0, s.err
	}
	return s.r.Read(p)
}

// AtEOF reports whether the underlying reader ended with io.EOF and every
// byte it returned was handed out.
func (s *Splitter) AtEOF() bool {
	return s.err == io.EOF && s.start == s.end && !s.released
}
