package grpcx

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// rawH2 is a minimal h2c client that writes frames by hand. Clients such
// as grpc-go refuse on their own to send a header block larger than the
// server's SETTINGS_MAX_HEADER_LIST_SIZE; a hostile client ignores that
// setting, so the limit must be checked against raw frames.
type rawH2 struct {
	t  *testing.T
	c  net.Conn
	wm sync.Mutex

	mu      sync.Mutex
	data    map[uint32]*bytes.Buffer // response DATA per stream
	ended   map[uint32]chan struct{} // closed when the stream ends
	goaway  bool
	readErr error
	dead    chan struct{} // closed on GOAWAY or a read error
}

func dialRawH2(t *testing.T, addr string) *rawH2 {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	h := &rawH2{t: t, c: c, data: map[uint32]*bytes.Buffer{}, ended: map[uint32]chan struct{}{}, dead: make(chan struct{})}
	if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	h.frame(0x4, 0, 0, nil) // SETTINGS
	go h.readLoop()
	return h
}

func (h *rawH2) frame(typ, flags byte, stream uint32, p []byte) {
	hdr := make([]byte, 9, 9+len(p))
	hdr[0], hdr[1], hdr[2] = byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
	hdr[3], hdr[4] = typ, flags
	binary.BigEndian.PutUint32(hdr[5:], stream)
	h.wm.Lock()
	defer h.wm.Unlock()
	_, _ = h.c.Write(append(hdr, p...))
}

func (h *rawH2) endedCh(stream uint32) chan struct{} {
	ch, ok := h.ended[stream]
	if !ok {
		ch = make(chan struct{})
		h.ended[stream] = ch
	}
	return ch
}

// end marks stream ended (once); h.mu must be held.
func (h *rawH2) end(stream uint32) {
	ch := h.endedCh(stream)
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (h *rawH2) readLoop() {
	r := bufio.NewReader(h.c)
	for {
		hdr := make([]byte, 9)
		if _, err := io.ReadFull(r, hdr); err != nil {
			h.mu.Lock()
			h.readErr = err
			h.mu.Unlock()
			close(h.dead)
			return
		}
		n := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ, flags := hdr[3], hdr[4]
		stream := binary.BigEndian.Uint32(hdr[5:]) &^ (1 << 31)
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			h.mu.Lock()
			h.readErr = err
			h.mu.Unlock()
			close(h.dead)
			return
		}
		switch typ {
		case 0x0, 0x1: // DATA, HEADERS
			h.mu.Lock()
			if typ == 0x0 {
				if h.data[stream] == nil {
					h.data[stream] = &bytes.Buffer{}
				}
				h.data[stream].Write(p)
			}
			if flags&0x1 != 0 { // END_STREAM
				h.end(stream)
			}
			h.mu.Unlock()
		case 0x3: // RST_STREAM
			h.mu.Lock()
			h.end(stream)
			h.mu.Unlock()
		case 0x4: // SETTINGS
			if flags&0x1 == 0 {
				h.frame(0x4, 0x1, 0, nil)
			}
		case 0x6: // PING
			if flags&0x1 == 0 {
				h.frame(0x6, 0x1, 0, p)
			}
		case 0x7: // GOAWAY
			h.mu.Lock()
			h.goaway = true
			h.mu.Unlock()
			close(h.dead)
			return
		}
	}
}

// hpackLiteral appends a literal header field without indexing (new
// name, no Huffman coding).
func hpackLiteral(b []byte, name, value string) []byte {
	b = append(b, 0x00)
	b = hpackLen(b, len(name))
	b = append(b, name...)
	b = hpackLen(b, len(value))
	return append(b, value...)
}

func hpackLen(b []byte, v int) []byte {
	if v < 127 {
		return append(b, byte(v))
	}
	b = append(b, 127)
	v -= 127
	for v >= 128 {
		b = append(b, byte(v%128+128))
		v /= 128
	}
	return append(b, byte(v))
}

// grpcFixedFields is the number of fields unary sends besides the
// x-meta-NNN metadata, and grpcFixedSize their size as HTTP/2 counts it
// (name, value and 32 bytes per field).
const (
	grpcFixedFields = 6
	grpcFixedSize   = 291
)

// unary sends a unary test.Echo/Unary call on stream with n metadata
// fields x-meta-000... of valueLen bytes each, which HTTP/2 counts as
// n*(10+valueLen+32) bytes, and returns the stream's end channel.
func (h *rawH2) unary(stream uint32, n, valueLen int) chan struct{} {
	var b []byte
	b = hpackLiteral(b, ":method", "POST")
	b = hpackLiteral(b, ":scheme", "http")
	b = hpackLiteral(b, ":path", "/test.Echo/Unary")
	b = hpackLiteral(b, ":authority", "snag")
	b = hpackLiteral(b, "content-type", "application/grpc+raw")
	b = hpackLiteral(b, "te", "trailers")
	value := strings.Repeat("v", valueLen)
	for i := range n {
		b = hpackLiteral(b, fmt.Sprintf("x-meta-%03d", i), value)
	}
	h.mu.Lock()
	ch := h.endedCh(stream)
	h.mu.Unlock()
	// HEADERS and CONTINUATION frames of at most 256 KiB (the server
	// reads frames of up to 1 MiB).
	for typ := byte(0x1); ; typ = 0x9 {
		n := min(len(b), 256<<10)
		var flags byte
		if n == len(b) {
			flags = 0x4 // END_HEADERS
		}
		h.frame(typ, flags, stream, b[:n])
		if b = b[n:]; len(b) == 0 {
			break
		}
	}
	msg := []byte{0, 0, 0, 0, 2, 'h', 'i'}
	h.frame(0x0, 0x1, stream, msg) // DATA, END_STREAM
	return ch
}

func (h *rawH2) wait(stream uint32, ch chan struct{}) {
	h.t.Helper()
	select {
	case <-ch:
	case <-h.dead:
		h.mu.Lock()
		defer h.mu.Unlock()
		h.t.Fatalf("stream %d: connection ended first (goaway=%v, err=%v)", stream, h.goaway, h.readErr)
	case <-time.After(waitLimit):
		h.t.Fatalf("stream %d did not end", stream)
	}
}

func (h *rawH2) body(stream uint32) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.data[stream]; b != nil {
		return b.String()
	}
	return ""
}

// TestRequestMetadataLimit: request metadata is bounded per RPC by
// MaxHeaderBytes and MaxHeaderFields, far below the 1 MiB and 500 fields
// of a plain Go HTTP server. Header blocks are not flow-controlled and the
// parsed metadata stays in memory for the life of the call, so with
// MaxConcurrentStreams calls per connection these limits size snag's
// memory per connection. A larger block gets HTTP 431 from the HTTP/2
// server and never reaches the rules or the upstream; the connection
// stays usable, and metadata just under each limit is forwarded unchanged.
func TestRequestMetadataLimit(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	c := dialRawH2(t, hs.addr)

	const fieldSize = 10 + 32 // name x-meta-NNN and the per-field overhead
	reject := func(stream uint32, what string, n, valueLen int) {
		t.Helper()
		c.wait(stream, c.unary(stream, n, valueLen))
		if body := c.body(stream); !strings.Contains(body, "431") {
			t.Fatalf("%s: body %q, want an HTTP 431 answer", what, body)
		}
		if n := up.calls.Load(); n != 0 {
			t.Fatalf("%s reached the upstream (%d calls)", what, n)
		}
	}
	// About 132 KiB in 32 fields: under the old 1 MiB limit, over the
	// new one.
	reject(1, "oversized metadata", 32, 4<<10)
	// More fields than allowed, each tiny.
	reject(3, "too many metadata fields", MaxHeaderFields-grpcFixedFields+1, 1)

	// Just under each limit. The server adds 320 bytes of slack to
	// MaxHeaderBytes; stay under MaxHeaderBytes itself.
	const n = 15
	valueLen := (MaxHeaderBytes-grpcFixedSize)/n - fieldSize
	c.wait(5, c.unary(5, n, valueLen))
	c.wait(7, c.unary(7, MaxHeaderFields-grpcFixedFields, 1))
	ts := hs.rec.waitTerminals(t, 2)
	if len(ts) != 2 {
		t.Fatalf("terminal events: %+v, want exactly two (the forwarded calls)", ts)
	}
	if n := up.calls.Load(); n != 2 {
		t.Fatalf("upstream calls = %d, want 2", n)
	}
	md := up.md()
	last := fmt.Sprintf("x-meta-%03d", MaxHeaderFields-grpcFixedFields-1)
	if v := md.Get(last); len(v) != 1 || v[0] != "v" {
		t.Fatalf("forwarded metadata lost %s: %v", last, v)
	}
	if t.Failed() {
		return
	}
	// The first forwarded call carried the large values; check them in a
	// third call so md() is not racing the second one.
	c.wait(9, c.unary(9, n, valueLen))
	hs.rec.waitTerminals(t, 3)
	if v := up.md().Get("x-meta-014"); len(v) != 1 || len(v[0]) != valueLen {
		t.Fatalf("forwarded metadata lost x-meta-014 (%d bytes)", valueLen)
	}
}
