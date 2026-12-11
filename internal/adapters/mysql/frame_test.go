package mysql

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func testHdr(n int, seq byte) []byte { return []byte{byte(n), byte(n >> 8), byte(n >> 16), seq} }

// testZeros is an endless source of zero bytes, so chains of 16 MiB fragments
// cost no memory in tests.
type testZeros struct{}

func (testZeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func testBody(n int) io.Reader { return io.LimitReader(testZeros{}, int64(n)) }

func testReader(parts ...io.Reader) *frameReader {
	return newFrameReader(bufio.NewReader(io.MultiReader(parts...)))
}

func TestFrameChain(t *testing.T) {
	f := testReader(bytes.NewReader(testHdr(maxFragment, 7)), testBody(maxFragment),
		bytes.NewReader(testHdr(2, 8)), bytes.NewReader([]byte("ab")))
	n, seq, err := f.readHeader()
	if err != nil || n != maxFragment || seq != 7 || !f.chainContinues {
		t.Fatalf("first fragment: n=%d seq=%d continues=%v err=%v", n, seq, f.chainContinues, err)
	}
	if err := f.discard(n); err != nil {
		t.Fatal(err)
	}
	n, seq, err = f.readHeader()
	if err != nil || n != 2 || seq != 8 || f.chainContinues {
		t.Fatalf("last fragment: n=%d seq=%d continues=%v err=%v", n, seq, f.chainContinues, err)
	}
	if b, err := f.readBody(n); err != nil || string(b) != "ab" {
		t.Fatalf("body %q %v", b, err)
	}
	if _, _, err := f.readHeader(); err != io.EOF {
		t.Fatalf("clean end: %v, want io.EOF", err)
	}
}

func TestFrameExactMultipleWraps(t *testing.T) {
	// A payload of exactly 0xFFFFFF bytes ends with an empty fragment, and
	// the sequence id wraps from 255 to 0 inside the chain.
	f := testReader(bytes.NewReader(testHdr(maxFragment, 255)), testBody(maxFragment), bytes.NewReader(testHdr(0, 0)))
	if _, _, err := f.readHeader(); err != nil {
		t.Fatal(err)
	}
	if err := f.copyBody(io.Discard, maxFragment); err != nil {
		t.Fatal(err)
	}
	n, seq, err := f.readHeader()
	if err != nil || n != 0 || seq != 0 || f.chainContinues {
		t.Fatalf("empty end fragment: n=%d seq=%d continues=%v err=%v", n, seq, f.chainContinues, err)
	}
}

func TestFrameSequenceViolation(t *testing.T) {
	f := testReader(bytes.NewReader(testHdr(maxFragment, 3)), testBody(maxFragment), bytes.NewReader(testHdr(1, 5)), bytes.NewReader([]byte("x")))
	f.readHeader()
	f.discard(maxFragment)
	// Error texts carry no package prefix: the event's protocol names mysql.
	if _, _, err := f.readHeader(); !errors.Is(err, ErrProtocol) || !strings.HasPrefix(err.Error(), "protocol violation") {
		t.Fatalf("seq 5 after 3 inside a chain: %v, want ErrProtocol", err)
	}
}

func TestFrameSequenceFreeBetweenPackets(t *testing.T) {
	// The first fragment's id is the caller's to check (it resets per
	// command and shifts during TLS setup).
	f := testReader(bytes.NewReader(append(testHdr(1, 0), 'a')), bytes.NewReader(append(testHdr(1, 9), 'b')))
	for _, want := range []byte{0, 9} {
		n, seq, err := f.readHeader()
		if err != nil || seq != want {
			t.Fatalf("seq %d err %v, want %d", seq, err, want)
		}
		f.discard(n)
	}
}

func TestFrameTruncation(t *testing.T) {
	cases := map[string]struct {
		in   []byte
		step func(*frameReader) error
	}{
		"partial header": {[]byte{1, 0}, func(f *frameReader) error { _, _, err := f.readHeader(); return err }},
		"eof inside chain": {testHdr(maxFragment, 0), func(f *frameReader) error {
			f.readHeader()
			f.chainContinues = true // as if the body had been consumed
			_, _, err := f.readHeader()
			return err
		}},
		"short body":    {append(testHdr(5, 0), 'a'), func(f *frameReader) error { f.readHeader(); _, err := f.readBody(5); return err }},
		"short discard": {append(testHdr(5, 0), 'a'), func(f *frameReader) error { f.readHeader(); return f.discard(5) }},
		"short copy":    {append(testHdr(5, 0), 'a'), func(f *frameReader) error { f.readHeader(); return f.copyBody(io.Discard, 5) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := c.step(testReader(bytes.NewReader(c.in))); err != io.ErrUnexpectedEOF {
				t.Fatalf("%v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}

func TestReadBodyAllocationFollowsInput(t *testing.T) {
	// A header claiming 16 MiB followed by 10 bytes must not allocate 16 MiB.
	f := testReader(bytes.NewReader(testHdr(maxFragment, 0)), bytes.NewReader(make([]byte, 10)))
	n, _, _ := f.readHeader()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := f.readBody(n); err != io.ErrUnexpectedEOF {
		t.Fatalf("%v, want io.ErrUnexpectedEOF", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Fatalf("allocated %d bytes for 10 bytes of input", d)
	}
	// A large body that does arrive is returned whole.
	want := bytes.Repeat([]byte("xyz"), 100000)
	f = testReader(bytes.NewReader(testHdr(len(want), 1)), bytes.NewReader(want))
	n, _, _ = f.readHeader()
	if got, err := f.readBody(n); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("large body: %d bytes, %v", len(got), err)
	}
}

func TestWritePacketFragments(t *testing.T) {
	big := make([]byte, 2*maxFragment+1)
	for i := range big {
		big[i] = byte(i)
	}
	cases := []struct {
		size  int
		frags []int
	}{
		{0, []int{0}},
		{1, []int{1}},
		{maxFragment - 1, []int{maxFragment - 1}},
		{maxFragment, []int{maxFragment, 0}},
		{maxFragment + 1, []int{maxFragment, 1}},
		{2 * maxFragment, []int{maxFragment, maxFragment, 0}},
		{2*maxFragment + 1, []int{maxFragment, maxFragment, 1}},
	}
	for _, c := range cases {
		var out bytes.Buffer
		next, err := writePacket(&out, 254, big[:c.size])
		if err != nil {
			t.Fatal(err)
		}
		if want := byte(254 + len(c.frags)); next != want {
			t.Errorf("size %d: next seq %d, want %d", c.size, next, want)
		}
		f := newFrameReader(bufio.NewReader(&out))
		var got []byte
		for i, want := range c.frags {
			n, seq, err := f.readHeader()
			if err != nil || n != want || seq != byte(254+i) {
				t.Fatalf("size %d fragment %d: n=%d seq=%d err=%v, want n=%d", c.size, i, n, seq, err, want)
			}
			b, err := f.readBody(n)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, b...)
		}
		if f.chainContinues || out.Len() != 0 || !bytes.Equal(got, big[:c.size]) {
			t.Fatalf("size %d: reassembled %d bytes, %d left over", c.size, len(got), out.Len())
		}
	}
}

func TestWriteHeaderBounds(t *testing.T) {
	if err := writeHeader(io.Discard, maxFragment+1, 0); err == nil || err.Error() != "fragment length 16777216 out of range" {
		t.Fatalf("a fragment longer than 0xFFFFFF: %v", err)
	}
	if err := writeHeader(io.Discard, -1, 0); err == nil {
		t.Fatal("accepted a negative length")
	}
}

// TestCopyBodyFlushingSource streams a body through the relay's reader
// shape: the source flushes the destination writer before each read, and
// returns short reads as TLS records do.
func TestCopyBodyFlushingSource(t *testing.T) {
	body := make([]byte, 300000)
	for i := range body {
		body[i] = byte(i * 7)
	}
	var out bytes.Buffer
	w := bufio.NewWriterSize(&out, bufSize)
	w.WriteString("head") // something buffered before the body
	br := bufio.NewReaderSize(&flushReader{r: iotest.HalfReader(bytes.NewReader(body)), w: w}, bufSize)
	if err := newFrameReader(br).copyBody(w, len(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.Bytes(); !bytes.Equal(got, append([]byte("head"), body...)) {
		t.Fatalf("got %d bytes, want %d; first difference at %d", len(got), 4+len(body), firstDiff(got, append([]byte("head"), body...)))
	}
}

func firstDiff(a, b []byte) int {
	i := 0
	for i < min(len(a), len(b)) && a[i] == b[i] {
		i++
	}
	return i
}
