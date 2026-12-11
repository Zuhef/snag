package mysql

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// recordedSeeds returns the server-to-client captures in testdata
// (TestRecordSeeds writes them).
func recordedSeeds(t testing.TB) [][]byte {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.s2c"))
	if len(files) == 0 {
		t.Fatal("no recorded seeds in testdata")
	}
	var out [][]byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func FuzzFrame(f *testing.F) {
	for _, s := range recordedSeeds(f) {
		f.Add(s)
	}
	f.Add(append(testHdr(maxFragment, 0), 1, 2, 3))                     // lying length
	f.Add(append(append(testHdr(maxFragment, 9), testHdr(0, 3)...), 0)) // bad chain seq (body missing)
	f.Add(append(append(testHdr(1, 255), 'x'), append(testHdr(0, 0), testHdr(2, 7)...)...))
	f.Fuzz(func(t *testing.T, in []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(in)))
		var prev byte
		inChain := false
	frames:
		for i := 0; ; i++ {
			n, seq, err := fr.readHeader()
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, ErrProtocol) {
					t.Fatalf("unexpected error %v", err)
				}
				if errors.Is(err, ErrProtocol) && (!inChain || seq == prev+1) {
					t.Fatalf("violation outside a broken chain: %v", err)
				}
				break
			}
			if inChain && seq != prev+1 {
				t.Fatalf("accepted seq %d after %d inside a chain", seq, prev)
			}
			if n < 0 || n > maxFragment || fr.chainContinues != (n == maxFragment) {
				t.Fatalf("n=%d continues=%v", n, fr.chainContinues)
			}
			prev, inChain = seq, fr.chainContinues
			switch i % 3 {
			case 0:
				b, err := fr.readBody(n)
				if err == nil && (len(b) != n || cap(b) > max(n, initialBodyChunk)) {
					t.Fatalf("body len %d cap %d for n=%d", len(b), cap(b), n)
				}
				if err == nil && n <= len(in) && !bytes.Contains(in, b) {
					t.Fatal("body bytes not from the input")
				}
				if unexpectedOnly(t, err) != nil {
					break frames
				}
			case 1:
				if unexpectedOnly(t, fr.discard(n)) != nil {
					break frames
				}
			default:
				if unexpectedOnly(t, fr.copyBody(io.Discard, n)) != nil {
					break frames
				}
			}
		}
		runtime.ReadMemStats(&after)
		// Memory follows the bytes that arrived, never a claimed length.
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(4*len(in)+4*initialBodyChunk) {
			t.Fatalf("allocated %d bytes for %d bytes of input", d, len(in))
		}

		// Writer round trip: any payload comes back whole, in order.
		var out bytes.Buffer
		start := byte(len(in))
		next, err := writePacket(&out, start, in)
		if err != nil || next != start+1 || out.Len() != len(in)+4 {
			t.Fatalf("writePacket: next=%d err=%v len=%d", next, err, out.Len())
		}
		fr = newFrameReader(bufio.NewReader(&out))
		n, seq, err := fr.readHeader()
		if err != nil || seq != start || n != len(in) {
			t.Fatalf("read back n=%d seq=%d err=%v", n, seq, err)
		}
		if b, err := fr.readBody(n); err != nil || !bytes.Equal(b, in) {
			t.Fatalf("read back body %v", err)
		}
	})
}

// unexpectedOnly fails on any body error other than a truncated input.
func unexpectedOnly(t *testing.T, err error) error {
	if err != nil && err != io.ErrUnexpectedEOF {
		t.Fatalf("body error %v, want io.ErrUnexpectedEOF", err)
	}
	return err
}

func FuzzLenenc(f *testing.F) {
	// Every recorded server packet starts with fields a lenenc reader may
	// meet: counts, OK packets, column definitions.
	for _, s := range recordedSeeds(f) {
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(s)))
		for {
			n, _, err := fr.readHeader()
			if err != nil {
				break
			}
			b, err := fr.readBody(n)
			if err != nil {
				break
			}
			f.Add(b)
			if len(b) > 1 {
				f.Add(b[1:])
			}
		}
	}
	for _, s := range [][]byte{{0xFB}, {0xFF}, {0xFC, 1, 0}, {0xFD, 1, 2, 3}, {0xFE, 0, 0, 0, 0, 0, 0, 0, 0x80, 'a'}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		v, n, ok := readLenenc(in)
		if !ok {
			if n != 0 || v != 0 {
				t.Fatalf("refusal returned %d, %d", v, n)
			}
		} else {
			if n < 1 || n > len(in) || n > 9 {
				t.Fatalf("consumed %d of %d bytes", n, len(in))
			}
			enc := appendLenenc(nil, v)
			if w, m, ok := readLenenc(enc); !ok || w != v || m != len(enc) {
				t.Fatalf("round trip of %d: %d, %d, %v", v, w, m, ok)
			}
			if len(enc) == n && !bytes.Equal(enc, in[:n]) {
				t.Fatalf("minimal encoding of %d is % x, input had % x", v, enc, in[:n])
			}
			if len(enc) > n {
				t.Fatalf("encoding of %d is longer (%d) than the input's (%d)", v, len(enc), n)
			}
		}
		limit := len(in) / 2
		s, rest, ok := readLenencString(in, limit)
		if !ok {
			if s != nil || rest != nil {
				t.Fatal("refusal returned slices")
			}
			return
		}
		if len(s) > limit || n+len(s)+len(rest) != len(in) || uint64(len(s)) != v {
			t.Fatalf("string len %d rest %d prefix %d of %d (limit %d)", len(s), len(rest), n, len(in), limit)
		}
		if len(s) > 0 && &s[0] != &in[n] {
			t.Fatal("string was copied")
		}
	})
}

// chainStream reads its input as fragment headers only and supplies each
// body itself (zero bytes), so the fuzzer can build chains of full fragments
// without 16 MiB inputs. Bodies stop after budget bytes.
type chainStream struct {
	in     []byte
	body   int // body bytes left for the current header
	budget int
	hdr    []byte
}

func (c *chainStream) Read(p []byte) (int, error) {
	switch {
	case len(c.hdr) > 0:
		n := copy(p, c.hdr)
		c.hdr = c.hdr[n:]
		return n, nil
	case c.body > 0:
		n := min(len(p), c.body)
		clear(p[:n])
		c.body -= n
		return n, nil
	case len(c.in) < 4:
		return 0, io.EOF
	}
	c.hdr, c.in = c.in[:4], c.in[4:]
	n := int(c.hdr[0]) | int(c.hdr[1])<<8 | int(c.hdr[2])<<16
	c.body = min(n, c.budget)
	c.budget -= c.body
	return c.Read(p)
}

func FuzzFrameChain(f *testing.F) {
	f.Add(append(testHdr(maxFragment, 7), testHdr(2, 8)...))
	f.Add(append(testHdr(maxFragment, 255), testHdr(0, 0)...))
	f.Add(append(testHdr(maxFragment, 3), testHdr(1, 5)...))
	f.Add(append(append(testHdr(maxFragment, 1), testHdr(maxFragment, 2)...), testHdr(5, 3)...))
	f.Fuzz(func(t *testing.T, in []byte) {
		fr := newFrameReader(bufio.NewReader(&chainStream{in: in, budget: 3 * maxFragment}))
		var prev byte
		inChain := false
		for i := 0; ; i++ {
			n, seq, err := fr.readHeader()
			if err != nil {
				if errors.Is(err, ErrProtocol) != (inChain && seq != prev+1 && len(in) >= 4*(i+1)) {
					t.Fatalf("header %d: %v (in chain %v, seq %d after %d)", i, err, inChain, seq, prev)
				}
				return
			}
			if inChain && seq != prev+1 {
				t.Fatalf("accepted seq %d after %d inside a chain", seq, prev)
			}
			if fr.chainContinues != (n == maxFragment) {
				t.Fatalf("n=%d continues=%v", n, fr.chainContinues)
			}
			prev, inChain = seq, fr.chainContinues
			var berr error
			if i%2 == 0 {
				berr = fr.discard(n)
			} else {
				berr = fr.copyBody(io.Discard, n)
			}
			if berr != nil {
				return // the body budget ran out
			}
		}
	})
}
