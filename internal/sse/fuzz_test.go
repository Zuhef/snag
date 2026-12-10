package sse

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func FuzzSplit(f *testing.F) {
	f.Add([]byte(openAIExample), uint8(1))
	f.Add([]byte(anthropicExample), uint8(7))
	f.Add([]byte("\ufeffdata: a\r\n\r\n:c\r\rdata\n\nevent: x\ndata: [DONE]\r"), uint8(3))
	f.Add([]byte("data: a\r"), uint8(1))
	f.Add([]byte("\xef\xbb"), uint8(1))
	f.Add([]byte("data: a\n\n\xef\xbb\xbf\ndata: b\n\n"), uint8(1))
	f.Add([]byte("data: a\n\n\xef\xbb\xbf\r\ndata: [DONE]\r\n\r\n\xef\xbb\xbf\revent: e\rdata: c\r\r"), uint8(1))
	f.Fuzz(func(t *testing.T, in []byte, rs uint8) {
		bud := NewBudget(1 << 30)
		readSize := 1 + int(rs)*128
		var ref []string
		for chunk := 1; chunk <= 64; chunk++ {
			var got []string
			var all bytes.Buffer
			s := NewSplitter(&chunkReader{b: in, n: chunk}, readSize, bud)
			for {
				b, err := s.Next()
				if err == io.EOF {
					break
				}
				if errors.Is(err, ErrOversize) || errors.Is(err, ErrBudget) {
					rest, _ := io.ReadAll(s.Rest())
					all.Write(rest)
					got = append(got, "REST:"+string(rest))
					break
				}
				if err != nil {
					t.Fatalf("chunk %d: %v", chunk, err)
				}
				if len(b.Raw) > MaxEventBytes {
					t.Fatalf("block of %d bytes", len(b.Raw))
				}
				if len(b.Event) > 64 {
					t.Fatalf("event name of %d bytes", len(b.Event))
				}
				if chunk == 1 {
					checkParse(t, b, readSize)
				}
				all.Write(b.Raw)
				got = append(got, string(b.Raw))
			}
			if c := cap(s.buf); c > MaxEventBytes+max(readSize, minBuf) {
				t.Fatalf("capacity %d", c)
			}
			s.Release()
			if !bytes.Equal(all.Bytes(), in) {
				t.Fatalf("chunk %d: concatenation differs from the input", chunk)
			}
			if chunk == 1 {
				ref = got
			} else if len(got) != len(ref) {
				t.Fatalf("chunk %d: %d blocks, chunk 1 had %d", chunk, len(got), len(ref))
			} else {
				for i := range got {
					if got[i] != ref[i] {
						t.Fatalf("chunk %d: block %d differs", chunk, i)
					}
				}
			}
			if u := bud.Used(); u != 0 {
				t.Fatalf("budget not returned: %d", u)
			}
		}
	})
}

// checkParse checks Parse on a block b of a stream against a splitter
// reading b.Raw as a whole stream, as a client reads it at the start of a
// body. Parse reads the first block of that stream. It ends before b.Raw
// does only when the first line of b.Raw is a byte order mark alone, a
// blank line at the start of a stream: the rest of b.Raw is then one
// block with the facts the splitter gave b, the mark's line being an
// ignored field in the middle of a stream.
func checkParse(t *testing.T, b Block, readSize int) {
	t.Helper()
	p := Parse(b.Raw)
	sp := NewSplitter(bytes.NewReader(b.Raw), readSize, nil)
	defer sp.Release()
	var whole []Block
	for {
		x, err := sp.Next()
		if err != nil {
			break
		}
		x.Raw = bytes.Clone(x.Raw)
		whole = append(whole, x)
	}
	if len(whole) == 0 {
		t.Fatalf("a splitter reads no block from %q", b.Raw)
	}
	first := whole[0]
	if !bytes.Equal(p.Raw, first.Raw) || p.HasData != first.HasData || p.Done != first.Done || p.Event != first.Event {
		t.Fatalf("Parse(%q) = %+v, a splitter reads %+v first", b.Raw, p, first)
	}
	if len(p.Raw) == len(b.Raw) {
		if len(whole) != 1 {
			t.Fatalf("Parse(%q) reads all of it, a splitter reads %d blocks", b.Raw, len(whole))
		}
		return
	}
	if len(b.Raw) < 4 || !bytes.HasPrefix(b.Raw, []byte("\xef\xbb\xbf")) || b.Raw[3] != '\n' && b.Raw[3] != '\r' {
		t.Fatalf("Parse(%q) ends at %d, but the block does not start with a mark alone on its line", b.Raw, len(p.Raw))
	}
	rest := whole[1:]
	if p.HasData || len(rest) != 1 || !bytes.Equal(rest[0].Raw, b.Raw[len(p.Raw):]) ||
		rest[0].HasData != b.HasData || rest[0].Done != b.Done || rest[0].Event != b.Event {
		t.Fatalf("%q read as a stream gives %+v; in the middle of a stream it is %+v", b.Raw, whole, b)
	}
}
