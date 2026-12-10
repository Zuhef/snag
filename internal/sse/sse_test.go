package sse

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// split runs a splitter over input read in chunks of readSize bytes (the
// reader returns at most chunk bytes per Read) and returns the blocks.
func split(t testing.TB, input []byte, chunk int, budget *Budget) ([]Block, []byte, error) {
	t.Helper()
	var r io.Reader = bytes.NewReader(input)
	if chunk > 0 {
		r = &chunkReader{b: input, n: chunk}
	}
	s := NewSplitter(r, 32<<10, budget)
	defer s.Release()
	var out []Block
	for {
		b, err := s.Next()
		if err != nil {
			if errors.Is(err, ErrOversize) || errors.Is(err, ErrBudget) {
				rest, rerr := io.ReadAll(s.Rest())
				if rerr != nil {
					t.Fatalf("rest: %v", rerr)
				}
				return out, rest, err
			}
			if err == io.EOF {
				return out, nil, nil
			}
			return out, nil, err
		}
		b.Raw = append([]byte(nil), b.Raw...)
		out = append(out, b)
	}
}

type chunkReader struct {
	b []byte
	n int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.b) == 0 {
		return 0, io.EOF
	}
	k := min(len(p), c.n, len(c.b))
	copy(p, c.b[:k])
	c.b = c.b[k:]
	return k, nil
}

func raws(bs []Block) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = string(b.Raw)
	}
	return out
}

func TestLineEndings(t *testing.T) {
	cases := map[string]string{
		"lf":   "data: a\n\ndata: b\n\n",
		"crlf": "data: a\r\n\r\ndata: b\r\n\r\n",
		"cr":   "data: a\r\rdata: b\r\r",
		"mix":  "data: a\r\n\rdata: b\n\r\n",
	}
	for name, in := range cases {
		for _, chunk := range []int{0, 1, 2, 3, 5} {
			bs, _, err := split(t, []byte(in), chunk, nil)
			if err != nil {
				t.Fatalf("%s/%d: %v", name, chunk, err)
			}
			if len(bs) != 2 || !bs[0].HasData || !bs[1].HasData {
				t.Fatalf("%s/%d: blocks %q", name, chunk, raws(bs))
			}
			if strings.Join(raws(bs), "") != in {
				t.Fatalf("%s/%d: raw %q", name, chunk, raws(bs))
			}
		}
	}
}

func TestCRSplitAcrossReads(t *testing.T) {
	// The blank line's CR is the last byte of a read: its LF belongs to
	// the same block.
	in := "data: a\r\n\r\ndata: b\r\n\r\n"
	for chunk := 1; chunk <= len(in); chunk++ {
		bs, _, err := split(t, []byte(in), chunk, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := raws(bs); len(got) != 2 || got[0] != "data: a\r\n\r\n" {
			t.Fatalf("chunk %d: %q", chunk, got)
		}
	}
}

func TestBOMCommentsAndFields(t *testing.T) {
	in := "\ufeffdata: x\n\n: comment\n\nevent: ping\n\nretry: 10\n\ndata\n\nevent:message_stop\ndata: {}\n\nid: 1\nevent: a\nevent: response.completed\ndata:{}\n\n"
	bs, _, err := split(t, []byte(in), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		hasData bool
		event   string
	}{{true, ""}, {false, ""}, {false, "ping"}, {false, ""}, {true, ""}, {true, "message_stop"}, {true, "response.completed"}}
	if len(bs) != len(want) {
		t.Fatalf("blocks %q", raws(bs))
	}
	for i, w := range want {
		if bs[i].HasData != w.hasData || bs[i].Event != w.event {
			t.Errorf("block %d %q: HasData=%v Event=%q", i, bs[i].Raw, bs[i].HasData, bs[i].Event)
		}
	}
	if !strings.HasPrefix(string(bs[0].Raw), "\ufeff") {
		t.Fatal("BOM not kept in Raw")
	}
	// Without the BOM handling the first field would be "\ufeffdata".
	if bs, _, _ := split(t, []byte("\ufeffevent: e\ndata: 1\n\n"), 2, nil); bs[0].Event != "e" {
		t.Fatalf("BOM breaks parsing: %+v", bs[0])
	}
}

// Parse reads one block as the start of a stream: one leading byte order
// mark is skipped, and a block without its blank line has no data. Raw is
// the block it read: a mark followed at once by a line end is a blank
// line, so that block ends there (n is its length, 0 for all of raw).
func TestParse(t *testing.T) {
	for _, c := range []struct {
		raw           string
		n             int
		hasData, done bool
		event         string
	}{
		{"\ufeffdata: x\n\n", 0, true, false, ""},
		{"data: x\n\n", 0, true, false, ""},
		{"\ufeffevent: message_stop\r\ndata: [DONE]\r\r", 0, true, true, "message_stop"},
		{"\ufeff\ufeffdata: x\n\n", 0, false, false, ""},
		{"\ufeffdata: x", 0, false, false, ""},
		{"\ufeff", 0, false, false, ""},
		{"\ufeff: c\n\n", 0, false, false, ""},
		{"\xef\xbbdata: x\n\n", 0, false, false, ""},
		{"\ufeff\n", 0, false, false, ""},
		{"\ufeff\r", 0, false, false, ""},
		{"\ufeff\r\n", 0, false, false, ""},
		{"\ufeff\ndata: b\n\n", 4, false, false, ""},
		{"\ufeff\r\ndata: b\n\n", 5, false, false, ""},
		{"\ufeff\rdata: [DONE]\n\n", 4, false, false, ""},
		{"\ufeff\r\r\n", 4, false, false, ""},
		{"\ufeff\n\n", 4, false, false, ""},
		{"\ufeff\ndata: x", 4, false, false, ""},
		{"\ufeff\ufeff\ndata: x\n\n", 0, true, false, ""},
	} {
		b := Parse([]byte(c.raw))
		want := c.raw
		if c.n > 0 {
			want = c.raw[:c.n]
		}
		if string(b.Raw) != want || b.HasData != c.hasData || b.Done != c.done || b.Event != c.event {
			t.Errorf("%q: %+v, want the block %q", c.raw, b, want)
		}
	}
	if n := testing.AllocsPerRun(100, func() { Parse([]byte("\ufeffdata: x\n\n")) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func TestDoneVariants(t *testing.T) {
	cases := map[string]bool{
		"data: [DONE]\n\n":               true,
		"data:[DONE]\n\n":                true,
		"data: [DONE] \n\n":              false,
		"data:  [DONE]\n\n":              false,
		"data: [DONE]\ndata: x\n\n":      false,
		"data: [DONE]\ndata: [DONE]\n\n": false,
		"event: x\ndata: [DONE]\n\n":     true,
		"data: [DONE\n\n":                false,
		"data: [DONE]]\n\n":              false,
		"Data: [DONE]\n\n":               false,
	}
	for in, want := range cases {
		bs, _, err := split(t, []byte(in), 1, nil)
		if err != nil || len(bs) != 1 {
			t.Fatalf("%q: %v %q", in, err, raws(bs))
		}
		if bs[0].Done != want {
			t.Errorf("%q: Done = %v", in, bs[0].Done)
		}
	}
}

func TestEventNameBounded(t *testing.T) {
	long := strings.Repeat("e", 200)
	bs, _, _ := split(t, []byte("event: "+long+"\ndata: 1\n\n"), 0, nil)
	if bs[0].Event != long[:64] {
		t.Fatalf("event = %q", bs[0].Event)
	}
}

func TestPartialTail(t *testing.T) {
	bs, _, err := split(t, []byte("data: a\n\ndata: b\n"), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) != 2 || bs[1].HasData || string(bs[1].Raw) != "data: b\n" {
		t.Fatalf("blocks %q (%+v)", raws(bs), bs)
	}
	// Trailing CR at EOF.
	bs, _, _ = split(t, []byte("data: a\r\r"), 1, nil)
	if len(bs) != 1 || !bs[0].HasData {
		t.Fatalf("CR at EOF: %q", raws(bs))
	}
}

func TestReadErrorAfterPartial(t *testing.T) {
	boom := errors.New("boom")
	r := io.MultiReader(strings.NewReader("data: a\n\ndata: b"), iotest.ErrReader(boom))
	s := NewSplitter(r, 1024, nil)
	defer s.Release()
	b, err := s.Next()
	if err != nil || !b.HasData {
		t.Fatalf("first: %v %+v", err, b)
	}
	b, err = s.Next()
	if err != nil || b.HasData || string(b.Raw) != "data: b" {
		t.Fatalf("tail: %v %q", err, b.Raw)
	}
	if _, err = s.Next(); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestMaxEventBytes(t *testing.T) {
	mk := func(n int) []byte {
		// "data: " + filler + "\n\n" totalling n bytes.
		return []byte("data: " + strings.Repeat("x", n-8) + "\n\n")
	}
	exact := mk(MaxEventBytes)
	bs, _, err := split(t, append(append([]byte(nil), exact...), "data: y\n\n"...), 0, nil)
	if err != nil || len(bs) != 2 || len(bs[0].Raw) != MaxEventBytes {
		t.Fatalf("exact: %v %d", err, len(bs))
	}
	over := mk(MaxEventBytes + 1)
	in := append([]byte("data: first\n\n"), over...)
	in = append(in, "data: after\n\n"...)
	bs, rest, err := split(t, in, 0, nil)
	if !errors.Is(err, ErrOversize) {
		t.Fatalf("over: err = %v", err)
	}
	if len(bs) != 1 || string(bs[0].Raw)+string(rest) != string(in) {
		t.Fatalf("over: blocks %d, rest %d", len(bs), len(rest))
	}
}

func TestOneByteReadsLinear(t *testing.T) {
	in := []byte("data: " + strings.Repeat("x", MaxEventBytes-8) + "\n\n")
	s := NewSplitter(&chunkReader{b: in, n: 1}, 32<<10, nil)
	defer s.Release()
	start := time.Now()
	b, err := s.Next()
	if err != nil || len(b.Raw) != len(in) {
		t.Fatalf("next: %v %d", err, len(b.Raw))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("1-byte reads of a max-size event took %v", d)
	}
	if s.inspected > 2*int64(len(in)) {
		t.Fatalf("inspected %d bytes for %d input bytes", s.inspected, len(in))
	}
	if c := cap(s.buf); c > MaxEventBytes+32<<10 {
		t.Fatalf("buffer capacity %d", c)
	}
}

func TestBufferStartsSmall(t *testing.T) {
	s := NewSplitter(strings.NewReader("data: a\n\n"), 32<<10, nil)
	defer s.Release()
	if _, err := s.Next(); err != nil {
		t.Fatal(err)
	}
	if c := cap(s.buf); c > 32<<10 {
		t.Fatalf("buffer starts at %d bytes", c)
	}
}

func TestBudget(t *testing.T) {
	bud := NewBudget(64 << 10)
	big := []byte("data: " + strings.Repeat("x", 200<<10) + "\n\n")
	bs, rest, err := split(t, append([]byte("data: a\n\n"), big...), 0, bud)
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("err = %v", err)
	}
	if len(bs) != 1 || len(rest) != len(big) {
		t.Fatalf("blocks %d rest %d", len(bs), len(rest))
	}
	if u := bud.Used(); u != 0 {
		t.Fatalf("budget not returned: %d", u)
	}
	// Two splitters share the budget; Release frees it for the next.
	s1 := NewSplitter(bytes.NewReader(big), 32<<10, bud)
	if _, err := s1.Next(); !errors.Is(err, ErrBudget) {
		t.Fatalf("s1: %v", err)
	}
	s1.Release()
	s1.Release() // idempotent
	if u := bud.Used(); u != 0 {
		t.Fatalf("after Release: %d", u)
	}
	s2 := NewSplitter(strings.NewReader("data: ok\n\n"), 32<<10, bud)
	if b, err := s2.Next(); err != nil || !b.HasData {
		t.Fatalf("s2: %v", err)
	}
	if bud.Used() == 0 {
		t.Fatal("reservation not counted")
	}
	s2.Release()
	if bud.Used() != 0 {
		t.Fatal("s2 not released")
	}
}

func TestRestReleasesAfterDrain(t *testing.T) {
	bud := NewBudget(1 << 30)
	in := append([]byte("data: "+strings.Repeat("x", MaxEventBytes)+"\n\n"), "tail"...)
	s := NewSplitter(bytes.NewReader(in), 32<<10, bud)
	if _, err := s.Next(); !errors.Is(err, ErrOversize) {
		t.Fatal(err)
	}
	r := s.Rest()
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, in) {
		t.Fatalf("rest: %v %d/%d", err, len(got), len(in))
	}
	if bud.Used() != 0 {
		t.Fatalf("buffer kept after the rest was read: %d", bud.Used())
	}
	s.Release()
}

func TestBuffered(t *testing.T) {
	r := &chunkReader{b: []byte("data: a\n\ndata: b\n\ndata: c"), n: 1 << 10}
	s := NewSplitter(r, 1024, nil)
	defer s.Release()
	if s.Buffered() {
		t.Fatal("Buffered before any read")
	}
	if _, err := s.Next(); err != nil {
		t.Fatal(err)
	}
	if !s.Buffered() {
		t.Fatal("second block not reported buffered")
	}
	if _, err := s.Next(); err != nil {
		t.Fatal(err)
	}
	// "data: c" is incomplete and the reader has not reported EOF yet.
	if s.Buffered() {
		t.Fatal("partial block reported buffered")
	}
}

// More reports bytes past the returned blocks without returning a block:
// the blocks that follow come out of Next unchanged.
func TestMore(t *testing.T) {
	in := "data: a\n\ndata: b\n\n"
	s := NewSplitter(&chunkReader{b: []byte(in), n: 9}, 1024, nil)
	defer s.Release()
	if ok, err := s.More(); !ok || err != nil {
		t.Fatalf("More before any block: %v %v", ok, err)
	}
	b, err := s.Next()
	if err != nil || string(b.Raw) != "data: a\n\n" {
		t.Fatalf("first %q %v", b.Raw, err)
	}
	if ok, err := s.More(); !ok || err != nil {
		t.Fatalf("More after the first block: %v %v", ok, err)
	}
	if b, err = s.Next(); err != nil || string(b.Raw) != "data: b\n\n" {
		t.Fatalf("second %q %v", b.Raw, err)
	}
	if ok, err := s.More(); ok || err != io.EOF {
		t.Fatalf("More at the end: %v %v", ok, err)
	}
	if _, err := s.Next(); err != io.EOF {
		t.Fatalf("Next at the end: %v", err)
	}

	// A read error comes back once nothing is buffered.
	boom := errors.New("boom")
	s2 := NewSplitter(iotest.ErrReader(boom), 1024, nil)
	defer s2.Release()
	if ok, err := s2.More(); ok || err != boom {
		t.Fatalf("More on a failing reader: %v %v", ok, err)
	}
	// A budget that cannot hold the first buffer.
	s3 := NewSplitter(strings.NewReader(in), 1024, NewBudget(1))
	defer s3.Release()
	if ok, err := s3.More(); ok || !errors.Is(err, ErrBudget) {
		t.Fatalf("More over budget: %v %v", ok, err)
	}
	if rest, _ := io.ReadAll(s3.Rest()); string(rest) != in {
		t.Fatalf("rest %q", rest)
	}
}

func TestBoundariesIndependentOfChunking(t *testing.T) {
	in := []byte(openAIExample + anthropicExample + "data: x\r\n\r\n:c\r\rdata: y\n\n")
	ref, _, err := split(t, in, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for chunk := 1; chunk <= 64; chunk++ {
		got, _, err := split(t, in, chunk, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(raws(got), "|") != strings.Join(raws(ref), "|") {
			t.Fatalf("chunk %d differs", chunk)
		}
	}
}

func TestZeroReadsDoNotSpin(t *testing.T) {
	s := NewSplitter(zeroReader{}, 1024, nil)
	defer s.Release()
	if _, err := s.Next(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("err = %v", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read([]byte) (int, error) { return 0, nil }

func BenchmarkSplit1ByteReads(b *testing.B) {
	in := []byte(strings.Repeat(openAIExample, 64))
	b.SetBytes(int64(len(in)))
	for b.Loop() {
		s := NewSplitter(&chunkReader{b: in, n: 1}, 32<<10, nil)
		for {
			if _, err := s.Next(); err != nil {
				break
			}
		}
		s.Release()
	}
}

const openAIExample = `data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":""}}]}

data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"Hello"}}]}

data: [DONE]

`

const anthropicExample = "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: ping\ndata: {\"type\": \"ping\"}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
