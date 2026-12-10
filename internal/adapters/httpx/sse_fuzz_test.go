package httpx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/sse"
)

// chunkReader returns at most n bytes per Read.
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

// fuzzSSEActions builds an actions list from the parameter bytes.
func fuzzSSEActions(p []byte) string {
	at := func(i int) int {
		if i < len(p) {
			return int(p[i])
		}
		return 0
	}
	mask := at(0)
	var b strings.Builder
	if mask&1 != 0 {
		end := "abort"
		if at(2)&1 != 0 {
			end = "clean"
		}
		fmt.Fprintf(&b, "      - sse_truncate: {after_events: %d, end: %s}\n", at(1)%16, end)
	}
	if mask&2 != 0 {
		if at(3)&0x80 != 0 {
			fmt.Fprintf(&b, "      - sse_drop: {percent: %d}\n", at(3)%101)
		} else {
			fmt.Fprintf(&b, "      - sse_drop: {every_nth: %d}\n", at(3)%8+1)
		}
	}
	if mask&4 != 0 {
		if at(4)&0x80 != 0 {
			fmt.Fprintf(&b, "      - sse_duplicate: {percent: %d}\n", at(4)%101)
		} else {
			fmt.Fprintf(&b, "      - sse_duplicate: {every_nth: %d}\n", at(4)%8+1)
		}
	}
	if mask&8 != 0 {
		b.WriteString("      - sse_strip_done: {markers: [done, message_stop, response.completed]}\n")
	}
	if mask&16 != 0 {
		provider := []string{"openai", "anthropic", "openai-responses"}[at(2)>>1%3]
		end := "clean"
		if at(2)&8 != 0 {
			end = "abort"
		}
		fmt.Fprintf(&b, "      - sse_error: {provider: %s, after_events: %d, end: %s}\n", provider, at(5)%16, end)
	}
	if mask&32 != 0 {
		b.WriteString("      - sse_delay: {first_ms: 1}\n")
	}
	return b.String()
}

// FuzzSSEReader runs the event-stream stage over arbitrary streams and
// action parameters, with the checks of checkSSERun.
func FuzzSSEReader(f *testing.F) {
	f.Add([]byte{0x1f, 3, 0, 2, 3, 1, 7, 5, 0}, []byte("data: 1\n\ndata: 2\n\ndata: [DONE]\n\n"))
	f.Add([]byte{0x0e, 0, 0, 0x81, 0x90, 0, 1, 1, 0}, []byte("event: message_stop\r\ndata: {}\r\n\r\n: c\n\ndata: x"))
	f.Add([]byte{0x11, 0, 0x0b, 0, 0, 0, 0, 64, 16}, []byte("\ufeffdata: a\r\rdata: b\n\nevent: response.completed\ndata: {}\n\n"))
	f.Add([]byte{0x21, 1, 1, 0, 0, 0, 3, 2, 1}, bytes.Repeat([]byte("data: abcdefgh\n\n"), 600))
	f.Add([]byte{0x04, 0, 0, 0, 0, 0, 5, 7, 0, 9}, []byte("\ufeffdata: a\n\ndata: b\n\ndata: c\n\n"))
	f.Add([]byte{0x04, 0, 0, 0, 1, 0, 5, 7, 0, 9}, []byte("\ufeffdata: a\n\ndata: b\n\ndata: c\n\n"))
	f.Add([]byte{0x02, 0, 0, 0, 0, 0, 5, 7, 0, 0}, []byte("\ufeffdata: a\n\n\ufeffdata: b\n\n"))
	f.Add([]byte{0x08, 0, 0, 0, 0, 0, 5, 7, 0, 0}, []byte("\ufeffdata: [DONE]\n\n\ufeffdata: b\n\n"))
	f.Add([]byte("$"), []byte("\ufeff0\ndata:\n\n"))
	f.Add([]byte("2000010000"), []byte("data:\n\n\ufeffdata\n\n"))
	// A later block whose first line is a mark alone, leading the body.
	f.Add([]byte{0x08, 0, 0, 0, 0, 0, 63, 63, 0, 1}, []byte("data: [DONE]\n\n\ufeff\ndata: [DONE]\n\n"))
	f.Add([]byte{0x08, 0, 0, 0, 0, 0, 63, 63, 0, 1}, []byte("data: [DONE]\n\n\ufeff\ndata: b\n\n"))
	f.Add([]byte{0x08, 0, 0, 0, 0, 0, 2, 3, 0, 1}, []byte("data: [DONE]\r\n\r\n\ufeff\r\ndata: b\r\n\r\n"))
	f.Add([]byte{0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1}, []byte("data: [DONE]\r\r\ufeff\rdata: [DONE]\r\r"))
	f.Add([]byte{0x02, 0, 0, 0, 0, 0, 63, 63, 0, 1}, []byte("data: a\n\n\ufeff\rdata: b\n\n"))
	f.Add([]byte{0x0c, 0, 0, 0, 0, 0, 63, 63, 0, 1}, []byte("data: [DONE]\n\n\ufeff\ndata: b\n\n"))
	f.Add([]byte{0x2c, 0, 0, 0, 0, 0, 1, 1, 0, 1}, []byte("data: [DONE]\n\n\ufeff\r\nevent: e\ndata: b\n\n: c\n\n"))
	f.Fuzz(func(t *testing.T, params, stream []byte) {
		if len(stream) > 64<<10 {
			return
		}
		actions := fuzzSSEActions(params)
		if actions == "" {
			return
		}
		at := func(i int) int {
			if i < len(params) {
				return int(params[i])
			}
			return 0
		}
		budget := int64(sseBudgetBytes)
		if at(8) != 0 {
			budget = int64(at(8)) * 256
		}
		checkSSERun(t, compileSSE(t, actions), stream, sseRunOpts{
			reqID:   uint64(at(1)),
			chunk:   at(6)%64 + 1,
			readBuf: at(7)%64 + 1,
			budget:  budget,
			probes:  []int{at(9) * 4},
		})
	})
}

// sseEnumTokens build the streams of TestSSEEnumeratedStreams.
var sseEnumTokens = []string{"\ufeff", "\n", "\r", "\r\n", "data: a", "data: [DONE]", ": c", "event: e"}

// TestSSEEnumeratedStreams runs the event-stream stage over every stream
// of up to five tokens of sseEnumTokens, and over the ones that start
// with a mark after a first event (which a drop or strip leaves out, so
// that the mark leads the body), with the checks of checkSSERun.
func TestSSEEnumeratedStreams(t *testing.T) {
	settings := []string{
		"      - sse_duplicate: {every_nth: 1000}\n", // engaged, changes nothing
		"      - sse_strip_done\n",
		"      - sse_drop: {every_nth: 1}\n",
		"      - sse_duplicate: {every_nth: 1}\n",
		"      - sse_strip_done\n      - sse_duplicate: {every_nth: 1}\n",
	}
	firsts := []string{"data: a\n\n", "data: [DONE]\n\n", "data: [DONE]\r\r", "data: [DONE]\r\n\r\n"}
	var streams []string
	var gen func(s string, n int)
	gen = func(s string, n int) {
		if n > 0 {
			streams = append(streams, s)
			if strings.HasPrefix(s, "\ufeff") {
				for _, f := range firsts {
					streams = append(streams, f+s)
				}
			}
		}
		if n == 5 {
			return
		}
		for _, tok := range sseEnumTokens {
			gen(s+tok, n+1)
		}
	}
	gen("", 0)
	for _, actions := range settings {
		rs := compileSSE(t, actions)
		for i, s := range streams {
			// Probes right after a leading mark and its line end, where
			// the first event can start.
			probes := []int{1 + i%23}
			if strings.Contains(s, "\ufeff") {
				probes = append(probes, 3, 4, 5)
			}
			func() {
				defer func() {
					if t.Failed() {
						t.Logf("stream %q with\n%s", s, actions)
					}
				}()
				checkSSERun(t, rs, []byte(s), sseRunOpts{
					reqID:   uint64(i),
					chunk:   1 + i%7,
					readBuf: 1 + i%5,
					budget:  sseBudgetBytes,
					probes:  probes,
				})
			}()
		}
	}
	t.Logf("%d streams, %d settings", len(streams), len(settings))
}

// compileSSE compiles a rule with the given sse_* actions.
func compileSSE(t testing.TB, actions string) *rules.RuleSet {
	t.Helper()
	cfg, err := rules.Load([]byte("version: 1\nseed: 7\nproxies:\n  - name: web\n    protocol: http\n    listen: 127.0.0.1:18080\n    upstream: 127.0.0.1:1\nrules:\n" + sseRule(actions)))
	if err != nil {
		t.Fatalf("load: %v\n%s", err, actions)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// sseRunOpts are the read sizes and limits of one checkSSERun.
type sseRunOpts struct {
	reqID   uint64
	chunk   int   // bytes per upstream read
	readBuf int   // bytes per client read
	budget  int64 // event buffer budget
	probes  []int // output sizes after which a probe stops reading
}

// checkSSERun runs the event-stream stage of rs over stream. It must not
// panic, must finish, must release its buffer budget, and every block it
// writes must be an upstream block in order (a duplicate repeats the
// block just written), the injected error block, or an unmodified
// pass-through of the rest of the stream, with a byte order mark that a
// client skips only at the start (a later block's mark is forwarded as
// sent). Without pass-through, events_out must equal the data events
// a client parses in the output. A probe that stops reading after some
// bytes must hand out a prefix of the same output and count exactly the
// data events whose first byte went out.
func checkSSERun(t *testing.T, rs *rules.RuleSet, stream []byte, o sseRunOpts) {
	t.Helper()
	newState := func() (*reqState, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		return &reqState{ctx: ctx, rs: rs, reqID: o.reqID}, cancel
	}
	budget := sse.NewBudget(o.budget)
	st, cancel := newState()
	defer cancel()
	for _, fd := range rs.Evaluate(&rules.Facts{Proxy: "web", Protocol: rules.ProtocolHTTP, Phase: rules.PhaseRequest, Method: "GET", Path: "/"}) {
		for _, a := range fd.Actions {
			st.addSSEStep(&step{rule: fd.Rule.Name, kind: a.Kind(), act: a})
		}
	}
	if !st.hasSSE() {
		t.Fatal("no sse step fired")
	}
	steps := st.sse.steps
	r := newSSEReader(st, &chunkReader{b: stream, n: o.chunk}, func() *rules.RuleSet { return rs }, budget)
	st.sse.r = r
	var out bytes.Buffer
	buf := make([]byte, o.readBuf)
	for {
		n, err := r.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if out.Len() > 4*len(stream)+8<<10 {
			t.Fatalf("output grew to %d bytes from %d", out.Len(), len(stream))
		}
	}
	info, _ := st.finishSSE()
	st.sseCleanup()
	if u := budget.Used(); u != 0 {
		t.Fatalf("budget holds %d bytes", u)
	}
	if info == nil {
		t.Fatal("no sse info")
	}
	checkSSEOutput(t, stream, out.Bytes())
	// Without pass-through every data event written was counted, as a
	// client parses the output.
	if n := dataBlocks(out.Bytes()); info.Passthrough == "" && info.EventsOut != n {
		t.Fatalf("output %q: events_out %d, %d data events written", out.Bytes(), info.EventsOut, n)
	}
	starts := dataStarts(out.Bytes())

	for _, limit := range o.probes {
		st2, cancel2 := newState()
		st2.sse = &sseState{steps: steps, wake: make(chan struct{})}
		r2 := newSSEReader(st2, &chunkReader{b: stream, n: o.chunk}, func() *rules.RuleSet { return rs }, budget)
		st2.sse.r = r2
		var out2 bytes.Buffer
		var err2 error
		for out2.Len() < limit && err2 == nil {
			var n int
			n, err2 = r2.Read(buf[:min(len(buf), limit-out2.Len())])
			out2.Write(buf[:n])
		}
		if err2 == nil {
			if _, err := r2.more(); err != nil && err != io.EOF {
				t.Fatalf("probe: %v", err)
			}
		}
		info2, _ := st2.finishSSE()
		st2.sseCleanup()
		cancel2()
		if u := budget.Used(); u != 0 {
			t.Fatalf("budget holds %d bytes after a probe", u)
		}
		if !bytes.HasPrefix(out.Bytes(), out2.Bytes()) {
			t.Fatalf("output after %d bytes %q is not a prefix of the whole output", out2.Len(), out2.Bytes())
		}
		started := int64(0)
		for _, off := range starts {
			if off < out2.Len() {
				started++
			}
		}
		if info2.Passthrough == "" && info2.EventsOut != started {
			t.Fatalf("events_out %d after %d bytes %q in which %d data events started", info2.EventsOut, out2.Len(), out2.Bytes(), started)
		}
	}
}

// dataBlocks counts the data events of a complete stream.
func dataBlocks(b []byte) int64 {
	sp := sse.NewSplitter(bytes.NewReader(b), 32<<10, nil)
	defer sp.Release()
	var n int64
	for {
		blk, err := sp.Next()
		if err != nil {
			return n
		}
		if blk.HasData {
			n++
		}
	}
}

// dataStarts returns where the data events of a complete stream start,
// as a client parses it: the first byte of the event, after a leading
// byte order mark.
func dataStarts(b []byte) []int {
	sp := sse.NewSplitter(bytes.NewReader(b), 32<<10, nil)
	defer sp.Release()
	var starts []int
	off := 0
	for {
		blk, err := sp.Next()
		if err != nil {
			return starts
		}
		if blk.HasData {
			start := off
			if off == 0 && bytes.HasPrefix(b, byteOrderMark) {
				start = len(byteOrderMark)
			}
			starts = append(starts, start)
		}
		off += len(blk.Raw)
	}
}

// checkSSEOutput checks that out is made of blocks of in, in order, with
// at most one injected error block, ending with an optional unmodified
// copy of the rest of in. A byte order mark that a client skips appears
// only at the start of out (a later block's mark is forwarded as sent):
// a block that starts with one and leads out is written as the mark
// on its own and then the block without it (a duplicate repeats it
// without the mark); a pass-through from the start of in is in itself.
// When the mark is alone on the first line of that block, the client
// reads the mark and its line end as a blank line, a block of its own:
// they are written together and the rest of the block follows.
func checkSSEOutput(t *testing.T, in, out []byte) {
	t.Helper()
	sp := sse.NewSplitter(bytes.NewReader(in), 32<<10, nil)
	var blocks [][]byte
	var offs []int
	off := 0
	for {
		b, err := sp.Next()
		if len(b.Raw) > 0 {
			blocks = append(blocks, append([]byte(nil), b.Raw...))
			offs = append(offs, off)
			off += len(b.Raw)
		}
		if err != nil {
			break
		}
	}
	offs = append(offs, len(in))
	if sseOutputMatches(in, out, blocks, offs, -1, false, true) {
		return
	}
	// Only the first block that starts with a mark can lead: one written
	// before it takes the start of out.
	if bytes.HasPrefix(out, byteOrderMark) {
		for j, b := range blocks {
			if !bytes.HasPrefix(b, byteOrderMark) {
				continue
			}
			n := len(byteOrderMark)
			if len(b) > n && (b[n] == '\n' || b[n] == '\r') {
				n++
				if b[n-1] == '\r' && len(b) > n && b[n] == '\n' {
					n++
				}
			}
			if !bytes.HasPrefix(out, b[:n]) {
				break
			}
			lead := append([][]byte(nil), blocks...)
			lead[j] = b[n:]
			if sseOutputMatches(in, out[n:], lead, offs, j, false, false) {
				return
			}
			break
		}
	}
	t.Fatalf("output %q is not built from the input blocks %q", out, blocks)
}

// sseOutputMatches reports whether out can be split as described for
// checkSSEOutput, after block last was written and with the error block
// already written if injected. At the start of the output (first), a
// block that starts with a byte order mark does not match as a whole.
func sseOutputMatches(in, out []byte, blocks [][]byte, offs []int, last int, injected, first bool) bool {
	for len(out) > 0 {
		if !injected && (bytes.HasPrefix(out, []byte("event: error\ndata: {")) || bytes.HasPrefix(out, []byte("data: {\"error\":"))) {
			if i := bytes.Index(out, []byte("\n\n")); i >= 0 && sseOutputMatches(in, out[i+2:], blocks, offs, last, true, false) {
				return true
			}
		}
		// The next block, a later one (earlier ones were dropped), or the
		// one just written again. A block ending in CR can be a prefix of
		// another that ends in CR LF, so take the longest match.
		best := -1
		for j := max(last, 0); j < len(blocks); j++ {
			if len(blocks[j]) == 0 || first && bytes.HasPrefix(blocks[j], byteOrderMark) {
				continue
			}
			if bytes.HasPrefix(out, blocks[j]) && (best < 0 || len(blocks[j]) > len(blocks[best])) {
				best = j
			}
		}
		if best < 0 {
			// The rest passes through unmodified from a block boundary.
			for j := max(last, 0); j < len(offs); j++ {
				if bytes.Equal(out, in[offs[j]:]) {
					return true
				}
			}
			return false
		}
		out = out[len(blocks[best]):]
		last = best
		first = false
	}
	return true
}
