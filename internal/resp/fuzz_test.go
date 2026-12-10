package resp

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// commandSeeds are client byte streams: well-formed commands, empty
// requests, blank and inline lines, cross-protocol requests in both
// framings, and malformed framing Redis rejects or reads more laxly.
func commandSeeds() []string {
	return []string{
		cmd("AUTH", "secret"),
		cmd("SNAG.0a1b2c_7", "x"),
		cmd("MULTI") + cmd("SNAG.0a1b2c_7") + cmd("SET", "k", "v") + cmd("EXEC") + cmd("EXISTS", "k"),
		cmd("SUBSCRIBE", "ch") + cmd("SNAG.0a1b2c_7") + cmd("PING"),
		cmd("HELLO", "3") + cmd("GET", "missing") + cmd("HGETALL", "missing") + cmd("SMEMBERS", "missing") + cmd("SUBSCRIBE", "ch") + cmd("SNAG.0a1b2c_7") + cmd("PING"),
		cmd("DISCARD") + cmd("EXEC"),
		cmd("MULTI") + cmd("SET", "k2", "v") + cmd("DISCARD") + cmd("EXISTS", "k2"),
		cmd("CLIENT", "REPLY", "OFF") + cmd("SNAG.0a1b2c_7") + cmd("PING") + cmd("CLIENT", "REPLY", "ON") + cmd("PING"),
		"*11\r\n" + strings.Repeat("$1\r\nx\r\n", 11),
		"*1\r\n$20000\r\n" + strings.Repeat("x", 20000) + "\r\n",
		"*" + strings.Repeat("9", 70) + "\r\n",
		"*" + strings.Repeat("9", 70000) + "\r\n",
		"*1\r\n+PING\r\n",
		cmd("BLPOP", "snag-miss-x", "1"),
		cmd("HELLO", "3") + cmd("BLPOP", "snag-miss-x", "1"),
		cmd("XREAD", "BLOCK", "200", "STREAMS", "nokey", "0"),
		"SNAG.abc x\r\n",
		"*0\r\n" + cmd("PING"),
		"*-1\r\n" + cmd("PING"),
		"*-5\r\n" + cmd("PING"),
		"\r\n" + cmd("PING"),
		"\n" + cmd("PING"),
		"   \t \r\n" + cmd("PING"),
		"\v\r\n",
		"*1\r\n$-1\r\n",
		cmd("POST") + cmd("PING"),
		cmd("host:", "x") + cmd("PING"),
		cmd("PING") + "POST / HTTP/1.1\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\n\r\nSET pwned 1\r\n",
		"*01\r\n",
		"*-0\r\n",
		"*12345678901234567890123\r\n",
		"*1\r\n$04\r\nPING\r\n",
		"*1\rX$4\r\nPING\r\n",
		"*1\r\n$4\r\nPINGxx*1\r\n$4\r\nPING\r\n",
		cmd("config|get", "save", "x"),
		cmd("REPLCONF", "GETACK", "*") + cmd("PING"),
		cmd("REPLCONF", "ACK", "1") + cmd("PING"),
		cmd("MULTI") + cmd("HELLO", "3") + cmd("EXEC") + cmd("GET", "nokey"),
		"*1\r\n$536870913\r\n",
		"*2147483647\r\n$3\r\nGET\r\n",
		"*2147483648\r\n",
		cmd(""),
		cmd("MSET", "a", "1", "b", "2"),
		cmd("CLIENT", "REPLY", "SKIP") + cmd("PING", "a") + cmd("PING", "b"),
		cmd("MULTI") + cmd("GET", "m1") + cmd("LRANGE", "m2", "0", "-1") + cmd("EXEC"),
		cmd("MULTI") + cmd("WATCH", "k") + cmd("PING") + cmd("EXEC"),
		cmd("WATCH", "w1") + cmd("MULTI") + cmd("GET", "w1") + cmd("EXEC"),
		cmd("HELLO", "3") + cmd("WATCH", "w1") + cmd("MULTI") + cmd("GET", "w1") + cmd("EXEC"),
		cmd("WATCH", "w1") + cmd("MULTI") + cmd("SET", "w9", "1") + cmd("DISCARD") + cmd("EXISTS", "w9") + cmd("EXEC"),
		cmd("WATCH", "w") + cmd("DISCARD") + cmd("EXEC"),
		cmd("HELLO", "3") + cmd("CLIENT", "TRACKING", "ON") + cmd("GET", "tk") + cmd("SET", "tk", "1") + cmd("PING"),
		cmd("MULTI") + cmd("MULTI") + cmd("EXEC"),
		cmd("MULTI") + cmd("MULTI") + cmd("SET", "t", "1") + cmd("EXEC") + cmd("EXISTS", "t"),
		cmd("MULTI") + cmd("RESET") + cmd("PING"),
		cmd("QUIT") + cmd("PING"),
		cmd("MONITOR") + cmd("snag.00112233aabbccdd"),
		cmd("CONFIG", "RESETSTAT") + cmd("snag.00112233aabbccdd") + cmd("INFO", "errorstats") + cmd("INFO", "commandstats"),
		cmd("CONFIG", "GET", "enable-debug-command"),
		cmd("REPLCONF", "FACK", "1") + cmd("PING"),
		cmd("REPLCONF", "capa", "eof") + cmd("PING"),
		cmd("MULTI") + cmd("HELLO", "9") + cmd("EXEC") + cmd("GET", "nokey"),
		cmd("MULTI") + cmd("SUBSCRIBE", "c") + cmd("EXEC") + cmd("PING"),
		cmd("MULTI") + cmd("SET", "z1", "1") + cmd("SNAG.x") + cmd("EXEC") + cmd("EXISTS", "z1"),
		cmd("DBSIZE") + cmd("DEL", "k\x00snag-miss:00112233aabbccdd") + cmd("LPOP", "k\x00snag-miss:00112233aabbccdd") + cmd("GETDEL", "k\x00snag-miss:00112233aabbccdd") + cmd("RPOPLPUSH", "k\x00snag-miss:00112233aabbccdd", "l\x00snag-miss:00112233aabbccdd") + cmd("DBSIZE"),
		cmd("HELLO", "2"),
		"*1\r\n$4\r\nPING\r\n" + "POST / HTTP/1.1\r\n",
		"*1\r\n$4\r\nPOST\r\n" + cmd("PING"),
		"*2\r\n$5\r\nHost:\r\n$1\r\nx\r\n",
	}
}

// oracleFrame frames one multibulk request at the start of b with an
// independent parser. It returns the arguments and the request length, or
// ok false when b does not start with a complete valid request.
func oracleFrame(b []byte) (args [][]byte, n int, ok bool) {
	line := func(p []byte, typ byte) (int64, int, bool) {
		if len(p) == 0 || p[0] != typ {
			return 0, 0, false
		}
		i := bytes.Index(p, []byte("\r\n"))
		if i < 0 {
			return 0, 0, false
		}
		v, ok := intOracle(p[1:i])
		return v, i + 2, ok
	}
	argc, pos, ok := line(b, '*')
	if !ok || argc < 1 || argc > math.MaxInt32 {
		return nil, 0, false
	}
	for range argc {
		l, h, ok := line(b[pos:], '$')
		if !ok || l < 0 || l > MaxBulkLen || int64(len(b)-pos-h) < l+2 {
			return nil, 0, false
		}
		start := pos + h
		end := start + int(l)
		if string(b[end:end+2]) != "\r\n" {
			return nil, 0, false
		}
		args = append(args, b[start:end])
		pos = end + 2
	}
	return args, pos, true
}

// isBlankLine reports whether b is a run of spaces, tabs and CRs ended by
// LF, at most 1 KiB before the LF.
func isBlankLine(b []byte) bool {
	if len(b) == 0 || len(b) > maxBlank+1 || b[len(b)-1] != '\n' {
		return false
	}
	return len(bytes.Trim(b[:len(b)-1], " \t\r")) == 0
}

type fuzzFrame struct {
	kind Kind
	argc int
	argv []string
	in   []byte
}

func fuzzCommands(t *testing.T, in []byte, maxArgs int, oneByte bool) ([]fuzzFrame, error) {
	src := bytes.NewReader(in)
	var rd io.Reader = src
	if oneByte {
		rd = iotest.OneByteReader(src)
	}
	r := NewCommandReader(rd)
	consumed := func() int { return len(in) - src.Len() - r.Reader().Buffered() }
	var frames []fuzzFrame
	for {
		before := consumed()
		kind, err := r.Next()
		if err != nil {
			return frames, err
		}
		f := fuzzFrame{kind: kind}
		switch kind {
		case Inline:
			if consumed() != before {
				t.Fatalf("Inline consumed %d bytes", consumed()-before)
			}
			frames = append(frames, f)
			return frames, nil
		case Empty:
			b := in[before:consumed()]
			if !isBlankLine(b) {
				v, ok := intOracle(bytes.TrimSuffix(b[min(1, len(b)):], []byte("\r\n")))
				if len(b) < 4 || b[0] != '*' || !ok || v > 0 {
					t.Fatalf("Empty request %q is neither a blank line nor a count <= 0", b)
				}
			}
			frames = append(frames, f)
			continue
		}
		f.argc = r.Argc()
		for maxArgs < 0 || r.NArgs() < maxArgs {
			ok, err := r.ReadArg()
			if err != nil {
				return frames, err
			}
			if !ok {
				break
			}
			if cap(r.win) > MaxWindow || len(r.offs) > MaxWindow/6 {
				t.Fatalf("window cap %d, index %d", cap(r.win), len(r.offs))
			}
		}
		w := r.Window()
		for i := range r.NArgs() {
			hdr, start, end := r.ArgOffsets(i)
			if hdr < 0 || hdr >= start || start > end || end+2 > len(w) || !bytes.Equal(w[start:end], r.Arg(i)) {
				t.Fatalf("arg %d offsets %d,%d,%d out of range (window %d)", i, hdr, start, end, len(w))
			}
			f.argv = append(f.argv, string(r.Arg(i)))
		}
		var out bytes.Buffer
		out.Write(w)
		if err := r.WriteRest(&out); err != nil {
			return frames, err
		}
		if cap(r.win) != baseWindow || cap(r.offs) > baseArgs {
			t.Fatalf("after a request: window cap %d, index cap %d", cap(r.win), cap(r.offs))
		}
		f.in = in[before:consumed()]
		if !bytes.Equal(out.Bytes(), f.in) {
			t.Fatalf("re-emitted %q, consumed %q", out.Bytes(), f.in)
		}
		args, n, ok := oracleFrame(f.in)
		if !ok || n != len(f.in) || len(args) != f.argc {
			t.Fatalf("accepted %q, which the grammar rejects", f.in)
		}
		for i, a := range f.argv {
			if string(args[i]) != a {
				t.Fatalf("arg %d = %q, oracle %q", i, a, args[i])
			}
		}
		frames = append(frames, f)
	}
}

func FuzzCommandReader(f *testing.F) {
	for i, s := range commandSeeds() {
		f.Add([]byte(s), uint8(i))
	}
	f.Fuzz(func(t *testing.T, in []byte, window uint8) {
		maxArgs := int(window%8) - 1
		whole, err1 := fuzzCommands(t, in, maxArgs, false)
		bytewise, err2 := fuzzCommands(t, in, maxArgs, true)
		if err1 != err2 || fmt.Sprint(whole) != fmt.Sprint(bytewise) {
			t.Fatalf("results depend on read sizes: %v / %v", err1, err2)
		}
		if _, ok := err1.(*ProtocolError); !ok && err1 != nil && err1 != io.EOF && err1 != io.ErrUnexpectedEOF {
			t.Fatalf("unexpected error %v", err1)
		}
	})
}

// genReply appends one valid element; depth bounds the nesting.
func genReply(rng *rand.Rand, b []byte, depth int) []byte {
	kinds := 10
	if depth <= 0 {
		kinds = 6
	}
	switch rng.IntN(kinds) {
	case 0:
		return fmt.Appendf(b, "+%s\r\n", genText(rng))
	case 1:
		return fmt.Appendf(b, "-ERR %s\r\n", genText(rng))
	case 2:
		return fmt.Appendf(b, ":%d\r\n", rng.Int64()-rng.Int64())
	case 3:
		return append(b, []string{"_\r\n", "#t\r\n", ",1.5\r\n", "(12345678901234567890123\r\n", "$-1\r\n", "*-1\r\n"}[rng.IntN(6)]...)
	case 4:
		p := genPayload(rng)
		return fmt.Appendf(b, "%c%d\r\n%s\r\n", "$!="[rng.IntN(3)], len(p), p)
	case 5:
		return append(b, "*0\r\n"...)
	case 6, 7:
		n := rng.IntN(4)
		b = fmt.Appendf(b, "%c%d\r\n", "*~>"[rng.IntN(3)], n)
		for range n {
			b = genReply(rng, b, depth-1)
		}
		return b
	case 8:
		n := rng.IntN(3)
		b = fmt.Appendf(b, "%%%d\r\n", n)
		for range 2 * n {
			b = genReply(rng, b, depth-1)
		}
		return b
	default:
		n := rng.IntN(3)
		b = fmt.Appendf(b, "|%d\r\n", n)
		for range 2 * n {
			b = genReply(rng, b, depth-1)
		}
		return genReply(rng, b, depth-1)
	}
}

func genText(rng *rand.Rand) string {
	return strings.Repeat("x", rng.IntN(20))
}

func genPayload(rng *rand.Rand) []byte {
	p := make([]byte, rng.IntN(40))
	for i := range p {
		p[i] = byte(rng.IntN(256)) // CR and LF included
	}
	return p
}

// genReplies returns a stream of valid top-level frames and the frames
// themselves; a top-level attribute is a frame of its own.
func genReplies(seed uint64) ([]byte, []string) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var all []byte
	var frames []string
	for range rng.IntN(8) {
		if rng.IntN(4) == 0 {
			n := rng.IntN(3)
			attr := fmt.Appendf(nil, "|%d\r\n", n)
			for range 2 * n {
				attr = genReply(rng, attr, 3)
			}
			frames = append(frames, string(attr))
			all = append(all, attr...)
		}
		var f []byte
		if rng.IntN(5) == 0 {
			f = fmt.Appendf(nil, ">%d\r\n", 2)
			f = genReply(rng, f, 3)
			f = genReply(rng, f, 3)
		} else {
			f = genReply(rng, nil, 4)
			for f[0] == '|' { // a decorated element is generated whole
				f = genReply(rng, nil, 4)
			}
		}
		frames = append(frames, string(f))
		all = append(all, f...)
	}
	return all, frames
}

func fuzzReplies(t *testing.T, in []byte, oneByte bool) ([]reply, error) {
	src := bytes.NewReader(in)
	var rd io.Reader = src
	if oneByte {
		rd = iotest.OneByteReader(src)
	}
	var out bytes.Buffer
	got, r, err := frameReplies(rd, &out)
	consumed := len(in) - src.Len() - r.Reader().Buffered()
	if !bytes.Equal(out.Bytes(), in[:consumed]) {
		t.Fatalf("relayed %q, consumed %q", out.Bytes(), in[:consumed])
	}
	if r.pending < 0 {
		t.Fatalf("pending %d", r.pending)
	}
	for _, g := range got {
		if len(g.text) > MaxErrorText {
			t.Fatalf("text window %d bytes", len(g.text))
		}
	}
	return got, err
}

func FuzzReplyReader(f *testing.F) {
	seeds := []string{
		"+OK\r\n", "-ERR unknown command 'snag.0011223344556677'\r\n", ":1\r\n", "$-1\r\n", "*-1\r\n", "_\r\n",
		"$5\r\nhello\r\n", "*2\r\n$1\r\na\r\n:1\r\n", "%1\r\n+k\r\n+v\r\n", "~1\r\n#t\r\n", ">2\r\n+a\r\n+b\r\n",
		"|1\r\n+a\r\n+b\r\n:1\r\n", "!3\r\nERR\r\n", "=7\r\ntxt:abc\r\n", ",1.5\r\n", "(1\r\n",
		"$?\r\n;1\r\na\r\n;0\r\n", "*?\r\n:1\r\n.\r\n", "*1\rX", "$1\r\nab", "+a\nb\r\n",
		strings.Repeat("*1\r\n", 200) + ":1\r\n",
		"*3\r\n:1\r\n:2\r\n:3\r\n>3\r\n$7\r\nmessage\r\n$2\r\nch\r\n$2\r\nhi\r\n",
	}
	for i, s := range seeds {
		f.Add([]byte(s), uint64(i))
	}
	f.Fuzz(func(t *testing.T, in []byte, seed uint64) {
		whole, err1 := fuzzReplies(t, in, false)
		bytewise, err2 := fuzzReplies(t, in, true)
		if fmt.Sprint(err1) != fmt.Sprint(err2) || fmt.Sprint(whole) != fmt.Sprint(bytewise) {
			t.Fatalf("results depend on read sizes: %v / %v", err1, err2)
		}

		valid, want := genReplies(seed)
		got, err := fuzzReplies(t, valid, false)
		if err != io.EOF {
			t.Fatalf("valid stream %q: %v", valid, err)
		}
		raws := make([]string, len(got))
		for i, g := range got {
			raws[i] = g.raw
		}
		if !slices.Equal(raws, want) {
			t.Fatalf("framed %q, want %q", raws, want)
		}
	})
}

// fuzzInt maps a fuzzer byte to a spec field: small values around zero,
// or an extreme one.
func fuzzInt(b byte) int {
	extremes := [...]int{math.MaxInt, math.MinInt, math.MaxInt32, math.MinInt32, math.MaxInt32 - 1, 1 << 40}
	if b >= 250 {
		return extremes[int(b-250)%len(extremes)]
	}
	return int(int8(b)) / 8
}

// fuzzSpecs decodes key specs from data, 8 bytes each.
func fuzzSpecs(data []byte) []KeySpec {
	keywords := [...]string{"K", "STREAMS", "KEYS", "STORE", ""}
	var specs []KeySpec
	for ; len(data) >= 8 && len(specs) < 6; data = data[8:] {
		d := data
		var fl KeyFlags
		if d[0]&1 != 0 {
			fl |= KeyNotKey
		}
		if d[0]&4 != 0 {
			fl |= KeyIncomplete
		}
		specs = append(specs, KeySpec{
			Flags: fl,
			Begin: BeginSearch{Kind: SearchKind(d[1] % 4), Index: fuzzInt(d[2]), Keyword: keywords[int(d[3])%len(keywords)], StartFrom: fuzzInt(d[3])},
			Find:  FindKeys{Kind: FindKind(d[4] % 4), LastKey: fuzzInt(d[5]), KeyStep: fuzzInt(d[6]), Limit: fuzzInt(d[7]), KeyNumIdx: fuzzInt(d[5]), FirstKey: fuzzInt(d[7])},
		})
	}
	return specs
}

// examinable reports whether Keys may take keys from ks.
func examinable(ks KeySpec) bool {
	return ks.Flags&(KeyNotKey|KeyIncomplete) == 0 && ks.Begin.Kind != SearchUnknown && ks.Find.Kind != FindUnknown
}

func FuzzKeys(f *testing.F) {
	f.Add([]byte{0, 1, 8, 0, 1, 0, 8, 0}, uint32(5), uint8(5), []byte("GET k"))
	f.Add([]byte{0, 2, 0, 8, 1, 0xf8, 8, 16}, uint32(7), uint8(7), []byte("XREAD COUNT 1 STREAMS a b 0"))
	f.Add([]byte{0, 1, 8, 0, 2, 0, 8, 8}, uint32(1<<31-1), uint8(3), []byte("ZUNION 2 a b"))
	f.Add([]byte{4, 2, 0, 0xf0, 1, 0xf8, 8, 0}, uint32(6), uint8(6), []byte("MIGRATE h p k KEYS a"))
	f.Add([]byte{0, 1, 8, 0, 1, 0xf8, 0, 0xfa}, uint32(1<<31-1), uint8(200), []byte("X 1 2 3"))
	f.Fuzz(func(t *testing.T, specData []byte, argc uint32, window uint8, words []byte) {
		specs := fuzzSpecs(specData)
		c := &Command{Name: "x", Arity: -1, KeySpecs: specs}
		args := strings.Fields(string(words))
		if len(args) == 0 {
			args = []string{"X"}
		}
		n := max(int(argc%(1<<31)), 1)
		args = args[:min(len(args), n, int(window)+1)]
		a := &testArgv{t: t, argc: n, args: args}
		got, all := Keys(c, a)
		if len(got) > MaxKeys {
			t.Fatalf("%d keys", len(got))
		}
		if a.calls > 64*len(args)*len(specs)+64 {
			t.Fatalf("%d argument reads for %d windowed arguments", a.calls, len(args))
		}
		for i, p := range got {
			if p < 1 || p >= len(args) {
				t.Fatalf("position %d outside the window of %d (argc %d)", p, len(args), n)
			}
			if i > 0 && got[i-1] >= p {
				t.Fatalf("positions not sorted and unique: %v", got)
			}
		}
		// Keys never come from a spec it must skip.
		var kept []KeySpec
		for _, ks := range specs {
			if examinable(ks) {
				kept = append(kept, ks)
			} else if ks.Flags&KeyNotKey == 0 && all {
				t.Fatalf("all keys examined despite spec %+v", ks)
			}
		}
		if only, _ := Keys(&Command{Name: "x", Arity: -1, KeySpecs: kept}, &testArgv{t: t, argc: n, args: args}); !slices.Equal(only, got) {
			t.Fatalf("skipped specs changed the keys: %v vs %v", got, only)
		}
		// When every key was examined, a larger window finds no more.
		if all && n <= 64 && len(args) < n {
			wide := slices.Clone(args)
			for len(wide) < n {
				wide = append(wide, "w"+strconv.Itoa(len(wide)))
			}
			if more, _ := Keys(c, &testArgv{t: t, argc: n, args: wide}); !slices.Equal(more, got) {
				t.Fatalf("all examined with %d of %d arguments, but the full vector has keys %v (window: %v)", len(args), n, more, got)
			}
		}
	})
}

// inspected is one classified and examined request.
type inspected struct {
	info *CommandInfo
	argv []string
}

func fuzzInspect(t *testing.T, in []byte, oneByte bool) ([]inspected, error) {
	src := bytes.NewReader(in)
	var rd io.Reader = src
	if oneByte {
		rd = iotest.OneByteReader(src)
	}
	r := NewCommandReader(rd)
	consumed := func() int { return len(in) - src.Len() - r.Reader().Buffered() }
	var out []inspected
	for {
		before := consumed()
		kind, err := r.Next()
		if err != nil || kind == Inline {
			return out, err
		}
		if kind == Empty {
			continue
		}
		info, err := Classify(r)
		if err != nil {
			return out, err
		}
		if !info.Guard {
			if err := info.Examine(r); err != nil {
				return out, err
			}
		}
		if r.NArgs() > 1 && !info.Guard && info.Entry == nil && info.Passthrough == "" && info.Protected == "" {
			t.Fatalf("%d arguments read for unknown command %q", r.NArgs(), info.Name)
		}
		var buf bytes.Buffer
		buf.Write(r.Window())
		var argv []string
		for i := range r.NArgs() {
			argv = append(argv, string(r.Arg(i)))
		}
		if err := r.WriteRest(&buf); err != nil {
			return out, err
		}
		req := in[before:consumed()]
		if !bytes.Equal(buf.Bytes(), req) {
			t.Fatalf("re-emitted %q, consumed %q", buf.Bytes(), req)
		}
		full, _, _ := oracleFrame(req)
		checkInspected(t, info, argv, full)
		out = append(out, inspected{info, argv})
	}
}

// checkInspected compares what Classify and Examine found through the
// window with the same functions on the complete argument vector.
func checkInspected(t *testing.T, info *CommandInfo, window []string, full [][]byte) {
	args := make([]string, len(full))
	for i, a := range full {
		args[i] = string(a)
	}
	name := strings.ToLower(string(cword(full[0])))
	if info.Guard != (name == "post" || name == "host:") {
		t.Fatalf("guard %v on %q", info.Guard, args[0])
	}
	if info.Guard {
		return
	}
	for _, p := range info.Keys {
		if p < 1 || p >= len(window) {
			t.Fatalf("key position %d outside the window of %d", p, len(window))
		}
	}
	if info.Protected != "" && info.Categories != 0 {
		t.Fatalf("protected %q with categories", info.Protected)
	}
	// A name the server cannot know: no table entry, keys or miss.
	if slices.ContainsFunc(full[0], func(b byte) bool { return b < 0x21 || b > 0x7e || b == '|' }) &&
		(info.Name != "" || info.Known || info.Entry != nil || info.Categories != 0 || len(info.Keys) != 0 || info.MissAllowed) {
		t.Fatalf("invalid name %.60q classified as %+v", args[0], info)
	}
	if info.MissAllowed && (!info.AllKeysExamined || len(info.Keys) == 0 || info.Entry == nil || info.Entry.Flags&FlagReadonly == 0) {
		t.Fatalf("miss allowed for %+v", info)
	}
	// Classification reads argv[0], argv[1] of a container or CLIENT and
	// argv[2] of CLIENT REPLY: from the window or the head of the next
	// argument. A word after that cannot be read, and CLIENT is then
	// taken for CLIENT REPLY OFF.
	need := 1
	if c := Lookup(full[0]); name == "client" || c != nil && c.Subcommands != nil {
		need = 2
		if name == "client" && len(args) > 1 && foldEqual(full[1], "reply") {
			need = 3
		}
	}
	if len(window)+1 < min(need, len(args)) {
		if name == "client" && info.Passthrough != PassClientReply {
			t.Fatalf("%.60q: CLIENT word past the window, passthrough %q", window, info.Passthrough)
		}
		return
	}
	ref := classify(&testArgv{t: t, argc: len(args), args: args})
	if ref.Name != info.Name || ref.Known != info.Known || ref.Protected != info.Protected || ref.Class != info.Class ||
		ref.Passthrough != info.Passthrough || ref.Categories != info.Categories || ref.Entry != info.Entry || ref.Guard {
		t.Fatalf("window changed the classification of %q: %+v vs %+v", window, info, ref)
	}
	if len(args) > 64 {
		return
	}
	refKeys, refAll := Keys(info.Entry, &testArgv{t: t, argc: len(args), args: args})
	if info.AllKeysExamined && !slices.Equal(refKeys, info.Keys) || !refAll && info.AllKeysExamined {
		t.Fatalf("%q: keys %v (all %v) through the window, %v (all %v) on the full vector", window, info.Keys, info.AllKeysExamined, refKeys, refAll)
	}
	for _, p := range info.Keys {
		if !slices.Contains(refKeys, p) {
			t.Fatalf("%q: key %d not a key of the full vector %v", window, p, refKeys)
		}
	}
}

func FuzzInspect(f *testing.F) {
	for _, s := range commandSeeds() {
		f.Add([]byte(s))
	}
	for _, args := range [][]string{
		{"MIGRATE", "h", "1", "", "0", "5", "AUTH", "pw", "KEYS", "a", "b"},
		{"XREAD", "COUNT", "1", "BLOCK", "5", "STREAMS", "a", "b", "0", "0"},
		{"ZUNIONSTORE", "d", "2", "a", "b", "WEIGHTS", "1", "2"},
		{"EVAL", "return 1", "2", "a", "b", "c"},
		{"GEORADIUS", "k", "0", "0", "1", "m", "STORE", "d"},
		{"OBJECT", "ENCODING", "k"},
		{"CLIENT", "SETINFO", "lib-name", "x"},
		{"CLIENT", "SETNAME", "x"},
		{"CONFIG", "SET", "requirepass", "x"},
		{"SORT_RO", "k", "BY", "x"},
		{"MGET", "a", "a", "b"},
		// The guard and option words end at the first NUL; a command or
		// subcommand name with a NUL is unknown.
		{"POST\x00x"},
		{"Host:\x00", "x"},
		{"post\x00" + strings.Repeat("a", 60)},
		{"subscribe\x00x", "c"},
		{"monitor\x00x"},
		{"multi\x00x"},
		{"exec\x00x"},
		{"CLIENT", "REPLY", "OFF\x00x"},
		{"CLIENT", "REPLY", "skip\x00"},
		{"CLIENT", "SETNAME\x00x", "nm"},
		{"OBJECT", "ENCODING\x00x", "k"},
		{"GET\x00x", "k"},
		{"XREAD", "BLOCK\x00", "5", "STREAMS\x00", "a", "0"},
	} {
		f.Add([]byte(cmd(args...)))
	}
	big := strings.Repeat("a", 70<<10)
	f.Add([]byte(cmd("post\x00" + big)))
	f.Add([]byte(cmd("CLIENT", "REPLY", "OFF\x00"+big)))
	f.Add([]byte(cmd("CLIENT", "REPLY\x00"+big, "OFF")))
	f.Add([]byte(cmd(append([]string{"MGET"}, seq("k", 70)...)...)))
	f.Add([]byte(cmd("GET", strings.Repeat("k", 70<<10))))
	f.Fuzz(func(t *testing.T, in []byte) {
		whole, err1 := fuzzInspect(t, in, false)
		bytewise, err2 := fuzzInspect(t, in, true)
		if err1 != err2 || len(whole) != len(bytewise) {
			t.Fatalf("results depend on read sizes: %v / %v", err1, err2)
		}
		for i := range whole {
			if fmt.Sprintf("%+v %q", *whole[i].info, whole[i].argv) != fmt.Sprintf("%+v %q", *bytewise[i].info, bytewise[i].argv) {
				t.Fatalf("request %d depends on read sizes: %+v / %+v", i, *whole[i].info, *bytewise[i].info)
			}
		}
		if _, ok := err1.(*ProtocolError); !ok && err1 != nil && err1 != io.EOF && err1 != io.ErrUnexpectedEOF {
			t.Fatalf("unexpected error %v", err1)
		}
	})
}
