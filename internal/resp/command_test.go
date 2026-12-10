package resp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// frame is one request as the reader framed it.
type frame struct {
	kind Kind
	argc int
	argv []string // arguments held in the window
	out  []byte   // window plus the streamed remainder
}

// drive frames every request in in, reading at most maxArgs arguments of
// each into the window (all of them when maxArgs < 0) and streaming the
// rest. It stops at an inline request, at EOF or at the first error.
func drive(rd io.Reader, maxArgs int) ([]frame, error) {
	r := NewCommandReader(rd)
	var frames []frame
	for {
		kind, err := r.Next()
		if err != nil {
			return frames, err
		}
		f := frame{kind: kind}
		if kind != Multibulk {
			frames = append(frames, f)
			if kind == Inline {
				return frames, nil
			}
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
		}
		for i := range r.NArgs() {
			f.argv = append(f.argv, string(r.Arg(i)))
		}
		var out bytes.Buffer
		out.Write(r.Window())
		if err := r.WriteRest(&out); err != nil {
			return frames, err
		}
		f.out = out.Bytes()
		frames = append(frames, f)
	}
}

func cmd(args ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b.String()
}

func TestCommandReaderFramesCommands(t *testing.T) {
	in := cmd("SET", "k", "v") + cmd("GET", "k") + cmd("") + cmd("PING")
	frames, err := drive(strings.NewReader(in), -1)
	if err != io.EOF {
		t.Fatalf("err = %v, want io.EOF", err)
	}
	want := [][]string{{"SET", "k", "v"}, {"GET", "k"}, {""}, {"PING"}}
	if len(frames) != len(want) {
		t.Fatalf("got %d frames, want %d", len(frames), len(want))
	}
	var all []byte
	for i, f := range frames {
		if f.kind != Multibulk || f.argc != len(want[i]) || fmt.Sprint(f.argv) != fmt.Sprint(want[i]) {
			t.Errorf("frame %d = %+v, want argv %q", i, f, want[i])
		}
		all = append(all, f.out...)
	}
	if string(all) != in {
		t.Errorf("re-emitted %q, want %q", all, in)
	}
}

func TestCommandReaderOffsets(t *testing.T) {
	in := cmd("MSET", "a", "1", "bb", "22")
	r := NewCommandReader(strings.NewReader(in))
	if k, err := r.Next(); k != Multibulk || err != nil {
		t.Fatalf("Next = %v, %v", k, err)
	}
	for {
		ok, err := r.ReadArg()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}
	w := r.Window()
	if string(w) != in {
		t.Fatalf("window %q, want the whole command", w)
	}
	prev := len("*5\r\n")
	for i := range r.NArgs() {
		hdr, start, end := r.ArgOffsets(i)
		if hdr != prev || hdr >= start || start > end || end+2 > len(w) {
			t.Fatalf("arg %d offsets %d,%d,%d (prev end %d)", i, hdr, start, end, prev)
		}
		if want := fmt.Sprintf("$%d\r\n", end-start); string(w[hdr:start]) != want {
			t.Errorf("arg %d header %q, want %q", i, w[hdr:start], want)
		}
		if !bytes.Equal(w[start:end], r.Arg(i)) || string(w[end:end+2]) != "\r\n" {
			t.Errorf("arg %d payload %q", i, w[start:end])
		}
		prev = end + 2
	}
	if prev != len(w) {
		t.Errorf("last arg ends at %d, window %d", prev, len(w))
	}
	// Views are capped, so appending to one cannot overwrite the window.
	a := r.Arg(1)
	_ = append(a, 'X')
	if string(r.Window()) != in {
		t.Error("appending to an argument view changed the window")
	}
}

func TestCommandReaderEmptyRequests(t *testing.T) {
	for _, pre := range []string{"*0\r\n", "*-1\r\n", "*-5\r\n", "*-9223372036854775808\r\n", "\r\n", "\n", " \t \r\n", "\r\r\n", strings.Repeat(" ", 1023) + "\n"} {
		r := NewCommandReader(strings.NewReader(pre + cmd("PING")))
		k, err := r.Next()
		if k != Empty || err != nil {
			t.Errorf("%q: Next = %v, %v; want Empty", pre, k, err)
			continue
		}
		if n := len(r.Window()); n != 0 {
			t.Errorf("%q: window holds %d bytes after an empty request", pre, n)
		}
		k, err = r.Next()
		if k != Multibulk || err != nil || r.Argc() != 1 {
			t.Errorf("%q: then Next = %v, %v, argc %d; want PING", pre, k, err, r.Argc())
		}
	}
}

func TestCommandReaderInline(t *testing.T) {
	for _, in := range []string{
		"PING\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\n\r\n",
		"\"\" \r\n",
		"\v\r\n",
		"\f\r\n",
		"  PING\r\n",
		" \t*1\r\n$4\r\nPING\r\n",
		strings.Repeat(" ", 1024) + "\n",
		strings.Repeat(" ", 1024), // no LF at all: decided after 1 KiB
		"\x16\x03\x01",
	} {
		r := NewCommandReader(strings.NewReader(in))
		k, err := r.Next()
		if k != Inline || err != nil {
			t.Errorf("%q: Next = %v, %v; want Inline", in, k, err)
			continue
		}
		// Nothing is consumed: the relay copies every byte from the buffer.
		rest, _ := io.ReadAll(r.Reader())
		if string(rest) != in {
			t.Errorf("%q: buffer holds %q after Inline", in, rest)
		}
	}
}

func TestCommandReaderInlineDoesNotWaitForLF(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("  GET"))
	r := NewCommandReader(pr)
	if k, err := r.Next(); k != Inline || err != nil {
		t.Fatalf("Next = %v, %v; want Inline as soon as a non-blank byte arrives", k, err)
	}
}

func TestCommandReaderEOF(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{"", io.EOF},
		{"  \r", io.EOF}, // blanks without LF, then EOF: no request
		{"*", io.ErrUnexpectedEOF},
		{"*1\r", io.ErrUnexpectedEOF},
		{"*1\r\n", io.ErrUnexpectedEOF},
		{"*1\r\n$4", io.ErrUnexpectedEOF},
		{"*1\r\n$4\r\nPI", io.ErrUnexpectedEOF},
		{"*1\r\n$4\r\nPING\r", io.ErrUnexpectedEOF},
		{"*2\r\n$4\r\nPING\r\n", io.ErrUnexpectedEOF},
	}
	for _, c := range cases {
		_, err := drive(strings.NewReader(c.in), -1)
		if err != c.want {
			t.Errorf("%q: err = %v, want %v", c.in, err, c.want)
		}
		_, err = drive(strings.NewReader(c.in), 0) // remainder streamed
		if err != c.want {
			t.Errorf("%q streamed: err = %v, want %v", c.in, err, c.want)
		}
	}
}

func TestCommandReaderProtocolErrors(t *testing.T) {
	cases := []struct {
		in   string
		want *ProtocolError
	}{
		{"*01\r\n", ErrMultibulkLength},
		{"*-0\r\n", ErrMultibulkLength},
		{"*+1\r\n", ErrMultibulkLength},
		{"*\r\n", ErrMultibulkLength},
		{"*12345678901234567890123\r\n", ErrMultibulkLength},
		{"*2147483648\r\n", ErrMultibulkLength},
		{"*" + strings.Repeat("9", 70000) + "\r\n", ErrMultibulkLength},
		{"*" + strings.Repeat(" ", 40) + "\r\n", ErrMultibulkLength},
		{"*1\n$4\r\nPING\r\n", ErrMultibulkLength},
		{"*1 \r\n", ErrMultibulkLength},
		{"*1\r\n+PING\r\n", ErrExpectedDollar},
		{"*1\r\n*1\r\n", ErrExpectedDollar},
		{"*2\r\n$4\r\nPING\r\n:1\r\n", ErrExpectedDollar},
		{"*1\r\n$-1\r\n", ErrBulkLength},
		{"*1\r\n$-0\r\n", ErrBulkLength},
		{"*1\r\n$04\r\nPING\r\n", ErrBulkLength},
		{"*1\r\n$+4\r\nPING\r\n", ErrBulkLength},
		{"*1\r\n$\r\n", ErrBulkLength},
		{"*1\r\n$536870913\r\n", ErrBulkLength},
		{"*1\r\n$" + strings.Repeat("1", 40) + "\r\n", ErrBulkLength},
		{"*1\rX$4\r\nPING\r\n", ErrExpectedCRLF},
		{"*1\r\n$4\rXPING\r\n", ErrExpectedCRLF},
		{"*1\r\n$4\r\nPINGxx*1\r\n$4\r\nPING\r\n", ErrExpectedCRLF},
		{"*1\r\n$4\r\nPING\rX", ErrExpectedCRLF},
		{"*1\r\n$4\r\nPING\n\r", ErrExpectedCRLF},
	}
	for _, c := range cases {
		for _, maxArgs := range []int{-1, 0} {
			frames, err := drive(strings.NewReader(c.in), maxArgs)
			if err != c.want {
				t.Errorf("%q (window %d): err = %v, want %v", c.in, maxArgs, err, c.want)
			}
			if len(frames) != 0 {
				t.Errorf("%q: framed %d requests before the error", c.in, len(frames))
			}
		}
	}
	for _, e := range []*ProtocolError{ErrMultibulkLength, ErrBulkLength, ErrExpectedDollar, ErrExpectedCRLF} {
		if got := e.Error(); got != "Protocol error: "+e.Reason {
			t.Errorf("Error() = %q", got)
		}
	}
}

func TestCommandReaderErrorIsSticky(t *testing.T) {
	r := NewCommandReader(strings.NewReader("*1\r\n+PING\r\n" + cmd("PING")))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadArg(); err != ErrExpectedDollar {
		t.Fatalf("ReadArg err = %v", err)
	}
	if _, err := r.Next(); err != ErrExpectedDollar {
		t.Errorf("Next after a protocol error = %v", err)
	}
	if err := r.WriteRest(io.Discard); err != ErrExpectedDollar {
		t.Errorf("WriteRest after a protocol error = %v", err)
	}
}

func TestCommandReaderNextBeforeRest(t *testing.T) {
	r := NewCommandReader(strings.NewReader(cmd("PING") + cmd("PING")))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); err == nil {
		t.Fatal("Next succeeded while a request was still open")
	}
}

// TestCommandReaderRestStreamsLateErrors checks that the remainder is
// validated as it streams: bytes before the bad header are written, then
// the error is returned.
func TestCommandReaderRestStreamsLateErrors(t *testing.T) {
	in := "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$x\r\n"
	r := NewCommandReader(strings.NewReader(in))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if ok, err := r.ReadArg(); !ok || err != nil {
		t.Fatalf("ReadArg = %v, %v", ok, err)
	}
	var out bytes.Buffer
	out.Write(r.Window())
	err := r.WriteRest(&out)
	if err != ErrBulkLength {
		t.Fatalf("WriteRest err = %v", err)
	}
	if want := "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n"; out.String() != want {
		t.Errorf("wrote %q, want %q", out.String(), want)
	}
}

func TestCommandReaderWindowBoundary(t *testing.T) {
	head := "*3\r\n$3\r\nGET\r\n"
	// Size the second argument so that its encoding ends exactly at the
	// window's last byte.
	pay := MaxWindow - len(head) - len("$65519\r\n") - 2
	key := strings.Repeat("k", pay)
	in := head + fmt.Sprintf("$%d\r\n%s\r\n", pay, key) + "$1\r\nx\r\n"
	if len(head)+len(fmt.Sprintf("$%d\r\n", pay))+pay+2 != MaxWindow {
		t.Fatalf("bad test sizing")
	}
	r := NewCommandReader(strings.NewReader(in))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{true, true, false, false} {
		ok, err := r.ReadArg()
		if ok != want || err != nil {
			t.Fatalf("ReadArg = %v, %v; want %v", ok, err, want)
		}
	}
	if r.NArgs() != 2 || len(r.Window()) != MaxWindow || string(r.Arg(1)) != key {
		t.Fatalf("NArgs %d, window %d", r.NArgs(), len(r.Window()))
	}
	var out bytes.Buffer
	out.Write(r.Window())
	if err := r.WriteRest(&out); err != nil || out.String() != in {
		t.Fatalf("WriteRest = %v, output equal %v", err, out.String() == in)
	}

	// One byte more and the key is outside the window.
	key += "k"
	in = "*2\r\n$3\r\nGET\r\n" + fmt.Sprintf("$%d\r\n%s\r\n", len(key), key)
	r = NewCommandReader(strings.NewReader(in))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.ReadArg(); !ok {
		t.Fatal("argv[0] not read")
	}
	if ok, err := r.ReadArg(); ok || err != nil {
		t.Fatalf("ReadArg past the window = %v, %v", ok, err)
	}
	out.Reset()
	out.Write(r.Window())
	if err := r.WriteRest(&out); err != nil || out.String() != in {
		t.Fatalf("WriteRest = %v, output equal %v", err, out.String() == in)
	}
}

// TestCommandReaderCallerStops checks that the caller can stop reading
// arguments (for example after 64 keys) and stream the remainder.
func TestCommandReaderCallerStops(t *testing.T) {
	args := []string{"MGET"}
	for i := range 70 {
		args = append(args, fmt.Sprintf("key:%d", i))
	}
	in := cmd(args...)
	frames, err := drive(strings.NewReader(in), 65)
	if err != io.EOF || len(frames) != 1 {
		t.Fatalf("frames %d, err %v", len(frames), err)
	}
	f := frames[0]
	if len(f.argv) != 65 || f.argc != 71 || f.argv[64] != "key:63" || string(f.out) != in {
		t.Fatalf("argv %d argc %d out equal %v", len(f.argv), f.argc, string(f.out) == in)
	}
}

func TestCommandReaderWindowShrinks(t *testing.T) {
	big := strings.Repeat("v", 60<<10)
	in := cmd("SET", "k", big) + cmd("PING")
	r := NewCommandReader(strings.NewReader(in))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	for {
		ok, err := r.ReadArg()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}
	if r.NArgs() != 3 || cap(r.win) <= baseWindow {
		t.Fatalf("NArgs %d, window cap %d: the value was not windowed", r.NArgs(), cap(r.win))
	}
	if err := r.WriteRest(io.Discard); err != nil {
		t.Fatal(err)
	}
	if cap(r.win) != baseWindow {
		t.Errorf("window cap %d after the request, want %d", cap(r.win), baseWindow)
	}
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteRest(io.Discard); err != nil {
		t.Fatal(err)
	}
	if cap(r.win) != baseWindow {
		t.Errorf("window cap %d, want %d", cap(r.win), baseWindow)
	}
}

func TestCommandReaderManyEmptyArgs(t *testing.T) {
	args := make([]string, 20000)
	in := cmd(args...)
	r := NewCommandReader(strings.NewReader(in))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	for {
		ok, err := r.ReadArg()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}
	if len(r.Window()) > MaxWindow || r.NArgs() != (MaxWindow-len("*20000\r\n"))/6 {
		t.Fatalf("window %d, NArgs %d", len(r.Window()), r.NArgs())
	}
	for i := range r.NArgs() {
		if len(r.Arg(i)) != 0 {
			t.Fatalf("arg %d = %q", i, r.Arg(i))
		}
	}
	var out bytes.Buffer
	out.Write(r.Window())
	if err := r.WriteRest(&out); err != nil || out.String() != in {
		t.Fatalf("WriteRest = %v, output equal %v", err, out.String() == in)
	}
	if cap(r.win) != baseWindow || cap(r.offs) > baseArgs {
		t.Errorf("after the request: window cap %d, index cap %d", cap(r.win), cap(r.offs))
	}
}

// TestCommandReaderNoAllocationFromDeclaredLength checks that declared
// counts and lengths never size a buffer.
func TestCommandReaderNoAllocationFromDeclaredLength(t *testing.T) {
	for _, in := range []string{
		"*2147483647\r\n$536870912\r\nab",
		"*1\r\n$536870913\r\n",
		"*1\r\n$65536\r\nab",
	} {
		allocs := testing.AllocsPerRun(20, func() {
			r := NewCommandReader(strings.NewReader(in))
			if k, err := r.Next(); k != Multibulk || err != nil {
				t.Fatalf("%q: Next = %v, %v", in, k, err)
			}
			for {
				ok, err := r.ReadArg()
				if !ok || err != nil {
					break
				}
			}
			_ = r.WriteRest(io.Discard)
			if cap(r.win) > baseWindow {
				t.Fatalf("%q: window grew to %d", in, cap(r.win))
			}
		})
		// The reader, its buffer, its 4 KiB window and the strings.Reader.
		if allocs > 6 {
			t.Errorf("%q: %v allocations per run", in, allocs)
		}
	}
}

func TestCommandReaderOneByteReads(t *testing.T) {
	in := cmd("SET", "k", strings.Repeat("v", 70000)) + "\r\n*0\r\n" + cmd("GET", "k") + "PING\r\n"
	whole, err1 := drive(strings.NewReader(in), -1)
	bytewise, err2 := drive(iotest.OneByteReader(strings.NewReader(in)), -1)
	if err1 != err2 || fmt.Sprint(whole) != fmt.Sprint(bytewise) {
		t.Fatalf("framing depends on read sizes: %v / %v", err1, err2)
	}
	if len(whole) != 5 || whole[4].kind != Inline {
		t.Fatalf("frames %+v", whole)
	}
}

func TestCommandReaderSmallReaderIsWrapped(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader(strings.Repeat(" ", 1100)+"\n"), 16)
	r := NewCommandReader(br)
	if k, err := r.Next(); k != Inline || err != nil {
		t.Fatalf("Next = %v, %v", k, err)
	}
	if r.Reader().Size() < BufferSize {
		t.Errorf("reader buffer %d", r.Reader().Size())
	}
}

func TestCommandReaderReadError(t *testing.T) {
	boom := errors.New("boom")
	r := NewCommandReader(io.MultiReader(strings.NewReader("*1\r\n$4\r\nPI"), iotest.ErrReader(boom)))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadArg(); err != boom {
		t.Errorf("ReadArg err = %v, want the read error", err)
	}
}

func TestCommandReaderWriteError(t *testing.T) {
	boom := errors.New("boom")
	r := NewCommandReader(strings.NewReader(cmd("SET", "k", "v")))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteRest(errWriter{boom}); err != boom {
		t.Fatalf("WriteRest err = %v", err)
	}
	if _, err := r.Next(); err != boom {
		t.Fatalf("Next after a failed WriteRest = %v", err)
	}
}
