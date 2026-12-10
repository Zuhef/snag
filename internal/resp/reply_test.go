package resp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// reply is one top-level frame as the reader framed it.
type reply struct {
	typ  byte
	text string
	raw  string
}

// frameReplies frames every reply in rd. Bytes consumed are always written
// to out, also when framing fails.
func frameReplies(rd io.Reader, out *bytes.Buffer) ([]reply, *ReplyReader, error) {
	r := NewReplyReader(rd)
	var got []reply
	for {
		rep, err := r.Next()
		if err != nil {
			return got, r, err
		}
		if r.pending < 0 {
			return got, r, fmt.Errorf("pending %d", r.pending)
		}
		text := string(rep.Text)
		start := out.Len()
		if err := r.Copy(out); err != nil {
			return got, r, err
		}
		got = append(got, reply{typ: rep.Type, text: text, raw: out.String()[start:]})
	}
}

func TestReplyReaderTypes(t *testing.T) {
	cases := []struct {
		raw  string
		typ  byte
		text string
	}{
		{"+OK\r\n", '+', "OK"},
		{"+\r\n", '+', ""},
		{"-ERR unknown command 'snag.0011223344556677'\r\n", '-', "ERR unknown command 'snag.0011223344556677'"},
		{":0\r\n", ':', ""},
		{":-9223372036854775808\r\n", ':', ""},
		{"$5\r\nhello\r\n", '$', ""},
		{"$0\r\n\r\n", '$', ""},
		{"$-1\r\n", '$', ""},
		{"$4\r\na\r\nb\r\n", '$', ""}, // CR LF inside a bulk payload
		{"*-1\r\n", '*', ""},
		{"*0\r\n", '*', ""},
		{"*2\r\n$1\r\na\r\n:1\r\n", '*', ""},
		{"_\r\n", '_', ""},
		{",3.14\r\n", ',', ""},
		{",inf\r\n", ',', ""},
		{"#t\r\n", '#', ""},
		{"(3492890328409238509324850943850943825024385\r\n", '(', ""},
		{"!21\r\nSYNTAX invalid syntax\r\n", '!', "SYNTAX invalid syntax"},
		{"=15\r\ntxt:Some string\r\n", '=', ""},
		{"%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n", '%', ""},
		{"%0\r\n", '%', ""},
		{"~2\r\n+a\r\n+b\r\n", '~', ""},
		{">3\r\n+message\r\n+ch\r\n$2\r\nhi\r\n", '>', ""},
		{">2\r\n$10\r\ninvalidate\r\n*1\r\n$2\r\ntk\r\n", '>', ""},
		{"|1\r\n+ttl\r\n:3600\r\n", '|', ""},
		{"*3\r\n%1\r\n+k\r\n~1\r\n_\r\n>1\r\n:1\r\n|1\r\n+a\r\n+b\r\n#f\r\n", '*', ""},
		{"*1\r\n-ERR nested\r\n", '*', ""},
	}
	var all strings.Builder
	for _, c := range cases {
		all.WriteString(c.raw)
		var out bytes.Buffer
		got, _, err := frameReplies(strings.NewReader(c.raw), &out)
		if err != io.EOF || len(got) != 1 {
			t.Errorf("%q: %d replies, err %v", c.raw, len(got), err)
			continue
		}
		if got[0].typ != c.typ || got[0].text != c.text || got[0].raw != c.raw {
			t.Errorf("%q: got %+v", c.raw, got[0])
		}
	}
	var out bytes.Buffer
	got, _, err := frameReplies(strings.NewReader(all.String()), &out)
	if err != io.EOF || len(got) != len(cases) || out.String() != all.String() {
		t.Fatalf("stream: %d replies, err %v, output equal %v", len(got), err, out.String() == all.String())
	}
	for i, c := range cases {
		if got[i].raw != c.raw {
			t.Errorf("stream reply %d = %q, want %q", i, got[i].raw, c.raw)
		}
	}
}

func TestReplyIsError(t *testing.T) {
	for typ, want := range map[byte]bool{'-': true, '!': true, '+': false, '*': false, '>': false} {
		if got := (Reply{Type: typ}).IsError(); got != want {
			t.Errorf("IsError(%q) = %v", typ, got)
		}
	}
}

func TestReplyReaderDeepNesting(t *testing.T) {
	in := strings.Repeat("*1\r\n", 1000) + ":1\r\n" + strings.Repeat("%1\r\n+k\r\n", 1000) + ":1\r\n" + strings.Repeat("~1\r\n", 999) + "_\r\n"
	var out bytes.Buffer
	got, _, err := frameReplies(strings.NewReader(in), &out)
	if err != io.EOF || len(got) != 3 || out.String() != in {
		t.Fatalf("%d replies, err %v", len(got), err)
	}
}

func TestReplyReaderAttributes(t *testing.T) {
	// A top-level attribute is its own frame and does not stand for a reply;
	// the reply it decorates follows.
	in := "|1\r\n+key-popularity\r\n%2\r\n$1\r\na\r\n,0.19\r\n$1\r\nb\r\n,0.54\r\n-ERR boom\r\n" +
		"|1\r\n+a\r\n+b\r\n>2\r\n+message\r\n+x\r\n" +
		"*2\r\n|1\r\n+a\r\n*1\r\n:1\r\n:2\r\n:3\r\n"
	var out bytes.Buffer
	got, _, err := frameReplies(strings.NewReader(in), &out)
	if err != io.EOF || out.String() != in {
		t.Fatalf("err %v", err)
	}
	want := []byte{'|', '-', '|', '>', '*'}
	if len(got) != len(want) {
		t.Fatalf("got %d frames: %+v", len(got), got)
	}
	for i, typ := range want {
		if got[i].typ != typ {
			t.Errorf("frame %d type %q, want %q", i, got[i].typ, typ)
		}
	}
	if got[1].text != "ERR boom" || got[4].raw != "*2\r\n|1\r\n+a\r\n*1\r\n:1\r\n:2\r\n:3\r\n" {
		t.Errorf("frames %+v", got)
	}
}

func TestReplyReaderErrorTextWindow(t *testing.T) {
	long := strings.Repeat("e", 5000)
	cases := []struct {
		in, text string
	}{
		{"-" + long + "\r\n", long[:MaxErrorText]},
		{"!5000\r\n" + long + "\r\n", long[:MaxErrorText]},
		{"-" + long[:MaxErrorText] + "\r\n", long[:MaxErrorText]},
		{"!4\r\nERR!\r\n", "ERR!"},
		{"!0\r\n\r\n", ""},
		{"+" + long + "\r\n", long[:MaxErrorText]},
	}
	for _, c := range cases {
		var out bytes.Buffer
		got, _, err := frameReplies(strings.NewReader(c.in), &out)
		if err != io.EOF || len(got) != 1 || got[0].text != c.text || out.String() != c.in {
			t.Errorf("%.20q: err %v, frames %d", c.in, err, len(got))
		}
	}
	// The text is available before anything is consumed, so a reply can be
	// withheld after looking at it.
	r := NewReplyReader(strings.NewReader("-ERR x\r\n"))
	rep, err := r.Next()
	if err != nil || string(rep.Text) != "ERR x" || r.Reader().Buffered() != len("-ERR x\r\n") {
		t.Fatalf("Next = %+v, %v; buffered %d", rep, err, r.Reader().Buffered())
	}
}

func TestReplyReaderLongLines(t *testing.T) {
	// Simple lines have no length cap and may span many buffer fills, with
	// the CR landing anywhere.
	for _, n := range []int{BufferSize - 2, BufferSize - 1, BufferSize, BufferSize + 1, 3*BufferSize + 7} {
		in := "+" + strings.Repeat("s", n) + "\r\n:" + strings.Repeat("9", n) + "\r\n"
		var out bytes.Buffer
		got, _, err := frameReplies(strings.NewReader(in), &out)
		if err != io.EOF || len(got) != 2 || out.String() != in {
			t.Errorf("n=%d: err %v, frames %d", n, err, len(got))
		}
	}
}

func TestReplyReaderFramingErrors(t *testing.T) {
	cases := []struct {
		in     string
		reason string
	}{
		{"$?\r\n", reasonStreamed},
		{"*?\r\n", reasonStreamed},
		{"%?\r\n", reasonStreamed},
		{"~?\r\n", reasonStreamed},
		{">?\r\n", reasonStreamed},
		{"|?\r\n", reasonStreamed},
		{"!?\r\n", reasonStreamed},
		{"=?\r\n", reasonStreamed},
		{";4\r\nabcd\r\n", reasonStreamed},
		{".\r\n", reasonStreamed},
		{"*1\r\n$?\r\n;4\r\nabcd\r\n;0\r\n", reasonStreamed},
		{"*2\r\n:1\r\n.\r\n", reasonStreamed},
		{"x\r\n", reasonType},
		{"\r\n", reasonType},
		{"*1\r\n@\r\n", reasonType},
		{"$-2\r\n", reasonLength},
		{"$01\r\nx\r\n", reasonLength},
		{"$9223372036854775808\r\n", reasonLength},
		{"!-1\r\n", reasonLength},
		{"=-1\r\n", reasonLength},
		{"$\r\n", reasonLength},
		{"$" + strings.Repeat("1", 40) + "\r\n", reasonLength},
		{"*-2\r\n", reasonLength},
		{"*2147483648\r\n", reasonLength},
		{"%-1\r\n", reasonLength},
		{"~-1\r\n", reasonLength},
		{">-1\r\n", reasonLength},
		{"|-1\r\n", reasonLength},
		{"*1\r\n%-1\r\n", reasonLength},
		{"*1\rX:1\r\n", reasonCRLF},
		{"$1\r\nab\r\n", reasonCRLF},
		{"$1\r\na\rX", reasonCRLF},
		{"+OK\rX", reasonCRLF},
		{"+O\nK\r\n", reasonCRLF},
		{"-ERR\nx\r\n", reasonCRLF},
		{"*1\r\n+O\nK\r\n", reasonCRLF},
		{"*1\r\n:1\rX", reasonCRLF},
	}
	for _, c := range cases {
		for _, oneByte := range []bool{false, true} {
			var rd io.Reader = strings.NewReader(c.in)
			if oneByte {
				rd = iotest.OneByteReader(rd)
			}
			var out bytes.Buffer
			got, r, err := frameReplies(rd, &out)
			var fe *FrameError
			if !errors.As(err, &fe) || fe.Reason != c.reason {
				t.Errorf("%q: err = %v, want %q", c.in, err, c.reason)
				continue
			}
			if len(got) != 0 {
				t.Errorf("%q: framed %d replies", c.in, len(got))
			}
			// Everything consumed was written; the rest is still buffered,
			// so a relay can forward the stream byte for byte.
			rest, _ := io.ReadAll(r.Reader())
			if out.String()+string(rest) != c.in {
				t.Errorf("%q: wrote %q, left %q", c.in, out.String(), rest)
			}
		}
	}
	if got := (&FrameError{Reason: "x"}).Error(); got != "x" {
		t.Errorf("Error() = %q", got)
	}
}

func TestReplyReaderEOF(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{"", io.EOF},
		{"+OK", io.ErrUnexpectedEOF},
		{"+OK\r", io.ErrUnexpectedEOF},
		{"$5\r\nhel", io.ErrUnexpectedEOF},
		{"$5\r\nhello\r", io.ErrUnexpectedEOF},
		{"*2\r\n:1\r\n", io.ErrUnexpectedEOF},
		{"*", io.ErrUnexpectedEOF},
		{"|1\r\n+a\r\n", io.ErrUnexpectedEOF},
		{"-ERR", io.ErrUnexpectedEOF},
		{"!10\r\nabc", io.ErrUnexpectedEOF},
	}
	for _, c := range cases {
		var out bytes.Buffer
		_, _, err := frameReplies(strings.NewReader(c.in), &out)
		if err != c.want {
			t.Errorf("%q: err = %v, want %v", c.in, err, c.want)
		}
	}
}

func TestReplyReaderPendingGuard(t *testing.T) {
	r := NewReplyReader(strings.NewReader("%2147483647\r\n"))
	r.pending = 1<<62 - 100
	var fe *FrameError
	if err := r.stream(io.Discard); !errors.As(err, &fe) || fe.Reason != reasonTooMany {
		t.Fatalf("err = %v", err)
	}
	r = NewReplyReader(strings.NewReader("|1073741823\r\n"))
	r.pending = 1<<62 - (1<<31 - 2)
	if err := r.stream(io.Discard); err != io.ErrUnexpectedEOF {
		t.Fatalf("at the limit: err = %v, want EOF after the header", err)
	}
	if r.pending != 1<<62 {
		t.Fatalf("pending %d", r.pending)
	}
}

func TestReplyReaderNextBeforeCopy(t *testing.T) {
	r := NewReplyReader(strings.NewReader("+OK\r\n+OK\r\n"))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); err == nil {
		t.Fatal("Next succeeded while a reply was still open")
	}
	if err := r.Copy(io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := r.Copy(io.Discard); err == nil {
		t.Fatal("Copy succeeded with no reply open")
	}
}

func TestReplyReaderWriteError(t *testing.T) {
	boom := errors.New("boom")
	r := NewReplyReader(strings.NewReader("*2\r\n:1\r\n:2\r\n"))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if err := r.Copy(errWriter{boom}); err != boom {
		t.Fatalf("Copy err = %v", err)
	}
	if _, err := r.Next(); err != boom {
		t.Fatalf("Next after a failed Copy = %v", err)
	}
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }
