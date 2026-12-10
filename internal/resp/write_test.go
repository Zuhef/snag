package resp

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestErrorLine(t *testing.T) {
	cases := []struct{ code, msg, want string }{
		{"ERR", "boom", "-ERR boom\r\n"},
		{"READONLY", "You can't write against a read only replica.", "-READONLY You can't write against a read only replica.\r\n"},
		{"NOAUTH", "", "-NOAUTH\r\n"},
		{"ERR", ErrExpectedCRLF.Error(), "-ERR Protocol error: expected CRLF\r\n"},
	}
	for _, c := range cases {
		if got := string(ErrorLine(c.code, c.msg)); got != c.want {
			t.Errorf("ErrorLine(%q, %q) = %q, want %q", c.code, c.msg, got, c.want)
		}
	}
}

func TestNonce(t *testing.T) {
	n := Nonce{0x00, 0x11, 0x22, 0x33, 0xaa, 0xbb, 0xcc, 0xdd}
	if got := n.Hex(); got != "00112233aabbccdd" {
		t.Fatalf("Hex = %q", got)
	}
	if got := string(n.Command()); got != "*1\r\n$21\r\nsnag.00112233aabbccdd\r\n" {
		t.Fatalf("Command = %q", got)
	}
	if got := n.MissSuffix(); got != "\x00snag-miss:00112233aabbccdd" || len(got) != 27 {
		t.Fatalf("MissSuffix = %q (%d bytes)", got, len(got))
	}
}

func TestAppendBulkHeader(t *testing.T) {
	for n, want := range map[int]string{0: "$0\r\n", 27: "$27\r\n", 512 << 20: "$536870912\r\n"} {
		if got := string(AppendBulkHeader([]byte("x"), n)); got != "x"+want {
			t.Errorf("AppendBulkHeader(%d) = %q", n, got)
		}
	}
}

// TestSubstitutesFrame checks that every request snag writes upstream is a
// well-formed command and every reply it writes is a well-formed reply.
func TestSubstitutesFrame(t *testing.T) {
	n := Nonce{1, 2, 3, 4, 5, 6, 7, 8}
	key := "user:1"
	miss := key + n.MissSuffix()
	rewritten := "*2\r\n$3\r\nGET\r\n" + string(AppendBulkHeader(nil, len(miss))) + miss + "\r\n"
	for _, c := range []struct {
		in   string
		argv []string
	}{
		{string(n.Command()), []string{"snag." + n.Hex()}},
		{DiscardCommand, []string{"DISCARD"}},
		{rewritten, []string{"GET", miss}},
	} {
		frames, err := drive(strings.NewReader(c.in), -1)
		if err != io.EOF || len(frames) != 1 || strings.Join(frames[0].argv, " ") != strings.Join(c.argv, " ") {
			t.Errorf("%q: frames %+v, err %v", c.in, frames, err)
		}
	}
	for _, in := range []string{NullArray, Null, ExecWithoutMulti, string(ErrorLine("ERR", "x"))} {
		var out bytes.Buffer
		got, _, err := frameReplies(strings.NewReader(in), &out)
		if err != io.EOF || len(got) != 1 || out.String() != in {
			t.Errorf("%q: frames %d, err %v", in, len(got), err)
		}
	}
}
