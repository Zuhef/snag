package otel

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf8"
)

// response builds an ExportTraceServiceResponse by hand.
func response(rejected uint64, msg string, extra ...byte) []byte {
	var b []byte
	m := beginMsg(&b, 1)
	b = appendVarintField(b, 1, rejected)
	b = appendTag(b, 2, wireLen) // raw bytes: appendString would fix bad UTF-8
	b = append(binary.AppendUvarint(b, uint64(len(msg))), msg...)
	endMsg(&b, m)
	return append(b, extra...)
}

// padResponse returns response(3, "x") followed by an unknown
// length-delimited field that brings it to exactly n bytes.
func padResponse(n int) []byte {
	b := response(3, "x")
	pad := n - len(b) - 1 - 3 // tag, and a 3-byte length for any pad near 64 KiB
	b = appendBytes(b, 7, make([]byte, pad))
	if len(b) != n {
		panic("padResponse: wrong size")
	}
	return b
}

func TestDecodePartialSuccess(t *testing.T) {
	long := "a" + strings.Repeat("é", 128) // 257 bytes
	for _, c := range []struct {
		name     string
		in       []byte
		rejected int64
		msg      string
		ok       bool
	}{
		{"full success", nil, 0, "", true},
		{"empty partial_success", []byte{0x0a, 0}, 0, "", true},
		{"partial", response(3, "dropped 3 spans"), 3, "dropped 3 spans", true},
		{"negative", response(1<<64-1, ""), -1, "", true},
		{"invalid UTF-8", response(1, "a\xff\xfeb"), 1, "a\uFFFDb", true},
		{"message of 256 bytes", response(0, long[:255]+"z"), 0, long[:255] + "z", true},
		{"message cut at a rune", response(0, long), 0, long[:255], true},
		{"rune across byte 256 dropped", response(0, strings.Repeat("a", 253)+"\U0001F600zz"), 0, strings.Repeat("a", 253), true},
		{"invalid run past byte 256", response(0, strings.Repeat("a", 254)+"\xff\xfe"), 0, strings.Repeat("a", 254), true},
		{"U+FFFD in the input kept", response(0, "a\uFFFD\xffb"), 0, "a\uFFFD\uFFFDb", true},
		{"unknown fields skipped", response(2, "m", 0x10, 0x05, 0x1d, 1, 2, 3, 4, 0x21, 1, 2, 3, 4, 5, 6, 7, 8, 0x2a, 1, 'x'), 2, "m", true},
		{"last value wins", append(response(1, "a"), response(2, "b")...), 2, "b", true},
		{"group", []byte{0x0b}, 0, "", false},
		{"bad wire type", []byte{0x0f}, 0, "", false},
		{"field 0", []byte{0x02, 0}, 0, "", false},
		{"truncated length", []byte{0x0a, 5, 1}, 0, "", false},
		{"truncated varint", []byte{0x0a, 2, 0x08, 0x80}, 0, "", false},
		{"11-byte varint", append([]byte{0x0a, 12, 0x08}, bytes.Repeat([]byte{0x80}, 10)...), 0, "", false},
		{"malformed inside", []byte{0x0a, 1, 0x0b}, 0, "", false},
		{"field number over 2^29-1", []byte{0x80, 0x80, 0x80, 0x80, 0x10, 0}, 0, "", false},
		{"error_message as a varint skipped", []byte{0x0a, 5, 0x12, 1, 'a', 0x10, 7}, 0, "a", true},
		{"64 KiB", padResponse(MaxResponseBytes), 3, "x", true},
		{"over 64 KiB", padResponse(MaxResponseBytes + 1), 0, "", false},
	} {
		rejected, msg, ok := decodePartialSuccess(c.in)
		if rejected != c.rejected || msg != c.msg || ok != c.ok {
			t.Errorf("%s: (%d, %q, %v), want (%d, %q, %v)", c.name, rejected, msg, ok, c.rejected, c.msg, c.ok)
		}
	}
}

// The message is built in a fixed buffer: one allocation, whatever the
// input.
func TestDecodePartialSuccessAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	for _, m := range []string{strings.Repeat("\xffa", 128), strings.Repeat("\xff", 256), strings.Repeat("a", 256), strings.Repeat("\xffa", 1000)} {
		b := response(1, m)
		if n := testing.AllocsPerRun(100, func() { decodePartialSuccess(b) }); n > 1 {
			t.Errorf("%.20q: %v allocations", m, n)
		}
	}
}

func FuzzExporterResponse(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(response(3, "dropped"))
	f.Add(response(1, "a\xffb", 0x10, 0x05))
	f.Add([]byte{0x0a, 12, 0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, msg, ok := decodePartialSuccess(b)
		if !ok && msg != "" {
			t.Fatal("message without ok")
		}
		if len(msg) > maxMessageBytes || !utf8.ValidString(msg) {
			t.Fatalf("message %q", msg)
		}
		if ok && len(b) > MaxResponseBytes {
			t.Fatal("oversized input accepted")
		}
		// clipUTF8 is strings.ToValidUTF8 cut at the last rune that fits.
		clean, clip := strings.ToValidUTF8(string(b), "\uFFFD"), clipUTF8(b)
		if !strings.HasPrefix(clean, clip) || clip != clean && len(clip)+utf8.UTFMax <= maxMessageBytes {
			t.Fatalf("clipUTF8(%q) = %q, ToValidUTF8 gives %q", b, clip, clean)
		}
	})
}
