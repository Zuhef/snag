package mysqltest

import (
	"bufio"
	"bytes"
	"testing"
)

// FuzzParsers feeds arbitrary bytes to every parser that reads peer data:
// none may panic, and the result reader stays within its bounds.
func FuzzParsers(f *testing.F) {
	f.Add(Packets(1, []byte{1}, Column("n", TypeLongLong), TextRow("1"), OKTerm(0, 0)))
	f.Add(Packets(1, []byte{1}, Column("n", TypeLongLong), EOF(0, 0), TextRow("1"), EOF(StatusMoreResults, 0), OK(0, 0, 0, 0)))
	f.Add(Packets(1, OK(1, 2, StatusMoreResults, 0), Err(1064, "42000", "x")))
	f.Add(Packets(0, []byte("\x0a8.0.46\x00\x01\x00\x00\x00abcdefgh\x00\xff\xff\xff\x02\x00\xff\xdf\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00ijklmnopqrst\x00caching_sha2_password\x00")))
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 0 {
			parseGreeting(in)
		}
		parseResponse(in)
		parseColumn(in)
		parseErr(in)
		lenencString(in)
		readPacket(bytes.NewReader(in), 1<<10)
		for _, caps := range []uint32{DefaultCaps, DefaultCaps &^ CapDeprecateEOF} {
			c := &Client{br: bufio.NewReader(bytes.NewReader(in)), Caps: caps, seq: 1}
			res, err := c.readResult()
			if err == nil && res == nil {
				t.Fatal("no result and no error")
			}
		}
	})
}
