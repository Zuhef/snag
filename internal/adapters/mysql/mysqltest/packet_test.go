package mysqltest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestPacketsRoundTrip(t *testing.T) {
	big := bytes.Repeat([]byte{7}, maxFragment+5)
	wire := Packets(255, []byte("a"), nil, big)
	r := bytes.NewReader(wire)
	for i, want := range []struct {
		seq byte
		p   []byte
	}{{255, []byte("a")}, {0, nil}, {1, big}} {
		seq, p, err := ReadPacket(r)
		if err != nil || seq != want.seq || !bytes.Equal(p, want.p) {
			t.Fatalf("packet %d: seq %d, %d bytes, %v", i, seq, len(p), err)
		}
	}
	if _, _, err := ReadPacket(r); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
	// The 16 MiB payload took two fragments, so the next free id is 3.
	var b bytes.Buffer
	if next, err := WritePacket(&b, 1, big); err != nil || next != 3 {
		t.Fatalf("next seq %d, %v", next, err)
	}
}

func TestReadPacketRefusals(t *testing.T) {
	full := []byte{0xFF, 0xFF, 0xFF, 4}
	cases := map[string]struct {
		in   []byte
		want error
	}{
		"partial header":   {[]byte{1, 0}, io.ErrUnexpectedEOF},
		"short body":       {[]byte{3, 0, 0, 0, 'a'}, io.ErrUnexpectedEOF},
		"chain seq jump":   {append(append(full, make([]byte, maxFragment)...), 0, 0, 0, 9), errSequence},
		"eof inside chain": {append(full, make([]byte, maxFragment)...), io.ErrUnexpectedEOF},
	}
	for name, c := range cases {
		if _, _, err := ReadPacket(bytes.NewReader(c.in)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestReadPacketLimit(t *testing.T) {
	// A length over the limit is refused from the header, before any body
	// byte is read or allocated; chained fragments count together.
	if _, _, err := readPacket(bytes.NewReader([]byte{11, 0, 0, 0}), 10); !errors.Is(err, errTooLarge) {
		t.Fatalf("single fragment: %v, want errTooLarge", err)
	}
	in := append([]byte{0xFF, 0xFF, 0xFF, 0}, make([]byte, maxFragment)...)
	in = append(in, 4, 0, 0, 1)
	if _, _, err := readPacket(bytes.NewReader(in), maxFragment+3); !errors.Is(err, errTooLarge) {
		t.Fatalf("chain: %v, want errTooLarge", err)
	}
}

func TestBuilders(t *testing.T) {
	if got, want := OK(1, 300, StatusAutocommit, 2), []byte{0, 1, 0xFC, 0x2C, 0x01, 2, 0, 2, 0}; !bytes.Equal(got, want) {
		t.Errorf("OK % x, want % x", got, want)
	}
	if got, want := Err(1213, "40001", "x"), []byte("\xff\xbd\x04#40001x"); !bytes.Equal(got, want) {
		t.Errorf("Err % x, want % x", got, want)
	}
	if got, want := EOF(StatusMoreResults, 0), []byte{0xFE, 0, 0, 8, 0}; !bytes.Equal(got, want) {
		t.Errorf("EOF % x, want % x", got, want)
	}
	if got, want := PrepareOK(7, 2, 1), []byte{0, 7, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0}; !bytes.Equal(got, want) {
		t.Errorf("PrepareOK % x, want % x", got, want)
	}
	if got, want := TextRow("ab", ""), []byte{2, 'a', 'b', 0}; !bytes.Equal(got, want) {
		t.Errorf("TextRow % x, want % x", got, want)
	}
	col := Column("id", TypeLongLong)
	name, typ, ok := parseColumn(col)
	if !ok || name != "id" || typ != TypeLongLong {
		t.Errorf("Column round trip: %q %d %v", name, typ, ok)
	}
}

func TestParseServerError(t *testing.T) {
	e := parseErr(Err(1045, "28000", "Access denied"))
	if e.Code != 1045 || e.State != "28000" || e.Message != "Access denied" {
		t.Fatalf("%+v", e)
	}
	// A first-packet ERR has no SQLSTATE.
	e = parseErr([]byte("\xff\x10\x04Too many connections"))
	if e.Code != 1040 || e.State != "" || e.Message != "Too many connections" {
		t.Fatalf("%+v", e)
	}
	if e := parseErr([]byte{0xFF}); e.Code != 0 {
		t.Fatalf("truncated ERR: %+v", e)
	}
}

func TestScrambleKnownAnswers(t *testing.T) {
	nonce := make([]byte, 20)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	for plugin, want := range map[string]string{
		native: "b32bb3a583e1340c0a1108d58b1be49781ad8c2f",
		sha2:   "746ebe205d56a0707acb3e796e834e0dd7b1d61743b26bd5202c7a623230c7c9",
	} {
		if got, ok := scramble(plugin, "secret", nonce); !ok || hex.EncodeToString(got) != want {
			t.Errorf("%s: %x", plugin, got)
		}
		if got, ok := scramble(plugin, "", nonce); !ok || got != nil {
			t.Errorf("%s with no password: %x", plugin, got)
		}
	}
	if _, ok := scramble("auth_ed25519", "x", nonce); ok {
		t.Error("unsupported plugin accepted")
	}
}
