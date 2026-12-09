package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/zuhef/snag/internal/events"
)

// hostile holds DEL, 8-bit CSI/OSC/ST introducers, a bidi override and a
// non-BMP format character (U+E0001, LANGUAGE TAG), mixed with characters
// that must stay as they are.
const hostile = "/x\u009d0;PWNED\u009c\u009b2J\u007f\u202e é 日本 😀 \U000E0001\u0007"

// assertTerminalSafe fails if out holds a raw control or format character
// other than the newline and spaces of indentation.
func assertTerminalSafe(t *testing.T, out []byte) {
	t.Helper()
	for i, r := range string(out) {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("raw %U at byte %d in %q", r, i, out)
		}
	}
}

func TestWriteJSONEscapesTerminalControls(t *testing.T) {
	type doc struct {
		Path string            `json:"path"`
		Tags map[string]string `json:"tags"`
	}
	in := doc{Path: hostile, Tags: map[string]string{hostile: hostile}}
	var buf bytes.Buffer
	if err := writeJSON(&buf, in); err != nil {
		t.Fatal(err)
	}
	assertTerminalSafe(t, buf.Bytes())
	for _, want := range []string{`\u009d`, `\u009c`, `\u009b`, `\u007f`, `\u202e`, `\udb40\udc01`, `\u0007`, "é 日本 😀"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output lacks %q: %s", want, buf.String())
		}
	}
	var got doc
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the value:\n got %+v\nwant %+v", got, in)
	}
	if !strings.HasPrefix(buf.String(), "{\n  \"path\"") || !strings.HasSuffix(buf.String(), "}\n") {
		t.Fatalf("indentation or trailing newline changed: %q", buf.String())
	}
}

func TestPrintEventJSONEscapesTerminalControls(t *testing.T) {
	e := &events.Event{Proxy: hostile, Rule: hostile, Path: hostile, Detail: hostile}
	var buf bytes.Buffer
	if err := printEvent(&buf, e, true); err != nil {
		t.Fatal(err)
	}
	assertTerminalSafe(t, buf.Bytes())
	if n := strings.Count(buf.String(), "\n"); n != 1 || !strings.HasSuffix(buf.String(), "\n") {
		t.Fatalf("want one JSON line, got %q", buf.String())
	}
	var got events.Event
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Proxy != hostile || got.Rule != hostile || got.Path != hostile || got.Detail != hostile {
		t.Fatalf("round trip changed the event: %+v", got)
	}
}

func TestEscapeJSONControlsInvalidUTF8(t *testing.T) {
	// The encoders never produce invalid UTF-8, but the helper must not
	// mangle such bytes if it ever sees them.
	in := []byte("\"a\xffb\xc2\"")
	if got := escapeJSONControls(in); !bytes.Equal(got, in) {
		t.Fatalf("got %q, want %q", got, in)
	}
	plain := []byte(`{"a":"b"}`)
	if got := escapeJSONControls(plain); &got[0] != &plain[0] {
		t.Fatal("clean input was copied")
	}
}
