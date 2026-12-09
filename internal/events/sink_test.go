package events

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readJSONL(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		dec := json.NewDecoder(strings.NewReader(sc.Text()))
		dec.DisallowUnknownFields()
		var e Event
		if err := dec.Decode(&e); err != nil {
			t.Fatalf("invalid JSON line %q: %v", sc.Text(), err)
		}
		if dec.More() {
			t.Fatalf("more than one value on line %q", sc.Text())
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFileSink(t *testing.T) {
	check := goroutineBaseline(t)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	b, err := NewBus(Options{File: path})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("mode %o, want 600", perm)
		}
	}
	const n = 500
	for i := 0; i < n; i++ {
		b.Publish(Event{Kind: KindFault, Proxy: "p", ReqID: uint64(i + 1), Rule: "r", Action: "abort",
			Detail: "line\nbreak \"quoted\" ✓", Applied: []Applied{{Rule: "r", Action: "abort"}},
			Body: &BodyDiff{Before: "{}", After: "{\"a\":1}"}})
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	check()
	got := readJSONL(t, path)
	if len(got) != n {
		t.Fatalf("%d lines, want %d (sink dropped %d)", len(got), n, b.Stats().SinkDropped)
	}
	for i, e := range got {
		if e.Seq != uint64(i+1) || e.Detail != "line break \"quoted\" ✓" || e.Body == nil || len(e.Applied) != 1 {
			t.Fatalf("line %d: %+v", i, e)
		}
	}

	// Reopening appends rather than truncating.
	b2, err := NewBus(Options{File: path})
	if err != nil {
		t.Fatal(err)
	}
	b2.Publish(Event{Kind: KindConfig, Detail: "second run"})
	if err := b2.Close(); err != nil {
		t.Fatal(err)
	}
	got = readJSONL(t, path)
	if len(got) != n+1 || got[n].Detail != "second run" || got[n].Seq != 1 {
		t.Fatalf("append: %d lines, last %+v", len(got), got[len(got)-1])
	}
}

func TestFileSinkNarrowsExistingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := NewBus(Options{File: path})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode %o, want 600", perm)
	}
}

func TestFileSinkDevNull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	b, err := NewBus(Options{File: os.DevNull})
	if err != nil {
		t.Fatalf("NewBus(/dev/null): %v", err)
	}
	b.Publish(Event{Kind: KindPass})
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileSinkOpenError(t *testing.T) {
	_, err := NewBus(Options{File: filepath.Join(t.TempDir(), "missing-dir", "e.jsonl")})
	if err == nil {
		t.Fatal("expected error for unopenable file")
	}
}

func TestFileSinkDropsWhenFull(t *testing.T) {
	check := goroutineBaseline(t)
	dir := t.TempDir()
	// Build the sink by hand with a tiny queue and a stalled writer so the
	// drop path is exercised deterministically.
	f, err := os.CreateTemp(dir, "sink")
	if err != nil {
		t.Fatal(err)
	}
	s := &fileSink{f: f, q: make(chan Event, 4), done: make(chan struct{})}
	for i := 0; i < 10; i++ {
		s.enqueue(Event{Seq: uint64(i + 1)})
	}
	if d := s.dropped.Load(); d != 6 {
		t.Fatalf("dropped %d, want 6", d)
	}
	go s.run()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if got := readJSONL(t, f.Name()); len(got) != 4 || got[3].Seq != 4 {
		t.Fatalf("got %d lines", len(got))
	}
	check()
}

func TestFileSinkWriteErrorsCounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a read-only descriptor")
	}
	path := filepath.Join(t.TempDir(), "ro")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // read-only: every write fails
	if err != nil {
		t.Fatal(err)
	}
	s := &fileSink{f: f, q: make(chan Event, 8), done: make(chan struct{})}
	go s.run()
	s.enqueue(Event{Seq: 1})
	s.enqueue(Event{Seq: 2})
	if err := s.close(); err == nil {
		t.Fatal("expected write error from close")
	}
	if s.errors.Load() == 0 {
		t.Fatal("write errors not counted")
	}
}
