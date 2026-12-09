//go:build unix

package events

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// assertUntouched fails unless path still has mode perm and content want.
func assertUntouched(t *testing.T, path string, perm os.FileMode, want string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != perm {
		t.Fatalf("%s: mode %o, want %o", path, fi.Mode().Perm(), perm)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Fatalf("%s: content %q, want %q", path, b, want)
	}
}

func TestFileSinkRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "rc")
	if err := os.WriteFile(victim, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "events.jsonl")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	b, err := NewBus(Options{File: link})
	if err == nil {
		b.Publish(Event{Kind: KindError, Detail: "$(touch${IFS}MARK)"})
		_ = b.Close()
		t.Fatal("NewBus followed a symlink at log.file")
	}
	if !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("error %q does not mention the symlink", err)
	}
	assertUntouched(t, victim, 0o644, "orig\n")

	// A dangling symlink must not create its target either.
	missing := filepath.Join(dir, "created-through-link")
	dangling := filepath.Join(dir, "dangling.jsonl")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if b, err := NewBus(Options{File: dangling}); err == nil {
		_ = b.Close()
		t.Fatal("NewBus followed a dangling symlink at log.file")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("symlink target was created: %v", err)
	}
}

// newBusTimeout runs NewBus with a deadline, so that a FIFO open that
// blocks fails the test instead of hanging it. release unblocks a stuck
// NewBus (by opening a reader) during cleanup.
func newBusTimeout(t *testing.T, opts Options, release func()) (*Bus, error) {
	t.Helper()
	type res struct {
		b   *Bus
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := NewBus(opts)
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-time.After(3 * time.Second):
		release()
		if r := <-ch; r.b != nil {
			_ = r.b.Close()
		}
		t.Fatal("NewBus blocked on log.file")
		return nil, nil
	}
}

func TestFileSinkRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "events.jsonl")
	if err := syscall.Mkfifo(fifo, 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	openReader := func() *os.File {
		r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// No reader: NewBus must fail at once, not block until one appears.
	var stuck *os.File
	b, err := newBusTimeout(t, Options{File: fifo}, func() { stuck = openReader() })
	if stuck != nil {
		defer stuck.Close()
	}
	if err == nil {
		_ = b.Close()
		t.Fatal("NewBus accepted a FIFO without a reader")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("error %q does not name the file type", err)
	}

	// With a reader (another user's `cat`): the event stream must not
	// reach it.
	r := openReader()
	defer r.Close()
	b, err = newBusTimeout(t, Options{File: fifo}, func() {})
	if err == nil {
		b.Publish(Event{Kind: KindPass, Path: "/secret"})
		_ = b.Close()
		t.Fatal("NewBus accepted a FIFO with a reader")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("error %q does not name the file type", err)
	}
}

func TestFileSinkRefusesHardLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "events.jsonl")
	if err := os.Link(victim, link); err != nil {
		t.Skipf("link: %v", err)
	}
	if b, err := NewBus(Options{File: link}); err == nil {
		_ = b.Close()
		t.Fatal("NewBus accepted a file with more than one hard link")
	} else if !strings.Contains(err.Error(), "hard link") {
		t.Errorf("error %q does not mention hard links", err)
	}
	assertUntouched(t, victim, 0o644, "orig\n")
}

func TestCheckLogFileOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLogFile(path, fi, os.Geteuid()); err != nil {
		t.Fatalf("own file refused: %v", err)
	}
	if err := checkLogFile(path, fi, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("file of another uid: err %v", err)
	}
}

func TestFileSinkRefusesForeignOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Skipf("chown: %v", err)
	}
	if b, err := NewBus(Options{File: path}); err == nil {
		_ = b.Close()
		t.Fatal("NewBus accepted a log file owned by another user")
	}
	assertUntouched(t, path, 0o644, "orig\n")
}
