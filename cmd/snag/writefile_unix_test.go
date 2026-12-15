//go:build unix

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// otherUID is a uid that is not the current user's, so that files the test
// creates look as if another local user had planted them.
func otherUID() int { return os.Geteuid() + 1 }

// mkfifo creates a FIFO at path, writable by everyone as a planted one
// would be.
func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o622); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := os.Chmod(path, 0o622); err != nil {
		t.Fatal(err)
	}
}

// writeNoHang runs writeFileAtomicAs and fails the test if it blocks. A
// blocked open of fifo is released by opening its read end.
func writeNoHang(t *testing.T, fifo string, data []byte, euid int) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- writeFileAtomicAs(fifo, data, 0o600, euid) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			go func() { _, _ = io.Copy(io.Discard, r); r.Close() }()
		}
		<-done
		t.Fatalf("writing %s blocked waiting for a FIFO reader", fifo)
		return nil
	}
}

// TestWriteFileAtomicFIFO checks the FIFO cases of an existing non-regular
// path: a FIFO another user planted never receives the data, whether or
// not someone is reading it; a FIFO without a reader is an error instead
// of a hang; the user's own FIFO with a reader gets the whole payload.
func TestWriteFileAtomicFIFO(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("Authorization: Bearer SUPER-SECRET-UPSTREAM-TOKEN\n")

	t.Run("foreign-with-reader", func(t *testing.T) {
		fifo := filepath.Join(dir, "planted.yaml")
		mkfifo(t, fifo)
		r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		err = writeNoHang(t, fifo, secret, otherUID())
		if err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("write into another user's FIFO: err %v, want a refusal", err)
		}
		buf := make([]byte, 256)
		if n, _ := r.Read(buf); n != 0 {
			t.Errorf("the planted FIFO's reader got %q", buf[:n])
		}
	})

	t.Run("foreign-no-reader", func(t *testing.T) {
		fifo := filepath.Join(dir, "planted-idle.yaml")
		mkfifo(t, fifo)
		err := writeNoHang(t, fifo, secret, otherUID())
		if err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("write into another user's FIFO without a reader: err %v, want a refusal", err)
		}
	})

	t.Run("own-no-reader", func(t *testing.T) {
		fifo := filepath.Join(dir, "mine-idle.yaml")
		mkfifo(t, fifo)
		err := writeNoHang(t, fifo, secret, os.Geteuid())
		if err == nil || !strings.Contains(err.Error(), "no reader") {
			t.Errorf("write into a FIFO without a reader: err %v, want a no-reader error", err)
		}
	})

	t.Run("own-with-reader", func(t *testing.T) {
		fifo := filepath.Join(dir, "mine.yaml")
		mkfifo(t, fifo)
		r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		// Hold a write end open so that the reader never sees EOF
		// before writeFileAtomic has connected.
		hold, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Close()
		// More than a pipe buffer, so that the write has to wait for
		// the reader (a non-blocking write would fail with EAGAIN).
		big := bytes.Repeat([]byte("0123456789abcdef"), 1<<15)
		got := make(chan []byte, 1)
		go func() {
			buf := make([]byte, len(big))
			n, _ := io.ReadFull(r, buf)
			got <- buf[:n]
		}()
		if err := writeNoHang(t, fifo, big, os.Geteuid()); err != nil {
			t.Fatalf("write into own FIFO: %v", err)
		}
		if b := <-got; !bytes.Equal(b, big) {
			t.Errorf("reader got %d bytes, want %d", len(b), len(big))
		}
	})
}

// TestWriteFileAtomicDevFD checks that a /dev/fd path (as /dev/stdout or a
// process substitution such as >(jq .) gives) is still written in place.
func TestWriteFileAtomicDevFD(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/fd reopening semantics differ")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	path := fmt.Sprintf("/dev/fd/%d", w.Fd())
	if _, err := os.Lstat(path); err != nil {
		t.Skip(err)
	}
	big := bytes.Repeat([]byte("report "), 1<<15)
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(big))
		n, _ := io.ReadFull(r, buf)
		got <- buf[:n]
	}()
	if err := writeFileAtomicAs(path, big, 0o644, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, big) {
		t.Errorf("reader got %d bytes, want %d", len(b), len(big))
	}
	if err := writeFileAtomicAs(os.DevNull, big, 0o644, os.Geteuid()); err != nil {
		t.Errorf("write to %s: %v", os.DevNull, err)
	}
}

// TestWriteFileAtomicForeignLink checks that a symbolic link to another
// user's regular file is not written through.
func TestWriteFileAtomicForeignLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "theirs.txt")
	if err := os.WriteFile(target, []byte("theirs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "export.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomicAs(link, []byte("secret\n"), 0o600, otherUID()); err == nil {
		t.Error("write through a link to another user's file succeeded")
	}
	if b, _ := os.ReadFile(target); string(b) != "theirs\n" {
		t.Errorf("target now holds %q", b)
	}
}

// TestWriteFileAtomicForeignMode checks that replacing a file another user
// owns does not copy its permission bits: a 0666 file planted in a shared
// directory must not leave the replacement world-readable.
func TestWriteFileAtomicForeignMode(t *testing.T) {
	setUmask(t, 0o022)
	dir := t.TempDir()
	planted := filepath.Join(dir, "out.yaml")
	if err := os.WriteFile(planted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(planted, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomicAs(planted, []byte("secret\n"), 0o600, otherUID()); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, planted); m != 0o600 {
		t.Errorf("replaced another user's 0666 file with mode %v, want 0600", m)
	}
	// The user's own file keeps its mode, as before.
	if err := writeFileAtomicAs(planted, []byte("again\n"), 0o644, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	if m := fileMode(t, planted); m != 0o600 {
		t.Errorf("own 0600 file replaced with mode %v", m)
	}
}

// TestWriteFileAtomicFromInPlaceFailure checks that a failing writer is
// an error also for a target reached through a link, and leaves the
// target as it was.
func TestWriteFileAtomicFromInPlaceFailure(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := writeFileAtomicFrom(link, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v, want %v", err, boom)
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatalf("target now holds %q", b)
	}
}

// TestWriteFileAtomicLinkNoTempDir checks that content already in memory
// is written through a link without a temporary directory, and that a
// streamed write that cannot stage leaves the file as it was.
func TestWriteFileAtomicLinkNoTempDir(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))
	if err := writeFileAtomic(link, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new" {
		t.Fatalf("target holds %q", b)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link replaced: %v %v", fi, err)
	}
	err := writeFileAtomicFrom(link, 0o600, func(w io.Writer) error { _, err := w.Write([]byte("streamed")); return err })
	if b, _ := os.ReadFile(target); err != nil && string(b) != "new" {
		t.Fatalf("a failed stage touched the target: %q", b)
	}
}

// writeRegularFileAtomic refuses a link or FIFO without opening it, and a
// link swapped in after its check is replaced by the rename, not written
// through.
func TestWriteRegularFileAtomicNeverFollows(t *testing.T) {
	dir := t.TempDir()
	target, link, fifo := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, fifo)
	for _, p := range []string{link, fifo} {
		done := make(chan error, 1)
		go func() { done <- writeRegularFileAtomic(p, []byte("new"), 0o644) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s: %v", p, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: blocked", p)
		}
	}
	// The path was a regular file when checked and is a link by the time
	// the temporary file is renamed over it.
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(out, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, out); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(out, fi, 0o644, os.Geteuid(), func(w io.Writer) error { _, err := w.Write([]byte("new")); return err }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("link target changed: %q", b)
	}
	if fi, err := os.Lstat(out); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("out is not a regular file: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(out); string(b) != "new" {
		t.Errorf("out holds %q", b)
	}
}
