//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package localca

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestConcurrentCreate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	second := make(chan error, 1)
	var once sync.Once
	crashAfter = func(s string) bool {
		if s == "temp written" {
			once.Do(func() {
				go func() { _, _, err := Create(dir, CreateOptions{}); second <- err }()
				select {
				case err := <-second:
					second <- err
				case <-time.After(200 * time.Millisecond):
				}
			})
		}
		return false
	}
	_, _, err := Create(dir, CreateOptions{})
	var err2 error
	select {
	case err2 = <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("the second Create blocked")
	}
	crashAfter = nil
	if err != nil || !errors.Is(err2, ErrExists) {
		t.Fatalf("first %v, second %v", err, err2)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}
}

// within fails the test when f has not returned after 10 s.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func TestLockHeldElsewhereDoesNotBlock(t *testing.T) {
	defer func(d time.Duration) { lockWait = d }(lockWait)
	lockWait = 300 * time.Millisecond
	state := t.TempDir()
	dir := filepath.Join(state, "ca")
	if _, _, err := Create(dir, CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// A second open file description conflicts like another process would.
	f, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	within(t, "Remove", func() {
		if _, err := Remove(dir); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.Lstat(filepath.Join(dir, "ca-key.pem")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key still on disk: %v", err)
	}
	within(t, "Create", func() {
		if _, _, err := Create(dir, CreateOptions{}); err != nil {
			t.Error(err)
		}
	})
}

func TestFIFOAsStateDirDoesNotBlock(t *testing.T) {
	state := filepath.Join(t.TempDir(), "snag")
	if err := syscall.Mkfifo(state, 0o600); err != nil {
		t.Fatal(err)
	}
	// Release an open that is stuck waiting for a writer.
	t.Cleanup(func() {
		if f, err := os.OpenFile(state, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	dir := filepath.Join(state, "ca")
	within(t, "Remove", func() {
		if _, err := Remove(dir); err == nil {
			t.Error("Remove succeeded")
		}
	})
	within(t, "Create", func() {
		if _, _, err := Create(dir, CreateOptions{}); err == nil {
			t.Error("Create succeeded")
		}
	})
}

func TestRemoveThroughASymlinkedStateDir(t *testing.T) {
	real := filepath.Join(t.TempDir(), "snag")
	if _, _, err := Create(filepath.Join(real, "ca"), CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "snag")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(filepath.Join(link, "ca")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(real, "ca")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("CA still on disk: %v", err)
	}
}
