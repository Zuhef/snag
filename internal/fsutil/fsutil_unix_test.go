//go:build unix

package fsutil

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("data"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // umask may have cleared bits
		t.Fatal(err)
	}
	return p
}

func TestOpenNoFollowRegularRefuses(t *testing.T) {
	p := writeFile(t, 0o600)
	link := filepath.Join(filepath.Dir(p), "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenNoFollowRegular(link, 64, false); err == nil {
		t.Error("symlink accepted")
	}
	hard := filepath.Join(filepath.Dir(p), "hard")
	if err := os.Link(p, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenNoFollowRegular(p, 64, false); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Errorf("nlink 2: %v", err)
	}

	open := writeFile(t, 0o644)
	if _, err := OpenNoFollowRegular(open, 64, false); err != nil {
		t.Errorf("0644 not private: %v", err)
	}
	_, err := OpenNoFollowRegular(open, 64, true)
	if err == nil || !strings.Contains(err.Error(), "permissions 0644 allow group or others to read; fix with chmod 600") {
		t.Errorf("0644 private: %v", err)
	}
	if _, err := OpenNoFollowRegular(writeFile(t, 0o640), 64, true); err == nil {
		t.Error("0640 private accepted")
	}

	if os.Getuid() == 0 {
		other := writeFile(t, 0o600)
		if err := os.Chown(other, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenNoFollowRegular(other, 64, false); err == nil || !strings.Contains(err.Error(), "not the current user") {
			t.Errorf("other owner: %v", err)
		}
	}
}

// Opening a FIFO without O_NONBLOCK would wait for a writer forever.
func TestOpenNoFollowRegularFIFODoesNotBlock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := OpenNoFollowRegular(p, 64, true)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("fifo: %v", err)
		}
	case <-time.After(5 * time.Second):
		// Unblock the stuck open so the goroutine exits.
		if w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("opening a FIFO blocked")
	}
}

// Root can open a file of mode 0000, so the result must not depend on the
// uid: the owner-read check runs on the metadata.
func TestPrivateFileMustBeOwnerReadable(t *testing.T) {
	for _, mode := range []os.FileMode{0o000, 0o200} {
		p := writeFile(t, mode)
		want := p + ": not readable by its owner; fix with chmod 600"
		if _, err := OpenNoFollowRegular(p, 64, true); err == nil || err.Error() != want {
			t.Errorf("%04o open: %v", mode, err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckFile(p, fi, 64, true); err == nil || err.Error() != want {
			t.Errorf("%04o check: %v", mode, err)
		}
	}
	// Only a process that can read mode 0000 files (root with CAP_DAC_OVERRIDE)
	// checks that a non-private 0000 file still opens.
	if p := writeFile(t, 0o000); canOpen(p) {
		if _, err := OpenNoFollowRegular(p, 64, false); err != nil {
			t.Errorf("0000 not private, readable by this process: %v", err)
		}
	}
}

func TestSymlinkMessage(t *testing.T) {
	p := writeFile(t, 0o600)
	link := filepath.Join(filepath.Dir(p), "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	want := link + ": is a symlink; refusing to use it"
	if _, err := OpenNoFollowRegular(link, 64, true); err == nil || err.Error() != want {
		t.Errorf("open: %v", err)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(link, fi, 64, true); err == nil || err.Error() != want {
		t.Errorf("check: %v", err)
	}
}

func canOpen(p string) bool {
	f, err := os.Open(p)
	if err == nil {
		f.Close()
	}
	return err == nil
}
