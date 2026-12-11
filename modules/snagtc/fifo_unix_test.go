//go:build unix

package snagtc

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFIFOIsRefusedWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 2)
	go func() { _, err := setupOf(t, WithConfigFile(p)); done <- err }()
	go func() { _, err := setupOf(t, WithAsset(p, "x.json")); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("err = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("reading a FIFO blocked")
		}
	}
}
