//go:build unix

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// TestMockFixtureFIFO: with a FIFO swapped in for a fixture, the commits
// that must not read it neither block nor fail, and one that changes the
// mock block is refused at once instead of waiting for a writer.
func TestMockFixtureFIFO(t *testing.T) {
	checkGoroutines(t)
	e, fc, dir := mockEngine(t)
	p := filepath.Join(dir, "a.txt")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	reads := countReads(e)
	commitsWithoutFixture(t, e, fc)
	if r := reads.Load(); r != 0 {
		t.Fatalf("%d body_file reads", r)
	}
	_, err := e.Apply(func(c *rules.Config) error { webMock(c).Routes[0].Responses[0].Status = 500; return nil })
	if f, msg := fieldErr(t, err); f != "proxies[0].mock.routes[0].responses[0].body_file" || !strings.Contains(msg, "not a regular file") {
		t.Fatalf("block edit over a FIFO: %s: %s", f, msg)
	}
}
