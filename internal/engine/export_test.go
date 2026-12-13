package engine

import (
	"os"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/safefile"
)

// ForgetFiles empties e's body_file cache, so its next commit reads every
// fixture it references, and runs mut again, before committing.
func ForgetFiles(e *Engine) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.files = nil
}

// CountFileReads makes e count its body_file reads. Call it while no
// commit runs.
func CountFileReads(e *Engine) *atomic.Int64 { return countReads(e) }

// HangFileReads makes e's body_file reads wait for release and e's wait
// for a batch last wait. Call it while no commit runs.
func HangFileReads(e *Engine, wait time.Duration) (release func()) {
	ch := make(chan struct{})
	read := e.readFile
	e.readFile = func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error) {
		<-ch
		return read(root, name, max)
	}
	e.filesWait = wait
	return func() { close(ch) }
}

// OnFileRead makes e run f before each body_file read. Call it while no
// commit runs.
func OnFileRead(e *Engine, f func()) {
	read := e.readFile
	e.readFile = func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error) {
		f()
		return read(root, name, max)
	}
}
