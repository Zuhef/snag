//go:build unix

package proxy

import (
	"os"
	"syscall"
)

// openCAFile opens path for reading with O_NONBLOCK, so that opening a
// FIFO without a writer fails the regular-file check in loadCAFile
// instead of blocking. Reads of a regular file are unaffected by the flag.
func openCAFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
