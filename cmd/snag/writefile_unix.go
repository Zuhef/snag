//go:build unix

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openInPlace opens path, which exists and is not a regular file (a device,
// a FIFO, or a symbolic link such as /dev/stdout), for writing in place. It
// never waits for a FIFO reader, and it checks the file it opened (not the
// path, so nothing can be swapped in between) with checkInPlace before
// anything is written. A regular file reached through a link is truncated
// only after that check.
func openInPlace(path string, euid int) (*os.File, error) {
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		// ENXIO: a FIFO without a reader, or a socket.
		if errors.Is(err, syscall.ENXIO) {
			if fi, serr := os.Stat(path); serr == nil && fi.Mode()&fs.ModeNamedPipe != 0 {
				if uid, ok := fileOwner(fi); ok && uid != euid {
					return nil, fmt.Errorf("%s is owned by uid %d, not the current user; refusing to write to it", path, uid)
				}
				return nil, fmt.Errorf("%s is a FIFO with no reader; start the reader first", path)
			}
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// Writes are ordinary blocking writes; O_NONBLOCK only kept the open
	// from waiting for a FIFO reader.
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err == nil {
		err = checkInPlace(path, fi, euid)
	}
	if err == nil && fi.Mode().IsRegular() {
		err = f.Truncate(0)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// checkInPlace accepts a device (such as /dev/null or a terminal), the file
// the process's own stdout or stderr refers to, and a FIFO, pipe or regular
// file owned by euid. Anything else, in particular a FIFO or file of
// another user, was most likely planted in a shared directory to read what
// snag writes (an exported configuration is unredacted).
func checkInPlace(path string, fi fs.FileInfo, euid int) error {
	if fi.Mode()&fs.ModeDevice != 0 {
		return nil
	}
	for _, std := range []*os.File{os.Stdout, os.Stderr} {
		if sfi, err := std.Stat(); err == nil && os.SameFile(fi, sfi) {
			return nil
		}
	}
	if fi.Mode()&fs.ModeNamedPipe == 0 && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file, FIFO or device (%s); refusing to write to it", path, fi.Mode().Type())
	}
	if uid, ok := fileOwner(fi); ok && uid != euid {
		return fmt.Errorf("%s is owned by uid %d, not the current user; refusing to write to it", path, uid)
	}
	return nil
}

// fileOwner returns the uid that owns fi.
func fileOwner(fi fs.FileInfo) (uid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
