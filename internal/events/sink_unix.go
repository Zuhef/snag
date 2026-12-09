//go:build unix

package events

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openLogFile opens path for appending without following a symbolic link
// at its last component and without blocking on a FIFO, then checks the
// opened file (not the path, so it cannot be swapped in between) with
// checkLogFile.
func openLogFile(path string) (*os.File, fs.FileInfo, error) {
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|
			syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		// O_NOFOLLOW fails with ELOOP (EMLINK on FreeBSD) on a symlink.
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("%s is a symbolic link; refusing to follow it", path)
			}
		}
		// ENXIO: a FIFO without a reader, or a socket.
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&(fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return nil, nil, fmt.Errorf("%s is not a regular file (%s); refusing to use it", path, fi.Mode().Type())
		}
		return nil, nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// Writes are ordinary blocking writes; O_NONBLOCK only kept the open
	// from waiting for a FIFO reader.
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err == nil {
		err = checkLogFile(path, fi, os.Geteuid())
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// checkLogFile accepts os.DevNull, or a regular file owned by euid with a
// single hard link. Anything else at log.file (a FIFO, socket or device,
// another user's file, a hard link to some other file) was most likely
// planted in a shared directory to read, redirect or block the event log.
func checkLogFile(path string, fi fs.FileInfo, euid int) error {
	if dn, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, dn) {
		return nil
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s); refusing to use it", path, fi.Mode().Type())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != euid {
		return fmt.Errorf("%s is owned by uid %d, not the current user; refusing to use it", path, st.Uid)
	}
	if n := uint64(st.Nlink); n > 1 {
		return fmt.Errorf("%s has %d hard links; refusing to use it", path, n)
	}
	return nil
}
