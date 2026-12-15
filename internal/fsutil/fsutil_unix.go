//go:build unix

package fsutil

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// PermsEnforced reports whether Unix permission bits are meaningful.
const PermsEnforced = true

// O_NONBLOCK makes opening a FIFO return at once instead of waiting for a
// writer; the regular-file check then refuses it.
const openFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// CheckOwner fails unless fi (of path) is owned by the current user.
func CheckOwner(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: owned by uid %d, not the current user; refusing to use it", path, st.Uid)
	}
	return nil
}

// LinkCount returns fi's number of hard links, or 1 where the platform has
// no such count.
func LinkCount(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
