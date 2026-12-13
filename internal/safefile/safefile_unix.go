//go:build unix

package safefile

import (
	"os"
	"syscall"
)

// O_NONBLOCK makes opening a FIFO return at once instead of waiting for a
// writer; the regular-file check then refuses it.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC

func fileID(fi os.FileInfo) FileID {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}
	}
	return FileID{}
}

func worldWritable(fi os.FileInfo) bool { return fi.Mode().Perm()&0o002 != 0 }
