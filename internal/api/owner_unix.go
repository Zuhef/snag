//go:build unix

package api

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// permsEnforced reports whether Unix permission bits are meaningful.
const permsEnforced = true

// checkOwner fails unless fi (of path) is owned by the current user.
func checkOwner(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: owned by uid %d, not the current user; refusing to use it", path, st.Uid)
	}
	return nil
}
