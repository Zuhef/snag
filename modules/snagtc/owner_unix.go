//go:build unix

package snagtc

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkOwner fails unless fi (of path) is owned by the effective user.
func checkOwner(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("snagtc: TokenEnv: %s is owned by uid %d, not the current user", path, st.Uid)
	}
	return nil
}
