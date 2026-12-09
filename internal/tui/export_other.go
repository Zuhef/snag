//go:build !unix

package tui

import "io/fs"

// fileOwner reports no owner: there are no uids to compare.
func fileOwner(fs.FileInfo) (uid int, ok bool) { return 0, false }
