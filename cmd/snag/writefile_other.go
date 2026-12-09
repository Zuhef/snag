//go:build !unix

package main

import (
	"io/fs"
	"os"
)

// openInPlace opens path, which exists and is not a regular file, for
// writing in place. File type and owner checks are Unix-only.
func openInPlace(path string, _ int) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
}

// fileOwner reports no owner: there are no uids to compare.
func fileOwner(fs.FileInfo) (uid int, ok bool) { return 0, false }
