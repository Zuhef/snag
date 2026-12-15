//go:build !unix

package fsutil

import (
	"io/fs"
	"os"
)

// PermsEnforced reports whether Unix permission bits are meaningful.
const PermsEnforced = false

const openFlags = os.O_RDONLY

// CheckOwner is a no-op where file ownership is not a Unix uid.
func CheckOwner(string, fs.FileInfo) error { return nil }

// LinkCount returns 1: this platform has no hard-link count.
func LinkCount(fs.FileInfo) uint64 { return 1 }
