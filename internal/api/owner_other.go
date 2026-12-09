//go:build !unix

package api

import "io/fs"

// permsEnforced reports whether Unix permission bits are meaningful.
const permsEnforced = false

// checkOwner is a no-op where file ownership is not a Unix uid.
func checkOwner(string, fs.FileInfo) error { return nil }
