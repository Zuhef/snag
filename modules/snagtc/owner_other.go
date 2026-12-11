//go:build !unix

package snagtc

import "io/fs"

// checkOwner is a no-op where file ownership is not a Unix uid.
func checkOwner(string, fs.FileInfo) error { return nil }
