//go:build !unix

package safefile

import "os"

const openFlags = os.O_RDONLY

func fileID(os.FileInfo) FileID { return FileID{} }

// Windows reports every writable directory as mode 0o777, so there is no
// world-writable bit to check.
func worldWritable(os.FileInfo) bool { return false }
