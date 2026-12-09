//go:build !unix

package proxy

import "os"

// openCAFile opens path for reading.
func openCAFile(path string) (*os.File, error) {
	return os.Open(path)
}
