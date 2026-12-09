//go:build !unix

package events

import (
	"io/fs"
	"os"
)

// openLogFile opens path for appending. Symlink, file type and owner
// checks are Unix-only.
func openLogFile(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}
