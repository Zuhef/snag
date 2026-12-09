package tui

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// defaultExportPath is offered when the user exports the configuration.
const defaultExportPath = "./snag-export.yaml"

// writeExport writes doc to path atomically: it writes a temporary file in
// the same directory, syncs it and renames it over path. A new file gets
// mode 0600, because the configuration can hold secrets (set_headers
// values, for example); replacing an existing file keeps that file's
// permission bits. It refuses to write through a symbolic link or over
// anything but a regular file. rename replaces the directory entry itself,
// so a link planted after the check is replaced, never followed.
func writeExport(path string, doc []byte) (err error) {
	if path == "" {
		return errors.New("no file name given")
	}
	path = filepath.Clean(path)
	var (
		replace bool        // path exists and is replaced
		keep    fs.FileMode // permission bits of the file being replaced
	)
	if fi, err := os.Lstat(path); err == nil {
		replace, keep = true, fi.Mode().Perm()
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a symbolic link; refusing to follow it", path)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("%s exists and is not a regular file", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".snag-export-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	// os.CreateTemp creates the file with mode 0600.
	if replace {
		if err = f.Chmod(keep); err != nil {
			return err
		}
	}
	if _, err = f.Write(doc); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
