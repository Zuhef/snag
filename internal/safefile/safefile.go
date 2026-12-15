// Package safefile reads files confined to a directory root chosen at
// process start: never through an absolute or escaping path or symlink,
// never from a device or FIFO, and never more than a size cap.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FileID identifies the content a read returned, so a caller can tell
// whether a file changed since.
type FileID struct {
	Dev, Ino uint64 // zero where the platform has no inode numbers
	Size     int64
	MtimeNs  int64
}

// ReadConfined reads name, a path relative to root, refusing anything but
// a regular file of at most max bytes. A file that grows past max during
// the read fails too.
func ReadConfined(root *os.Root, name string, max int64) ([]byte, FileID, error) {
	f, err := root.OpenFile(name, openFlags, 0)
	if err != nil {
		return nil, FileID{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, FileID{}, relative(name, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, FileID{}, fmt.Errorf("%s: not a regular file", name)
	}
	if fi.Size() > max {
		return nil, FileID{}, fmt.Errorf("%s: larger than %d bytes", name, max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, FileID{}, relative(name, err)
	}
	if int64(len(b)) > max {
		return nil, FileID{}, fmt.Errorf("%s: larger than %d bytes", name, max)
	}
	return b, IDOf(fi), nil
}

// IDOf returns the FileID of the file fi describes.
func IDOf(fi os.FileInfo) FileID {
	id := fileID(fi)
	id.Size, id.MtimeNs = fi.Size(), fi.ModTime().UnixNano()
	return id
}

// relative names name in err instead of the absolute path an opened file
// reports, so errors never show where the root is.
func relative(name string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return &fs.PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

// ResolveRoot picks and opens the files root: explicit when set, else the
// directory "snag-files" next to configPath if it exists, else none (a nil
// root and no error). configPath "" or "-" has no directory. The chosen
// directory must not be a symlink itself, world-writable, "/", the home
// directory or an ancestor of it. The returned path is the resolved one.
func ResolveRoot(explicit, configPath string) (*os.Root, string, error) {
	dir := explicit
	if dir == "" {
		if configPath == "" || configPath == "-" {
			return nil, "", nil
		}
		abs, err := filepath.Abs(configPath)
		if err != nil {
			return nil, "", err
		}
		dir = filepath.Join(filepath.Dir(abs), "snag-files")
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			return nil, "", nil
		}
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, "", fmt.Errorf("files root: %w", err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("files root %s: must not be a symbolic link", dir)
	}
	if !fi.IsDir() {
		return nil, "", fmt.Errorf("files root %s: not a directory", dir)
	}
	if worldWritable(fi) {
		return nil, "", fmt.Errorf("files root %s: must not be world-writable", dir)
	}
	// Parent components may be symlinks, so compare resolved paths.
	real, err := evalSymlinks(dir)
	if err != nil {
		return nil, "", fmt.Errorf("files root: %w", err)
	}
	if filepath.Dir(real) == real {
		return nil, "", fmt.Errorf("files root %s: must not be the filesystem root", dir)
	}
	if h := homeDir(); h != "" && within(h, real) {
		return nil, "", fmt.Errorf("files root %s: must not be the home directory or contain it", dir)
	}
	root, err := openRoot(real)
	if err != nil {
		return nil, "", fmt.Errorf("files root: %w", err)
	}
	if err := checkRoot(root, real); err != nil {
		root.Close()
		return nil, "", err
	}
	// The opened directory must be the one that passed the symlink check.
	if oi, err := root.Stat("."); err != nil || !os.SameFile(fi, oi) {
		root.Close()
		return nil, "", fmt.Errorf("files root %s: changed while it was opened", dir)
	}
	return root, real, nil
}

// openRoot opens the checked directory and evalSymlinks resolves it; tests
// swap them to stand for a path that changes during the checks.
var (
	openRoot     = os.OpenRoot
	evalSymlinks = filepath.EvalSymlinks
)

// checkRoot repeats the checks on the directory root actually opened, so a
// path swapped between EvalSymlinks and OpenRoot cannot slip through, and
// compares by identity, so a case variant or bind mount of the home
// directory is refused too.
func checkRoot(root *os.Root, dir string) error {
	f, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("files root: %w", err)
	}
	fi, err := f.Stat()
	f.Close()
	if err != nil {
		return fmt.Errorf("files root: %w", err)
	}
	if li, err := os.Lstat(dir); err != nil || !os.SameFile(fi, li) {
		return fmt.Errorf("files root %s: changed while it was opened", dir)
	}
	if !fi.IsDir() || worldWritable(fi) {
		return fmt.Errorf("files root %s: must be a directory that is not world-writable", dir)
	}
	// Every ancestor of the resolved home, up to the filesystem root (only
	// the root when there is no home); missing levels are skipped.
	h := homeDir()
	if h == "" {
		h = string(filepath.Separator)
	}
	for d := h; ; d = filepath.Dir(d) {
		if hi, err := os.Stat(d); err == nil && os.SameFile(fi, hi) {
			return fmt.Errorf("files root %s: must not be the home directory, contain it or be the filesystem root", dir)
		}
		if filepath.Dir(d) == d {
			return nil
		}
	}
}

// homeDir returns the home directory, absolute (a relative $HOME is taken
// from the working directory) and resolved, or "" when there is none.
func homeDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	if home, err = filepath.Abs(home); err != nil {
		return ""
	}
	if h, err := filepath.EvalSymlinks(home); err == nil {
		return h
	}
	return home // a missing home still has ancestors to protect
}

// within reports whether path is dir or lies below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
