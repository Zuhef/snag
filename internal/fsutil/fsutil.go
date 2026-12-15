// Package fsutil holds the file-safety checks shared by snag's private
// state files: the API token and the local CA.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// StateDir returns snag's state directory: $XDG_STATE_HOME/snag when
// XDG_STATE_HOME is set to an absolute path, otherwise ~/.local/state/snag.
func StateDir() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" && filepath.IsAbs(dir) {
		return filepath.Join(dir, "snag"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("home directory is not set")
	}
	return filepath.Join(home, ".local", "state", "snag"), nil
}

// SecureDir checks a private directory: not a symlink, owned by the
// current user, not writable by group or others; it tightens group/other
// read or search bits to reach 0700. what names the directory in errors.
func SecureDir(dir, what string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s %s: is a symlink; refusing to use it", what, dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s %s: not a directory", what, dir)
	}
	if err := CheckOwner(dir, fi); err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if PermsEnforced && perm&0o022 != 0 {
		return fmt.Errorf("%s %s: permissions %04o allow group or others to write; fix with chmod 700", what, dir, perm)
	}
	if PermsEnforced && perm != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%s %s: tighten permissions: %w", what, dir, err)
		}
	}
	return nil
}

// SyncDir fsyncs a directory so a rename inside it is durable. Errors are
// ignored: some platforms and file systems cannot sync directories.
func SyncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// OpenNoFollowRegular reads path, refusing anything but a regular file
// and a file larger than maxBytes. Where Unix permissions apply it also
// refuses a symlink as the last component, a file owned by another user
// or with more than one hard link and, when private is set, a file group
// or others can access or its owner cannot read. Every check runs on the
// opened file.
func OpenNoFollowRegular(path string, maxBytes int64, private bool) ([]byte, error) {
	f, err := os.OpenFile(path, openFlags, 0)
	if err != nil {
		// Explain a refusal the checks name (a symlink, an unreadable mode)
		// the same way whatever the platform's errno and the uid.
		if fi, lerr := os.Lstat(path); lerr == nil {
			if cerr := CheckFile(path, fi, maxBytes, private); cerr != nil {
				return nil, cerr
			}
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := CheckFile(path, fi, maxBytes, private); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxBytes)
	}
	return b, nil
}

// CheckFile runs OpenNoFollowRegular's checks on fi, the stat of path:
// regular file, size cap and, where Unix permissions apply, owner, a
// single hard link and (when private) owner read access and no group or
// other access. Given an Lstat result it also refuses a symlink, without
// opening the file.
func CheckFile(path string, fi fs.FileInfo, maxBytes int64, private bool) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s: is a symlink; refusing to use it", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if err := CheckOwner(path, fi); err != nil {
		return err
	}
	if n := LinkCount(fi); n > 1 {
		return fmt.Errorf("%s: has %d hard links; refusing to use it", path, n)
	}
	if perm := fi.Mode().Perm(); PermsEnforced && private && perm&0o077 != 0 {
		return fmt.Errorf("%s: permissions %04o allow group or others to read; fix with chmod 600", path, perm)
	}
	// Checked on the metadata because root opens a file of mode 0000.
	if PermsEnforced && private && fi.Mode().Perm()&0o400 == 0 {
		return fmt.Errorf("%s: not readable by its owner; fix with chmod 600", path)
	}
	if fi.Size() > maxBytes {
		return fmt.Errorf("%s: larger than %d bytes", path, maxBytes)
	}
	return nil
}
