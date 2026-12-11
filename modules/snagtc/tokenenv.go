package snagtc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// TokenEnv writes the API token to dir/snag/token (mode 0600, in a 0700
// directory) and returns the environment that lets the snag CLI or TUI
// reach the container:
//
//	SNAG_API=<APIURL>
//	SNAG_API_HOST=127.0.0.1:8475
//	XDG_STATE_HOME=<dir>
//
// The token itself is never in the returned lines, so they can be logged
// or put on a command line. dir must be an absolute path to an existing
// directory, such as one from t.TempDir; a child process given these lines
// also keeps its state under dir. An existing dir/snag must be a real
// directory of the current user without group or other permissions.
// TokenEnv works only in loopback mode (ErrNotLoopback), and not after
// Terminate (ErrTerminated).
func (c *Container) TokenEnv(dir string) ([]string, error) {
	if c == nil {
		return nil, ErrTerminated
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.terminated:
		return nil, ErrTerminated
	case c.plan.mode != HostLoopback:
		return nil, ErrNotLoopback
	case c.token == nil:
		return nil, errors.New("snagtc: TokenEnv: the container never became ready")
	case !filepath.IsAbs(dir):
		return nil, fmt.Errorf("snagtc: TokenEnv: %q is not an absolute path", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("snagtc: TokenEnv: %w", err)
	}
	defer root.Close()
	if err := root.Mkdir("snag", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("snagtc: TokenEnv: %w", err)
	}
	fi, err := root.Lstat("snag")
	if err != nil {
		return nil, fmt.Errorf("snagtc: TokenEnv: %w", err)
	}
	// Windows has no Unix permission bits, as client.ReadToken knows.
	if !fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("snagtc: TokenEnv: %s must be a directory (not a symlink) without group or other permissions", filepath.Join(dir, "snag"))
	}
	if err := checkOwner(filepath.Join(dir, "snag"), fi); err != nil {
		return nil, err
	}
	tmp := filepath.Join("snag", ".token-"+rand.Text())
	if err := writeToken(root, tmp, c.token()+"\n"); err != nil {
		root.Remove(tmp)
		return nil, fmt.Errorf("snagtc: TokenEnv: %w", err)
	}
	if err := root.Rename(tmp, filepath.Join("snag", "token")); err != nil {
		root.Remove(tmp)
		return nil, fmt.Errorf("snagtc: TokenEnv: %w", err)
	}
	return []string{"SNAG_API=" + c.apiURL, "SNAG_API_HOST=" + APIHostHeader, "XDG_STATE_HOME=" + dir}, nil
}

// writeToken is writeSynced, replaced in a test to make the write fail.
var writeToken = writeSynced

// writeSynced creates name, which must not exist, with mode 0600, writes
// data and syncs it.
func writeSynced(root *os.Root, name, data string) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
