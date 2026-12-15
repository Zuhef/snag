package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/zuhef/snag/internal/fsutil"
)

// TokenBytes is the number of random bytes in a generated token.
const TokenBytes = 32

// MinTokenLen is the shortest token Options.Token may be. Generated tokens
// are 43 characters (32 bytes, base64url without padding).
const MinTokenLen = 16

// MinRemoteTokenLen is the shortest token Options.Token may be with
// Options.AllowRemote, where the token may be guessed over the network.
const MinRemoteTokenLen = 32

// MaxTokenLen is the longest token Options.Token may be.
const MaxTokenLen = 512

// GenerateToken returns TokenBytes bytes from crypto/rand encoded as
// unpadded base64url.
func GenerateToken() (string, error) {
	b := make([]byte, TokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// checkToken rejects tokens that are too short, too long or contain
// characters that cannot travel in a header or query string unchanged.
func checkToken(tok string) error {
	if len(tok) < MinTokenLen {
		return fmt.Errorf("api: token must be at least %d characters", MinTokenLen)
	}
	if len(tok) > MaxTokenLen {
		return fmt.Errorf("api: token must be at most %d characters", MaxTokenLen)
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"\;,`, c) >= 0 {
			return errors.New("api: token must be printable ASCII without spaces, quotes, backslashes, commas or semicolons")
		}
	}
	return nil
}

// WriteTokenFile writes tok to path atomically: a temporary file in the
// same directory (mode 0600) is written, synced and renamed over path.
// The directory is created with mode 0700. An existing directory owned by
// the current user with looser permissions is tightened to 0700; a
// directory that is a symlink, is owned by someone else, or is writable
// by group or others is refused, since another user could swap the file.
func WriteTokenFile(path, tok string) error {
	if path == "" {
		return errors.New("token file: empty path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("token dir: %w", err)
	}
	if err := fsutil.SecureDir(dir, "token dir"); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() && fi.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("token file %s: exists and is not a regular file", path)
		}
		if err := fsutil.CheckOwner(path, fi); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("token file: %w", err)
	}
	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	if _, err := f.WriteString(tok + "\n"); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	ok = true
	fsutil.SyncDir(dir)
	return nil
}
