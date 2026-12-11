package client

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// MaxTokenFileBytes bounds how much of a token file ReadToken reads.
const MaxTokenFileBytes = 4096

// Token limits of the snag server.
const (
	// MinRemoteTokenBytes is the shortest token snag accepts when its API
	// listens on a non-loopback address (--allow-remote-api).
	MinRemoteTokenBytes = 32
	// MaxServerTokenBytes is the longest token snag accepts.
	MaxServerTokenBytes = 512
)

// CheckRemoteToken reports whether snag would accept tok as its API token
// with --allow-remote-api: MinRemoteTokenBytes to MaxServerTokenBytes of
// printable ASCII without spaces, double quotes, backslashes, commas or
// semicolons. The error never contains the token.
func CheckRemoteToken(tok string) error {
	if len(tok) < MinRemoteTokenBytes {
		return fmt.Errorf("snag client: the token must be at least %d characters", MinRemoteTokenBytes)
	}
	if len(tok) > MaxServerTokenBytes {
		return fmt.Errorf("snag client: the token must be at most %d characters", MaxServerTokenBytes)
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; c <= ' ' || c > '~' || strings.IndexByte(`"\;,`, c) >= 0 {
			return errors.New("snag client: the token must be printable ASCII without spaces, quotes, backslashes, commas or semicolons")
		}
	}
	return nil
}

// DefaultTokenPath returns where snag keeps the control API token:
// $XDG_STATE_HOME/snag/token when XDG_STATE_HOME is set to an absolute
// path, otherwise ~/.local/state/snag/token. The API server writes the file
// and API clients read it, so both must use this function.
func DefaultTokenPath() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" && filepath.IsAbs(dir) {
		return filepath.Join(dir, "snag", "token"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("token path: %w", err)
	}
	if home == "" {
		return "", errors.New("token path: home directory is not set")
	}
	return filepath.Join(home, ".local", "state", "snag", "token"), nil
}

// ReadToken reads the control API token from path. It refuses anything
// but a regular file, and (except on Windows, which has no Unix
// permission bits) a file whose permissions are looser than 0600, since
// another user could have read or replaced the token. Surrounding
// whitespace is trimmed; an empty token is an error.
func ReadToken(path string) (string, error) {
	// Check the type before opening: opening a FIFO or device for
	// reading can block or have side effects. The open file is checked
	// again below.
	if fi, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("token file: %w", err)
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("token file %s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("token file %s: not a regular file", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s: permissions %04o are too open (want 0600)", path, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if len(data) > MaxTokenFileBytes {
		return "", fmt.Errorf("token file %s: larger than %d bytes", path, MaxTokenFileBytes)
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", fmt.Errorf("token file %s: empty", path)
	}
	return tok, nil
}
