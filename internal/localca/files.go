package localca

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/fsutil"
)

// maxFileBytes caps each CA file read.
const maxFileBytes = 64 << 10

var fileNames = [3]string{"root.pem", "ca.pem", "ca-key.pem"}

// crashAfter, when set by a test, stops Create right after the named step
// as a crash would, skipping all cleanup.
var crashAfter func(step string) bool

var errCrash = errors.New("crash injected")

// removeAll removes CA copies and removeFile the CA files; tests replace
// them to inject failures.
var (
	removeAll  = os.RemoveAll
	removeFile = os.Remove
)

// Create makes a new CA in dir (the "ca" directory under snag's state
// directory): it checks the state directory, removes leftovers of earlier
// interrupted runs (even when it then returns ErrExists), writes the CA
// into a temporary directory and renames it into place. An existing CA is
// replaced only with Force; an empty dir counts as none, a dir holding
// other files but no CA files is an error. It returns the
// new CA's Info and warnings to print: one per permit that needs
// AllowRealNames and one per leftover it could not remove, the replaced
// CA's copy included. Where the platform supports it, Create and Remove take
// a short lock on the state directory so concurrent calls do not remove each
// other's temporary copies; the lock is best effort.
func Create(dir string, opts CreateOptions) (Info, []string, error) {
	p, warnings, opts, err := opts.check()
	if err != nil {
		return Info{}, nil, err
	}
	state := filepath.Dir(dir)
	if err := os.MkdirAll(state, 0o700); err != nil {
		return Info{}, nil, fmt.Errorf("state dir: %w", err)
	}
	if err := fsutil.SecureDir(state, "state dir"); err != nil {
		return Info{}, nil, err
	}
	unlock, err := lockDir(state)
	if err != nil {
		return Info{}, nil, fmt.Errorf("state dir: %w", err)
	}
	defer unlock()
	warnings = append(warnings, removeLeftovers(state)...)
	if fi, err := os.Lstat(dir); err == nil {
		if !opts.Force && !(fi.IsDir() && os.Remove(dir) == nil) {
			if fi.IsDir() && noCA(dir) {
				return Info{}, warnings, fmt.Errorf("CA dir %s: holds no CA files but is not empty; remove its contents or force a replacement", dir)
			}
			return Info{}, warnings, ErrExists
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Info{}, warnings, err
	}

	now := opts.Now()
	rootPEM, caPEM, keyPEM, err := generate(p, now, opts.ValidFor)
	if err != nil {
		return Info{}, warnings, err
	}
	iss, err := parseIssuer(rootPEM, caPEM, keyPEM, now)
	if err != nil {
		return Info{}, warnings, err
	}
	warn, err := install(dir, opts.Force, [3][]byte{rootPEM, caPEM, keyPEM})
	if err != nil {
		return Info{}, warnings, err
	}
	if warn != "" {
		warnings = append(warnings, warn)
	}
	return iss.info("file", filepath.Join(dir, "root.pem")), warnings, nil
}

// install writes files into a fresh temporary directory next to dir and
// renames it to dir, moving an existing dir aside first when force is set.
// Once the new CA is in place, a failure to remove the old one is only a
// warning: the next Create or Remove retries it.
func install(dir string, force bool, files [3][]byte) (warning string, err error) {
	state := filepath.Dir(dir)
	tmp := filepath.Join(state, "ca.tmp-"+randomSuffix())
	crashed := false
	defer func() {
		if err != nil && !crashed {
			_ = os.RemoveAll(tmp)
		}
	}()
	crash := func(step string) bool {
		crashed = crashAfter != nil && crashAfter(step)
		return crashed
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return "", fmt.Errorf("state dir: %w", err)
	}
	for i, name := range fileNames {
		if err := writeNew(filepath.Join(tmp, name), files[i]); err != nil {
			return "", err
		}
	}
	fsutil.SyncDir(tmp)
	if crash("temp written") {
		return "", errCrash
	}

	var prev string
	if _, err := os.Lstat(dir); err == nil {
		if !force {
			return "", ErrExists
		}
		prev = filepath.Join(state, "ca.prev-"+randomSuffix())
		if err := os.Rename(dir, prev); err != nil {
			return "", fmt.Errorf("move the old CA aside: %w", err)
		}
		if crash("ca moved aside") {
			return "", errCrash
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		if prev != "" {
			_ = os.Rename(prev, dir)
		}
		return "", fmt.Errorf("install the new CA: %w", err)
	}
	if crash("temp renamed") {
		return "", errCrash
	}
	if prev != "" {
		if err := removeAll(prev); err != nil {
			warning = fmt.Sprintf("warning: could not remove leftover CA copy at %s: %v", prev, err)
		}
	}
	fsutil.SyncDir(state)
	return warning, nil
}

func randomSuffix() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// writeNew creates path, which must not exist (O_EXCL also refuses a
// symlink there), with mode 0600 and syncs it.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load reads and checks the CA in dir. It returns ErrNoCA when dir does not
// exist or holds none of the CA files. Errors name the file and never include key bytes.
func Load(dir string) (*Issuer, error) { return load(dir, time.Now()) }

func load(dir string, now time.Time) (*Issuer, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	var files [3][]byte
	for i, name := range fileNames {
		b, err := readFile(dir, name, name == "ca-key.pem")
		if err != nil {
			return nil, err
		}
		files[i] = b
	}
	return parseIssuer(files[0], files[1], files[2], now)
}

// checkDir returns ErrNoCA for a missing dir, runs the private-dir checks
// and then returns ErrNoCA when the dir holds none of the CA files.
func checkDir(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return ErrNoCA
	}
	if err := fsutil.SecureDir(dir, "CA dir"); err != nil {
		return err
	}
	if noCA(dir) {
		return ErrNoCA
	}
	return nil
}

// noCA reports whether none of the CA files exists in dir.
func noCA(dir string) bool {
	for _, name := range fileNames {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// readFile reads dir/name with the private-file checks and states errors
// with the bare file name.
func readFile(dir, name string, private bool) ([]byte, error) {
	path := filepath.Join(dir, name)
	b, err := fsutil.OpenNoFollowRegular(path, maxFileBytes, private)
	return b, renamed(err, path, name)
}

// renamed restates an error about path in terms of name.
func renamed(err error, path, name string) error {
	if err == nil {
		return nil
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", name, pe.Err)
	}
	if rest, ok := strings.CutPrefix(err.Error(), path+": "); ok {
		return errors.New(name + ": " + rest)
	}
	return fmt.Errorf("%s: %w", name, err)
}

// Remove deletes the CA in dir and sweeps leftovers of interrupted runs.
// It refuses a symlink, an entry owned by another user and a ca-key.pem
// that is not a regular file, checking all before deleting anything; bad
// modes and unparsable files are removed. Something other than a regular
// file at root.pem or ca.pem is left in place and reported, but does not
// keep the key: ca-key.pem goes first and every file is tried even when
// one fails. It returns warnings for key
// contents that stay reachable through other hard links and for leftovers
// it could not remove, and ErrNoCA when there was nothing at all to
// remove. A dir without CA files is removed only when empty.
func Remove(dir string) ([]string, error) {
	state := filepath.Dir(dir)
	unlock, err := lockDir(state)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoCA
	}
	if err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}
	defer unlock()
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		swept := len(Leftovers(state))
		warnings := removeLeftovers(state)
		if swept == 0 {
			return warnings, ErrNoCA
		}
		return warnings, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("CA dir %s: is a symlink; refusing to remove it", dir)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("CA dir %s: not a directory", dir)
	}
	if err := fsutil.CheckOwner(dir, fi); err != nil {
		return nil, err
	}
	var warnings, present []string
	var errs []error
	for _, name := range fileNames {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: is a symlink; refusing to remove it", p)
		}
		if !fi.Mode().IsRegular() {
			err := fmt.Errorf("%s: not a regular file; refusing to remove it", p)
			if name == "ca-key.pem" {
				return nil, err
			}
			// A stray entry at a public name must not keep the key on disk:
			// it is reported after the key and the other files are gone.
			errs = append(errs, err)
			continue
		}
		if err := fsutil.CheckOwner(p, fi); err != nil {
			return nil, err
		}
		if n := fsutil.LinkCount(fi); n > 1 {
			warnings = append(warnings, fmt.Sprintf("warning: %s had %d other hard link(s); its contents stay on disk under those names", p, n-1))
		}
		present = append(present, p)
	}
	if len(present) == 0 && len(errs) == 0 {
		_ = os.Remove(dir) // only an empty dir goes; other files are not ours
		swept := len(Leftovers(state))
		warnings = append(warnings, removeLeftovers(state)...)
		fsutil.SyncDir(state)
		if swept == 0 {
			return warnings, ErrNoCA
		}
		return warnings, nil
	}
	for _, p := range slices.Backward(present) { // ca-key.pem first
		if err := removeFile(p); err != nil {
			errs = append(errs, renamed(err, p, filepath.Base(p)))
		}
	}
	if len(errs) == 0 {
		if err := os.Remove(dir); err != nil {
			errs = append(errs, fmt.Errorf("CA dir %s: removed the CA files but not the directory: %w", dir, err))
		}
	}
	err = errors.Join(errs...)
	// Leftovers hold key copies too: remove them however the removal ended.
	warnings = append(warnings, removeLeftovers(state)...)
	fsutil.SyncDir(state)
	return warnings, err
}

// Leftovers lists the ca.tmp-* and ca.prev-* directories under stateDir
// that the current user owns: copies of a CA, private key included, left
// by an interrupted Create.
func Leftovers(stateDir string) []string {
	own, _ := leftovers(stateDir)
	return own
}

// leftovers splits the ca.tmp-* and ca.prev-* entries of stateDir into
// same-owner directories and everything else (symlinks, files, other
// owners).
func leftovers(stateDir string) (own, foreign []string) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return nil, nil
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "ca.tmp-") && !strings.HasPrefix(e.Name(), "ca.prev-") {
			continue
		}
		p := filepath.Join(stateDir, e.Name())
		fi, err := os.Lstat(p)
		if err == nil && fi.IsDir() && fsutil.CheckOwner(p, fi) == nil {
			own = append(own, p)
		} else {
			foreign = append(foreign, p)
		}
	}
	slices.Sort(own)
	return own, foreign
}

// removeLeftovers removes the same-owner leftovers under stateDir and returns a
// warning for each leftover-like entry it left alone.
func removeLeftovers(stateDir string) []string {
	own, foreign := leftovers(stateDir)
	var warnings []string
	for _, p := range own {
		if err := removeAll(p); err != nil {
			warnings = append(warnings, fmt.Sprintf("warning: could not remove leftover CA copy at %s: %v", p, err))
		}
	}
	for _, p := range foreign {
		warnings = append(warnings, fmt.Sprintf("warning: %s looks like a leftover CA copy but is not a directory of yours; not removed", p))
	}
	return warnings
}
