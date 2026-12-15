package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/pflag"

	"github.com/zuhef/snag/internal/localca"
)

// upCAFlags are the CA flags of snag up and snag run.
var upCAFlags = caFlags{permit: "--ca-permit", allowRealNames: "--ca-allow-real-names"}

// ephemeralCAFlags holds --ephemeral-ca and its options.
type ephemeralCAFlags struct {
	on             bool
	permit         []string
	allowRealNames bool
}

func (e *ephemeralCAFlags) register(f *pflag.FlagSet) {
	f.BoolVar(&e.on, "ephemeral-ca", false, "use a new in-memory local CA for this process instead of the persistent one (its key is never written)")
	f.StringArrayVar(&e.permit, "ca-permit", nil, "with --ephemeral-ca: also permit this DNS domain (with its subdomains) or IP range (repeatable, at most 32)")
	f.BoolVar(&e.allowRealNames, "ca-allow-real-names", false, "with --ephemeral-ca: accept permits that real hosts use (anything but localhost, test, example, invalid and loopback addresses)")
}

// check refuses the CA options without --ephemeral-ca (a usage error).
func (e *ephemeralCAFlags) check() error {
	if !e.on && (len(e.permit) > 0 || e.allowRealNames) {
		return errors.New("--ca-permit and --ca-allow-real-names need --ephemeral-ca")
	}
	return nil
}

// source builds the in-memory CA, prints a warning on w for each permit
// that real hosts use, as snag cert init does, and logs its fingerprint.
func (e *ephemeralCAFlags) source(w io.Writer, logger *slog.Logger) (localca.Source, error) {
	src, err := localca.NewEphemeral(localca.CreateOptions{Permit: e.permit, AllowRealNames: e.allowRealNames})
	if err != nil {
		return nil, upCAFlags.explain(err)
	}
	_, warnings, _ := localca.CheckPermits(e.permit, e.allowRealNames)
	for _, s := range warnings {
		fmt.Fprintln(w, clean(s))
	}
	info, _ := src.Info()
	logger.Info("local CA loaded", "sha256", info.SHA256)
	return src, nil
}

// writeRunRoot writes the root certificate of src to ca.pem in a new
// private directory under os.TempDir() and returns the directory and the
// file. The caller removes the directory.
func writeRunRoot(src localca.Source) (dir, file string, err error) {
	if dir, err = os.MkdirTemp("", "snag-run-"); err != nil {
		return "", "", fmt.Errorf("--ephemeral-ca: %w", err)
	}
	info, _ := src.Info()
	// A relative TMPDIR must not reach a command that changes directory.
	abs, err := filepath.Abs(dir)
	file = filepath.Join(abs, "ca.pem")
	if err == nil {
		err = os.WriteFile(file, []byte(info.RootPEM), 0o644)
	}
	if err == nil {
		err = os.Chmod(file, 0o644) // the root is public; the umask must not hide it from the command
	}
	if err != nil {
		return "", "", errors.Join(fmt.Errorf("--ephemeral-ca: %w", err), os.RemoveAll(dir))
	}
	return abs, file, nil
}
