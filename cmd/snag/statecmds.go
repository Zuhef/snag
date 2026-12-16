package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/pkg/client"
)

// newPanicCmd builds "snag panic".
func newPanicCmd(cf *clientFlags) *cobra.Command {
	var ttl string
	cmd := &cobra.Command{
		Use:   "panic [on [--ttl D]|off]",
		Short: "Show or set panic mode (bypass every rule at once)",
		Long: `Show or set panic mode. While it is on, every rule is bypassed, including
the shaping of open connections. "panic on" lasts until "panic off".

"panic on --ttl D" (10ms..24h) turns panic mode off again by itself after D,
and then every remaining rule applies again: use it to pause faults for a
while, never as an emergency stop.`,
		Example: `  snag panic on
  snag panic on --ttl 30s
  snag panic off`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := rangeArgs(0, 1)(cmd, args); err != nil {
				return err
			}
			if len(args) == 1 && args[0] != "on" && args[0] != "off" {
				return usageError(fmt.Errorf("panic: want on or off, got %q", args[0]))
			}
			if cmd.Flags().Changed("ttl") && (len(args) == 0 || args[0] != "on") {
				return usageError(errors.New("panic: --ttl only goes with on"))
			}
			return nil
		},
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			out := cmd.OutOrStdout()
			if len(args) == 0 {
				st, err := c.State(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "panic: %s%s\n", onOff(st.Panic), autoOff(st.Panic, st.PanicExpiresAt, st.Now))
				return nil
			}
			d, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			if d != nil {
				ps, err := c.SetPanicFor(ctx, d.D())
				if err != nil {
					return err
				}
				suffix := ""
				if ps.Panic && ps.ExpiresAt != nil {
					suffix = " (auto-off in " + remaining(d.D()) + ")"
				}
				fmt.Fprintf(out, "panic: %s%s\n", onOff(ps.Panic), suffix)
				return nil
			}
			ps, err := c.SetPanic(ctx, args[0] == "on")
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "panic: %s\n", onOff(ps.Panic))
			return nil
		}),
	}
	cmd.Flags().StringVar(&ttl, "ttl", "", "with on: turn panic mode off again after this duration (10ms..24h)")
	addClientFlags(cmd, cf)
	return cmd
}

// autoOff describes when timed panic mode ends, from the server's clock.
func autoOff(on bool, until *time.Time, now time.Time) string {
	if !on || until == nil {
		return ""
	}
	return " (auto-off in " + remaining(until.Sub(now)) + ")"
}

// newResetCmd builds "snag reset".
func newResetCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "Disable every rule and reset statistics (proxies are kept)",
		Args:  noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			v, err := c.Reset(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "reset: every rule disabled, statistics cleared (version %d)\n", v)
			return nil
		}),
	}
	addClientFlags(cmd, cf)
	return cmd
}

// newExportCmd builds "snag export".
func newExportCmd(cf *clientFlags) *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "export [-o FILE]",
		Short: "Print the running configuration as YAML",
		Args:  noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			data, err := c.ConfigYAML(ctx)
			if err != nil {
				return err
			}
			return writeExported(cmd, output, data, "configuration")
		}),
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write to FILE instead of stdout")
	addClientFlags(cmd, cf)
	return cmd
}

// writeExported writes data to stdout, or to the file output unless it is
// "" or "-"; what names the data in the line printed on stderr.
func writeExported(cmd *cobra.Command, output string, data []byte, what string) error {
	if output == "" || output == "-" {
		_, err := cmd.OutOrStdout().Write(data)
		return err
	}
	// The configuration can hold secrets (set_headers values, for
	// example), so a new file is readable by the owner only.
	if err := writeFileAtomic(output, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "exported %s to %s\n", what, output)
	return nil
}

// newImportCmd builds "snag import".
func newImportCmd(cf *clientFlags) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "import -f FILE",
		Short: "Replace the running configuration (YAML or JSON) atomically",
		Long: `Replace the whole running configuration with FILE in one step. Proxies
whose spec did not change keep running (except a proxy whose
tls.client_ca_file changed on disk: it is rebuilt); a seed of 0 keeps the
current seed; api.listen and log.file take effect only when snag restarts.

An exported configuration is a snapshot: rules whose expires_at has passed
by the time it is imported are dropped and listed as expired.`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			data, err := readInput(file, cmd.InOrStdin())
			if err != nil {
				return err
			}
			var res *client.ConfigResult
			if isJSON(data) {
				res, err = c.PutConfigJSONResult(ctx, data)
			} else {
				res, err = c.PutConfigYAMLResult(ctx, data)
			}
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "imported %s (version %d)\n", displayPath(file), res.Version)
			if len(res.Expired) > 0 {
				names := make([]string, len(res.Expired))
				for i, n := range res.Expired {
					names[i] = clean(n)
				}
				fmt.Fprintf(out, "expired: %s (dropped)\n", strings.Join(names, ","))
			}
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "config file (YAML or JSON); \"-\" reads stdin")
	_ = cmd.MarkFlagRequired("file")
	addClientFlags(cmd, cf)
	return cmd
}

// writeFileAtomic writes data to path through a temporary file in the same
// directory, so readers never see a partial file, and syncs it before the
// rename. When path exists and is not a regular file (a device such as
// /dev/stdout, a FIFO or a symlink), it is written in place instead of
// being replaced; on Unix that never
// waits for a FIFO reader and is refused unless the file is a device, the
// process's own stdout or stderr, or a FIFO or file of the current user
// (see openInPlace), so a FIFO another user planted in a shared directory
// never receives the data.
//
// A new file is created with perm minus the process umask, as os.WriteFile
// does. Replacing an existing regular file of the current user keeps that
// file's permission bits, so a file the user restricted (for example to
// 0600) is never loosened; a file another user owns is replaced like a new
// file, so that user cannot pick the mode (say 0666) of what is written.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicAs(path, data, perm, os.Geteuid())
}

// writeFileAtomicAs is writeFileAtomic for the user with uid euid.
func writeFileAtomicAs(path string, data []byte, perm os.FileMode, euid int) error {
	// data is all in memory, so it is not staged: a write that fails once
	// a linked file is open leaves it partial, as for a FIFO.
	return writeAtomic(path, perm, euid, false, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeFileAtomicFrom is writeFileAtomic for content that write streams:
// the file is replaced only when write returns nil. A FIFO or device
// written in place keeps what was written before write failed.
func writeFileAtomicFrom(path string, perm os.FileMode, write func(io.Writer) error) error {
	return writeFileAtomicFromAs(path, perm, os.Geteuid(), write)
}

// writeFileAtomicFromAs is writeFileAtomicFrom for the user with uid euid.
// A regular file behind a symbolic link is written only once the whole
// content is staged, see writeLinkedFile.
func writeFileAtomicFromAs(path string, perm os.FileMode, euid int, write func(io.Writer) error) error {
	return writeAtomic(path, perm, euid, true, write)
}

// writeAtomic is writeFileAtomicFromAs; stage says whether a regular file
// behind a symbolic link is staged first.
func writeAtomic(path string, perm os.FileMode, euid int, stage bool, write func(io.Writer) error) error {
	fi, err := os.Lstat(path)
	exists := err == nil
	if exists && !fi.Mode().IsRegular() {
		if fi.IsDir() {
			return fmt.Errorf("%s is a directory", path)
		}
		if t, err := os.Stat(path); stage && err == nil && t.Mode().IsRegular() {
			return writeLinkedFile(path, euid, write)
		}
		f, err := openInPlace(path, euid)
		if err != nil {
			return err
		}
		return errors.Join(write(f), f.Close())
	}
	if !exists {
		fi = nil
	}
	return replaceFile(path, fi, perm, euid, write)
}

// writeRegularFileAtomic is writeFileAtomic for a path that must be a
// regular file or absent: anything else is refused without being opened,
// and an entry swapped in after that check is replaced by the rename,
// never written through.
func writeRegularFileAtomic(path string, data []byte, perm os.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		fi = nil
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s); refusing to write to it", path, fi.Mode().Type())
	}
	return replaceFile(path, fi, perm, os.Geteuid(), func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// replaceFile writes path through a temporary file renamed over it; fi is
// what Lstat said of path, nil when it did not exist. rename(2) replaces
// whatever entry path holds by then and never follows it.
func replaceFile(path string, fi fs.FileInfo, perm os.FileMode, euid int, write func(io.Writer) error) error {
	// Keep the mode only of the user's own file.
	exists := fi != nil
	keepMode := exists
	if exists {
		if uid, ok := fileOwner(fi); ok && uid != euid {
			keepMode = false
		}
	}
	createPerm := perm
	if keepMode {
		// Start private and widen to the existing mode below, so the
		// temporary file is never looser than the file it replaces.
		createPerm = 0o600
	}
	dir := filepath.Dir(path)
	tmp, err := createTemp(dir, "."+filepath.Base(path)+".tmp-", createPerm)
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if keepMode {
		if err := tmp.Chmod(fi.Mode().Perm()); err != nil {
			return err
		}
	}
	if err := write(tmp); err != nil {
		return err
	}
	// Durable before the rename: a caller may drop its own copy next
	// (capture download --clear).
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}

// syncFile flushes f to stable storage; tests replace it.
var syncFile = (*os.File).Sync

// syncDir flushes dir so that a rename into it survives a crash. Best
// effort, as SQLite does: some systems cannot sync a directory.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// writeLinkedFile writes the regular file a symbolic link at path points
// to (a link of the user's, or /dev/stdout redirected to a file) in place,
// keeping the link and the file, but only once write succeeded: the
// content is staged in a private temporary file first, so a failed or cut
// download leaves the file as it was.
func writeLinkedFile(path string, euid int, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp("", ".snag-stage-*") // 0600
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if err := write(tmp); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	f, err := openInPlace(path, euid)
	if err != nil {
		return err
	}
	// Known limit: the stage is in the system temp dir (it must exist, and a
	// download of up to --max-bytes lands there, RAM on a tmpfs), and a
	// copy that fails part way (disk full) leaves the file partial; stage
	// beside the file if links to regular files become a common target.
	_, err = io.Copy(f, tmp)
	if err == nil {
		err = syncFile(f)
	}
	return errors.Join(err, f.Close())
}

// createTemp creates a new file in dir whose name starts with prefix,
// like os.CreateTemp, but with mode perm minus the umask instead of 0600.
// The kernel applies the umask, so the process umask is never changed.
func createTemp(dir, prefix string, perm os.FileMode) (*os.File, error) {
	for range 10000 {
		name := filepath.Join(dir, prefix+strconv.FormatUint(rand.Uint64(), 36))
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, err
	}
	return nil, fmt.Errorf("create temporary file in %s: too many name collisions", dir)
}
