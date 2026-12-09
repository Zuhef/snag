package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/pkg/client"
)

// newPanicCmd builds "snag panic".
func newPanicCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "panic [on|off]",
		Short: "Show or set panic mode (bypass every rule at once)",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := rangeArgs(0, 1)(cmd, args); err != nil {
				return err
			}
			if len(args) == 1 && args[0] != "on" && args[0] != "off" {
				return usageError(fmt.Errorf("panic: want on or off, got %q", args[0]))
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
				fmt.Fprintf(out, "panic: %s\n", onOff(st.Panic))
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
	addClientFlags(cmd, cf)
	return cmd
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
			if output == "" || output == "-" {
				_, err := cmd.OutOrStdout().Write(data)
				return err
			}
			// The configuration can hold secrets (set_headers values,
			// for example), so a new file is readable by the owner only.
			if err := writeFileAtomic(output, data, 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "exported configuration to %s\n", output)
			return nil
		}),
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write to FILE instead of stdout")
	addClientFlags(cmd, cf)
	return cmd
}

// newImportCmd builds "snag import".
func newImportCmd(cf *clientFlags) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "import -f FILE",
		Short: "Replace the running configuration (YAML or JSON) atomically",
		Long: `Replace the whole running configuration with FILE in one step. Proxies
whose spec did not change keep running; a seed of 0 keeps the current seed;
api.listen and log.file take effect only when snag restarts.`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			data, err := readInput(file, cmd.InOrStdin())
			if err != nil {
				return err
			}
			var v uint64
			if isJSON(data) {
				v, err = c.PutConfigJSON(ctx, data)
			} else {
				v, err = c.PutConfigYAML(ctx, data)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "imported %s (version %d)\n", displayPath(file), v)
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "config file (YAML or JSON); \"-\" reads stdin")
	_ = cmd.MarkFlagRequired("file")
	addClientFlags(cmd, cf)
	return cmd
}

// writeFileAtomic writes data to path through a temporary file in the same
// directory, so readers never see a partial file. When path exists and is
// not a regular file (a device such as /dev/stdout, a FIFO or a symlink),
// it is written in place instead of being replaced; on Unix that never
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
	fi, err := os.Lstat(path)
	exists := err == nil
	if exists && !fi.Mode().IsRegular() {
		if fi.IsDir() {
			return fmt.Errorf("%s is a directory", path)
		}
		f, err := openInPlace(path, euid)
		if err != nil {
			return err
		}
		_, werr := f.Write(data)
		return errors.Join(werr, f.Close())
	}
	// Keep the mode only of the user's own file.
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
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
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
