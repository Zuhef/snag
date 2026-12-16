package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/skill"
)

// skillHelp describes "snag skill".
const skillHelp = "Print or install SKILL.md, a short instruction file that tells automated tools how to drive snag safely."

// errNotRegular reports an existing SKILL.md that is not a regular file.
var errNotRegular = errors.New("not a regular file")

// newSkillCmd builds "snag skill" and its subcommands.
func newSkillCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skill",
		Short: skillHelp,
		Long:  skillHelp,
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newSkillPrintCmd(), newSkillInstallCmd())
	return cmd
}

// newSkillPrintCmd builds "snag skill print".
func newSkillPrintCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "print",
		Short: "Print SKILL.md to stdout",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := cmd.OutOrStdout().Write(skill.Content())
			return err
		},
	}
}

// newSkillInstallCmd builds "snag skill install".
func newSkillInstallCmd() *cobra.Command {
	var dir string
	var force bool
	cmd := &cobra.Command{
		Use:   "install --dir DIR [--force]",
		Short: "Write SKILL.md to DIR/snag/SKILL.md",
		Long: `Write SKILL.md to DIR/snag/SKILL.md. DIR must be an existing directory;
DIR/snag is created when missing. An identical file is left alone; a
different one is replaced only with --force. A link or special file at
DIR/snag or DIR/snag/SKILL.md is refused, also with --force.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dir == "" {
				return usageError(errors.New("skill install needs --dir DIR"))
			}
			msg, err := installSkill(dir, skill.Content(), force)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), msg)
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "existing directory to install into (the file goes to DIR/snag/SKILL.md)")
	cmd.Flags().BoolVar(&force, "force", false, "replace a different existing SKILL.md")
	return cmd
}

// installSkill writes content to dir/snag/SKILL.md and returns the line to
// print. Every access goes through an os.Root on dir, so nothing outside
// dir is touched.
func installSkill(dir string, content []byte, force bool) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	subShown := clean(filepath.Join(dir, "snag"))
	shown := clean(filepath.Join(dir, "snag", "SKILL.md"))
	if _, err := root.Lstat("snag"); errors.Is(err, fs.ErrNotExist) {
		if err := root.Mkdir("snag", 0o755); err != nil {
			return "", err
		}
	}
	fi, err := root.Lstat("snag")
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s exists and is not a directory", subShown)
	}
	sub, err := root.OpenRoot("snag")
	if err != nil {
		return "", err
	}
	defer sub.Close()
	// Work in the directory just checked: DIR/snag swapped for a link
	// afterwards must not redirect the write.
	if sfi, err := sub.Stat("."); err != nil || !os.SameFile(fi, sfi) {
		return "", fmt.Errorf("%s changed while installing; try again", subShown)
	}

	const name = "SKILL.md"
	// Root resolves links inside dir even with O_NOFOLLOW, so the link
	// check is an Lstat; readExisting then checks the file it opened.
	lfi, err := sub.Lstat(name)
	replace := false
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	case !lfi.Mode().IsRegular():
		return "", fmt.Errorf("%s: %w", shown, errNotRegular)
	default:
		got, err := readExisting(sub, name, lfi, int64(len(content))+1)
		if err != nil {
			return "", fmt.Errorf("%s: %w", shown, err)
		}
		if bytes.Equal(got, content) {
			return "up to date: " + shown, nil
		}
		if !force {
			return "", fmt.Errorf("%s exists; use --force to replace it", shown)
		}
		replace = true
	}
	switch err := writeSkill(sub, name, content, replace); {
	case errors.Is(err, fs.ErrExist):
		return "", fmt.Errorf("%s exists; use --force to replace it", shown)
	case err != nil:
		return "", fmt.Errorf("write %s: %w", shown, err)
	}
	return "installed " + shown, nil
}

// readExisting opens name in root, checks that it is still the regular
// file lfi describes, and returns at most n bytes of it.
func readExisting(root *os.Root, name string, lfi fs.FileInfo, n int64) ([]byte, error) {
	// O_NONBLOCK: a FIFO swapped in after the Lstat must not block the open.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if !os.SameFile(lfi, fi) {
		return nil, errors.New("changed while installing; try again")
	}
	return io.ReadAll(io.LimitReader(f, n))
}

// writeSkill writes content to a new temporary file next to name and moves
// it to name. Without replace, a file that appeared at name in the meantime
// is kept and the error is fs.ErrExist. The temporary file is removed in
// every case.
func writeSkill(root *os.Root, name string, content []byte, replace bool) (err error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails
	tmp := ".SKILL.md-" + hex.EncodeToString(b)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if !replace {
		// A hard link never replaces an existing name, unlike a rename.
		err = root.Link(tmp, name)
		if err == nil || errors.Is(err, fs.ErrExist) {
			return err
		}
		// Known limit: no hard links (some filesystems): rename, which can
		// replace a file created since the check; acceptable there.
	}
	return root.Rename(tmp, name)
}
