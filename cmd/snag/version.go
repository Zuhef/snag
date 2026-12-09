package main

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// Build information, set with -ldflags "-X main.version=... -X
// main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = ""
	date    = ""
)

// buildCommit returns the commit snag was built from: the -ldflags value,
// else the VCS revision recorded by the Go toolchain, else "unknown".
func buildCommit() string {
	if commit != "" {
		return commit
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				return s.Value
			}
		}
	}
	return "unknown"
}

// newVersionCmd builds "snag version".
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the snag version",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			built := date
			if built == "" {
				built = "unknown"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "snag %s\ncommit: %s\nbuilt: %s\ngo: %s %s/%s\n",
				version, buildCommit(), built, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}
