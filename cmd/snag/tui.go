package main

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/pkg/client"
)

// runTUI runs the terminal UI against c until ctx is done or the user
// quits. Builds that include the TUI set it from an init function in this
// package; when it is nil, "snag tui" reports that the TUI is not
// available.
var runTUI func(ctx context.Context, c *client.Client) error

// errNoTUI is returned by "snag tui" in builds without the TUI.
var errNoTUI = errors.New("TUI not available in this build")

// newTUICmd builds "snag tui".
func newTUICmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Open the live terminal UI",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if runTUI == nil {
				return withCode(codeFailure, errNoTUI)
			}
			return cf.runE(func(ctx context.Context, _ *cobra.Command, c *client.Client, _ []string) error {
				return runTUI(ctx, c)
			})(cmd, args)
		},
	}
	addClientFlags(cmd, cf)
	return cmd
}
