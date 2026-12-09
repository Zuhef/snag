package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
)

// newValidateCmd builds "snag validate".
func newValidateCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "validate [-c snag.yaml]",
		Short: "Check a config file without starting anything",
		Long: `Check a config file offline. Every problem is printed as "field: message"
on stdout and the command exits 1 when there is at least one.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			data, err := readInput(path, cmd.InOrStdin())
			if err != nil {
				return err
			}
			cfg, err := rules.Load(data)
			if err != nil {
				var ve rules.ValidationErrors
				if !errors.As(err, &ve) {
					return err
				}
				out := cmd.OutOrStdout()
				for _, fe := range ve {
					fmt.Fprintln(out, fieldLine(fe))
				}
				return withCode(codeFailure, fmt.Errorf("%s: %d problem(s)", displayPath(path), len(ve)))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: ok (%d proxies, %d rules)\n", displayPath(path), len(cfg.Proxies), len(cfg.Rules))
			return nil
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "snag.yaml", "config file (YAML); \"-\" reads stdin")
	return cmd
}
