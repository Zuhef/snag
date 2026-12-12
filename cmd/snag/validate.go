package main

import (
	"errors"
	"fmt"
	"time"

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
on stdout and the command exits 1 when there is at least one. This
includes the checks snag run makes before it starts the command: an
expect check that a proxy of the file cannot measure (proxies that are
not in the file are not checked, because the command may add them).

Deadlines depend on when the file is used, so they are only warned about on stderr:
a rule whose expires_at has already passed would be dropped at start, and
one whose expires_at is more than 168h ahead would be refused by snag up
and snag import.`,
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
			if ve := rules.CheckExpectRefs(cfg); ve != nil {
				out := cmd.OutOrStdout()
				for _, fe := range ve {
					fmt.Fprintln(out, fieldLine(fe))
				}
				return withCode(codeFailure, fmt.Errorf("%s: %d problem(s)", displayPath(path), len(ve)))
			}
			now := time.Now()
			for i, r := range cfg.Rules {
				if r.TTL != nil || r.ExpiresAt == nil {
					continue
				}
				switch left := r.ExpiresAt.Time().Sub(now); {
				case left <= 0:
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: rules[%d].expires_at: already past; the rule would be dropped at start\n", i)
				case left > rules.MaxRuleTTL+time.Second:
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: rules[%d].expires_at: more than 168h ahead; snag up and snag import would refuse it\n", i)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: ok (%d proxies, %d rules%s)\n", displayPath(path), len(cfg.Proxies), len(cfg.Rules), scenarioCount(len(cfg.Scenarios)))
			return nil
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "snag.yaml", "config file (YAML); \"-\" reads stdin")
	return cmd
}
