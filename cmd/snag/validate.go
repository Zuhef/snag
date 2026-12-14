package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// newValidateCmd builds "snag validate".
func newValidateCmd() *cobra.Command {
	var path, filesRoot string
	var noFiles bool
	cmd := &cobra.Command{
		Use:   "validate [-c snag.yaml]",
		Short: "Check a config file without starting anything",
		Long: `Check a config file offline. Every problem is printed as "field: message"
on stdout and the command exits 1 when there is at least one. This
includes the checks snag run makes before it starts the command: an
expect check that a proxy of the file cannot measure (proxies that are
not in the file are not checked, because the command may add them).

Unless --no-files is given, every body_file is read through the files root
as snag up would read it, with the same limits: --files-root DIR, else the
directory snag-files next to the config when it exists (none for stdin). A
root snag up would refuse is an error too. --no-files checks the file
alone.

An otel endpoint that is not loopback is warned about on stderr: snag up
refuses it unless started with --allow-remote-otel for it, a process flag
this offline check cannot know ("POST /v1/validate" to a running snag
applies the real check).

Deadlines depend on when the file is used, so they are only warned about on stderr:
a rule whose expires_at has already passed would be dropped at start, and
one whose expires_at is more than 168h ahead would be refused by snag up
and snag import.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if noFiles && cmd.Flags().Changed("files-root") {
				return usageError(errors.New("--no-files cannot be combined with --files-root"))
			}
			// problems prints the field problems of err, or returns err
			// when it has none.
			problems := func(err error) error {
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
			data, err := readInput(path, cmd.InOrStdin())
			if err != nil {
				return err
			}
			cfg, err := rules.Load(data)
			if err != nil {
				return problems(err)
			}
			if ve := append(rules.CheckExpectRefs(cfg), rules.CheckMockExpectRefs(cfg)...); ve != nil {
				return problems(ve)
			}
			if !noFiles {
				root, _, err := safefile.ResolveRoot(filesRoot, path)
				if err != nil {
					return err
				}
				if root != nil {
					defer root.Close()
				}
				if err := engine.CheckMockFiles(cfg, root); err != nil {
					return problems(err)
				}
			}
			if cfg.OTel != nil && otel.CheckDestination(cfg.OTel.Endpoint, nil) != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: otel.endpoint is not loopback; snag up refuses it unless started with --allow-remote-otel=HOST:PORT")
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
	cmd.Flags().StringVar(&filesRoot, "files-root", "", "directory body_file paths are read from (default snag-files next to the config, when it exists)")
	cmd.Flags().BoolVar(&noFiles, "no-files", false, "do not read body_file files (check the config file alone)")
	return cmd
}
