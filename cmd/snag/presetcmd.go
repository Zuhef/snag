package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// newPresetCmd builds "snag preset" and its subcommands.
func newPresetCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "preset",
		Short: "List presets and add rules from them",
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.AddCommand(newPresetLsCmd(cf), newPresetApplyCmd(cf))
	return cmd
}

// newPresetLsCmd builds "snag preset ls".
func newPresetLsCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List network, HTTP, Postgres, Redis and MySQL presets",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			cat, err := c.Presets(ctx)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(out, cat)
			}
			t := newTable(out, "NETWORK", "RTT_MS", "DOWN_KBPS", "UP_KBPS")
			for _, p := range cat.Network {
				t.row(p.Name, ftoa(p.RTTMS), ftoa(p.DownKbps), ftoa(p.UpKbps))
			}
			if err := t.flush(); err != nil {
				return err
			}
			fmt.Fprintln(out)
			t = newTable(out, "HTTP", "TRIGGER", "ACTIONS", "DESCRIPTION")
			for _, p := range cat.HTTP {
				t.row(p.Name, triggerSummary(p.Trigger), actionKinds(p.Actions), p.Description)
			}
			if err := t.flush(); err != nil {
				return err
			}
			fmt.Fprintln(out)
			t = newTable(out, "PG", "SQLSTATE", "PHASE", "SEVERITY", "DESCRIPTION")
			for _, p := range cat.PG {
				t.row(p.Name, p.SQLState, p.Phase, p.Severity, p.Description)
			}
			if err := t.flush(); err != nil {
				return err
			}
			fmt.Fprintln(out)
			t = newTable(out, "REDIS", "CODE", "PHASE", "MATCH", "DESCRIPTION")
			for _, p := range cat.Redis {
				var match []string
				if p.Category != "" {
					match = append(match, "redis_category="+p.Category)
				}
				if p.Command != "" {
					match = append(match, "redis_command="+p.Command)
				}
				if match == nil {
					match = []string{"-"}
				}
				t.row(p.Name, p.Code, p.Phase, strings.Join(match, ","), p.Description)
			}
			if err := t.flush(); err != nil {
				return err
			}
			fmt.Fprintln(out)
			t = newTable(out, "MYSQL", "ERRNO", "SQLSTATE", "PHASE", "ROLLBACK", "CLOSE", "DESCRIPTION")
			flag := func(b bool) string {
				if b {
					return "true"
				}
				return "-"
			}
			for _, p := range cat.MySQL {
				state := p.SQLState
				if state == "" {
					state = "-"
				}
				t.row(p.Name, strconv.Itoa(p.Errno), state, p.Phase, flag(p.Rollback), flag(p.Close), p.Description)
			}
			return t.flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// newPresetApplyCmd builds "snag preset apply".
func newPresetApplyCmd(cf *clientFlags) *cobra.Command {
	var proxy, name, ttl string
	var disabled bool
	cmd := &cobra.Command{
		Use:   "apply PRESET --proxy P [--name R] [--ttl D]",
		Short: "Add a rule that applies a preset to a proxy",
		Example: `  snag preset apply 3g --proxy api
  snag preset apply 3g --proxy api --ttl 10m
  snag preset apply serialization_failure --proxy pg-main --name pg-retry
  snag preset apply redis_readonly --proxy cache
  snag preset apply mysql_deadlock --proxy db`,
		Args: exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			d, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			r, err := rules.PresetRule(args[0], proxy, name)
			if err != nil {
				return err
			}
			if m, ok := rules.PresetMatch(args[0]); ok {
				r.Match = m
			}
			r.Enabled = !disabled
			r.TTL = d
			got, err := c.AddRule(ctx, r)
			if err != nil {
				return fmt.Errorf("add rule %s: %w", r.Name, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "added rule %s on %s: %s\n", clean(got.Name), clean(got.Proxy), ruleSummary(*got))
			return nil
		}),
	}
	cmd.Flags().StringVar(&proxy, "proxy", "", "proxy name, or * for every proxy")
	cmd.Flags().StringVar(&name, "name", "", `rule name (default: the preset name with "_" replaced by "-")`)
	cmd.Flags().BoolVar(&disabled, "disabled", false, "add the rule disabled")
	cmd.Flags().StringVar(&ttl, "ttl", "", "delete the rule after this duration (10ms..168h, e.g. 10m)")
	_ = cmd.MarkFlagRequired("proxy")
	return cmd
}

// ftoa formats a float compactly.
func ftoa(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }
