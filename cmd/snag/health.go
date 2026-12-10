package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/pkg/client"
)

// newHealthCmd builds "snag health".
func newHealthCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "health",
		Short: "Check that a running snag answers and every enabled proxy listens",
		Long: `Ask a running snag for its state (GET /v1/state) and check that every
enabled proxy is listening. Disabled proxies are not checked.

Exits 0 and prints "ok: N proxies listening" when they all are. Exits 1
when the API cannot be reached or refuses the request, or when an enabled
proxy is not listening; the first such proxy is reported on stderr as
"snag: proxy NAME: ERROR". Suitable as a container HEALTHCHECK.`,
		Example: `  snag health
  snag health --api http://127.0.0.1:8475`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			st, err := c.State(ctx)
			if err != nil {
				return err
			}
			return checkHealth(cmd, st)
		}),
	}
	addClientFlags(cmd, cf)
	return cmd
}

// checkHealth prints the healthy line for st, or returns the error of the
// first enabled proxy that is not listening.
func checkHealth(cmd *cobra.Command, st *client.State) error {
	n := 0
	for i := range st.Proxies {
		p := &st.Proxies[i]
		if p.Status.Listening {
			n++
			continue
		}
		if !p.Enabled {
			continue
		}
		// Start errors already name the proxy ("proxy NAME: listen ...").
		why := strings.TrimPrefix(p.Status.Error, "proxy "+p.Name+": ")
		if why == "" {
			why = "not listening"
		}
		return errors.New("proxy " + clean(p.Name) + ": " + clean(why))
	}
	fmt.Fprintf(cmd.OutOrStdout(), "ok: %d proxies listening\n", n)
	return nil
}
