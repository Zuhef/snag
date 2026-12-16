package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// newProxyCmd builds "snag proxy" and its subcommands.
func newProxyCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Manage proxies of a running snag",
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.AddCommand(
		newProxyAddCmd(cf),
		newProxyLsCmd(cf),
		&cobra.Command{
			Use:     "rm NAME...",
			Aliases: []string{"remove", "delete"},
			Short:   "Remove proxies (rules and retry_after must not reference them)",
			Args:    minArgs(1),
			RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
				for _, name := range args {
					if err := c.DeleteProxy(ctx, name); err != nil {
						return fmt.Errorf("remove proxy %s: %w", name, err)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "removed proxy %s\n", name)
				}
				return nil
			}),
		},
		newProxyEnableCmd(cf, true),
		newProxyEnableCmd(cf, false),
	)
	return cmd
}

// proxyAddOptions holds the flags of snag proxy add.
type proxyAddOptions struct {
	name, protocol, listen, upstream string
	allowRemote, disabled            bool
	maxConns                         int
	tlsUpstream, tlsInsecure         bool
	tlsServerName, tlsCAFile         string
	tlsClient, tlsClientAuth         string
	tlsClientCAFile                  string
	tlsCertNames                     []string
	pgClientTLS, mysqlClientTLS      string
	mock                             bool
}

// spec builds the ProxySpec the flags describe.
func (o *proxyAddOptions) spec() rules.ProxySpec {
	p := rules.ProxySpec{
		Name:        o.name,
		Protocol:    rules.Protocol(o.protocol),
		Listen:      o.listen,
		Upstream:    o.upstream,
		AllowRemote: o.allowRemote,
		MaxConns:    o.maxConns,
		Enabled:     !o.disabled,
	}
	t := rules.TLSSpec{
		Upstream:           o.tlsUpstream,
		ServerName:         o.tlsServerName,
		CAFile:             o.tlsCAFile,
		InsecureSkipVerify: o.tlsInsecure,
		Client:             o.tlsClient,
		CertNames:          o.tlsCertNames,
		ClientAuth:         o.tlsClientAuth,
		ClientCAFile:       o.tlsClientCAFile,
	}
	if !reflect.ValueOf(t).IsZero() {
		p.TLS = &t
	}
	if o.pgClientTLS != "" {
		p.PG = &rules.PGOptions{ClientTLS: o.pgClientTLS}
	}
	if o.mysqlClientTLS != "" {
		p.MySQL = &rules.MySQLOptions{ClientTLS: o.mysqlClientTLS}
	}
	if o.mock {
		p.Mock = &rules.MockSpec{}
	}
	return p
}

// newProxyAddCmd builds "snag proxy add".
func newProxyAddCmd(cf *clientFlags) *cobra.Command {
	o := &proxyAddOptions{}
	protos := make([]string, len(rules.Protocols))
	for i, p := range rules.Protocols {
		protos[i] = string(p)
	}
	last := len(protos) - 1
	cmd := &cobra.Command{
		Use:   "add --name NAME --protocol " + strings.Join(protos, "|") + " --listen ADDR (--upstream HOST:PORT | --mock)",
		Short: "Add a proxy and start its listener",
		Long: `Add a proxy and start its listener. --upstream is required, except for an
http proxy with --mock: that proxy gets an empty mock block (add routes with
"snag mock add") and, without an upstream, answers every request itself.`,
		Example: `  snag proxy add --name pg-main --protocol pg --listen :15432 --upstream 127.0.0.1:5432
  snag proxy add --name api --protocol http --listen :18080 --upstream api.internal:443 --tls-upstream
  snag proxy add --name cache --protocol redis --listen :16379 --upstream 127.0.0.1:6379
  snag proxy add --name db --protocol mysql --listen :13306 --upstream 127.0.0.1:3306
  snag proxy add --name stub --protocol http --listen :18081 --mock`,
		Args: func(cmd *cobra.Command, args []string) error {
			if o.mock {
				// Runs before cobra checks required flags.
				_ = cmd.Flags().SetAnnotation("upstream", cobra.BashCompOneRequiredFlag, []string{"false"})
			}
			return noArgs(cmd, args)
		},
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			v, err := c.AddProxy(ctx, o.spec())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "added proxy %s (%s) %s -> %s [%s]\n",
				clean(v.Name), v.Protocol, clean(listenAddr(v.Listen, viewStatus(v))), clean(upstreamLabel(v.ProxySpec, v.Status.Mock != nil)), clean(viewStatus(v).label(v.Enabled)))
			return nil
		}),
	}
	f := cmd.Flags()
	f.StringVar(&o.name, "name", "", "proxy name ([a-z0-9][a-z0-9-]{0,62})")
	f.StringVar(&o.protocol, "protocol", string(rules.ProtocolTCP), "protocol: "+strings.Join(protos[:last], ", ")+" or "+protos[last])
	f.StringVar(&o.listen, "listen", "", "listen address; a bare :port means 127.0.0.1:port")
	f.StringVar(&o.upstream, "upstream", "", "upstream host:port (may be left out with --mock)")
	f.BoolVar(&o.allowRemote, "allow-remote", false, "allow a non-loopback listen address")
	f.IntVar(&o.maxConns, "max-conns", 0, "maximum concurrent client connections (0 = unlimited)")
	f.BoolVar(&o.disabled, "disabled", false, "create the proxy disabled (connections refused)")
	f.BoolVar(&o.tlsUpstream, "tls-upstream", false, "connect to the upstream with TLS")
	f.StringVar(&o.tlsServerName, "tls-server-name", "", "server name to verify on the upstream certificate")
	f.StringVar(&o.tlsCAFile, "tls-ca-file", "", "PEM file of CA certificates for the upstream")
	f.BoolVar(&o.tlsInsecure, "tls-insecure-skip-verify", false, "do not verify the upstream certificate (dangerous)")
	f.StringVar(&o.tlsClient, "tls-client", "", "terminate: snag terminates the clients' TLS with a certificate from the local CA (http, grpc and redis)")
	f.StringArrayVar(&o.tlsCertNames, "tls-cert-name", nil, "DNS name or IP address of the certificate served to clients (repeatable; required with --tls-client terminate, --pg-client-tls terminate or --mysql-client-tls terminate)")
	f.StringVar(&o.tlsClientAuth, "tls-client-auth", "", "client certificate check: none, optional or require (http, grpc and pg; optional and require need --tls-client-ca-file; on pg they also refuse plaintext clients)")
	f.StringVar(&o.tlsClientCAFile, "tls-client-ca-file", "", "PEM file of the CAs that sign client certificates (http, grpc and pg; with --tls-client-auth optional or require)")
	f.StringVar(&o.pgClientTLS, "pg-client-tls", "", "pg only: deny (default), passthrough or terminate (terminate needs --tls-cert-name)")
	f.StringVar(&o.mysqlClientTLS, "mysql-client-tls", "", "mysql only: deny (default), passthrough or terminate (terminate needs --tls-cert-name and --tls-upstream)")
	f.BoolVar(&o.mock, "mock", false, "http only: give the proxy an empty mock block")
	for _, name := range []string{"name", "listen", "upstream"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

// viewStatus converts the API status of a proxy.
func viewStatus(v *client.ProxyView) statusInfo {
	return statusInfo{listening: v.Status.Listening, addr: v.Status.Addr, err: v.Status.Error, conns: v.Status.ActiveConns}
}

// newProxyLsCmd builds "snag proxy ls".
func newProxyLsCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List proxies with their status",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			ps, err := c.Proxies(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), ps)
			}
			t := newTable(cmd.OutOrStdout(), "NAME", "PROTOCOL", "LISTEN", "UPSTREAM", "TLS", "STATUS", "CONNS")
			for i := range ps {
				st := viewStatus(&ps[i])
				t.row(ps[i].Name, string(ps[i].Protocol), listenAddr(ps[i].Listen, st), upstreamLabel(ps[i].ProxySpec, ps[i].Status.Mock != nil),
					tlsLabel(&ps[i].ProxySpec), st.label(ps[i].Enabled), itoa(st.conns))
			}
			return t.flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// tlsLabel is the TLS column of proxy ls: which legs of p use TLS.
func tlsLabel(p *rules.ProxySpec) string {
	client, upstream := p.TerminatesClientTLS(), p.TLS != nil && p.TLS.Upstream
	switch {
	case client && upstream:
		return "client+upstream"
	case client:
		return "client"
	case upstream:
		return "upstream"
	}
	return "-"
}

// newProxyEnableCmd builds "snag proxy enable" (on) or "snag proxy disable".
func newProxyEnableCmd(cf *clientFlags, on bool) *cobra.Command {
	use, short := "enable NAME...", "Enable proxies (start listening)"
	if !on {
		use, short = "disable NAME...", "Disable proxies (stop listening; connections are refused)"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  minArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			for _, name := range args {
				v, err := c.Proxy(ctx, name)
				if err != nil {
					return fmt.Errorf("proxy %s: %w", name, err)
				}
				spec := v.ProxySpec
				if spec.Enabled != on {
					spec.Enabled = on
					if v, err = c.PutProxy(ctx, name, spec); err != nil {
						return fmt.Errorf("proxy %s: %w", name, err)
					}
				}
				st := viewStatus(v)
				if on && !st.listening {
					return errors.New("proxy " + name + " is enabled but not listening: " + clean(st.err))
				}
				fmt.Fprintf(cmd.OutOrStdout(), "proxy %s %s\n", name, st.label(v.Enabled))
			}
			return nil
		}),
	}
}
