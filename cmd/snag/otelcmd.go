package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// otelOn is --otel given without a value: the block of the config, or one
// with every default.
const otelOn = "on"

// otelFlags are the trace export flags of snag up and snag run.
type otelFlags struct {
	endpoint string
	allow    []string
}

func (o *otelFlags) register(f *pflag.FlagSet) {
	f.StringVar(&o.endpoint, "otel", "", "export trace spans over OTLP/HTTP to `URL`; without a value, to the endpoint of the "+
		"config's otel block or "+rules.DefaultOTelEndpoint)
	f.Lookup("otel").NoOptDefVal = otelOn
	f.StringArrayVar(&o.allow, "allow-remote-otel", nil, "allow trace export to this non-loopback `HOST[:PORT]` (port "+
		strconv.Itoa(rules.DefaultOTelRemotePort)+" when left out, IPv6 in brackets; repeatable, at most "+strconv.Itoa(rules.MaxOTelRemote)+")")
}

// apply adds the otel block to cfg when --otel is given and returns the
// destinations --allow-remote-otel allows. An error is a bad flag value.
// The caller validates cfg afterwards (engine.New does).
func (o *otelFlags) apply(flags *pflag.FlagSet, cfg *rules.Config, logger *slog.Logger) ([]rules.HostPort, error) {
	if len(o.allow) > rules.MaxOTelRemote {
		return nil, fmt.Errorf("--allow-remote-otel: at most %d destinations, got %d", rules.MaxOTelRemote, len(o.allow))
	}
	var remote []rules.HostPort
	for _, s := range o.allow {
		h, err := rules.ParseHostPort(s)
		if err != nil {
			return nil, fmt.Errorf("--allow-remote-otel: %s", clean(err.Error()))
		}
		remote = append(remote, h)
	}
	if flags.Changed("otel") {
		if cfg.OTel == nil {
			cfg.OTel = &rules.OTelConfig{}
		}
		if o.endpoint != otelOn && o.endpoint != "" {
			cfg.OTel.Endpoint = o.endpoint
		}
		cfg.OTel.ApplyDefaults()
	}
	for _, h := range remote {
		logger.Warn("otel: export to " + h.String() + " allowed (--allow-remote-otel)")
	}
	return remote, nil
}

// newOTelCmd builds "snag otel" and its subcommands.
func newOTelCmd(cf *clientFlags) *cobra.Command {
	status := newOTelStatusCmd(cf)
	cmd := &cobra.Command{
		Use:   "otel [status] [--json]",
		Short: "Show or test trace export of a running snag",
		Long: `snag exports a span for every sampled http request, grpc call and pg or
mysql statement over OTLP/HTTP when the config has an otel block (or snag
up/run got --otel). "snag otel status" shows the exporter's state and
counters; "snag otel test" sends one test span to the configured endpoint.
snag does not read OTEL_* environment variables.`,
		Args: noArgs,
		RunE: status.RunE,
	}
	cmd.Flags().AddFlagSet(status.Flags())
	addClientFlags(cmd, cf)
	cmd.AddCommand(status, &cobra.Command{
		Use:   "test",
		Short: "Send one test span to the configured endpoint (exit 1 when it fails)",
		Long: `Send one synthetic span (a new trace, name snag.test, attribute snag.test=true)
to the endpoint of the otel block, through the same destination checks as
export, and print how the collector answered. It changes no counter. The
command exits 1 when the span was not accepted.`,
		Example: "  snag otel test",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			res, err := c.TestOTel(ctx)
			if err != nil {
				return err
			}
			line := fmt.Sprintf("trace=%s status=%d dur=%sms", res.TraceID, res.StatusCode, strconv.FormatFloat(res.DurationMS, 'f', 1, 64))
			if res.Rejected > 0 {
				line += fmt.Sprintf(" rejected=%d", res.Rejected)
			}
			if res.OK {
				fmt.Fprintln(cmd.OutOrStdout(), clean("ok "+line))
				return nil
			}
			why := res.Error
			if why == "" {
				why = "span rejected"
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("failed "+line))
			return errors.New(clean("otel test: " + why))
		}),
	})
	return cmd
}

// newOTelStatusCmd builds "snag otel status".
func newOTelStatusCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "status [--json]",
		Short:   "Show the trace exporter's state, endpoint and counters",
		Example: "  snag otel status",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			v, err := c.OTel(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), v)
			}
			printOTelStatus(cmd.OutOrStdout(), v)
			return nil
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the block and the status as the API returns them")
	return cmd
}

func printOTelStatus(w io.Writer, v *client.OTelView) {
	st := v.Status
	if v.Config == nil {
		fmt.Fprintln(w, "otel: off (the config has no otel block)")
		return
	}
	fmt.Fprintln(w, clean("otel: "+st.State+" -> "+st.Endpoint))
	fmt.Fprintf(w, "queue: %d/%d\n", st.QueueSpans, st.QueueCap)
	fmt.Fprintf(w, "spans: queued %d, exported %d, rejected %d\n", st.Queued, st.Exported, st.Rejected)
	var dropped []string
	for _, r := range []string{events.OTelDropQueueFull, events.OTelDropExportFailed, events.OTelDropTooLarge, events.OTelDropRefused, events.OTelDropShutdown} {
		dropped = append(dropped, r+"="+strconv.FormatUint(st.Dropped[r], 10))
	}
	fmt.Fprintln(w, "dropped: "+strings.Join(dropped, " "))
	fmt.Fprintf(w, "exports: %d ok, %d failed, %d retries\n", st.Exports, st.ExportErrors, st.Retries)
	last := "-"
	if !st.LastExport.IsZero() {
		last = st.LastExport.Local().Format("15:04:05.000")
	}
	lastErr := st.LastError
	if lastErr == "" {
		lastErr = "-"
	}
	fmt.Fprintln(w, clean("last export: "+last+"  last error: "+lastErr))
}

// otelLine is the "Tracing:" line of snag up, or "" without an otel block.
func otelLine(in *instance) string {
	if in.eng.RuleSet().Trace() == nil {
		return ""
	}
	return clean("Tracing: OTLP -> " + strings.TrimPrefix(in.eng.OTelStats().Endpoint, "http://"))
}
