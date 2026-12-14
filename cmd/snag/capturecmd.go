package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// captureType is the schema root "snag capture set" types values against.
var captureType = reflect.TypeFor[rules.CaptureSpec]()

// newCaptureCmd builds "snag capture" and its subcommands.
func newCaptureCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "capture",
		Short: "Record redacted HAR of the http proxies of a running snag",
		Long: `A capture records the requests and responses of one http proxy, or of every
http proxy ("*"), as redacted HAR 1.2 entries in a bounded store on the
server, oldest first. Secrets are always hidden (Authorization, cookies,
token-like headers and parameters, and the names given with --redact-header
and --redact-param); bodies are recorded only with --bodies, and are then
not redacted (except the parameters of an uncompressed form body). "snag
capture download" writes the HAR file on this machine.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.AddCommand(
		newCaptureLsCmd(cf),
		newCaptureGetCmd(cf),
		newCaptureAddCmd(cf),
		newCaptureSetCmd(cf),
		newCaptureEachCmd(cf, "rm NAME...", "Remove captures and their entries", []string{"remove", "delete"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				return "removed capture " + name, c.DeleteCapture(ctx, name)
			}),
		newCaptureEachCmd(cf, "on NAME...", "Start recording", []string{"enable", "start"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				_, err := c.EnableCapture(ctx, name)
				return "capture " + name + " on", err
			}),
		newCaptureEachCmd(cf, "off NAME...", "Stop recording (the entries are kept)", []string{"disable", "stop"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				_, err := c.DisableCapture(ctx, name)
				return "capture " + name + " off", err
			}),
		&cobra.Command{
			Use:     "clear NAME",
			Short:   "Remove every entry of a capture (it keeps recording)",
			Example: "  snag capture clear api-har",
			Args:    exactArgs(1),
			RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
				if _, err := c.ClearCapture(ctx, args[0], 0); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), clean("capture "+args[0]+" cleared"))
				return nil
			}),
		},
		newCaptureDownloadCmd(cf),
	)
	return cmd
}

// newCaptureEachCmd builds a command that runs fn for every NAME argument.
// It stops at the first failure, like "snag mock rm".
func newCaptureEachCmd(cf *clientFlags, use, short string, aliases []string,
	fn func(ctx context.Context, c *client.Client, name string) (string, error)) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: aliases,
		Short:   short,
		Example: "  snag capture " + use[:len(use)-len(" NAME...")] + " api-har",
		Args:    minArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			for _, name := range args {
				msg, err := fn(ctx, c, name)
				if err != nil {
					return fmt.Errorf("capture %s: %w", name, err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), clean(msg))
			}
			return nil
		}),
	}
}

// captureDropped counts the entries a capture lost: kept without bodies
// does not count.
func captureDropped(d client.CaptureDropped) uint64 { return d.TooLarge + d.PolicyChanged }

// newCaptureLsCmd builds "snag capture ls".
func newCaptureLsCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the captures with their entries",
		Long: `List the captures in order. ENTRIES and BYTES are what the store holds now
(the oldest entries are evicted to stay within max_entries and max_bytes);
DROPPED counts entries that were never stored: too large for the store, or
recorded under redaction that was tightened before they finished. --json
prints the captures with their status as the API returns them.`,
		Example: "  snag capture ls",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			list, err := c.Captures(ctx)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(out, list)
			}
			t := newTable(out, "NAME", "PROXY", "STATE", "ENTRIES", "BYTES", "DROPPED")
			for _, v := range list {
				t.row(v.Name, v.Proxy, onOff(v.Enabled), strconv.Itoa(v.Status.Entries),
					strconv.FormatInt(v.Status.Bytes, 10), strconv.FormatUint(captureDropped(v.Status.Dropped), 10))
			}
			return t.flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// newCaptureGetCmd builds "snag capture get".
func newCaptureGetCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "get NAME",
		Short:   "Print one capture (YAML that add -f takes, or JSON with its status with --json)",
		Example: "  snag capture get api-har > api-har.yaml",
		Args:    exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			v, err := c.Capture(ctx, args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), v)
			}
			b, err := yaml.Marshal(v.CaptureSpec)
			if err != nil {
				return err
			}
			return writeYAML(cmd.OutOrStdout(), b)
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// captureFlags are the flags of "snag capture add" that build a capture;
// none of them goes with -f.
var captureFlags = []string{"name", "proxy", "bodies", "max-entries", "max-bytes", "max-body-bytes",
	"redact-header", "redact-param", "disabled"}

// captureSummary describes a capture in one line.
func captureSummary(v *client.CaptureView) string {
	return "proxy " + v.Proxy + ", " + onOff(v.Enabled) + ", bodies " + onOff(v.Bodies)
}

// checkRange refuses the value of flag when it was given and is outside
// lo..hi (an unset flag takes the server's default).
func checkRange(cmd *cobra.Command, flag string, v, lo, hi int64) error {
	if cmd.Flags().Changed(flag) && (v < lo || v > hi) {
		return usageError(fmt.Errorf("--%s must be %d..%d, got %d", flag, lo, hi, v))
	}
	return nil
}

// newCaptureAddCmd builds "snag capture add".
func newCaptureAddCmd(cf *clientFlags) *cobra.Command {
	var (
		file     string
		s        rules.CaptureSpec
		disabled bool
	)
	cmd := &cobra.Command{
		Use:   "add (-f FILE | --name N --proxy P|'*' ...)",
		Short: "Add a capture from a file or from flags",
		Long: `Add a capture, from a YAML or JSON file ("-" reads stdin) or from the flags.
It records from the moment it is added unless --disabled. Sizes are byte
counts: --max-bytes 1048576..134217728 (default 16777216), --max-entries
1..100000 (default 1000), --max-body-bytes 1..8388608 (default 65536), and
the max_bytes of all captures together may not exceed 268435456.

--bodies records request and response bodies, cut to --max-body-bytes. Bodies
are not redacted (except the parameters of an uncompressed form body): do not
record bodies of authenticated traffic.`,
		Example: `  snag capture add --name api-har --proxy api
  snag capture add --name all --proxy '*' --redact-header x-tenant --redact-param tenant
  snag capture add -f capture.yaml`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			var (
				got *client.CaptureView
				err error
			)
			if file != "" {
				for _, f := range captureFlags {
					if cmd.Flags().Changed(f) {
						return usageError(fmt.Errorf("-f cannot be combined with --%s", f))
					}
				}
				data, err := readInput(file, cmd.InOrStdin())
				if err != nil {
					return err
				}
				if isJSON(data) {
					// JSON is sent as JSON: YAML does not know every JSON escape.
					var fs rules.CaptureSpec
					if err := rules.DecodeJSON(data, &fs); err != nil {
						return err
					}
					got, err = c.AddCapture(ctx, fs)
				} else {
					got, err = c.AddCaptureYAML(ctx, data)
				}
				if err != nil {
					return err
				}
			} else {
				if s.Name == "" || s.Proxy == "" {
					return usageError(errors.New("give -f FILE, or --name N and --proxy P (see --help)"))
				}
				for _, err := range []error{
					checkRange(cmd, "max-entries", int64(s.MaxEntries), 1, rules.MaxCaptureMaxEntries),
					checkRange(cmd, "max-bytes", s.MaxBytes, rules.MinCaptureMaxBytes, rules.MaxCaptureMaxBytes),
					checkRange(cmd, "max-body-bytes", int64(s.MaxBodyBytes), 1, rules.MaxCaptureMaxBodyBytes),
				} {
					if err != nil {
						return err
					}
				}
				// A CaptureSpec literal is disabled unless Enabled is set.
				s.Enabled = !disabled
				if got, err = c.AddCapture(ctx, s); err != nil {
					return err
				}
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("added capture "+got.Name+": "+captureSummary(got)))
			return nil
		}),
	}
	f := cmd.Flags()
	f.StringVarP(&file, "file", "f", "", "capture file (YAML or JSON); \"-\" reads stdin")
	f.StringVar(&s.Name, "name", "", "capture name")
	f.StringVar(&s.Proxy, "proxy", "", `the http proxy to record, or "*" for every http proxy`)
	f.BoolVar(&s.Bodies, "bodies", false, "record request and response bodies (not redacted, except form parameters)")
	f.IntVar(&s.MaxEntries, "max-entries", 0, "keep at most this many entries (default 1000)")
	f.Int64Var(&s.MaxBytes, "max-bytes", 0, "keep at most this many bytes of entries (default 16777216)")
	f.IntVar(&s.MaxBodyBytes, "max-body-bytes", 0, "cut each recorded body to this many bytes (default 65536)")
	f.StringArrayVar(&s.Redact.Headers, "redact-header", nil, "also hide the value of this header (repeatable)")
	f.StringArrayVar(&s.Redact.Params, "redact-param", nil, "also hide the value of this query or form parameter (repeatable)")
	f.BoolVar(&disabled, "disabled", false, "add the capture without recording yet")
	return cmd
}

// newCaptureSetCmd builds "snag capture set".
func newCaptureSetCmd(cf *clientFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "set NAME key.path=value...",
		Short: "Change fields of a capture live",
		Long: `Change fields of a capture with a JSON merge patch, typed as for "snag rule
set": max_bytes=2097152 is a number, bodies=true a boolean, lists take JSON
(redact.headers=["x-tenant"]) and replace the whole list. Tightening what is
hidden (adding a redact name, turning bodies off or lowering max_body_bytes)
clears the entries recorded so far. The name cannot be changed.`,
		Example: `  snag capture set api-har max_entries=5000
  snag capture set api-har 'redact.headers=["x-tenant","x-user"]'`,
		Args: minArgs(2),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			cur, err := c.Capture(ctx, args[0])
			if err != nil {
				return err
			}
			b, err := json.Marshal(cur.CaptureSpec)
			if err != nil {
				return err
			}
			patch, err := buildSpecPatch(b, args[1:], captureType, "capture")
			if err != nil {
				return usageError(err)
			}
			got, err := c.PatchCapture(ctx, args[0], patch)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("updated capture "+got.Name+": "+captureSummary(got)))
			return nil
		}),
	}
}

// newCaptureDownloadCmd builds "snag capture download".
func newCaptureDownloadCmd(cf *clientFlags) *cobra.Command {
	var (
		output string
		clear  bool
	)
	cmd := &cobra.Command{
		Use:   "download NAME -o FILE [--clear]",
		Short: "Write the entries of a capture to a HAR file",
		Long: `Write the entries of the capture as one HAR 1.2 document to FILE, or to
stdout with -o -. FILE is written as "snag export -o" writes: a new file is
created readable by its owner only (bodies are not redacted, except the
parameters of an uncompressed form body), and a file of yours keeps its mode.
It is replaced only once the whole document arrived (behind a symbolic link,
once it is held in the system temporary directory); a FIFO or device is
written in place.

--clear then removes the entries that were downloaded, and only those: entries
recorded during the download are kept. Nothing is removed when the download
or the write failed. One download runs at a time on the server; another one
waits a few seconds, then fails asking to retry.`,
		Example: `  snag capture download api-har -o api.har
  snag capture download api-har -o api.har --clear
  snag capture download api-har -o - | jq '.log.entries | length'`,
		Args: exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			name := args[0]
			if output == "" {
				return usageError(errors.New(`give the output file with -o FILE ("-" for stdout)`))
			}
			var seq uint64
			download := func(w io.Writer) error {
				var err error
				seq, err = c.DownloadHAR(ctx, name, w)
				return err
			}
			where := output
			var err error
			if output == "-" {
				where = "stdout"
				err = download(cmd.OutOrStdout())
			} else {
				err = writeFileAtomicFrom(output, 0o600, download)
			}
			if err != nil {
				return err
			}
			msg := "downloaded capture " + name + " to " + where
			// The document is stored: only now may its entries go, and
			// only up to seq (clearing through 0 would clear everything).
			if clear && seq > 0 {
				if _, err := c.ClearCapture(ctx, name, seq); err != nil {
					return fmt.Errorf("%s, but clearing it failed (its entries are kept): %w", msg, err)
				}
				msg += fmt.Sprintf(", cleared through entry %d", seq)
			}
			fmt.Fprintln(cmd.ErrOrStderr(), clean(msg))
			return nil
		}),
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", `write to FILE ("-" for stdout); required`)
	cmd.Flags().BoolVar(&clear, "clear", false, "then remove the downloaded entries from the capture")
	return cmd
}
