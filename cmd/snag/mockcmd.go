package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// mockRouteType is the schema root "snag mock set" types values against.
var mockRouteType = reflect.TypeFor[rules.MockRoute]()

// newMockCmd builds "snag mock" and its subcommands.
func newMockCmd(cf *clientFlags) *cobra.Command {
	var proxy string
	cmd := &cobra.Command{
		Use:   "mock",
		Short: "Manage the mock routes of an http proxy of a running snag",
		Long: `Mock routes make an http proxy answer matching requests itself instead of
forwarding them. Routes are tried in order and the first enabled route whose
match passes answers with its responses in order (the last one repeats). An
unmatched request goes upstream, or gets the unmatched answer when the block
blocks unmatched requests or the proxy has no upstream (see "snag proxy add
--mock"). Every subcommand needs --proxy.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.PersistentFlags().StringVar(&proxy, "proxy", "", "the http proxy whose mock block to manage (required)")
	p := &proxy
	cmd.AddCommand(
		newMockLsCmd(cf, p),
		newMockGetCmd(cf, p),
		newMockAddCmd(cf, p),
		newMockReplaceCmd(cf, p),
		newMockSetCmd(cf, p),
		newMockEachCmd(cf, p, "rm NAME...", "Remove routes", []string{"remove", "delete"},
			func(ctx context.Context, c *client.Client, proxy, name string) (string, error) {
				return "removed mock route " + name + " from " + proxy, c.DeleteMockRoute(ctx, proxy, name)
			}),
		newMockEachCmd(cf, p, "on NAME...", "Enable routes", []string{"enable"},
			func(ctx context.Context, c *client.Client, proxy, name string) (string, error) {
				_, err := c.EnableMockRoute(ctx, proxy, name)
				return "mock route " + name + " on", err
			}),
		newMockEachCmd(cf, p, "off NAME...", "Disable routes (their hits are kept)", []string{"disable"},
			func(ctx context.Context, c *client.Client, proxy, name string) (string, error) {
				_, err := c.DisableMockRoute(ctx, proxy, name)
				return "mock route " + name + " off", err
			}),
		newMockBlockCmd(cf, p),
		&cobra.Command{
			Use:   "drop",
			Short: "Remove the whole mock block (routes and settings) of the proxy",
			Long: `Remove the whole mock block of the proxy, so every request goes upstream again
("snag mock rm" removes routes only). A proxy without an upstream must keep
its block: give it an upstream first.`,
			Args: noArgs,
			RunE: mockRunE(cf, p, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
				if err := c.DeleteMock(ctx, proxy); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), clean("removed the mock block of "+proxy))
				return nil
			}),
		},
		newMockExportCmd(cf, p),
		newMockImportCmd(cf, p),
		newMockVerbCmd(cf, p, "reset", "Restart the response sequences of every route (statistics are kept)", "sequences restarted", (*client.Client).ResetMock),
		newMockVerbCmd(cf, p, "reload", "Read the body_file fixtures of the block again and serve their current content", "fixtures reloaded", (*client.Client).ReloadMock),
	)
	return cmd
}

// mockRunE is cf.runE for a mock subcommand, which needs --proxy.
func mockRunE(cf *clientFlags, proxy *string, fn func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error) func(*cobra.Command, []string) error {
	run := cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
		return fn(ctx, cmd, c, *proxy, args)
	})
	return func(cmd *cobra.Command, args []string) error {
		if *proxy == "" {
			return usageError(errors.New("--proxy is required"))
		}
		return run(cmd, args)
	}
}

// newMockEachCmd builds a command that runs fn for every NAME argument. It
// stops at the first failure, like "snag rule rm".
func newMockEachCmd(cf *clientFlags, proxy *string, use, short string, aliases []string,
	fn func(ctx context.Context, c *client.Client, proxy, name string) (string, error)) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: aliases,
		Short:   short,
		Example: "  snag mock " + strings.Fields(use)[0] + " --proxy api login",
		Args:    minArgs(1),
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error {
			for _, name := range args {
				msg, err := fn(ctx, c, proxy, name)
				if err != nil {
					return fmt.Errorf("mock route %s: %w", name, err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), clean(msg))
			}
			return nil
		}),
	}
}

// newMockVerbCmd builds "snag mock reset" or "snag mock reload".
func newMockVerbCmd(cf *clientFlags, proxy *string, use, short, done string,
	fn func(c *client.Client, ctx context.Context, proxy string) (uint64, error)) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  noArgs,
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
			v, err := fn(c, ctx, proxy)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "mock %s: %s (version %d)\n", clean(proxy), done, v)
			return nil
		}),
	}
}

// newMockLsCmd builds "snag mock ls".
func newMockLsCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the routes in order with their hits and the files root",
		Long: `List the routes of the block in order. HITS counts the requests a route
answered since its sequence (re)started and NEXT is the 1-based response its
next hit gets. The last line is the files root body_file paths are read from
on the server ("none" when snag runs without one). --json prints the block
with its status as the API returns it.`,
		Example: "  snag mock ls --proxy api",
		Args:    noArgs,
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
			v, err := c.Mock(ctx, proxy)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(out, v)
			}
			st, err := c.State(ctx)
			if err != nil {
				return err
			}
			hits := make(map[string]client.MockRouteStatus, len(v.Status.Routes))
			for _, s := range v.Status.Routes {
				hits[s.Name] = s
			}
			t := newTable(out, "ROUTE", "ENABLED", "MATCH", "RESPONSES", "HITS", "NEXT")
			for _, r := range v.Routes {
				s := hits[r.Name]
				t.row(r.Name, onOff(r.Enabled), matchSummary(r.Match), strconv.Itoa(len(r.Responses)),
					strconv.FormatUint(s.Hits, 10), strconv.Itoa(s.NextResponse))
			}
			if err := t.flush(); err != nil {
				return err
			}
			root := st.FilesRoot
			if root == "" {
				root = "none"
			}
			_, err = fmt.Fprintln(out, "files root: "+clean(root))
			return err
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// matchSummary renders the match of a route in one line ("any" when it
// matches every request).
func matchSummary(m rules.Match) string {
	var parts []string
	for _, s := range []string{m.Method, m.Path} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if m.Host != "" {
		parts = append(parts, "host="+m.Host)
	}
	for _, k := range slices.Sorted(maps.Keys(m.Headers)) {
		parts = append(parts, k+"="+m.Headers[k])
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, " ")
}

// mockRouteSummary describes a route in one line.
func mockRouteSummary(r *rules.MockRoute) string {
	return onOff(r.Enabled) + ", match " + matchSummary(r.Match) + ", " + plural(len(r.Responses), "response")
}

// newMockGetCmd builds "snag mock get".
func newMockGetCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "get NAME",
		Short:   "Print one route (YAML, or JSON with --json)",
		Example: "  snag mock get --proxy api login > login.yaml",
		Args:    exactArgs(1),
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error {
			r, err := c.MockRoute(ctx, proxy, args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			b, err := r.MarshalYAML()
			if err != nil {
				return err
			}
			return writeYAML(cmd.OutOrStdout(), b)
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// writeYAML writes the YAML document b, escaping the control and format
// characters the encoder writes raw so that it is safe on a terminal.
func writeYAML(w io.Writer, b []byte) error {
	if strings.ContainsFunc(string(b), func(c rune) bool { return c != '\n' && c != '\t' && clean(string(c)) != string(c) }) {
		var err error
		if b, err = escapedYAMLDoc(b); err != nil {
			return err
		}
	}
	_, err := w.Write(b)
	return err
}

// mockRouteFlags are the flags of "snag mock add" that build a route; none
// of them goes with -f.
var mockRouteFlags = []string{"name", "method", "path", "host", "header", "status", "body", "body-file",
	"content-type", "set-header", "template", "disabled"}

// newMockAddCmd builds "snag mock add".
func newMockAddCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var (
		file, before        string
		r                   rules.MockRoute
		resp                rules.MockResponse
		headers, setHeaders []string
		disabled            bool
	)
	cmd := &cobra.Command{
		Use:   "add (-f FILE | --name R [--method M] [--path GLOB] ...) [--before ROUTE]",
		Short: "Add a route from a file or from flags",
		Long: `Add a route to the block, appended or with --before in front of another route.
A proxy without a block gets one. Two forms:

  -f FILE      a route in YAML or JSON, with any number of responses
               (sequences, times, templates); "-" reads stdin
  --name R     a route with one response, built from the flags

--header NAME=GLOB matches a request header (an empty GLOB matches a present,
empty header) and --set-header NAME=VALUE sets a response header; both
repeat. --body-file PATH is sent as given and read on the server, under the
files root snag was started with ("snag mock ls" prints it), not on this
machine. A route serves as soon as it is added unless --disabled.`,
		Example: `  snag mock add --proxy api --name login --method POST --path /v1/login --status 200 --body '{"token":"t"}' --content-type application/json
  snag mock add --proxy api --name report --path '/reports/*' --body-file reports/big.json
  snag mock add --proxy api -f route.yaml --before login`,
		Args: noArgs,
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
			var (
				got *client.MockRoute
				err error
			)
			if file != "" {
				for _, f := range mockRouteFlags {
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
					var fr rules.MockRoute
					if err := rules.DecodeJSON(data, &fr); err != nil {
						return err
					}
					got, err = c.AddMockRoute(ctx, proxy, fr, client.Before(before))
				} else {
					got, err = c.AddMockRouteYAML(ctx, proxy, data, client.Before(before))
				}
				if err != nil {
					return err
				}
			} else {
				if r.Name == "" {
					return usageError(errors.New("give -f FILE or --name R (see --help)"))
				}
				if cmd.Flags().Changed("body") && cmd.Flags().Changed("body-file") {
					return usageError(errors.New("--body and --body-file cannot be combined"))
				}
				if r.Match.Headers, err = nameValues("--header", headers); err != nil {
					return err
				}
				if resp.Headers, err = nameValues("--set-header", setHeaders); err != nil {
					return err
				}
				// A MockRoute literal is disabled unless Enabled is set.
				r.Enabled = !disabled
				r.Responses = []rules.MockResponse{resp}
				if got, err = c.AddMockRoute(ctx, proxy, r, client.Before(before)); err != nil {
					return err
				}
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("added mock route "+got.Name+" on "+proxy+": "+mockRouteSummary(got)))
			return nil
		}),
	}
	f := cmd.Flags()
	f.StringVarP(&file, "file", "f", "", "route file (YAML or JSON); \"-\" reads stdin")
	f.StringVar(&before, "before", "", "insert the route before this route instead of appending it")
	f.StringVar(&r.Name, "name", "", "route name")
	f.StringVar(&r.Match.Method, "method", "", "match this HTTP method")
	f.StringVar(&r.Match.Path, "path", "", "match URL paths with this glob (no query string)")
	f.StringVar(&r.Match.Host, "host", "", "match Host headers with this glob")
	f.StringArrayVar(&headers, "header", nil, "match a request header: NAME=GLOB (repeatable)")
	f.IntVar(&resp.Status, "status", 0, "response status (default 200)")
	f.StringVar(&resp.Body, "body", "", "response body")
	f.StringVar(&resp.BodyFile, "body-file", "", "response body file, a path under the server's files root")
	f.StringVar(&resp.ContentType, "content-type", "", "response Content-Type")
	f.StringArrayVar(&setHeaders, "set-header", nil, "set a response header: NAME=VALUE (repeatable)")
	f.BoolVar(&resp.Template, "template", false, "expand placeholders in the body and X-* header values")
	f.BoolVar(&disabled, "disabled", false, "add the route disabled")
	return cmd
}

// nameValues parses NAME=VALUE flag values into a map; nil when there are
// none. The value may be empty, the name may not.
func nameValues(flag string, list []string) (map[string]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	m := make(map[string]string, len(list))
	for _, s := range list {
		name, value, ok := strings.Cut(s, "=")
		if !ok || name == "" {
			return nil, usageError(fmt.Errorf("%s %q: want NAME=VALUE", flag, clean(s)))
		}
		m[name] = value
	}
	return m, nil
}

// mockFile reads the -f document of a mock command.
func mockFile(cmd *cobra.Command, file, what string) ([]byte, error) {
	if file == "" {
		return nil, usageError(fmt.Errorf("give the %s file with -f FILE", what))
	}
	return readInput(file, cmd.InOrStdin())
}

// newMockReplaceCmd builds "snag mock replace".
func newMockReplaceCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "replace NAME -f FILE",
		Short: "Replace a route, keeping its place",
		Long: `Replace the route NAME with the one in FILE (YAML or JSON; "-" reads stdin),
keeping its place in the block. The name in the file must be NAME (or be left
out); a route without "enabled" is enabled. Use it to edit a response
sequence: "snag mock get" prints a route to edit.`,
		Example: "  snag mock get --proxy api login > login.yaml && $EDITOR login.yaml && snag mock replace --proxy api login -f login.yaml",
		Args:    exactArgs(1),
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error {
			data, err := mockFile(cmd, file, "route")
			if err != nil {
				return err
			}
			decode := rules.DecodeYAML
			if isJSON(data) {
				decode = rules.DecodeJSON
			}
			var r rules.MockRoute
			if err := decode(data, &r); err != nil {
				return err
			}
			got, err := c.PutMockRoute(ctx, proxy, args[0], r)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("replaced mock route "+got.Name+" on "+proxy+": "+mockRouteSummary(got)))
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "route file (YAML or JSON); \"-\" reads stdin")
	return cmd
}

// newMockSetCmd builds "snag mock set".
func newMockSetCmd(cf *clientFlags, proxy *string) *cobra.Command {
	return &cobra.Command{
		Use:   "set NAME key.path=value...",
		Short: "Change fields of a route live",
		Long: `Change fields of a route with a JSON merge patch, typed as for "snag rule set":
each value takes the type of its field in the route schema (status=503 is a
number, body=42 a string, enabled=false a boolean, objects and lists take
JSON). null clears an optional field that is not text (match.headers=null);
an empty value clears an optional text field (match.path=,
responses[0].body_file=). Lists are addressed by index:
responses[0].status=503 changes the first response and keeps the others, and
responses[1]=null removes the second; the whole list is sent, since a merge
patch replaces lists. Setting an object (match={"path":"/v2/*"}) replaces it
whole; match.headers.NAME and responses[0].headers.NAME change one entry. To
rewrite a response sequence, use "snag mock replace". The name cannot be
changed.`,
		Example: `  snag mock set --proxy api login responses[0].status=503
  snag mock set --proxy api login match.path=/v2/login enabled=false`,
		Args: minArgs(2),
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error {
			cur, err := c.MockRoute(ctx, proxy, args[0])
			if err != nil {
				return err
			}
			b, err := json.Marshal(cur)
			if err != nil {
				return err
			}
			patch, err := buildSpecPatch(b, args[1:], mockRouteType, "route")
			if err != nil {
				return usageError(err)
			}
			got, err := c.PatchMockRoute(ctx, proxy, args[0], patch)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("updated mock route "+got.Name+" on "+proxy+": "+mockRouteSummary(got)))
			return nil
		}),
	}
}

// buildSpecPatch turns "key.path=value" arguments into an RFC 7396 merge
// patch for the object of schema typ (a route or a capture, named by what)
// whose current JSON is current, as buildRulePatch does for rules.
func buildSpecPatch(current []byte, args []string, typ reflect.Type, what string) (map[string]any, error) {
	orig, err := decodeGeneric(current)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", what, err)
	}
	// A second decode is the working copy (setIn edits in place).
	doc, err := decodeGeneric(current)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", what, err)
	}
	for _, arg := range args {
		a, err := parseTypedAssignment(arg, typ)
		if err != nil {
			return nil, err
		}
		if a.path[0].Key == "name" {
			return nil, fmt.Errorf("the %s name cannot be changed (add a new %s and remove this one)", what, what)
		}
		if doc, err = setIn(doc, a.path, a.value, a.del, nil); err != nil {
			return nil, err
		}
	}
	// Both are objects, so the patch is one too ({} when nothing changed).
	patch, _ := mergeDiff(orig, doc)
	m, _ := patch.(map[string]any)
	return m, nil
}

// newMockBlockCmd builds "snag mock block".
func newMockBlockCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var (
		status int
		body   string
	)
	cmd := &cobra.Command{
		Use:   "block on|off [--status N] [--body S]",
		Short: "Answer unmatched requests (on) or send them upstream (off)",
		Long: `With on, requests no route matches get the unmatched answer (404 and a short
text body unless --status and --body change it) instead of going upstream. A
proxy without an upstream always answers them. The routes, their hits and
their fixtures are kept.

The block is read and written back whole, so a change another client makes
in between (a route added, removed, edited or toggled, or the block dropped)
is undone.`,
		Example: `  snag mock block --proxy api on
  snag mock block --proxy api on --status 503 --body 'not mocked'`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := exactArgs(1)(cmd, args); err != nil {
				return err
			}
			if args[0] != "on" && args[0] != "off" {
				return usageError(fmt.Errorf("block: want on or off, got %q", args[0]))
			}
			return nil
		},
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, args []string) error {
			v, err := c.Mock(ctx, proxy)
			if err != nil {
				return err
			}
			// The view's status is not part of the block: send the block only.
			m := v.MockSpec
			m.BlockUnmatched = args[0] == "on"
			if cmd.Flags().Changed("status") || cmd.Flags().Changed("body") {
				u := rules.MockUnmatched{}
				if m.Unmatched != nil {
					u = *m.Unmatched
				}
				if cmd.Flags().Changed("status") {
					u.Status = status
				}
				if cmd.Flags().Changed("body") {
					u.Body = body
				}
				m.Unmatched = &u
			}
			// Known limit: GET then PUT is not atomic, so any change another client makes to the block in between is undone; use a conditional PUT once the API has one.
			got, err := c.PutMock(ctx, proxy, m)
			if err != nil {
				return err
			}
			line := "proxy " + proxy + ": block_unmatched " + onOff(got.BlockUnmatched)
			if got.Status.BlockUnmatchedEffective != got.BlockUnmatched {
				line += " (no upstream: unmatched requests are still answered)"
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean(line))
			return nil
		}),
	}
	cmd.Flags().IntVar(&status, "status", 0, "status of the unmatched answer")
	cmd.Flags().StringVar(&body, "body", "", "body of the unmatched answer")
	return cmd
}

// newMockExportCmd builds "snag mock export".
func newMockExportCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "export [-o FILE]",
		Short: "Print the whole mock block as YAML",
		Long: `Print the mock block of the proxy as YAML that "snag mock import" takes back
(without its status). -o FILE writes it as "snag export -o" does.`,
		Example: "  snag mock export --proxy api -o api-mock.yaml",
		Args:    noArgs,
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
			v, err := c.Mock(ctx, proxy)
			if err != nil {
				return err
			}
			data, err := v.MockSpec.MarshalYAML()
			if err != nil {
				return err
			}
			return writeExported(cmd, output, data, "the mock block of "+proxy)
		}),
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write to FILE instead of stdout")
	return cmd
}

// newMockImportCmd builds "snag mock import".
func newMockImportCmd(cf *clientFlags, proxy *string) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "import -f FILE",
		Short: "Replace the whole mock block (YAML or JSON)",
		Long: `Replace the mock block of the proxy with FILE ("-" reads stdin) in one step.
Routes whose definition did not change keep their hits and sequences.`,
		Example: "  snag mock import --proxy api -f api-mock.yaml",
		Args:    noArgs,
		RunE: mockRunE(cf, proxy, func(ctx context.Context, cmd *cobra.Command, c *client.Client, proxy string, _ []string) error {
			data, err := mockFile(cmd, file, "mock block")
			if err != nil {
				return err
			}
			var v *client.MockView
			if isJSON(data) {
				var m rules.MockSpec
				if err := rules.DecodeJSON(data, &m); err != nil {
					return err
				}
				v, err = c.PutMock(ctx, proxy, m)
			} else {
				// Sent as is: the server refuses an empty document, which a
				// local decode would turn into an empty block.
				v, err = c.PutMockYAML(ctx, proxy, data)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("imported "+displayPath(file)+" into the mock block of "+proxy+" ("+plural(len(v.Routes), "route")+")"))
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "mock block file (YAML or JSON); \"-\" reads stdin")
	return cmd
}
