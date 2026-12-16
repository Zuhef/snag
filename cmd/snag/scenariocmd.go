package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
	"github.com/zuhef/snag/pkg/client"
)

// maxRunScenarios bounds snag run --scenario: the engine runs at most 16
// scenarios at once.
const maxRunScenarios = 16

// scenarioStopTimeout bounds the stop a signal sends to a foreground
// "snag scenario start".
const scenarioStopTimeout = 10 * time.Second

// streamEndWait bounds how long a foreground start waits, after a read
// failed, for the event stream to say whether snag shut down.
const streamEndWait = 2 * time.Second

// newScenarioCmd builds "snag scenario" and its subcommands.
func newScenarioCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scenario",
		Short: "Run and manage scenarios (timelines of rule phases) of a running snag",
		Long: `A scenario is a named list of phases defined in the config (scenarios:). While
a phase is active, the rules it enables are on, every other rule the scenario
uses is off, and its set: entries replace fields of rules. When the run ends
(completed, stopped, expired, panic mode...) the rules are restored as the
config defines them. A definition cannot change while it runs.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.AddCommand(
		newScenarioLsCmd(cf),
		newScenarioGetCmd(cf),
		newScenarioAddCmd(cf),
		newScenarioReplaceCmd(cf),
		newScenarioEachCmd(cf, "rm NAME...", "Remove scenarios (not while they run)", []string{"remove", "delete"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				return "removed scenario " + name, c.DeleteScenario(ctx, name)
			}),
		newScenarioStartCmd(cf),
		newScenarioEachCmd(cf, "stop NAME...", "Stop running scenarios and restore their rules", nil,
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				v, err := c.StopScenario(ctx, name)
				if err != nil {
					return "", err
				}
				return endLine(v), nil
			}),
		newScenarioStatusCmd(cf),
	)
	return cmd
}

// newScenarioEachCmd builds a command that runs fn for every NAME argument.
func newScenarioEachCmd(cf *clientFlags, use, short string, aliases []string,
	fn func(ctx context.Context, c *client.Client, name string) (string, error)) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: aliases,
		Short:   short,
		Example: "  snag scenario " + strings.Fields(use)[0] + " db-brownout",
		Args:    minArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			// Go on after a failure: a stop of several runs must reach
			// every one of them.
			failed := false
			for _, name := range args {
				msg, err := fn(ctx, c, name)
				if err != nil {
					printError(cmd.ErrOrStderr(), fmt.Errorf("scenario %s: %w", name, err))
					failed = true
					continue
				}
				fmt.Fprintln(cmd.OutOrStdout(), clean(msg))
			}
			if failed {
				return withCode(codeFailure, nil)
			}
			return nil
		}),
	}
}

// newScenarioLsCmd builds "snag scenario ls".
func newScenarioLsCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List scenarios in config order",
		Long: `List scenarios in config order. --json prints the scenario views of the API,
where header values read REDACTED: use "snag scenario get" for a definition
to edit and send back.`,
		Example: "  snag scenario ls\n  snag scenario ls --json",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			vs, err := c.Scenarios(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				if vs == nil {
					vs = []client.ScenarioView{}
				}
				return writeJSON(cmd.OutOrStdout(), vs)
			}
			t := newTable(cmd.OutOrStdout(), "NAME", "PHASES", "LENGTH", "RULES", "STATE", "DESCRIPTION")
			for _, v := range vs {
				t.row(v.Scenario.Name, strconv.Itoa(len(v.Scenario.Phases)), scenarioLength(&v.Scenario),
					strconv.Itoa(len(v.Managed)), string(v.Status.State), v.Scenario.Description)
			}
			return t.flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// newScenarioGetCmd builds "snag scenario get".
func newScenarioGetCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get NAME",
		Short: "Print a scenario definition (YAML) and the status of its last run",
		Long: `Print a scenario as the config defines it, as YAML under comment lines that
give the status of its current or last run. The YAML can be edited and sent
back with "snag scenario replace". --json prints the scenario view with
the definition as the config holds it.`,
		Example: "  snag scenario get db-brownout > db-brownout.yaml",
		Args:    exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			v, err := c.Scenario(ctx, args[0])
			if err != nil {
				return err
			}
			// Views redact header values; the config has them as written.
			cfg, err := c.Config(ctx)
			if err != nil {
				return err
			}
			def := findScenarioDef(cfg, args[0])
			if def == nil {
				return fmt.Errorf("scenario %s was removed", args[0])
			}
			v.Scenario = *def
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), v)
			}
			b, err := escapedYAML(def)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "# %s\n# rules: %s\n", clean(statusLine(&v.Status, len(def.Phases))), clean(strings.Join(v.Managed, ", ")))
			_, err = out.Write(b)
			return err
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// escapedYAML marshals v as YAML that is safe to print on a terminal and
// decodes back to v: a string with a character clean would replace is
// double-quoted, with that character escaped.
func escapedYAML(v any) ([]byte, error) {
	var root yaml.Node
	if err := root.Encode(v); err != nil {
		return nil, err
	}
	return escapeYAMLNode(&root, 4)
}

// escapedYAMLDoc is escapedYAML for YAML that loads back as written, such
// as MarshalYAML output, printed at indent 2. It parses doc rather than
// encoding a Go value, which would lose multi-line strings MarshalYAML
// writes double-quoted.
func escapedYAMLDoc(doc []byte) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return nil, err
	}
	return escapeYAMLNode(&root, 2)
}

// escapeYAMLNode writes root at indent, double-quoting every string with a
// character clean would replace and escaping that character.
func escapeYAMLNode(root *yaml.Node, indent int) ([]byte, error) {
	var quote func(n *yaml.Node)
	quote = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode && clean(n.Value) != n.Value {
			n.Style = yaml.DoubleQuotedStyle
		}
		for _, c := range n.Content {
			quote(c)
		}
	}
	quote(root)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(indent)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	// yaml escapes control characters in a double-quoted string but writes
	// format characters (bidi overrides, zero-width joiners) as they are.
	var out strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\n' || clean(string(r)) == string(r):
			out.WriteRune(r)
		case r > 0xFFFF:
			fmt.Fprintf(&out, `\U%08X`, r)
		default:
			fmt.Fprintf(&out, `\u%04X`, r)
		}
	}
	return []byte(out.String()), nil
}

// findScenarioDef returns the scenario called name in cfg, or nil.
func findScenarioDef(cfg *rules.Config, name string) *rules.Scenario {
	for i := range cfg.Scenarios {
		if cfg.Scenarios[i].Name == name {
			return &cfg.Scenarios[i]
		}
	}
	return nil
}

// newScenarioAddCmd builds "snag scenario add".
func newScenarioAddCmd(cf *clientFlags) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "add -f FILE",
		Short: "Add a scenario from a YAML or JSON file",
		Long: `Add one scenario (name, description, max_duration, phases) from a YAML or JSON
file; "-" reads stdin. The rules it names must exist, must not have a ttl
or expires_at, and are best added disabled: a phase enables them.`,
		Example: "  snag scenario add -f db-brownout.yaml",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			data, err := scenarioFile(cmd, file)
			if err != nil {
				return err
			}
			sc, isJ, err := jsonScenario(data)
			if err != nil {
				return err
			}
			var v *client.ScenarioView
			if isJ {
				v, err = c.AddScenario(ctx, sc)
			} else {
				v, err = c.AddScenarioYAML(ctx, data)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("added scenario "+v.Scenario.Name+" ("+scenarioSize(v)+")"))
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "scenario file (YAML or JSON); \"-\" reads stdin")
	return cmd
}

// newScenarioReplaceCmd builds "snag scenario replace".
func newScenarioReplaceCmd(cf *clientFlags) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "replace NAME -f FILE",
		Short: "Replace a scenario definition (not while it runs)",
		Long: `Replace the scenario NAME with the one in FILE (YAML or JSON; "-" reads stdin),
keeping its place in the config. The name in the file must be NAME (or be
left out). A running scenario cannot be replaced: stop it first.`,
		Example: "  snag scenario get db-brownout > s.yaml && $EDITOR s.yaml && snag scenario replace db-brownout -f s.yaml",
		Args:    exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			data, err := scenarioFile(cmd, file)
			if err != nil {
				return err
			}
			sc, isJ, err := jsonScenario(data)
			if err != nil {
				return err
			}
			var v *client.ScenarioView
			if isJ {
				v, err = c.PutScenario(ctx, args[0], sc)
			} else {
				v, err = c.PutScenarioYAML(ctx, args[0], data)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), clean("replaced scenario "+v.Scenario.Name+" ("+scenarioSize(v)+")"))
			return nil
		}),
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "scenario file (YAML or JSON); \"-\" reads stdin")
	return cmd
}

// jsonScenario decodes data strictly when it is JSON, which is sent as
// JSON: YAML does not know every JSON escape (\/, surrogate pairs).
func jsonScenario(data []byte) (sc client.Scenario, ok bool, err error) {
	if !isJSON(data) {
		return sc, false, nil
	}
	return sc, true, rules.DecodeJSON(data, &sc)
}

// scenarioSize is "N phases, M rules" for the add and replace lines.
func scenarioSize(v *client.ScenarioView) string {
	return plural(len(v.Scenario.Phases), "phase") + ", " + plural(len(v.Managed), "rule")
}

// plural is "1 rule" or "N rules".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// scenarioFile reads the -f document; the server decodes it strictly.
func scenarioFile(cmd *cobra.Command, file string) ([]byte, error) {
	if file == "" {
		return nil, usageError(errors.New("give the scenario file with -f FILE"))
	}
	return readInput(file, cmd.InOrStdin())
}

// newScenarioStatusCmd builds "snag scenario status".
func newScenarioStatusCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status [NAME]",
		Short: "Show the state, phase and countdowns of scenarios",
		Long: `Show every scenario (or NAME) with its state, current phase, the time until
the run ends (its natural end or its expiry, whichever comes first) and
until the next phase, and how its last run ended. Times are counted from
the server's clock.`,
		Example: "  snag scenario status\n  snag scenario status db-brownout --json",
		Args:    rangeArgs(0, 1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			st, err := c.State(ctx)
			if err != nil {
				return err
			}
			sums := st.Scenarios
			if len(sums) == 0 {
				// A server without scenarios says so here.
				if _, err := c.Scenarios(ctx); err != nil {
					return err
				}
			}
			if len(args) == 1 {
				sums = nil
				for _, s := range st.Scenarios {
					if s.Name == args[0] {
						sums = append(sums, s)
					}
				}
				if sums == nil {
					return fmt.Errorf("unknown scenario %s", args[0])
				}
			}
			if asJSON {
				if sums == nil {
					sums = []client.ScenarioSummary{}
				}
				return writeJSON(cmd.OutOrStdout(), sums)
			}
			t := newTable(cmd.OutOrStdout(), "SCENARIO", "STATE", "PHASE", "ENDS-IN", "NEXT-IN", "RESULT")
			for _, s := range sums {
				phase, ends, result := "-", "-", "-"
				if s.Phase != "" {
					phase = fmt.Sprintf("%s (%d/%d)", s.Phase, s.PhaseIndex+1, s.Phases)
				}
				if s.State == scenario.StateRunning {
					ends = expiresIn(earliest(s.EndsAt, s.ExpiresAt), st.Now)
				}
				if s.Result != "" {
					result = string(s.Result)
				}
				t.row(s.Name, string(s.State), phase, ends, expiresIn(s.NextAt, st.Now), result)
			}
			return t.flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// earliest returns the earlier of two optional times.
func earliest(a, b *rules.Timestamp) *rules.Timestamp {
	if a == nil || (b != nil && b.Time().Before(a.Time())) {
		return b
	}
	return a
}

// newScenarioStartCmd builds "snag scenario start".
func newScenarioStartCmd(cf *clientFlags) *cobra.Command {
	var (
		ttl            string
		detach, asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "start NAME [--ttl D] [--detach] [--json]",
		Short: "Start a scenario and follow it until it ends",
		Long: `Start a run of the scenario NAME. Its first phase is in force when the start
line is printed. By default the command stays in the foreground and prints
one line per phase until the run ends; SIGINT (Ctrl-C) or SIGTERM stops the
run, restores its rules and exits 128+N. A second signal ends the command
2s later if the stop is still waiting, and says how to stop the run. A hangup (SIGHUP, a closed
terminal) ends the command without stopping the run: give --ttl when the
terminal may go away.

--ttl D (10ms..168h) ends the run with result expired after D, if its
max_duration does not end it sooner. With --detach the command prints the
start line and exits 0 while the run goes on: always give --ttl with
--detach, so a forgotten run cannot outlive the test that needed it, or
stop it with "snag scenario stop". --json prints the scenario view instead
of each line, one JSON object per line.

Exit status in the foreground: 0 when the run completed, expired or was
stopped by "snag scenario stop" or another client; 1 when it ended
otherwise (panic, reset, replaced, removed, shutdown, error) or when the
connection to snag was lost (the run then keeps going until it ends or
expires, unless snag itself shut down).`,
		Example: `  snag scenario start db-brownout --ttl 15m
  snag scenario start db-brownout --ttl 15m --detach`,
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			var o client.StartScenarioOptions
			if d != nil {
				o.TTL = d.D()
			}
			c, err := cf.client()
			if err != nil {
				return err
			}
			defer c.Close()
			if detach {
				v, err := c.StartScenario(cmd.Context(), args[0], o)
				if err != nil {
					return err
				}
				if asJSON {
					return writeJSON(cmd.OutOrStdout(), v)
				}
				fmt.Fprintln(cmd.OutOrStdout(), startLine(v))
				return nil
			}
			return followScenario(cmd.Context(), cmd.OutOrStdout(), c, args[0], o, asJSON)
		},
	}
	f := cmd.Flags()
	f.StringVar(&ttl, "ttl", "", "end the run after this duration (10ms..168h, e.g. 15m)")
	f.BoolVar(&detach, "detach", false, "print the start line and exit; the run goes on (give --ttl)")
	f.BoolVar(&asJSON, "json", false, "print the scenario view as JSON (one object per line in the foreground)")
	return cmd
}

// followScenario starts the scenario and prints its phases until the run
// ends, a signal stops it or the connection is lost. It follows the
// scenarios frames of the event stream and reads the run's view on each;
// without a stream it reads the view every second instead. Only the run
// it started counts: another run of the scenario ends the command.
func followScenario(ctx context.Context, out io.Writer, c *client.Client, name string, o client.StartScenarioOptions, asJSON bool) error {
	sigs := make(chan os.Signal, 2)
	defer notifySignals(sigs)()
	// The first signal cancels sctx, which the reads use, and is handled
	// once the start has returned; a second one ends the command
	// signalGrace later if it still waits.
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	first := make(chan os.Signal, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case s := <-sigs:
			first <- s
			cancel()
			defer exitAfterSignal(sigs, func() {
				fmt.Fprintf(os.Stderr, "snag: exiting within %s; if the run started, stop it with \"snag scenario stop %s\"\n", signalGrace, clean(name))
			})()
			<-done
		case <-done:
		}
	}()

	// Open the stream first, so no change after the start is missed.
	// Without one (all streams taken, say) the command polls.
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	var (
		s           *client.Stream
		frames      <-chan client.Frame
		tick        <-chan time.Time
		serverEnded bool // the stream ended because snag shut down
		ae          *client.APIError
	)
	s, err := c.Events(sctx, client.Filter{Kind: "config", Scenario: name})
	switch {
	case err == nil:
		defer s.Close()
		frames = s.Frames()
	case errors.As(err, &ae) && ae.Status < http.StatusInternalServerError:
		return err
	default:
		tick = poll.C
	}
	select {
	case sig := <-first:
		return withCode(128+signalNumber(sig), nil)
	default:
	}
	v, err := c.StartScenario(ctx, name, o)
	if err != nil {
		// A start that timed out may still have been applied.
		if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
			err = fmt.Errorf("%w (if the run started, stop it with \"snag scenario stop %s\")", err, name)
		}
		return err
	}
	started := *v
	run, shown := v.Status.Run, 0
	lost := func(now uint64) error {
		return fmt.Errorf("scenario %s: run %d ended and run %d started before its end could be read", name, run, now)
	}
	// ours makes the lines of v describe the definition the run started
	// with, which a config import may have replaced.
	ours := func(v *client.ScenarioView) {
		if !asJSON {
			v.Scenario, v.Managed = started.Scenario, started.Managed
		}
	}
	// emit prints the phases v entered since the last call.
	emit := func(v *client.ScenarioView) error {
		if len(v.Status.Phases) <= shown {
			return nil
		}
		if asJSON {
			shown = len(v.Status.Phases)
			return jsonLine(out, v)
		}
		for ; shown < len(v.Status.Phases); shown++ {
			if _, err := fmt.Fprintln(out, phaseLine(v, &v.Status.Phases[shown])); err != nil {
				return err
			}
		}
		return nil
	}
	// stop ends the run after a signal, unless it already ended or a newer
	// run took its place, and prints its end.
	stop := func() error {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scenarioStopTimeout)
		defer cancel()
		v, err := c.Scenario(stopCtx, name)
		// Known limit: the run can still end and restart between this read and the stop; closing that needs a run precondition on the stop endpoint.
		if err == nil && v.Status.Run == run && v.Status.State == scenario.StateRunning {
			v, err = c.StopScenario(stopCtx, name)
		}
		switch {
		case err != nil:
			return fmt.Errorf("stop scenario %s: %w", name, err)
		case v.Status.Run != run:
			return lost(v.Status.Run)
		}
		ours(v)
		return printEnd(out, v, asJSON)
	}
	if !asJSON {
		fmt.Fprintln(out, startLine(v))
	}
	if err := emit(v); err != nil {
		return err
	}
	for {
		var sig os.Signal
		select {
		case sig = <-first:
		default:
			select {
			case sig = <-first:
			case <-ctx.Done():
				return ctx.Err()
			case f, ok := <-frames:
				if !ok {
					serverEnded = errors.Is(s.Err(), client.ErrServerClosed)
					frames, tick = nil, poll.C
					continue
				}
				if f.Type != client.FrameScenarios && f.Type != client.FrameEvent {
					continue
				}
			case <-tick:
			}
		}
		if sig != nil {
			return withCode(128+signalNumber(sig), stop())
		}
		v, err = c.Scenario(sctx, name)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return ctx.Err()
		case sctx.Err() != nil:
			continue // a signal, handled at the top
		case client.IsNotFound(err):
			if !asJSON {
				fmt.Fprintln(out, clean("scenario "+name+" ended (removed)"))
			}
			return withCode(codeFailure, nil)
		case errors.As(err, &ae):
			return err
		default:
			// The read can fail before the stream says why it ended:
			// give the stream a moment to tell a shutdown from a lost
			// connection.
			wait := time.NewTimer(streamEndWait)
			defer wait.Stop()
			for frames != nil {
				select {
				case sig := <-first:
					return withCode(128+signalNumber(sig), stop())
				case <-ctx.Done():
					return ctx.Err()
				case _, ok := <-frames:
					if !ok {
						frames = nil
						serverEnded = errors.Is(s.Err(), client.ErrServerClosed)
					}
				case <-wait.C:
					frames = nil
				}
			}
			select { // a signal that came with the end still stops the run
			case sig := <-first:
				return withCode(128+signalNumber(sig), stop())
			default:
			}
			if serverEnded {
				return errors.New("snag is shutting down; the run ends with it")
			}
			return errors.New("lost the connection to snag; the scenario keeps running until it ends or expires")
		}
		ours(v)
		switch {
		case v.Status.Run != run:
			return lost(v.Status.Run)
		case v.Status.State == scenario.StateRunning:
			if err := emit(v); err != nil {
				return err
			}
			continue
		}
		if !asJSON {
			if err := emit(v); err != nil {
				return err
			}
		}
		if err := printEnd(out, v, asJSON); err != nil {
			return err
		}
		if !resultOK(v.Status.Result) {
			return withCode(codeFailure, nil)
		}
		return nil
	}
}

// resultOK reports whether a foreground start exits 0 for a run that
// ended with r: it reached its end, expired or was stopped on request.
func resultOK(r client.ScenarioResult) bool {
	return r == scenario.ResultCompleted || r == scenario.ResultExpired || r == scenario.ResultStopped
}

// printEnd prints the end of a run: its end line, or its view as JSON.
func printEnd(out io.Writer, v *client.ScenarioView, asJSON bool) error {
	if asJSON {
		return jsonLine(out, v)
	}
	_, err := fmt.Fprintln(out, endLine(v))
	return err
}

// jsonLine writes v as one line of JSON, escaped like writeJSON.
func jsonLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(escapeJSONControls(b), '\n'))
	return err
}

// shortDur formats d like time.Duration.String without the trailing zero
// units: 2m rather than 2m0s, 1h rather than 1h0m0s.
func shortDur(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// scenarioLength describes how long a run of s lasts: "3m30s", or
// "3m30s, then until stopped" when its last phase has no duration.
func scenarioLength(s *rules.Scenario) string {
	var total time.Duration
	for _, p := range s.Phases {
		total += p.Duration.D()
	}
	switch {
	case len(s.Phases) == 0 || s.Phases[len(s.Phases)-1].Duration != 0:
		return shortDur(total)
	case total == 0:
		return "until stopped"
	}
	return shortDur(total) + ", then until stopped"
}

// startLine is the first line of a started run.
func startLine(v *client.ScenarioView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "scenario %s started (run %d; %s: %s", v.Scenario.Name, v.Status.Run, plural(len(v.Scenario.Phases), "phase"), scenarioLength(&v.Scenario))
	if st := v.Status; st.ExpiresAt != nil && st.StartedAt != nil {
		fmt.Fprintf(&b, "; expires in %s", shortDur(st.ExpiresAt.Time().Sub(st.StartedAt.Time()).Round(time.Millisecond)))
	}
	b.WriteString(")")
	return clean(b.String())
}

// phaseLine is the line of a phase a run entered: its offset from the
// start of the run, name, position, duration and the rules it enables.
func phaseLine(v *client.ScenarioView, ps *client.ScenarioPhaseRun) string {
	off := time.Duration(0)
	if v.Status.StartedAt != nil {
		off = max(ps.StartedAt.Time().Sub(v.Status.StartedAt.Time()), 0).Round(time.Second)
	}
	line := fmt.Sprintf("+%02d:%02d  %s (%d/%d)", int(off/time.Minute), int(off%time.Minute/time.Second), ps.Name, ps.Index+1, len(v.Scenario.Phases))
	if ps.Index >= 0 && ps.Index < len(v.Scenario.Phases) {
		p := &v.Scenario.Phases[ps.Index]
		if p.Duration == 0 {
			line += "  until stopped"
		} else {
			line += "  " + shortDur(p.Duration.D())
		}
		if len(p.Enable) > 0 {
			line += "  enable " + strings.Join(p.Enable, ", ")
		}
	}
	return clean(line)
}

// endLine is the line of a run that ended: how, after how long, and how
// many rules were restored.
func endLine(v *client.ScenarioView) string {
	st := v.Status
	how := string(st.Result)
	if !resultOK(st.Result) {
		how = "ended (" + how + ")"
	}
	after := "-"
	if st.StartedAt != nil && st.EndedAt != nil {
		after = remaining(st.EndedAt.Time().Sub(st.StartedAt.Time()))
	}
	return clean(fmt.Sprintf("scenario %s %s after %s; %s restored", v.Scenario.Name, how, after, plural(len(v.Managed), "rule")))
}

// statusLine describes the current or last run of a scenario of n phases.
func statusLine(st *client.ScenarioStatus, n int) string {
	switch st.State {
	case scenario.StateRunning:
		s := fmt.Sprintf("running (run %d)", st.Run)
		if st.Phase != nil {
			s += fmt.Sprintf(", phase %s (%d/%d) since %s", st.Phase.Name, st.Phase.Index+1, n, st.Phase.StartedAt)
		}
		if st.EndsAt != nil {
			s += ", ends at " + st.EndsAt.String()
		}
		if st.ExpiresAt != nil {
			s += ", expires at " + st.ExpiresAt.String()
		}
		return s
	case scenario.StateEnded:
		s := fmt.Sprintf("ended (run %d): %s", st.Run, st.Result)
		if st.EndedAt != nil {
			s += " at " + st.EndedAt.String()
		}
		return s
	}
	return string(st.State)
}

// ruleState is the STATE cell of a rule in "snag rule ls": its effective
// on/off with a "*" when a running scenario holds it.
func ruleState(r rules.Rule, held map[string]client.ScenarioRuleState) string {
	if h, ok := held[r.Name]; ok {
		return onOff(h.Enabled) + "*"
	}
	return onOff(r.Enabled)
}

// scenarioNote says which running scenario holds a rule.
func scenarioNote(h client.ScenarioRuleState) string {
	s := fmt.Sprintf("controlled by scenario %s (phase %s) until it ends", h.Scenario, h.ScenarioPhase)
	if len(h.Overrides) > 0 {
		s += "; overrides: " + strings.Join(h.Overrides, ", ")
	}
	return s
}

// writeRuleNotes prints the footnote of every rule of rs that a running
// scenario holds.
func writeRuleNotes(w io.Writer, rs []rules.Rule, held map[string]client.ScenarioRuleState) error {
	for _, r := range rs {
		if h, ok := held[r.Name]; ok {
			if _, err := fmt.Fprintln(w, clean("* "+r.Name+": "+scenarioNote(h))); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeRuleGetNote prints, as a YAML comment, which running scenario holds
// the rule name and whether it is on now; nothing when none does.
func writeRuleGetNote(ctx context.Context, c *client.Client, w io.Writer, name string) error {
	st, err := c.State(ctx)
	if err != nil {
		return err
	}
	if h, ok := st.ScenarioRules[name]; ok {
		_, err = fmt.Fprintln(w, clean("# "+onOff(h.Enabled)+" now: "+scenarioNote(h)+"; the rule below is the one the config holds"))
	}
	return err
}

// scenarioToken is the scenario attribution of a decision event in "snag
// log" lines; empty for other events (a config event names its scenario
// in its detail).
func scenarioToken(e *client.Event) string {
	if e.Scenario == "" || e.Transition != "" {
		return ""
	}
	return " scenario=" + e.Scenario + "/" + e.ScenarioPhase
}

// scenarioCount is the scenario part of the "snag validate" ok line.
func scenarioCount(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return ", 1 scenario"
	}
	return fmt.Sprintf(", %d scenarios", n)
}

// startScenarios starts the --scenario runs of snag run, in order.
func startScenarios(eng *engine.Engine, names []string) error {
	for _, n := range names {
		if _, err := eng.StartScenario(n, engine.StartScenarioOptions{}); err != nil {
			return fmt.Errorf("--scenario %s: %s", n, strings.TrimPrefix(err.Error(), "engine: "))
		}
	}
	return nil
}

// writeScenarioSummary prints the end line of every run snag run ended
// when the command exited.
func writeScenarioSummary(w io.Writer, views []scenario.View) {
	for i := range views {
		fmt.Fprintln(w, "snag: "+endLine(&views[i]))
	}
}
