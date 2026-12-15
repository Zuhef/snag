// Command snag is a local chaos proxy for TCP, HTTP, gRPC, Postgres, Redis
// and MySQL with a control API, a live dashboard and a CI runner.
//
// The command itself only wires packages together: the engine
// (internal/engine), the control API (internal/api) and its client
// (pkg/client). See "snag help" for the commands.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// Process exit codes.
const (
	// codeOK is a successful run.
	codeOK = 0
	// codeFailure is a failed command (an API error, invalid config...).
	codeFailure = 1
	// codeUsage is a command line that could not be parsed.
	codeUsage = 2
	// codeExpectInconclusive is what snag run exits with when the
	// command exited 0 and the expectations were INCONCLUSIVE under the
	// fail policy.
	codeExpectInconclusive = 121
	// codeExpectFailed is what snag run exits with when the command
	// exited 0 and at least one expectation FAILED.
	codeExpectFailed = 122
	// codeRunFailure is what snag run exits with when snag itself (not
	// the child command) failed.
	codeRunFailure = 125
)

func main() {
	os.Exit(execute(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// execute runs the snag command line args and returns the process exit
// code. Errors are printed to stderr.
func execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := newRootCmd()
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return codeOK
	}
	code := codeFailure
	var ce *codeError
	if errors.As(err, &ce) {
		code = ce.code
		if ce.err == nil {
			return code
		}
	}
	printError(stderr, err)
	return code
}

// codeError carries the exit code a command wants. A nil err means the
// command already reported everything and nothing more is printed.
type codeError struct {
	code int
	err  error
}

// Error returns the wrapped error's message.
func (e *codeError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

// Unwrap returns the wrapped error.
func (e *codeError) Unwrap() error { return e.err }

// withCode wraps err so that snag exits with code. A nil err exits
// silently.
func withCode(code int, err error) error { return &codeError{code: code, err: err} }

// usageError marks err as a command line problem (exit code 2).
func usageError(err error) error { return withCode(codeUsage, err) }

// detailError is an error made of a headline and detail lines. It is
// printed with each line cleaned on its own line under the headline.
type detailError struct {
	// msg is the headline.
	msg string
	// lines are the details, one problem each.
	lines []string
	// err is the underlying error, if any.
	err error
}

// Error returns the headline and the detail lines, one per line.
func (e *detailError) Error() string {
	if len(e.lines) == 0 {
		return e.msg
	}
	return e.msg + "\n  " + strings.Join(e.lines, "\n  ")
}

// Unwrap returns the underlying error.
func (e *detailError) Unwrap() error { return e.err }

// printError prints err to w, listing every field problem of validation
// errors on its own line.
func printError(w io.Writer, err error) {
	var de *detailError
	if errors.As(err, &de) {
		fmt.Fprintf(w, "snag: %s\n", clean(de.msg))
		for _, l := range de.lines {
			fmt.Fprintf(w, "  %s\n", clean(l))
		}
		return
	}
	var ae *client.APIError
	if errors.As(err, &ae) && len(ae.Errors) > 0 {
		fmt.Fprintf(w, "snag: %s\n", clean(apiHeadline(ae)))
		for _, fe := range ae.Errors {
			fmt.Fprintf(w, "  %s\n", fieldLine(fe))
		}
		return
	}
	var ve rules.ValidationErrors
	if errors.As(err, &ve) && len(ve) > 0 {
		fmt.Fprintln(w, "snag: invalid configuration:")
		for _, fe := range ve {
			fmt.Fprintf(w, "  %s\n", fieldLine(fe))
		}
		return
	}
	fmt.Fprintf(w, "snag: %s\n", clean(err.Error()))
}

// apiHeadline is the first line printed for an API error that lists field
// problems. Some answers repeat their only problem as the message; those
// read "validation failed" like the others, so the problem is not printed
// twice.
func apiHeadline(ae *client.APIError) string {
	if len(ae.Errors) == 1 && ae.Message == ae.Errors[0].Message {
		return "validation failed"
	}
	return ae.Message
}

// fieldLine formats one validation problem as "field: message".
func fieldLine(fe rules.FieldError) string {
	if fe.Field == "" {
		return clean(fe.Message)
	}
	return clean(fe.Field) + ": " + clean(fe.Message)
}

// newRootCmd builds the whole command tree. A fresh tree is built for every
// execution so that flag values never leak between runs (tests execute
// several in one process).
func newRootCmd() *cobra.Command {
	g := &globalFlags{}
	root := &cobra.Command{
		Use:   "snag",
		Short: "Local chaos proxy for TCP, HTTP, gRPC, Postgres, Redis and MySQL",
		Long: `snag sits between your application and its dependencies and injects
faults (latency, errors, resets, corrupted bodies, Postgres SQLSTATEs,
Redis error replies, MySQL errors...) according to rules you can change
live from the CLI, the TUI or the web dashboard.

Start it with "snag up -c snag.yaml", then drive it with the client commands.
Client commands find the control API via --api or SNAG_API and the token via
SNAG_TOKEN or the token file snag up writes.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError(fmt.Errorf("unknown command %q (see snag --help)", args[0]))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	root.PersistentFlags().StringVar(&g.logLevel, "log-level", "",
		"log level for snag's own logs on stderr: debug, info, warn or error (default info for up, warn for run)")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError(err) })
	root.CompletionOptions.HiddenDefaultCmd = true

	cf := &clientFlags{}
	root.AddCommand(
		newUpCmd(g),
		newRunCmd(g),
		newValidateCmd(),
		newProxyCmd(cf),
		newRuleCmd(cf),
		newPresetCmd(cf),
		newScenarioCmd(cf),
		newMockCmd(cf),
		newCaptureCmd(cf),
		newOTelCmd(cf),
		newPanicCmd(cf),
		newResetCmd(cf),
		newLogCmd(cf),
		newExportCmd(cf),
		newImportCmd(cf),
		newTUICmd(cf),
		newHealthCmd(cf),
		newCertCmd(),
		newSkillCmd(),
		newVersionCmd(),
	)
	return root
}

// globalFlags holds the flags every command shares.
type globalFlags struct {
	logLevel string
}

// logger returns a text logger on w at the --log-level, or at def when the
// flag is not set.
func (g *globalFlags) logger(w io.Writer, def slog.Level) (*slog.Logger, error) {
	level := def
	if g.logLevel != "" {
		switch strings.ToLower(g.logLevel) {
		case "debug":
			level = slog.LevelDebug
		case "info":
			level = slog.LevelInfo
		case "warn", "warning":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		default:
			return nil, usageError(fmt.Errorf("invalid --log-level %q: want debug, info, warn or error", g.logLevel))
		}
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), nil
}

// noArgs rejects positional arguments as a usage error.
func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError(fmt.Errorf("%s takes no arguments, got %q", cmd.CommandPath(), args[0]))
	}
	return nil
}

// exactArgs requires exactly n positional arguments.
func exactArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != n {
			return usageError(fmt.Errorf("%s needs exactly %d argument(s), got %d (see --help)", cmd.CommandPath(), n, len(args)))
		}
		return nil
	}
}

// minArgs requires at least n positional arguments.
func minArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < n {
			return usageError(fmt.Errorf("%s needs at least %d argument(s), got %d (see --help)", cmd.CommandPath(), n, len(args)))
		}
		return nil
	}
}

// rangeArgs requires between lo and hi positional arguments.
func rangeArgs(lo, hi int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < lo || len(args) > hi {
			return usageError(fmt.Errorf("%s takes %d to %d argument(s), got %d (see --help)", cmd.CommandPath(), lo, hi, len(args)))
		}
		return nil
	}
}
