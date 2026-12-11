package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// childWaitDelay bounds how long snag run keeps copying the child's output
// after it exited (when a grandchild still holds the pipes).
const childWaitDelay = 5 * time.Second

// runOptions holds the flags of snag run.
type runOptions struct {
	config, report, junit, api string
	seed                       uint64
	failUnfired, noExpect      bool
	inconclusive               string
}

// newRunCmd builds "snag run".
func newRunCmd(g *globalFlags) *cobra.Command {
	o := &runOptions{}
	cmd := &cobra.Command{
		Use:   "run [-c ci.yaml] [--report FILE] [--junit FILE] -- COMMAND [ARGS...]",
		Short: "Run a command against snag and report which faults fired (CI mode)",
		Long: `Start the proxies of the config and the control API in-process, run
COMMAND with SNAG_API and SNAG_TOKEN set (so tests can add faults with the Go
client or the CLI), forward SIGINT and SIGTERM to it, and write a JSON report
and/or a JUnit XML report when it exits.

The API listens on --api (default 127.0.0.1 with a random port), never on
api.listen of the config, which --api replaces in the running config; its
one-off token is never written to disk, and the dashboard is not served.

When the config has an expect block (or --fail-unfired is given), snag
checks it after the command exits, against statistics of the whole run
(a statistics reset by the command does not erase them), and prints the
checks that did not pass on stderr. The block is taken from the config
file when the run starts; the command cannot change it.

Exit status, first match wins:
  125 when snag itself failed (invalid config or expect block, a check a
      proxy cannot measure, conflicting flags, a port in use, command not
      found, a report that could not be written);
  the command's own status when it is not 0 (128+N when it was killed by
      signal N);
  122 when the command exited 0 and at least one expectation FAILED;
  121 when the command exited 0 and the expectations were INCONCLUSIVE
      (too little traffic to decide) under the fail policy, the default
      (with --inconclusive pass this is 0);
  0 otherwise.
A command can itself exit 121 or 122: the report's command_exit_code and
expectations.verdict tell the cases apart.`,
		Example: `  snag run -c ci.yaml --junit snag-junit.xml -- go test ./...`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return withCode(codeRunFailure, errors.New("snag run needs a command: snag run [flags] -- COMMAND [ARGS...]"))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			logger, err := g.logger(cmd.ErrOrStderr(), slog.LevelWarn)
			if err != nil {
				return withCode(codeRunFailure, err)
			}
			return runRun(cmd, o, args, logger)
		},
	}
	// Flags after the command name belong to the command.
	cmd.Flags().SetInterspersed(false)
	f := cmd.Flags()
	f.StringVarP(&o.config, "config", "c", "", "config file (YAML); none means no proxies")
	f.StringVar(&o.report, "report", "", "write a JSON report to FILE")
	f.StringVar(&o.junit, "junit", "", "write a JUnit XML report to FILE")
	f.StringVar(&o.api, "api", "127.0.0.1:0", "control API listen address")
	f.Uint64Var(&o.seed, "seed", 0, "global seed for fault decisions (overrides the config; 0 = random)")
	f.BoolVar(&o.failUnfired, "fail-unfired", false, "require every rule enabled during the run to fire (sets expect.fail_unfired)")
	f.StringVar(&o.inconclusive, "inconclusive", "", "policy for INCONCLUSIVE expectations: fail (exit 121) or pass (overrides expect.inconclusive)")
	f.BoolVar(&o.noExpect, "no-expect", false, "do not evaluate the expect block")
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return withCode(codeRunFailure, err) })
	return cmd
}

// runRun implements snag run.
func runRun(cmd *cobra.Command, o *runOptions, args []string, logger *slog.Logger) error {
	started := time.Now()
	fail := func(err error) error { return withCode(codeRunFailure, err) }

	inconclusiveSet := cmd.Flags().Changed("inconclusive")
	if o.noExpect && (o.failUnfired || inconclusiveSet) {
		return fail(errors.New("--no-expect conflicts with --fail-unfired/--inconclusive"))
	}
	if inconclusiveSet && o.inconclusive != rules.ExpectInconclusiveFail && o.inconclusive != rules.ExpectInconclusivePass {
		return fail(fmt.Errorf("--inconclusive must be fail or pass, not %q", clean(o.inconclusive)))
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fail(fmt.Errorf("command not found: %s: %w", args[0], err))
	}
	cfg, err := loadConfigFile(o.config, cmd.InOrStdin())
	if err != nil {
		return fail(err)
	}
	if cmd.Flags().Changed("seed") {
		cfg.Seed = o.seed
	}
	// The flags change the running config, like --seed, so that export
	// shows what is checked.
	if o.failUnfired || inconclusiveSet {
		if cfg.Expect == nil {
			cfg.Expect = &rules.Expect{}
		}
		if o.failUnfired {
			cfg.Expect.FailUnfired = true
		}
		if inconclusiveSet {
			cfg.Expect.Inconclusive = o.inconclusive
		}
	}
	// The expect block as it is now is what gets evaluated: the command
	// may replace the config, but not what it is checked against.
	var startExpect *rules.Expect
	if !o.noExpect {
		if ve := rules.CheckExpectRefs(cfg); ve != nil {
			return fail(ve)
		}
		startExpect = cfg.Expect.DeepCopy()
	}
	protocols := map[string]rules.Protocol{}
	for _, p := range cfg.Proxies {
		protocols[p.Name] = p.Protocol
	}
	enabled := newEnabledSet()
	// snag run listens on --api, never on api.listen of the file: record
	// that in the running config so that export tells the truth.
	cfg.API.Listen = rules.NormalizeListen(o.api)
	token, err := api.GenerateToken()
	if err != nil {
		return fail(err)
	}

	sigs := make(chan os.Signal, 4)
	stopSignals := notifySignals(sigs)
	defer stopSignals()

	in, err := boot(cmd.Context(), bootOptions{cfg: cfg, listen: cfg.API.Listen, token: token, logger: logger, onCommit: enabled.add})
	if err != nil {
		return fail(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = in.close()
		}
	}()

	child := exec.Command(path, args[1:]...)
	child.Args[0] = args[0]
	child.Env = childEnv(os.Environ(), in.baseURL(), token)
	child.Stdin = cmd.InOrStdin()
	child.Stdout = cmd.OutOrStdout()
	child.Stderr = cmd.ErrOrStderr()
	child.WaitDelay = childWaitDelay

	code := codeRunFailure
	var commandExit *int
	var runErr error
	if err := child.Start(); err != nil {
		runErr = fmt.Errorf("start %s: %w", args[0], err)
	} else {
		waited := make(chan struct{})
		forwarded := make(chan struct{})
		go func() {
			defer close(forwarded)
			for {
				select {
				case s := <-sigs:
					_ = child.Process.Signal(s)
				case <-waited:
					return
				}
			}
		}()
		werr := child.Wait()
		close(waited)
		<-forwarded
		code = exitStatus(child.ProcessState)
		if child.ProcessState == nil {
			code = codeRunFailure
			runErr = fmt.Errorf("wait for %s: %w", args[0], werr)
		} else {
			c := code
			commandExit = &c
			if werr != nil && !isExitError(werr) {
				// The child ran, but copying its output failed or
				// timed out.
				logger.Warn("command output incomplete", "err", werr)
			}
		}
	}
	finished := time.Now()

	// Stop the API first so the child cannot change anything any more,
	// then read the statistics before the engine closes the bus.
	apiErr := in.stopAPI()
	snap := in.eng.Bus().Stats()
	life := in.eng.Bus().Lifetime()
	final := in.eng.Config()
	seed := in.eng.Seed()
	engErr := in.eng.Close()
	closed = true
	if err := errors.Join(apiErr, engErr); err != nil {
		logger.Warn("shutdown", "err", err)
	}

	everEnabled, overflow := enabled.list()
	var res *expectResult
	if runErr == nil {
		for _, p := range final.Proxies {
			if _, ok := protocols[p.Name]; !ok {
				protocols[p.Name] = p.Protocol
			}
		}
		res = evaluateExpect(expectInput{
			expect:    startExpect,
			lifetime:  life,
			enabled:   everEnabled,
			overflow:  overflow,
			protocols: protocols,
		})
		code = runExitCode(code, res)
		writeExpectSummary(cmd.ErrOrStderr(), res)
	}

	rep := buildReport(reportInput{
		seed:         seed,
		started:      started,
		finished:     finished,
		command:      args,
		exitCode:     code,
		commandExit:  commandExit,
		snapshot:     snap,
		lifetime:     life,
		enabled:      everEnabled,
		config:       final,
		expectations: res,
	})
	// Nothing forwards signals any more. Writing the reports takes
	// moments, but a report path can be a pipe or FIFO whose reader never
	// reads: a signal (also one caught during shutdown) now ends snag if
	// it has not finished within signalGrace, instead of being ignored.
	defer exitAfterSignal(sigs, nil)()
	if err := writeReports(rep, o.report, o.junit); err != nil {
		if runErr != nil {
			return fail(errors.Join(runErr, err))
		}
		return fail(err)
	}
	if runErr != nil {
		return fail(runErr)
	}
	if code != 0 {
		return withCode(code, nil)
	}
	return nil
}

// isExitError reports whether err only says the child exited unsuccessfully.
func isExitError(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee)
}

// childEnv returns env with SNAG_API and SNAG_TOKEN replaced and
// SNAG_API_HOST emptied: the child talks to this run's own API directly,
// so an inherited Host override would make the API refuse it. The empty
// entry comes last so that it also wins over a differently cased name on
// Windows, where os/exec keeps the last of case-insensitive duplicates.
func childEnv(env []string, apiURL, token string) []string {
	out := make([]string, 0, len(env)+3)
	for _, kv := range env {
		if strings.HasPrefix(kv, client.EnvAPI+"=") || strings.HasPrefix(kv, client.EnvToken+"=") || strings.HasPrefix(kv, client.EnvAPIHost+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, client.EnvAPI+"="+apiURL, client.EnvToken+"="+token, client.EnvAPIHost+"=")
}
