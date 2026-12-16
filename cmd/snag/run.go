package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
	"github.com/zuhef/snag/internal/scenario"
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

	// scenarios are started before the command.
	scenarios []string

	filesRoot string

	// har is the HAR file of --har ("" for none).
	har         string
	harBodies   bool
	harMaxBytes int64

	otel otelFlags
	ca   ephemeralCAFlags
}

// newRunCmd builds "snag run".
func newRunCmd(g *globalFlags) *cobra.Command {
	o := &runOptions{}
	cmd := &cobra.Command{
		Use:   "run [-c ci.yaml] [--report FILE] [--junit FILE] [--scenario NAME]... [--otel[=URL]] [--ephemeral-ca] -- COMMAND [ARGS...]",
		Short: "Run a command against snag and report which faults fired (CI mode)",
		Long: `Start the proxies of the config and the control API in-process, run
COMMAND with SNAG_API and SNAG_TOKEN set (so tests can add faults with the Go
client or the CLI), forward SIGINT and SIGTERM to it, and write a JSON report
and/or a JUnit XML report when it exits. When a proxy of the config
terminates client TLS (tls.client: terminate, pg.client_tls: terminate or
mysql.client_tls: terminate; also a disabled one),
SNAG_CA_CERT names the local CA's root certificate (root.pem).

--ephemeral-ca uses a new CA held in memory for this run instead of the
persistent one (which is then not read); its key is never written. Its
root certificate is written to ca.pem in a new private directory
snag-run-* under the temporary directory, SNAG_CA_CERT names that file
whatever the config, and the directory is removed when the run ends (also
after SIGINT or SIGTERM). --ca-permit NAME (repeatable) and
--ca-allow-real-names widen the CA as --permit and --allow-real-names do
for snag cert init; both need --ephemeral-ca.

The API listens on --api (default 127.0.0.1 with a random port), never on
api.listen of the config, which --api replaces in the running config; its
one-off token is never written to disk, and the dashboard is not served.

When the config has an expect block (or --fail-unfired is given), snag
checks it after the command exits, against statistics of the whole run
(a statistics reset by the command does not erase them), and prints the
checks that did not pass on stderr. The block is taken from the config
file when the run starts; the command cannot change it.

--scenario NAME (repeatable or comma separated, at most 16) starts a
scenario of the config after the proxies and the API are up and before the
command, so its first request already sees the first phase. A scenario
still running when the command exits ends with result command_exited, its
rules are restored, and a summary line is printed on stderr. The reports
list the last run of every scenario that ran. How a scenario ended never
changes the exit status. For --fail-unfired, a rule counts as enabled
when it was on in the rules in force (a scenario phase included) at any
time the command could send traffic.

--har FILE records every http proxy for the whole run, also those the
command adds, as redacted HAR entries, and writes them to FILE when the
command has exited (also when it failed or was killed). A new FILE is
readable by its owner only. The recorder keeps the newest 100000 entries
within --har-max-bytes (default 16777216, at most 134217728), which counts
against the 268435456 bytes all captures may hold; --har-bodies adds the
bodies, each cut to 65536 bytes and not redacted (except the parameters of
an uncompressed form body).

--otel[=URL] and --allow-remote-otel=HOST[:PORT] turn on trace export as
for snag up; spans still queued when the command exits are sent before
snag exits (at most 5 seconds). The command's environment is not changed
for tracing, and snag does not read OTEL_* variables.

Mock responses read body_file paths from the files root: --files-root DIR,
else the directory snag-files next to the -c file when it exists. A root
that is a symbolic link, not a directory, world-writable, / or the home
directory (or one containing it) fails the run before the command starts.

Exit status, first match wins:
  125 when snag itself failed (invalid config or expect block, a check a
      proxy cannot measure, a refused files root, conflicting flags, a
      port in use, an enabled proxy that terminates client TLS without a
      usable local CA, a tls.client_ca_file that cannot be loaded,
      command not found, a --scenario that could not start, a report or
      HAR file that could not be written);
  the command's own status when it is not 0 (128+N when it was killed by
      signal N);
  122 when the command exited 0 and at least one expectation FAILED;
  121 when the command exited 0 and the expectations were INCONCLUSIVE
      (too little traffic to decide) under the fail policy, the default
      (with --inconclusive pass this is 0);
  0 otherwise.
A command can itself exit 121 or 122: the report's command_exit_code and
expectations.verdict tell the cases apart.`,
		Example: `  snag run -c ci.yaml --junit snag-junit.xml -- go test ./...
  snag run --ephemeral-ca -c ci.yaml -- go test ./...
  snag run -c ci.yaml --scenario db-brownout -- go test ./...`,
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
	f.StringSliceVar(&o.scenarios, "scenario", nil, "start this scenario of the config before the command (repeatable)")
	f.StringVar(&o.har, "har", "", "write the HTTP traffic of the run to FILE as redacted HAR")
	f.BoolVar(&o.harBodies, "har-bodies", false, "record bodies in the --har file (not redacted, except form parameters)")
	f.Int64Var(&o.harMaxBytes, "har-max-bytes", rules.RunCaptureDefaultMaxBytes, "bytes of entries the --har recorder keeps (1048576..134217728)")
	f.StringVar(&o.filesRoot, "files-root", "", "directory body_file paths are read from (default snag-files next to the config, when it exists)")
	o.otel.register(f)
	o.ca.register(f)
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
	if cmd.Flags().Changed("scenario") && (len(o.scenarios) == 0 || slices.ContainsFunc(o.scenarios, func(n string) bool { return n == "" || strings.TrimSpace(n) != n })) {
		return fail(errors.New("--scenario: empty or padded scenario name"))
	}
	if len(o.scenarios) > maxRunScenarios {
		return fail(fmt.Errorf("--scenario: at most %d scenarios, got %d", maxRunScenarios, len(o.scenarios)))
	}
	if o.har == "" && (o.harBodies || cmd.Flags().Changed("har-max-bytes")) {
		return fail(errors.New("--har-bodies and --har-max-bytes need --har"))
	}
	if o.harMaxBytes < rules.MinCaptureMaxBytes || o.harMaxBytes > rules.MaxCaptureMaxBytes {
		return fail(fmt.Errorf("--har-max-bytes must be %d..%d, got %d", rules.MinCaptureMaxBytes, rules.MaxCaptureMaxBytes, o.harMaxBytes))
	}
	if o.har != "" && (samePath(o.har, o.report) || samePath(o.har, o.junit)) {
		return fail(errSameHARPath)
	}
	if err := o.ca.check(); err != nil {
		return fail(err)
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
	remote, err := o.otel.apply(cmd.Flags(), cfg, logger)
	if err != nil {
		return fail(err)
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
		if ve := append(rules.CheckExpectRefs(cfg), rules.CheckMockExpectRefs(cfg)...); ve != nil {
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
	root, _, err := safefile.ResolveRoot(o.filesRoot, o.config)
	if err != nil {
		return fail(err)
	}
	if root != nil {
		defer root.Close() // runs after the engine closes; opened once per run
	}

	sigs := make(chan os.Signal, 4)
	stopSignals := notifySignals(sigs)
	defer stopSignals()

	var recorder *har.CaptureConfig
	if o.har != "" {
		recorder = &har.CaptureConfig{Enabled: true, MaxEntries: rules.RunCaptureDefaultMaxEntries, MaxBytes: o.harMaxBytes,
			Policy: har.NewPolicy(o.harBodies, rules.DefaultCaptureMaxBodyBytes, nil, nil)}
	}
	var ca localca.Source
	var caCert string
	rmRunRoot := func() {}
	if o.ca.on {
		if ca, err = o.ca.source(cmd.ErrOrStderr(), logger); err != nil {
			return fail(err)
		}
		var dir string
		if dir, caCert, err = writeRunRoot(ca); err != nil {
			return fail(err)
		}
		rmRunRoot = func() { _ = os.RemoveAll(dir) }
		defer rmRunRoot()
	} else {
		ca, caCert = localCA(logger)
	}
	in, err := boot(cmd.Context(), bootOptions{cfg: cfg, listen: cfg.API.Listen, token: token, logger: logger, onEffective: enabled.addNames, filesRoot: root, runRecorder: recorder,
		otelRemote: remote, ca: ca})
	if err != nil {
		return fail(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = in.stopAPI()
			in.eng.EndScenarios(scenario.ResultCommandExited)
			_ = in.eng.Close()
		}
	}()

	child := exec.Command(path, args[1:]...)
	child.Args[0] = args[0]
	child.Env = childEnv(os.Environ(), in.baseURL(), token)
	// A disabled terminating proxy counts: the command may enable it.
	if caCert != "" && (o.ca.on || slices.ContainsFunc(cfg.Proxies, func(p rules.ProxySpec) bool { return p.TerminatesClientTLS() })) {
		child.Env = append(child.Env, envCACert+"="+caCert) // os/exec uses the last of duplicate keys
	}
	child.Stdin = cmd.InOrStdin()
	child.Stdout = cmd.OutOrStdout()
	child.Stderr = cmd.ErrOrStderr()
	child.WaitDelay = childWaitDelay

	code := codeRunFailure
	var commandExit *int
	runErr := startScenarios(in.eng, o.scenarios)
	// The command has not started, so nothing sent traffic yet: from here
	// on every rule in force counts as enabled.
	enabled.arm(true)
	enabled.addNames(in.eng.EffectiveEnabled())
	if runErr != nil {
		// A --scenario that could not start: the command never runs.
	} else if err := child.Start(); err != nil {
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
	// Before the reports: a signal while they are written can end snag
	// without running deferred calls.
	rmRunRoot()
	// The command sends no more traffic: a phase that begins while snag
	// shuts down, and the rollback below, do not count as enabling.
	enabled.arm(false)

	// Stop the API first so the child cannot change anything any more.
	// The statistics are read after Close drained the proxies: a request
	// already answered publishes its event only when its handler returns.
	apiErr := in.stopAPI()
	writeScenarioSummary(cmd.ErrOrStderr(), in.eng.EndScenarios(scenario.ResultCommandExited))
	scenarios := scenarioReports(in.eng)
	final := in.eng.Config()
	seed := in.eng.Seed()
	engErr := in.eng.Close()
	closed = true
	snap := in.eng.Bus().Stats()
	life := in.eng.Bus().Lifetime()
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
	// Written after Close, so it holds every request the proxies
	// finished, and before the report, which gives its exit code.
	var harRep *harReport
	if o.har != "" {
		// The file can be a FIFO nobody reads: a signal must still end
		// snag. The guard stays armed until runRun returns.
		defer exitAfterSignal(sigs, nil)()
		var harErr error
		if harRep, harErr = writeRunHAR(in.eng.Captures(), o.har); harErr != nil {
			code = codeRunFailure
			runErr = errors.Join(runErr, harErr)
		} else if samePath(o.har, o.report) || samePath(o.har, o.junit) {
			// Checked again now that the HAR file exists: a dangling link
			// in either flag resolves only now. The reports are not
			// written, so the HAR is kept.
			return fail(errors.Join(runErr, errSameHARPath))
		}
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
		scenarios:    scenarios,
		har:          harRep,
		captures:     captureStats(in.eng.Captures()),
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

var errSameHARPath = errors.New("--har cannot name the file of --report or --junit")

// samePath reports whether a and b name the same file that one write
// would clobber with the other (b may be empty): a file that exists under
// both names (links included), or the same path once made absolute with
// its directory's links resolved. A shared stream (a pipe, terminal,
// character device or socket) is not: its writes follow each other.
func samePath(a, b string) bool {
	if b == "" {
		return false
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(fa, fb) && fa.Mode()&(fs.ModeNamedPipe|fs.ModeCharDevice|fs.ModeSocket) == 0
	}
	return resolvedPath(a) == resolvedPath(b)
}

// resolvedPath is p made absolute, with the links of its directory
// resolved where it exists.
func resolvedPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs))
	}
	return abs
}

// writeRunHAR writes the run recorder's entries to path as a HAR document
// (a new file readable by its owner only: bodies are not redacted, except
// the parameters of an uncompressed form body).
func writeRunHAR(m *har.Manager, path string) (*harReport, error) {
	snap, _ := m.Snapshot(har.RunRecorderName)
	st, _ := m.Status(har.RunRecorderName)
	err := writeFileAtomicFrom(path, 0o600, func(w io.Writer) error { return har.Encode(w, version, snap, snap.Valid) })
	if err != nil {
		return nil, fmt.Errorf("write HAR file: %w", err)
	}
	return &harReport{File: path, Entries: len(snap.Slots), Evicted: st.Evicted, Dropped: st.Dropped}, nil
}

// captureStats returns the counters of the config's captures.
func captureStats(m *har.Manager) map[string]events.CaptureStats {
	list := m.List()
	out := make(map[string]events.CaptureStats, len(list))
	for name, st := range list {
		out[name] = events.CaptureStats{Entries: st.Entries, Bytes: st.Bytes, Evicted: st.Evicted, Dropped: st.Dropped}
	}
	return out
}

// isExitError reports whether err only says the child exited unsuccessfully.
func isExitError(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee)
}

// envCACert names the variable snag run sets for its command to the root
// certificate clients must trust, when the config terminates client TLS
// or the run has --ephemeral-ca.
const envCACert = "SNAG_CA_CERT"

// childEnv returns env with SNAG_API and SNAG_TOKEN replaced and
// SNAG_API_HOST and SNAG_CA_CERT emptied: the child talks to this run's own
// API directly, so an inherited Host override would make the API refuse it,
// and an inherited root certificate belongs to another snag. The empty
// entries come last so that they also win over a differently cased name on
// Windows, where os/exec keeps the last of case-insensitive duplicates.
func childEnv(env []string, apiURL, token string) []string {
	out := make([]string, 0, len(env)+4)
	for _, kv := range env {
		if strings.HasPrefix(kv, client.EnvAPI+"=") || strings.HasPrefix(kv, client.EnvToken+"=") || strings.HasPrefix(kv, client.EnvAPIHost+"=") || strings.HasPrefix(kv, envCACert+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, client.EnvAPI+"="+apiURL, client.EnvToken+"="+token, client.EnvAPIHost+"=", envCACert+"=")
}
