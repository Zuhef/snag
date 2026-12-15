package main

import (
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
	"github.com/zuhef/snag/pkg/client"
)

// forceExit ends the process when a second signal arrives during shutdown.
// It is a variable so that tests can observe it.
var forceExit = os.Exit

// envPrintToken names the environment variable that, set to exactly "0",
// keeps snag up from printing the token in the dashboard URL.
const envPrintToken = "SNAG_PRINT_TOKEN"

// upOptions holds the flags of snag up.
type upOptions struct {
	config         string
	api            string
	seed           uint64
	noUI           bool
	allowRemoteAPI bool
	filesRoot      string
	otel           otelFlags
	ca             ephemeralCAFlags
}

// newUpCmd builds "snag up".
func newUpCmd(g *globalFlags) *cobra.Command {
	o := &upOptions{}
	cmd := &cobra.Command{
		Use:   "up [-c snag.yaml]",
		Short: "Start the proxies, the control API and the dashboard",
		Long: `Start every proxy of the config, the control API and the web dashboard,
and run until SIGINT or SIGTERM (a second signal exits at once).

Without -c snag starts with no proxies; add them with "snag proxy add" or
from the dashboard. The API listens on api.listen of the config, or
--api (default 127.0.0.1:8475). snag up prints the dashboard login URL
(it carries the API token: do not share it) or, with --no-ui, the API URL.
The token comes from SNAG_TOKEN, or is generated and written to the token
file that client commands read. With SNAG_PRINT_TOKEN=0 the dashboard URL
shows <token> instead of the token, followed by where to find it (for
logs others can read, such as a container's).

With --allow-remote-api a token from SNAG_TOKEN must be at least 32
characters.

Mock responses read body_file paths from the files root: --files-root DIR,
else the directory snag-files next to the -c file when it exists (none for
stdin). The root must be a directory, not a symbolic link, not
world-writable, not / and not the home directory or one containing it;
otherwise snag up does not start.

--otel exports trace spans over OTLP/HTTP: --otel=URL sets the endpoint of
the config's otel block (adding the block when there is none), --otel alone
adds the block with its defaults or keeps the config's. Only loopback
endpoints are allowed unless each destination is named with
--allow-remote-otel=HOST[:PORT]. A forbidden address in --allow-remote-otel
is a usage error; an endpoint the config refuses stops snag up.

A proxy that terminates client TLS gets its certificate from the local CA
that snag cert init creates; snag up never creates one. --ephemeral-ca
uses a new CA held in memory for this process instead: its key is never
written, the persistent CA is not read, and the banner prints its
fingerprint ("Local CA: sha256 <hex>"). Clients get its root certificate
with snag cert export --from-api. --ca-permit NAME (repeatable) and
--ca-allow-real-names widen it as --permit and --allow-real-names do for
snag cert init; both need --ephemeral-ca.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger, err := g.logger(cmd.ErrOrStderr(), slog.LevelInfo)
			if err != nil {
				return err
			}
			return runUp(cmd, o, logger)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.config, "config", "c", "", "config file (YAML); \"-\" reads stdin")
	f.StringVar(&o.api, "api", "", "control API listen address (default api.listen of the config, else "+rules.DefaultAPIListen+")")
	f.Uint64Var(&o.seed, "seed", 0, "global seed for fault decisions (overrides the config; 0 = random)")
	f.BoolVar(&o.noUI, "no-ui", false, "do not serve the web dashboard")
	f.BoolVar(&o.allowRemoteAPI, "allow-remote-api", false, "allow the control API on a non-loopback address (dangerous)")
	f.StringVar(&o.filesRoot, "files-root", "", "directory body_file paths are read from (default snag-files next to the config, when it exists)")
	o.otel.register(f)
	o.ca.register(f)
	return cmd
}

// runUp starts snag and blocks until a signal (or the command's context)
// ends it.
func runUp(cmd *cobra.Command, o *upOptions, logger *slog.Logger) error {
	sigs := make(chan os.Signal, 2)
	stop := notifySignals(sigs)
	defer stop()

	if err := o.ca.check(); err != nil {
		return usageError(err)
	}
	cfg, err := loadConfigFile(o.config, cmd.InOrStdin())
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("seed") {
		cfg.Seed = o.seed
	}
	if cfg.Expect != nil {
		// Kept in the config (GET and PUT /v1/config round-trip it),
		// never evaluated here.
		logger.Info("expect block is only evaluated by snag run")
	}
	// --api replaces api.listen in the running config too, so that the
	// config (and "snag export") reports the address actually requested.
	if o.api != "" {
		cfg.API.Listen = rules.NormalizeListen(o.api)
	}
	listen := cfg.API.Listen
	if listen == "" {
		listen = rules.DefaultAPIListen
	}
	remote, err := o.otel.apply(cmd.Flags(), cfg, logger)
	if err != nil {
		return usageError(err)
	}
	token := strings.TrimSpace(os.Getenv(client.EnvToken))
	root, _, err := safefile.ResolveRoot(o.filesRoot, o.config)
	if err != nil {
		return err
	}
	if root != nil {
		defer root.Close() // runs after in.close; opened once, never per reload
	}

	var ca localca.Source
	if o.ca.on {
		if ca, err = o.ca.source(cmd.ErrOrStderr(), logger); err != nil {
			return err
		}
	} else {
		ca, _ = localCA(logger)
	}
	ctx := cmd.Context()
	in, err := boot(ctx, bootOptions{
		cfg:         cfg,
		listen:      listen,
		allowRemote: o.allowRemoteAPI,
		token:       token,
		serveUI:     !o.noUI,
		logger:      logger,
		filesRoot:   root,
		otelRemote:  remote,
		ca:          ca,
	})
	if err != nil {
		return err
	}
	if f := in.srv.TokenFile(); f != "" {
		logger.Info("API token written", "file", f)
	}

	out := cmd.OutOrStdout()
	if o.noUI {
		fmt.Fprintf(out, "API: %s\n", in.baseURL())
	} else if os.Getenv(envPrintToken) == "0" {
		fmt.Fprintf(out, "Dashboard: %s/auth?t=<token>\n", in.baseURL())
		if f := in.srv.TokenFile(); f != "" {
			fmt.Fprintf(out, "(token not printed: use $%s or the token file %s)\n", client.EnvToken, clean(f))
		} else {
			fmt.Fprintf(out, "(token not printed: use $%s)\n", client.EnvToken)
		}
	} else {
		// The only place the token is ever printed (see README "Security
		// model"), and not even here with SNAG_PRINT_TOKEN=0.
		fmt.Fprintf(out, "Dashboard: %s/auth?t=%s\n", in.baseURL(), url.QueryEscape(in.srv.Token()))
	}
	printProxies(out, in)
	if l := otelLine(in); l != "" {
		fmt.Fprintln(out, l)
	}
	reportCA(out, in, logger, o.ca.on)
	fmt.Fprintf(out, "Seed: %d\n", in.eng.Seed())

	var sig os.Signal
	select {
	case sig = <-sigs:
		logger.Info("shutting down", "signal", sig.String())
	case <-ctx.Done():
		logger.Info("shutting down", "reason", ctx.Err().Error())
	}

	done := make(chan error, 1)
	go func() { done <- in.close() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	case s := <-sigs:
		fmt.Fprintf(cmd.ErrOrStderr(), "snag: %s again, exiting now\n", s)
		code := 128 + signalNumber(s)
		forceExit(code)
		// Only reached when forceExit is replaced (tests).
		return withCode(code, nil)
	}
}

// caExpiryWarning is how long before its end snag up warns about the CA.
const caExpiryWarning = 30 * 24 * time.Hour

// reportCA prints the banner line of the local CA and warns when it
// expires soon, only when it is loaded: by a proxy of the startup config,
// or already in memory (loaded) so that reading it costs nothing.
func reportCA(w io.Writer, in *instance, logger *slog.Logger, loaded bool) {
	if !loaded && !slices.ContainsFunc(in.eng.Status(), func(st engine.ProxyStatus) bool { return st.TLS != nil }) {
		return
	}
	info, ok := in.eng.CAInfo()
	if !ok || info.SHA256 == "" {
		return
	}
	fmt.Fprintf(w, "Local CA: sha256 %s\n", info.SHA256)
	if time.Until(info.NotAfter) < caExpiryWarning {
		logger.Warn("local CA expires in less than 30 days; replace it with snag cert init --force and trust the new root",
			"not_after", info.NotAfter.UTC().Format(time.RFC3339))
	}
}

// printProxies prints the proxies table of snag up.
func printProxies(w io.Writer, in *instance) {
	cfg := in.eng.Config()
	if len(cfg.Proxies) == 0 {
		fmt.Fprintln(w, "Proxies: none (add one with \"snag proxy add\")")
		return
	}
	status := map[string]statusInfo{}
	for _, st := range in.eng.Status() {
		status[st.Name] = statusInfo{listening: st.Listening, addr: st.Addr, err: st.Error, conns: st.ActiveConns}
	}
	t := newTable(w, "PROXY", "PROTOCOL", "LISTEN", "UPSTREAM", "STATUS")
	for _, p := range cfg.Proxies {
		st := status[p.Name]
		t.row(p.Name, string(p.Protocol), listenAddr(p.Listen, st), upstreamLabel(p, p.Mock != nil), st.label(p.Enabled))
	}
	_ = t.flush()
}

// statusInfo is the runtime status of a proxy, independent of whether it
// came from the engine or the API.
type statusInfo struct {
	listening bool
	addr      string
	err       string
	conns     int64
}

// label describes the status in one word or a short phrase.
func (s statusInfo) label(enabled bool) string {
	switch {
	case s.listening:
		return "listening"
	case s.err != "":
		return "error: " + s.err
	case !enabled:
		return "disabled"
	default:
		return "stopped"
	}
}

// listenAddr is the bound address when listening, else the configured one.
func listenAddr(spec string, st statusInfo) string {
	if st.listening && st.addr != "" {
		return st.addr
	}
	return spec
}

// upstreamLabel shows the upstream, marking TLS and a mock block
// (" +mock"); a mocked proxy without an upstream is "mock", any other
// "-".
func upstreamLabel(p rules.ProxySpec, mocked bool) string {
	s := p.Upstream
	switch {
	case s == "" && mocked:
		return "mock"
	case s == "":
		return "-"
	case p.TLS != nil && p.TLS.Upstream:
		s += " (tls)"
	}
	if mocked {
		s += " +mock"
	}
	return s
}

// itoa formats an int64.
func itoa(n int64) string { return strconv.FormatInt(n, 10) }
