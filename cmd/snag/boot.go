package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/grpcx"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/webui"
)

// apiShutdownTimeout bounds the control API's graceful shutdown. Together
// with the engine's 2s connection grace it keeps a clean stop under 5s.
const apiShutdownTimeout = 1500 * time.Millisecond

// factories returns the protocol adapters snag ships. The engine provides
// pg, redis and mysql itself and tcp needs no adapter.
func factories() map[rules.Protocol]adapter.Factory {
	return map[rules.Protocol]adapter.Factory{
		rules.ProtocolHTTP: httpx.New,
		rules.ProtocolGRPC: grpcx.New,
	}
}

// bootOptions configures boot.
type bootOptions struct {
	cfg         *rules.Config
	listen      string
	allowRemote bool
	token       string
	serveUI     bool
	logger      *slog.Logger
	// onCommit, when set, is called with a copy of every committed
	// config (engine.Options.OnCommit).
	onCommit func(*rules.Config)

	// onEffective, when set, is called with the names of the rules
	// enabled in the rule set in force after every commit
	// (engine.Options.OnEffective).
	onEffective func([]string)

	// filesRoot is the directory body_file paths are read from (nil:
	// none). The caller opens it and closes it after the instance.
	filesRoot *os.Root

	// runRecorder, when set, records every http proxy for snag run --har
	// (engine.Options.RunRecorder).
	runRecorder *har.CaptureConfig

	// otelRemote are the destinations --allow-remote-otel allows
	// (engine.Options.OTelRemote).
	otelRemote []rules.HostPort

	// ca is the local CA of proxies that terminate client TLS
	// (engine.Options.CA); nil: none.
	ca localca.Source
}

// instance is a running engine and control API.
type instance struct {
	eng  *engine.Engine
	srv  *api.Server
	addr string
}

// boot builds and starts the engine and the control API. On failure
// everything already started is released.
func boot(ctx context.Context, o bootOptions) (*instance, error) {
	var rootPath string
	if o.filesRoot != nil {
		rootPath = o.filesRoot.Name()
	}
	eng, err := engine.New(o.cfg, engine.Options{Factories: factories(), Logger: o.logger, OnCommit: o.onCommit, OnEffective: o.onEffective,
		FilesRoot: o.filesRoot, FilesRootPath: rootPath, RunRecorder: o.runRecorder, Version: version,
		OTelRemote: o.otelRemote, CA: o.ca})
	if err != nil {
		return nil, err
	}
	var ui fs.FS
	if o.serveUI {
		ui = webui.FS()
	}
	srv, err := api.New(eng, api.Options{
		Listen:      o.listen,
		AllowRemote: o.allowRemote,
		Token:       o.token,
		ServeUI:     o.serveUI,
		UI:          ui,
		Logger:      o.logger,
		Version:     version,
	})
	if err != nil {
		return nil, errors.Join(err, eng.Close())
	}
	if err := eng.Start(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("start proxies: %w", err), eng.Close())
	}
	addr, err := srv.Start(ctx)
	if err != nil {
		return nil, errors.Join(err, eng.Close())
	}
	return &instance{eng: eng, srv: srv, addr: addr}, nil
}

// localCA returns the persistent CA source of up and run and the path of
// its root.pem ("" when there is no state directory; the source then
// fails with that cause). Nothing is read until a proxy that terminates
// client TLS needs the CA, and snag never creates one.
func localCA(logger *slog.Logger) (localca.Source, string) {
	dir, err := localca.DefaultDir()
	if err != nil {
		return noDirSource{err}, ""
	}
	return localca.NewDirSource(dir, logger), filepath.Join(dir, "root.pem")
}

// noDirSource is the CA source when the state directory is unknown.
type noDirSource struct{ err error }

func (s noDirSource) Issuer() (*localca.Issuer, error) { return nil, s.err }
func (s noDirSource) Info() (localca.Info, bool) {
	return localca.Info{Source: "none", Error: s.err.Error()}, false
}

// stopAPI shuts the control API down, waiting at most apiShutdownTimeout
// for in-flight requests.
func (in *instance) stopAPI() error {
	ctx, cancel := context.WithTimeout(context.Background(), apiShutdownTimeout)
	defer cancel()
	err := in.srv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		// Shutdown closed what was left; that is the expected outcome
		// of a timeout, not a failure of snag.
		return nil
	}
	return err
}

// close stops the control API and then the engine.
func (in *instance) close() error {
	return errors.Join(in.stopAPI(), in.eng.Close())
}

// baseURL returns the URL clients use to reach the API. An unspecified
// bind address (0.0.0.0, ::) is reached through loopback.
func (in *instance) baseURL() string {
	host, port, err := net.SplitHostPort(in.addr)
	if err != nil {
		return "http://" + in.addr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// loadConfigFile reads and validates the config at path ("-" is stdin). An
// empty path yields an empty config with defaults.
func loadConfigFile(path string, stdin io.Reader) (*rules.Config, error) {
	if path == "" {
		cfg := &rules.Config{Version: 1}
		cfg.ApplyDefaults()
		return cfg, nil
	}
	data, err := readInput(path, stdin)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return rules.Load(data)
}
