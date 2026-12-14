package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// Server timeouts and limits (documented in docs/API.md).
const (
	ReadHeaderTimeout = 5 * time.Second
	ReadTimeout       = 30 * time.Second
	WriteTimeout      = 30 * time.Second
	IdleTimeout       = 120 * time.Second
	MaxHeaderBytes    = 64 << 10
	// HARWriteTimeout replaces WriteTimeout for a HAR download, which has
	// no read deadline.
	HARWriteTimeout = 5 * time.Minute
	// HARBusyWait bounds how long a HAR download waits for the one before
	// it to finish; then it is a 503.
	HARBusyWait = 10 * time.Second
)

// ContentSecurityPolicy is sent on every response.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Options configures a Server.
type Options struct {
	// Listen is the address to bind. Empty means rules.DefaultAPIListen.
	// A bare ":port" binds 127.0.0.1. Port 0 picks a free port; Start
	// returns the address actually bound.
	Listen string
	// AllowRemote permits a non-loopback Listen address. A loud warning
	// is logged when it is used. Requests must then name the server by
	// a loopback name or by an IP literal in Host; DNS names are still
	// refused (DNS rebinding protection).
	AllowRemote bool
	// Token is the API token (for example from SNAG_TOKEN). When empty,
	// a random token is generated and Start writes it to TokenFile after
	// binding Listen; a failed Start leaves TokenFile untouched. A provided
	// token is not written anywhere. It must be MinTokenLen..MaxTokenLen
	// printable ASCII characters without spaces, quotes, backslashes,
	// commas or semicolons, and at least MinRemoteTokenLen characters
	// with AllowRemote.
	Token string
	// TokenFile is where a generated token is written. Empty means
	// client.DefaultTokenPath().
	TokenFile string
	// ServeUI serves the dashboard from UI at "/" and "/assets/*".
	ServeUI bool
	// UI holds the built dashboard (index.html, assets/...), usually
	// webui.FS(). Required when ServeUI is set.
	UI fs.FS
	// Logger receives operational logs. It never receives the token.
	// Nil discards.
	Logger *slog.Logger
	// Version is snag's build version, written as the creator version of
	// downloaded HAR documents.
	Version string
}

// Server is snag's control API: REST under /v1, the /v1/events
// WebSocket, /metrics, the /auth cookie exchange and the dashboard.
type Server struct {
	eng       *engine.Engine
	opts      Options
	logger    *slog.Logger
	token     string
	tokenHash [32]byte
	tokenFile string

	sessions *sessions
	// bearerLimiter throttles wrong Bearer tokens and authLimiter wrong
	// GET /auth?t= tokens (see authFailBurst). loopbackBearerLimiter
	// throttles wrong Bearer tokens from loopback sources instead of
	// bearerLimiter while splitLoopback is set: Start sets it when the
	// bound listener is not a loopback address.
	bearerLimiter         *failLimiter
	loopbackBearerLimiter *failLimiter
	authLimiter           *failLimiter
	splitLoopback         atomic.Bool
	handler               http.Handler

	// Background contexts for WebSocket sessions; canceled on Shutdown.
	baseCtx    context.Context
	baseCancel context.CancelFunc
	// killCtx is canceled when Shutdown's ctx expires: WebSocket sessions
	// then drop their connections without waiting for a close handshake.
	killCtx    context.Context
	killCancel context.CancelFunc
	wsWG       sync.WaitGroup
	wsSlots    chan struct{}
	// statsEvery and stateEvery pace WebSocket frames (tests shorten them).
	statsEvery time.Duration
	stateEvery time.Duration
	pingEvery  time.Duration
	// readTimeout and writeTimeout are the http.Server's; harWait bounds
	// the wait for the snapshot slot; encodeHook, when set, runs with the
	// request's context before each check of a HAR download (tests set
	// them).
	readTimeout, writeTimeout time.Duration
	harWait                   time.Duration
	encodeHook                func(context.Context)

	// indexPage is index.html with Subresource Integrity (see uiIndex).
	indexOnce sync.Once
	indexPage []byte
	indexErr  error

	mu        sync.Mutex
	srv       *http.Server
	addr      string
	port      string
	serveDone chan struct{}
	started   bool
	shutdown  bool
}

// MaxWebSockets bounds concurrent /v1/events connections.
const MaxWebSockets = 64

// New creates a Server for eng. When opts.Token is empty it generates a
// token, which Start writes to the token file (see WriteTokenFile) once
// the listen address is bound. New neither binds nor writes anything.
func New(eng *engine.Engine, opts Options) (*Server, error) {
	if eng == nil {
		return nil, errors.New("api: nil engine")
	}
	if opts.ServeUI && opts.UI == nil {
		return nil, errors.New("api: ServeUI needs a UI file system")
	}
	if opts.Listen == "" {
		opts.Listen = rules.DefaultAPIListen
	}
	opts.Listen = rules.NormalizeListen(opts.Listen)
	if err := checkListen(opts.Listen, opts.AllowRemote); err != nil {
		return nil, err
	}
	s := &Server{
		eng:                   eng,
		opts:                  opts,
		logger:                opts.Logger,
		sessions:              newSessions(MaxSessions),
		bearerLimiter:         newFailLimiter(authFailBurst, authFailPerSec),
		loopbackBearerLimiter: newFailLimiter(authFailBurst, authFailPerSec),
		authLimiter:           newFailLimiter(authFailBurst, authFailPerSec),
		wsSlots:               make(chan struct{}, MaxWebSockets),
		statsEvery:            time.Second,
		stateEvery:            250 * time.Millisecond,
		pingEvery:             20 * time.Second,
		readTimeout:           ReadTimeout,
		writeTimeout:          WriteTimeout,
		harWait:               HARBusyWait,
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	if opts.Token != "" {
		if opts.AllowRemote && len(opts.Token) < MinRemoteTokenLen {
			return nil, fmt.Errorf("api: with --allow-remote-api the token must be at least %d characters", MinRemoteTokenLen)
		}
		if err := checkToken(opts.Token); err != nil {
			return nil, err
		}
		s.token = opts.Token
	} else {
		tok, err := GenerateToken()
		if err != nil {
			return nil, err
		}
		path := opts.TokenFile
		if path == "" {
			p, err := client.DefaultTokenPath()
			if err != nil {
				return nil, err
			}
			path = p
		}
		// The file is written by Start once the port is bound, so a
		// start that fails (typically because snag already runs on that
		// port) leaves the running instance's token file alone.
		s.token, s.tokenFile = tok, path
	}
	s.tokenHash = sha256.Sum256([]byte(s.token))
	s.baseCtx, s.baseCancel = context.WithCancel(context.Background())
	s.killCtx, s.killCancel = context.WithCancel(context.Background())
	s.handler = s.routes()
	return s, nil
}

// checkListen refuses a non-loopback address unless allowRemote is set.
func checkListen(addr string, allowRemote bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("api: listen address %q: %w", addr, err)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("api: listen address %q: invalid port", addr)
	}
	if !rules.IsLoopbackHost(host) && !allowRemote {
		return fmt.Errorf("api: refusing to listen on non-loopback address %q without --allow-remote-api", addr)
	}
	return nil
}

// isLoopbackAddr reports whether a bound address is a loopback IP.
func isLoopbackAddr(a net.Addr) bool {
	tcp, ok := a.(*net.TCPAddr)
	return ok && tcp.IP.IsLoopback()
}

// Token returns the token clients must present. Callers print it only in
// the dashboard URL line; it must never be logged.
func (s *Server) Token() string { return s.token }

// TokenFile returns the path the generated token is written to by a
// successful Start, or "" when the token was provided in Options.
func (s *Server) TokenFile() string { return s.tokenFile }

// Handler returns the server's HTTP handler. Its Host check accepts only
// the port Start bound, so it serves requests only after Start.
func (s *Server) Handler() http.Handler { return s.handler }

// Addr returns the bound address ("" before Start).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Start binds the listen address, writes a generated token to the token
// file and serves in the background. It returns the address actually bound
// (useful with port 0). When it fails, the token file is not touched.
func (s *Server) Start(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutdown {
		return "", errors.New("api: server is shut down")
	}
	if s.started {
		return "", errors.New("api: already started")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.opts.Listen)
	if err != nil {
		return "", fmt.Errorf("api: listen: %w", err)
	}
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	loopback := isLoopbackAddr(ln.Addr())
	if !loopback && !s.opts.AllowRemote {
		// "localhost" passed the pre-bind check but resolved elsewhere.
		_ = ln.Close()
		return "", fmt.Errorf("api: refusing to serve on non-loopback address %s without --allow-remote-api", addr)
	}
	if s.tokenFile != "" {
		// Only now that the port is ours does this instance take over the
		// shared token file (the last instance to start owns it).
		if err := WriteTokenFile(s.tokenFile, s.token); err != nil {
			_ = ln.Close()
			return "", err
		}
	}
	if !loopback {
		// Remote token guessing must not lock out loopback clients (see
		// authFailBurst).
		s.splitLoopback.Store(true)
		s.logger.Warn("SECURITY WARNING: the snag control API is listening on a non-loopback address; anyone who can reach it and obtains the token controls every proxy",
			"addr", addr)
	}
	s.addr, s.port = addr, port
	s.srv = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       s.readTimeout,
		WriteTimeout:      s.writeTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
		BaseContext:       func(net.Listener) context.Context { return s.baseCtx },
	}
	s.serveDone = make(chan struct{})
	s.started = true
	srv, done := s.srv, s.serveDone
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("api: serve failed", "err", err)
		}
	}()
	s.logger.Info("control API listening", "addr", addr)
	return addr, nil
}

// Shutdown stops accepting connections, closes WebSocket sessions with a
// "going away" close frame and waits for in-flight requests until ctx is
// done; then it closes whatever is left at once (WebSocket connections
// without completing the close handshake) and returns ctx's error. Every
// goroutine the server started has exited when it returns. It is
// idempotent.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.shutdown {
		s.mu.Unlock()
		return nil
	}
	s.shutdown = true
	srv, done := s.srv, s.serveDone
	s.mu.Unlock()

	s.baseCancel()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
	}
	wsDone := make(chan struct{})
	go func() {
		s.wsWG.Wait()
		close(wsDone)
	}()
	select {
	case <-wsDone:
	case <-ctx.Done():
		// Out of time: drop the remaining WebSocket connections and wait
		// for their handlers, which then return at once.
		s.killCancel()
		<-wsDone
		if err == nil {
			err = ctx.Err()
		}
	}
	s.killCancel()
	if done != nil {
		<-done
	}
	return err
}

// routes builds the handler tree.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/state", s.handleState)
	mux.HandleFunc("/v1/proxies", s.handleProxies)
	mux.HandleFunc("/v1/proxies/{name}", s.handleProxy)
	mux.HandleFunc("/v1/proxies/{name}/mock", s.handleMock)
	mux.HandleFunc("/v1/proxies/{name}/mock/routes", s.handleMockRoutes)
	mux.HandleFunc("/v1/proxies/{name}/mock/routes/{route}", s.handleMockRoute)
	mux.HandleFunc("/v1/proxies/{name}/mock/routes/{route}/enable", s.handleMockRouteToggle(true))
	mux.HandleFunc("/v1/proxies/{name}/mock/routes/{route}/disable", s.handleMockRouteToggle(false))
	mux.HandleFunc("/v1/proxies/{name}/mock/reset", s.handleMockReset)
	mux.HandleFunc("/v1/proxies/{name}/mock/reload", s.handleMockReload)
	mux.HandleFunc("/v1/rules", s.handleRules)
	mux.HandleFunc("/v1/rules/{name}", s.handleRule)
	mux.HandleFunc("/v1/rules/{name}/enable", s.handleRuleToggle(true))
	mux.HandleFunc("/v1/rules/{name}/disable", s.handleRuleToggle(false))
	mux.HandleFunc("/v1/panic", s.handlePanic)
	mux.HandleFunc("/v1/reset", s.handleReset)
	mux.HandleFunc("/v1/config", s.handleConfig)
	mux.HandleFunc("/v1/validate", s.handleValidate)
	mux.HandleFunc("/v1/presets", s.handlePresets)
	mux.HandleFunc("/v1/stats", s.handleStats)
	mux.HandleFunc("/v1/log", s.handleLog)
	mux.HandleFunc("/v1/events", s.handleEvents)
	mux.HandleFunc("/v1/scenarios", s.handleScenarios)
	mux.HandleFunc("/v1/scenarios/{name}", s.handleScenario)
	mux.HandleFunc("/v1/scenarios/{name}/{verb}", s.handleScenarioVerb)
	mux.HandleFunc("/v1/captures", s.handleCaptures)
	mux.HandleFunc("/v1/captures/{name}", s.handleCapture)
	mux.HandleFunc("/v1/captures/{name}/enable", s.handleCaptureToggle(true))
	mux.HandleFunc("/v1/captures/{name}/disable", s.handleCaptureToggle(false))
	mux.HandleFunc("/v1/captures/{name}/clear", s.handleCaptureClear)
	mux.HandleFunc("/v1/captures/{name}/har", s.handleCaptureHAR)
	mux.HandleFunc("/v1/otel", s.handleOTel)
	mux.HandleFunc("/v1/otel/test", s.handleOTelTest)
	mux.HandleFunc("/v1", notFound)
	mux.HandleFunc("/v1/", notFound)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/metrics/", notFound)
	mux.HandleFunc("/auth/", notFound)
	mux.HandleFunc("/", s.handleUI)
	return s.secure(mux)
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "", "not found")
}

// setNoStore marks a response as not cacheable.
func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// isMutation reports whether a method changes state.
func isMutation(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// isUpgrade reports whether r asks for a protocol upgrade (WebSocket or
// anything else): such requests get the same Origin check as mutations.
func isUpgrade(r *http.Request) bool {
	return r.Header.Get("Upgrade") != ""
}

// secure wraps next with the request hardening documented in docs/API.md, in order:
// security headers (on every response), Host allowlist (421), refusal of
// service worker script fetches (404), the /auth exemption, Origin check on mutations and upgrade requests (403),
// authentication (401/429) and the CSRF header for cookie-authenticated
// mutations (403). Body limits are enforced where bodies are read.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		path := r.URL.Path
		if strings.HasPrefix(path, "/v1/") || path == "/v1" || path == "/metrics" || path == "/auth" {
			setNoStore(w)
		}
		if !s.hostAllowed(r.Host) {
			writeError(w, http.StatusMisdirectedRequest, "", "unexpected Host header; use 127.0.0.1, localhost or [::1] with the API port")
			return
		}
		if len(r.Header.Values("Service-Worker")) > 0 {
			// A service worker script fetch (install or update check).
			// snag has none. With Clear-Site-Data this answer to the
			// update check (browsers run one when a worker handles a
			// page load) drops a worker an earlier occupant of the port
			// registered, even one that never forwards requests; a
			// plain 404 or the index.html fallback would keep it.
			h.Set("Clear-Site-Data", clearSiteData)
			writeError(w, http.StatusNotFound, "", "snag serves no service worker")
			return
		}
		if path == "/auth" {
			s.handleAuth(w, r)
			return
		}
		upgrade := isUpgrade(r)
		if (isMutation(r.Method) || upgrade) && !originAllowed(r) {
			writeError(w, http.StatusForbidden, "", "cross-origin request refused")
			return
		}
		key, r := takeSessionKey(r)
		method := s.authenticate(w, r, key)
		if method == authNone {
			return
		}
		if method == authCookie && isMutation(r.Method) && r.Header.Get("X-Snag-CSRF") != "1" {
			writeError(w, http.StatusForbidden, "", "missing X-Snag-CSRF: 1 header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed implements the DNS-rebinding guard: the Host header must
// name the server by a loopback name with the bound port (or no port when
// that port is 80). With AllowRemote, any IP literal is also accepted.
func (s *Server) hostAllowed(hostport string) bool {
	s.mu.Lock()
	port := s.port
	s.mu.Unlock()
	if port == "" || hostport == "" {
		return false
	}
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		// No port: only valid when the server is on 80.
		if port != "80" {
			return false
		}
		host, p = hostport, "80"
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	if p != port {
		return false
	}
	// Square brackets are IPv6 literal syntax only: "[localhost]" and
	// "[127.0.0.1]" are not valid Host values, and an IPv6 literal must
	// be bracketed.
	if strings.HasPrefix(hostport, "[") != strings.Contains(host, ":") {
		return false
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	if s.opts.AllowRemote {
		return net.ParseIP(host) != nil && !strings.Contains(host, "%")
	}
	return false
}

// originAllowed reports whether the Origin header, when present, equals
// "http://" + Host exactly (case-insensitively).
func originAllowed(r *http.Request) bool {
	vals := r.Header.Values("Origin")
	if len(vals) == 0 {
		return true
	}
	if len(vals) > 1 {
		return false
	}
	return strings.EqualFold(vals[0], "http://"+r.Host)
}
