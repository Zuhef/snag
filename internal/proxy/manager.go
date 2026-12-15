package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// Defaults of Options.
const (
	DefaultDialTimeout   = 10 * time.Second
	DefaultShutdownGrace = 2 * time.Second
	DefaultCloseTimeout  = 5 * time.Second
)

// Options configures a Manager.
type Options struct {
	// RuleSet returns the current rule set. Required; it is called on the
	// data path and must be cheap (an atomic load). It may return nil,
	// which means no rules.
	RuleSet func() *rules.RuleSet
	// Log returns the current logging settings for adapters. Nil returns
	// the zero LogConfig.
	Log func() rules.LogConfig
	// Emit publishes an event and must never block. Nil discards events.
	Emit func(events.Event)
	// Logger receives operational diagnostics. Nil discards.
	Logger *slog.Logger
	// Captures returns the recorders of the named proxy (see
	// adapter.Env.Captures); it is called on the data path and must be
	// cheap. Nil records nothing.
	Captures func(proxy string) []*har.Recorder
	// Factories builds the Handler of every non-tcp protocol. tcp proxies
	// need none: the Manager relays them itself.
	Factories map[rules.Protocol]adapter.Factory
	// DialTimeout bounds opening an upstream connection, TLS handshake
	// included. Default DefaultDialTimeout.
	DialTimeout time.Duration
	// ShutdownGrace is how long in-flight connections of a stopping proxy
	// may finish before they are closed. Default DefaultShutdownGrace.
	ShutdownGrace time.Duration
	// CloseTimeout bounds how long a shaped client connection keeps
	// flushing queued bytes after its handler closed it. Default
	// DefaultCloseTimeout.
	CloseTimeout time.Duration
	// PollInterval is l4.Options.PollInterval: how quickly an idle
	// connection notices rule changes. Zero uses the l4 default.
	PollInterval time.Duration
	// CA mints the certificates of proxies that terminate client TLS
	// (see ClientTLSConfig). Nil: there is no CA, and such proxies fail
	// to build.
	CA localca.Source
}

// Status describes one running proxy.
type Status struct {
	// Name is the proxy name.
	Name string `json:"name"`
	// Listening reports whether the listener is accepting connections.
	Listening bool `json:"listening"`
	// Addr is the address the listener is bound to (with the actual port
	// when the spec asked for port 0). Empty when not listening.
	Addr string `json:"addr,omitempty"`
	// ActiveConns is the number of client connections being handled,
	// including ones waiting out an accept_delay.
	ActiveConns int64 `json:"active_conns"`
	// Error is the last listener error, if any.
	Error string `json:"error,omitempty"`
	// TLS describes the client TLS termination; nil when the proxy does
	// not terminate.
	TLS *TLSStatus `json:"tls,omitempty"`
}

// TLSStatus describes the client TLS termination of a running proxy.
type TLSStatus struct {
	// Mode is "terminate".
	Mode string `json:"mode"`
	// CertNames are the names of the certificate served to clients.
	CertNames []string `json:"cert_names"`
	// LeafNotAfter is when the current certificate expires.
	LeafNotAfter time.Time `json:"leaf_not_after,omitzero"`
	// LeafSHA256 is the current certificate's SHA-256 fingerprint.
	LeafSHA256 string `json:"leaf_sha256,omitempty"`
	// CASHA256 is the fingerprint of the root of the CA that issued it.
	CASHA256 string `json:"ca_sha256,omitempty"`
	// ClientAuth is the proxy's tls.client_auth.
	ClientAuth string `json:"client_auth,omitempty"`
	// Problem says why the certificate can no longer be renewed: the CA
	// changed and no longer permits the names, or it is unavailable.
	Problem string `json:"problem,omitempty"`
}

// Manager runs the listeners of a set of proxies. It is safe for
// concurrent use.
type Manager struct {
	opts   Options
	logger *slog.Logger

	mu      sync.Mutex
	proxies map[string]*proxy
	closed  bool

	// bmu guards bound: the address of every open listener, committed or
	// not. Listen holds it across the bind, so BoundAddrs never misses a
	// listener that can already accept a connection.
	bmu   sync.Mutex
	bound map[*proxy]string
}

// NewManager returns a Manager with no proxies.
func NewManager(opts Options) (*Manager, error) {
	if opts.RuleSet == nil {
		return nil, errors.New("proxy: Options.RuleSet is required")
	}
	if opts.Log == nil {
		opts.Log = func() rules.LogConfig { return rules.LogConfig{} }
	}
	if opts.Emit == nil {
		opts.Emit = func(events.Event) {}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Captures == nil {
		opts.Captures = func(string) []*har.Recorder { return nil }
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = DefaultShutdownGrace
	}
	if opts.CloseTimeout <= 0 {
		opts.CloseTimeout = DefaultCloseTimeout
	}
	return &Manager{opts: opts, logger: opts.Logger, proxies: map[string]*proxy{}}, nil
}

// proxy is one listener and its connections.
type proxy struct {
	m       *Manager
	spec    rules.ProxySpec
	ln      net.Listener
	addr    string
	tls     *tls.Config
	leaf    *localca.LeafSource // nil unless the proxy terminates client TLS
	handler adapter.Handler     // nil for tcp
	logger  *slog.Logger

	// clientCA identifies the tls.client_ca_file the client TLS config
	// was built from (zero without one).
	clientCA safefile.FileID

	ctx    context.Context // parent of every connection context
	cancel context.CancelFunc

	stopCh     chan struct{}
	acceptDone chan struct{}
	conns      sync.WaitGroup
	active     atomic.Int64
	listening  atomic.Bool

	errMu   sync.Mutex
	lastErr string

	stopOnce sync.Once
}

// Prepared is a proxy whose Handler is built (see Build) and, once Listen
// succeeded, whose listener is bound, but which does not accept
// connections yet. Commit starts it; Abort releases it. Exactly one of them
// must be called.
type Prepared struct {
	p    *proxy
	used atomic.Bool
}

// Name returns the proxy name.
func (pp *Prepared) Name() string { return pp.p.spec.Name }

// Addr returns the bound listener address, "" before Listen succeeded.
func (pp *Prepared) Addr() string { return pp.p.addr }

// Prepare is Build followed by Listen: it validates spec, builds its
// upstream and client TLS configurations and Handler and binds its
// listener, without serving it. Nothing is left behind on failure.
func (m *Manager) Prepare(spec rules.ProxySpec) (*Prepared, error) {
	pp, err := m.Build(spec)
	if err != nil {
		return nil, err
	}
	if err := pp.Listen(); err != nil {
		pp.Abort()
		return nil, err
	}
	return pp, nil
}

// Build validates spec and builds its upstream and client TLS
// configurations and Handler without binding anything. It fails when the
// name is invalid, the protocol has no Factory, the TLS settings are
// unusable (no local CA for a proxy that terminates client TLS), a tcp
// proxy would have to terminate client TLS or the Factory fails; nothing is
// left behind on failure. Bind the listener with Listen before Commit.
// Splitting the two lets a caller check everything that can fail before it
// stops a proxy whose port the new one reuses.
func (m *Manager) Build(spec rules.ProxySpec) (*Prepared, error) {
	spec = spec.DeepCopy()
	if !rules.ValidName(spec.Name) {
		return nil, fmt.Errorf("proxy: invalid name %q", spec.Name)
	}
	var factory adapter.Factory
	if spec.Protocol != rules.ProtocolTCP {
		factory = m.opts.Factories[spec.Protocol]
		if factory == nil {
			return nil, fmt.Errorf("proxy %s: no adapter for protocol %q", spec.Name, spec.Protocol)
		}
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil, errors.New("proxy: manager closed")
	}
	tlsCfg, err := UpstreamTLSConfig(spec, m.logger)
	if err != nil {
		return nil, err
	}
	logger := m.logger.With("proxy", spec.Name)
	clientTLS, leaf, clientCA, err := clientTLSConfig(spec, m.opts.CA, logger)
	if err != nil {
		return nil, err
	}
	if clientTLS != nil && factory == nil {
		return nil, fmt.Errorf("proxy %s: protocol %q cannot terminate client TLS", spec.Name, spec.Protocol)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &proxy{
		m:          m,
		spec:       spec,
		tls:        tlsCfg,
		leaf:       leaf,
		clientCA:   clientCA,
		logger:     logger,
		ctx:        ctx,
		cancel:     cancel,
		stopCh:     make(chan struct{}),
		acceptDone: make(chan struct{}),
	}
	if factory != nil {
		env := &adapter.Env{
			Spec:        spec.DeepCopy(),
			RuleSet:     p.ruleSet,
			Log:         m.opts.Log,
			Emit:        p.emit,
			Dial:        p.dial,
			UpstreamTLS: tlsCfg,
			ClientTLS:   clientTLS,
			NextReqID:   NextReqID,
			Logger:      p.logger,
			// Live, like RuleSet: a capture change never rebuilds the Env.
			Captures: func() []*har.Recorder { return m.opts.Captures(spec.Name) },
		}
		h, err := factory(env)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("proxy %s: %w", spec.Name, err)
		}
		if h == nil {
			cancel()
			return nil, fmt.Errorf("proxy %s: adapter for %q returned no handler", spec.Name, spec.Protocol)
		}
		p.handler = h
	}
	return &Prepared{p: p}, nil
}

// listenTCP binds a TCP listener; tests replace it.
var listenTCP = func(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}

// bindAddr returns the address to bind for a listen address: a
// "localhost" host becomes 127.0.0.1, so the name is never resolved (a
// hosts file or DNS answer could map it to 0.0.0.0 or another address).
func bindAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err == nil && strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listen
}

// Listen binds the listener of a built proxy. A "localhost" host is bound
// as 127.0.0.1 without a name lookup, and unless the spec sets
// AllowRemote a listener that ends up on a non-loopback address is closed
// and refused. On failure pp stays unbound and must still be released
// with Abort. Calling it again after it succeeded, or after Commit or
// Abort, is an error.
func (pp *Prepared) Listen() error {
	p := pp.p
	if pp.used.Load() {
		return errors.New("proxy: prepared proxy already used")
	}
	if p.ln != nil {
		return fmt.Errorf("proxy %s: already listening", p.spec.Name)
	}
	p.m.bmu.Lock()
	defer p.m.bmu.Unlock()
	ln, err := listenTCP(context.Background(), bindAddr(p.spec.Listen))
	if err != nil {
		return fmt.Errorf("proxy %s: listen %s: %w", p.spec.Name, p.spec.Listen, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !p.spec.AllowRemote && (!ok || !tcp.IP.IsLoopback()) {
		addr := ln.Addr().String()
		_ = ln.Close()
		return fmt.Errorf("proxy %s: listen %s: refusing to serve on non-loopback address %s without allow_remote", p.spec.Name, p.spec.Listen, addr)
	}
	p.ln = ln
	p.addr = ln.Addr().String()
	if p.m.bound == nil {
		p.m.bound = map[*proxy]string{}
	}
	p.m.bound[p] = p.addr
	return nil
}

// BoundAddrs returns the address of every open listener, including those
// of prepared proxies not committed yet.
func (m *Manager) BoundAddrs() []string {
	m.bmu.Lock()
	defer m.bmu.Unlock()
	out := make([]string, 0, len(m.bound))
	for _, a := range m.bound {
		out = append(out, a)
	}
	return out
}

// closeListener closes the listener and drops it from BoundAddrs.
func (p *proxy) closeListener() {
	p.ln.Close()
	p.m.bmu.Lock()
	delete(p.m.bound, p)
	p.m.bmu.Unlock()
}

// Abort releases a prepared proxy that was not committed: it closes the
// listener, if bound, and shuts the Handler down. Calling it after Commit
// does nothing.
func (pp *Prepared) Abort() {
	if pp.used.CompareAndSwap(false, true) {
		pp.p.release()
	}
}

// release frees a proxy that never served.
func (p *proxy) release() {
	if p.ln != nil {
		p.closeListener()
	}
	close(p.stopCh)
	close(p.acceptDone)
	p.shutdownHandler(0)
	p.cancel()
}

// Commit starts serving a prepared proxy under its name. It fails, and
// aborts pp, when the listener is not bound, the Manager is closed or
// already runs a proxy with that name. Calling it twice, or after Abort,
// is an error.
func (m *Manager) Commit(pp *Prepared) error {
	if !pp.used.CompareAndSwap(false, true) {
		return errors.New("proxy: prepared proxy already used")
	}
	p := pp.p
	if p.ln == nil {
		p.release()
		return fmt.Errorf("proxy %s: not listening (call Listen before Commit)", p.spec.Name)
	}
	m.mu.Lock()
	if m.closed || m.proxies[p.spec.Name] != nil {
		closed := m.closed
		m.mu.Unlock()
		p.release()
		if closed {
			return errors.New("proxy: manager closed")
		}
		return fmt.Errorf("proxy %s: already running", p.spec.Name)
	}
	m.proxies[p.spec.Name] = p
	p.listening.Store(true)
	m.mu.Unlock()
	go p.serve()
	p.logger.Info("proxy listening", "addr", p.addr, "protocol", p.spec.Protocol, "upstream", p.spec.Upstream)
	return nil
}

// Start prepares and commits spec.
func (m *Manager) Start(spec rules.ProxySpec) error {
	pp, err := m.Prepare(spec)
	if err != nil {
		return err
	}
	return m.Commit(pp)
}

// Stop stops the named proxy gracefully: the listener closes at once,
// the Handler is shut down and in-flight connections get
// Options.ShutdownGrace before they are closed. It returns once every
// goroutine of the proxy exited, and reports whether the proxy was
// running.
func (m *Manager) Stop(name string) bool {
	m.mu.Lock()
	p := m.proxies[name]
	delete(m.proxies, name)
	m.mu.Unlock()
	if p == nil {
		return false
	}
	p.stop(m.opts.ShutdownGrace)
	return true
}

// StopMany stops the named proxies concurrently, like Stop.
func (m *Manager) StopMany(names []string) {
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Go(func() { m.Stop(n) })
	}
	wg.Wait()
}

// Running reports whether a proxy with that name is running.
func (m *Manager) Running(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proxies[name] != nil
}

// ClientCAChanged reports whether the tls.client_ca_file of the running
// proxy name is no longer the file its client TLS config was built from:
// its device, inode, size or modification time differ, or it cannot be
// stat'ed. It is false for a proxy that is not running or has no
// client_ca_file.
func (m *Manager) ClientCAChanged(name string) bool {
	m.mu.Lock()
	p := m.proxies[name]
	m.mu.Unlock()
	if p == nil || p.spec.TLS == nil || p.spec.TLS.ClientCAFile == "" || !p.spec.TerminatesClientTLS() {
		return false
	}
	// Known limit: a rewrite that keeps the inode and size and lands
	// within the timestamp granularity, or keeps the old modification
	// time, is not seen; neither is a permission change, nor a
	// replacement that reuses the old inode number with the same size
	// and modification time.
	st, err := os.Stat(p.spec.TLS.ClientCAFile)
	return err != nil || safefile.IDOf(st) != p.clientCA
}

// Names returns the names of the running proxies, sorted.
func (m *Manager) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.proxies))
	for n := range m.proxies {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Status returns the status of every running proxy, sorted by name.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	ps := make([]*proxy, 0, len(m.proxies))
	for _, p := range m.proxies {
		ps = append(ps, p)
	}
	m.mu.Unlock()
	out := make([]Status, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.status())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ProxyStatus returns the status of the named proxy, if it is running.
func (m *Manager) ProxyStatus(name string) (Status, bool) {
	m.mu.Lock()
	p := m.proxies[name]
	m.mu.Unlock()
	if p == nil {
		return Status{}, false
	}
	return p.status(), true
}

// Close stops every proxy concurrently (gracefully, as Stop) and refuses
// later Prepare and Commit calls. It is idempotent.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	names := make([]string, 0, len(m.proxies))
	for n := range m.proxies {
		names = append(names, n)
	}
	m.mu.Unlock()
	m.StopMany(names)
	return nil
}

func (p *proxy) status() Status {
	st := Status{Name: p.spec.Name, Listening: p.listening.Load(), ActiveConns: p.active.Load()}
	if st.Listening {
		st.Addr = p.addr
	}
	p.errMu.Lock()
	st.Error = p.lastErr
	p.errMu.Unlock()
	if p.leaf != nil {
		li := p.leaf.Info()
		st.TLS = &TLSStatus{Mode: rules.ClientTLSTerminate, CertNames: li.Names, LeafNotAfter: li.NotAfter,
			LeafSHA256: li.SHA256, CASHA256: li.CASHA256, Problem: li.Problem}
		// pg and mysql terminate through client_tls, so the tls block may be absent.
		if p.spec.TLS != nil {
			st.TLS.ClientAuth = p.spec.TLS.ClientAuth
		}
	}
	return st
}

func (p *proxy) setErr(err error) {
	p.errMu.Lock()
	p.lastErr = err.Error()
	p.errMu.Unlock()
}

func (p *proxy) ruleSet() *rules.RuleSet { return p.m.opts.RuleSet() }

// emit fills Proxy and Protocol and publishes e.
func (p *proxy) emit(e events.Event) {
	if e.Proxy == "" {
		e.Proxy = p.spec.Name
	}
	if e.Protocol == "" {
		e.Protocol = string(p.spec.Protocol)
	}
	p.m.opts.Emit(e)
}

// errNoUpstream is dial's error on a proxy without an upstream (an http
// proxy answering from its mock block only).
var errNoUpstream = errors.New("proxy: no upstream")

// dial opens a plain TCP connection to the upstream.
func (p *proxy) dial(ctx context.Context) (net.Conn, error) {
	if p.spec.Upstream == "" {
		return nil, errNoUpstream
	}
	d := net.Dialer{Timeout: p.m.opts.DialTimeout}
	return d.DialContext(ctx, "tcp", p.spec.Upstream)
}

// dialUpstream opens the upstream connection of a tcp proxy, with TLS when
// configured, within DialTimeout.
func (p *proxy) dialUpstream(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.m.opts.DialTimeout)
	defer cancel()
	c, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	if p.tls == nil {
		return c, nil
	}
	tc := tls.Client(c, p.tls.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream TLS handshake: %w", err)
	}
	return tc, nil
}

// serve is the accept loop. Temporary errors back off like net/http; any
// other error stops the listener and is reported in Status.
func (p *proxy) serve() {
	defer close(p.acceptDone)
	var backoff time.Duration
	for {
		c, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.stopCh:
				return
			default:
			}
			if temporaryAccept(err) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				p.setErr(err)
				p.logger.Warn("accept failed; retrying", "err", err, "backoff", backoff)
				t := time.NewTimer(backoff)
				select {
				case <-t.C:
					continue
				case <-p.stopCh:
					t.Stop()
					return
				}
			}
			p.setErr(err)
			p.listening.Store(false)
			p.closeListener()
			p.logger.Error("listener failed", "err", err)
			p.emit(events.Event{Kind: events.KindError, Detail: "listener failed: " + err.Error()})
			return
		}
		backoff = 0
		// Allocate the ID here so IDs (and the per-connection l4 seeds
		// derived from them) follow accept order.
		id := NextConnID()
		p.conns.Add(1)
		go func() {
			defer p.conns.Done()
			p.handle(c, id)
		}()
	}
}

// temporaryAccept reports whether an Accept error is worth retrying:
// timeouts and resource exhaustion that clears as connections close.
func temporaryAccept(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED)
}

// stop closes the listener, shuts the Handler down, waits up to grace for
// connections to finish, then force-closes the rest and waits for every
// goroutine.
func (p *proxy) stop(grace time.Duration) {
	p.stopOnce.Do(func() {
		close(p.stopCh)
		p.closeListener()
		<-p.acceptDone
		p.listening.Store(false)

		gctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		p.shutdownHandler(grace)
		done := make(chan struct{})
		go func() {
			p.conns.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-gctx.Done():
		}
		p.cancel()
		<-done
		p.logger.Info("proxy stopped")
	})
}

// shutdownHandler shuts the Handler down with the given grace.
func (p *proxy) shutdownHandler(grace time.Duration) {
	if p.handler == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := p.handler.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		p.logger.Warn("handler shutdown", "err", err)
	}
}

func durMS(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// handle serves one accepted connection, whose ID is id, and closes it.
func (p *proxy) handle(c net.Conn, id uint64) {
	start := time.Now()
	n := p.active.Add(1)
	defer p.active.Add(-1)
	if limit := p.spec.MaxConns; limit > 0 && n > int64(limit) {
		c.Close()
		p.emit(events.Event{Kind: events.KindError, ConnID: id,
			Detail: fmt.Sprintf("max_conns %d reached; connection closed", limit)})
		return
	}

	rs := p.ruleSet()
	defer func() { p.ruleSet().ForgetConn(id) }()
	sh, plan := newShaper(p.spec.Name, p.spec.Protocol, id, p.ruleSet, p.emit, rs)

	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()

	if plan.delay > 0 {
		p.emit(events.Event{Kind: events.KindFault, ConnID: id, Rule: plan.delayRules[0].Rule,
			Scenario: plan.delayRules[0].Scenario, ScenarioPhase: plan.delayRules[0].ScenarioPhase,
			Action: string(rules.KindAcceptDelay), Applied: plan.delayRules,
			DurMS: durMS(plan.delay), Detail: fmt.Sprintf("accept delayed %s", plan.delay)})
		t := time.NewTimer(plan.delay)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			c.Close()
			return
		}
	}
	if plan.refuse != "" {
		c.Close()
		sc, ph := rs.Owner(plan.refuse) // rs decided the refusal
		p.emit(events.Event{Kind: events.KindFault, ConnID: id, Rule: plan.refuse,
			Scenario: sc, ScenarioPhase: ph,
			Action: string(rules.KindRefuse), Detail: "connection refused",
			Applied: []events.Applied{{Rule: plan.refuse, Action: string(rules.KindRefuse), Scenario: sc, ScenarioPhase: ph}}})
		return
	}

	p.emit(events.Event{Kind: events.KindConnOpen, ConnID: id, Detail: "from " + c.RemoteAddr().String()})
	opts := l4.Options{
		Seed:         connSeed(rs.Seed(), id),
		PollInterval: p.m.opts.PollInterval,
		CloseTimeout: p.m.opts.CloseTimeout,
		OnFault:      sh.onFault,
	}
	var st l4.Stats
	var detail string
	if p.handler == nil {
		st, detail = p.relayTCP(ctx, c, sh, opts)
	} else {
		wc := l4.WrapConn(ctx, c, sh, l4.Up, l4.Down, opts)
		p.handler.ServeConn(ctx, wc, id)
		wc.Close()
		<-wc.Done()
		st = wc.Stats()
		detail = "end=" + string(st.End)
	}
	p.emit(events.Event{Kind: events.KindConnClose, ConnID: id, Bytes: st.BytesUp + st.BytesDown,
		DurMS: durMS(time.Since(start)), Detail: detail})
}

// relayTCP dials the upstream and relays with l4.Pipe.
func (p *proxy) relayTCP(ctx context.Context, c net.Conn, sh *shaper, opts l4.Options) (l4.Stats, string) {
	up, err := p.dialUpstream(ctx)
	if err != nil {
		c.Close()
		p.emit(events.Event{Kind: events.KindError, ConnID: sh.connID, Detail: "upstream unavailable: " + err.Error()})
		return l4.Stats{End: l4.EndError}, "upstream unavailable"
	}
	st, err := l4.Pipe(ctx, c, up, sh, opts)
	detail := "end=" + string(st.End)
	if err != nil && ctx.Err() == nil {
		p.logger.Debug("relay ended", "conn_id", sh.connID, "err", err)
	}
	return st, detail
}
