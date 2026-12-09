// Package engine holds snag's runtime state: the current configuration,
// the compiled rules.RuleSet (published atomically), the proxy.Manager that
// runs the listeners and the events.Bus every decision is published on.
//
// Mutations (Apply, SetPanic, Reset, Start, Close) are serialized by one
// mutex. Readers (RuleSet, Config, Status, Version, Seed, Panic) never wait
// for a mutation: they read atomically published state. A failed Apply
// leaves the previous state untouched.
//
// The engine knows nothing about the control API.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/proxy"
	"github.com/zuhef/snag/internal/rules"
)

// Options configures an Engine. The zero value is usable: events go to a
// new in-memory Bus, logs are discarded, and only tcp and pg proxies can
// run.
type Options struct {
	// Factories builds the adapter Handler of each protocol. The engine
	// provides pg itself (an entry here overrides it); tcp proxies are
	// relayed by the proxy manager and need none. A proxy whose protocol
	// has no factory fails to start with a clear error.
	Factories map[rules.Protocol]adapter.Factory
	// Logger receives operational diagnostics. Nil discards.
	Logger *slog.Logger
	// Events configures the Bus the engine creates when Bus is nil. When
	// Events.File is empty, the config's log.file is used. The file is
	// opened once: changing log.file in a later Apply has no effect until
	// the engine is recreated.
	Events events.Options
	// Bus, when set, is used instead of creating one. The engine does not
	// close a Bus it did not create.
	Bus *events.Bus
	// ShutdownGrace is how long in-flight connections of a stopping proxy
	// get before they are closed. Default proxy.DefaultShutdownGrace (2s).
	ShutdownGrace time.Duration
	// PollInterval bounds how quickly an idle connection notices rule
	// changes. Zero uses the l4 default (100ms).
	PollInterval time.Duration
}

// ProxyStatus is the runtime status of one configured proxy.
type ProxyStatus = proxy.Status

// Engine is snag's runtime. Create it with New, start the listeners with
// Start and release everything with Close.
type Engine struct {
	logger *slog.Logger
	bus    *events.Bus
	ownBus bool
	mgr    *proxy.Manager

	mu      sync.Mutex // serializes mutations
	started bool
	closed  bool

	cfg    atomic.Pointer[rules.Config] // committed config; never mutated
	rs     atomic.Pointer[rules.RuleSet]
	logCfg atomic.Pointer[rules.LogConfig]

	errMu     sync.Mutex
	startErrs map[string]string // proxy name -> why it is not running

	closeOnce sync.Once
	closeErr  error
}

// New applies defaults to a copy of cfg, validates it, replaces seed 0 with
// a random non-zero seed (reported by Config and Seed) and compiles the
// rules. It does not bind anything; call Start.
func New(cfg *rules.Config, opts Options) (*Engine, error) {
	if cfg == nil {
		return nil, errors.New("engine: nil config")
	}
	c := cfg.DeepCopy()
	c.ApplyDefaults()
	if c.Seed == 0 {
		s, err := randomSeed()
		if err != nil {
			return nil, fmt.Errorf("engine: seed: %w", err)
		}
		c.Seed = s
	}
	rs, err := rules.Compile(c, 1)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		logger:    opts.Logger,
		startErrs: map[string]string{},
	}
	if e.logger == nil {
		e.logger = slog.New(slog.DiscardHandler)
	}
	e.cfg.Store(c)
	e.rs.Store(rs)
	lc := c.Log
	e.logCfg.Store(&lc)

	factories := map[rules.Protocol]adapter.Factory{rules.ProtocolPG: newPGHandler}
	for p, f := range opts.Factories {
		if f != nil {
			factories[p] = f
		}
	}
	e.bus = opts.Bus
	if e.bus == nil {
		eo := opts.Events
		if eo.File == "" {
			eo.File = c.Log.File
		}
		b, err := events.NewBus(eo)
		if err != nil {
			return nil, fmt.Errorf("engine: events: %w", err)
		}
		e.bus, e.ownBus = b, true
	}
	mgr, err := proxy.NewManager(proxy.Options{
		RuleSet:       e.rs.Load,
		Log:           e.logConfig,
		Emit:          e.bus.Publish,
		Logger:        e.logger,
		Factories:     factories,
		ShutdownGrace: opts.ShutdownGrace,
		PollInterval:  opts.PollInterval,
	})
	if err != nil {
		if e.ownBus {
			e.bus.Close()
		}
		return nil, err
	}
	e.mgr = mgr
	return e, nil
}

// randomSeed returns a non-zero seed from crypto/rand.
func randomSeed() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if s := binary.BigEndian.Uint64(b[:]); s != 0 {
			return s, nil
		}
	}
}

func (e *Engine) logConfig() rules.LogConfig { return *e.logCfg.Load() }

// Start binds and serves every enabled proxy. It is all or nothing: if
// one proxy cannot start, the ones already bound are released and the
// error is returned. ctx bounds the start only; the proxies run until
// Close or an Apply that removes them.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("engine: closed")
	}
	if e.started {
		return errors.New("engine: already started")
	}
	var prepared []*proxy.Prepared
	abort := func() {
		for _, pp := range prepared {
			pp.Abort()
		}
	}
	for _, spec := range e.cfg.Load().Proxies {
		if err := ctx.Err(); err != nil {
			abort()
			return err
		}
		if !spec.Enabled {
			continue
		}
		pp, err := e.mgr.Prepare(spec)
		if err != nil {
			abort()
			return err
		}
		prepared = append(prepared, pp)
	}
	for _, pp := range prepared {
		if err := e.mgr.Commit(pp); err != nil {
			e.setStartErr(pp.Name(), err)
		}
	}
	e.started = true
	return nil
}

// Close stops every proxy (in-flight connections get the shutdown grace)
// and closes the Bus if the engine created it. It is idempotent.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()
		e.closeErr = e.mgr.Close()
		if e.ownBus {
			if err := e.bus.Close(); err != nil && e.closeErr == nil {
				e.closeErr = err
			}
		}
	})
	return e.closeErr
}

// RuleSet returns the current rule set. Never nil.
func (e *Engine) RuleSet() *rules.RuleSet { return e.rs.Load() }

// Config returns a deep copy of the current configuration.
func (e *Engine) Config() *rules.Config { return e.cfg.Load().DeepCopy() }

// Bus returns the event bus.
func (e *Engine) Bus() *events.Bus { return e.bus }

// Version returns the version of the current rule set. It increases with
// every successful Apply and Reset.
func (e *Engine) Version() uint64 { return e.rs.Load().Version() }

// Seed returns the global seed.
func (e *Engine) Seed() uint64 { return e.cfg.Load().Seed }

// Panic reports whether panic mode is on.
func (e *Engine) Panic() bool { return e.rs.Load().Panic() }

// SetPanic turns panic mode on or off: while on, every rule is bypassed,
// including the shaping of connections that are already open. It does not
// change the version.
func (e *Engine) SetPanic(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	e.rs.Store(e.rs.Load().WithPanic(on))
	state := "off"
	if on {
		state = "on"
	}
	e.emitConfig("panic " + state)
}

// Reset disables every rule, recompiles them without carrying over any
// trigger state, and resets the statistics. Proxies and panic mode are
// kept. It returns the new version.
func (e *Engine) Reset() (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("engine: closed")
	}
	next := e.cfg.Load().DeepCopy()
	for i := range next.Rules {
		next.Rules[i].Enabled = false
	}
	cur := e.rs.Load()
	rs, err := rules.Compile(next, cur.Version()+1)
	if err != nil {
		return 0, err
	}
	rs = rs.WithPanic(cur.Panic())
	e.cfg.Store(next)
	e.rs.Store(rs)
	e.bus.ResetStats()
	e.emitConfig(fmt.Sprintf("reset v%d: %d rules disabled, statistics cleared", rs.Version(), len(next.Rules)))
	return rs.Version(), nil
}

// Status returns the status of every configured proxy, in config order.
// Disabled proxies, and ones that failed to start, report Listening false
// (the latter with Error set).
func (e *Engine) Status() []ProxyStatus {
	cfg := e.cfg.Load()
	e.errMu.Lock()
	defer e.errMu.Unlock()
	out := make([]ProxyStatus, 0, len(cfg.Proxies))
	for _, spec := range cfg.Proxies {
		if st, ok := e.mgr.ProxyStatus(spec.Name); ok {
			if st.Error == "" {
				st.Error = e.startErrs[spec.Name]
			}
			out = append(out, st)
			continue
		}
		out = append(out, ProxyStatus{Name: spec.Name, Error: e.startErrs[spec.Name]})
	}
	return out
}

func (e *Engine) setStartErr(name string, err error) {
	e.errMu.Lock()
	defer e.errMu.Unlock()
	if err == nil {
		delete(e.startErrs, name)
		return
	}
	e.startErrs[name] = err.Error()
}

func (e *Engine) emitConfig(detail string) {
	e.bus.Publish(events.Event{Kind: events.KindConfig, Detail: detail})
}

// Apply runs mut on a deep copy of the configuration, applies defaults,
// validates and compiles it (carrying trigger state and panic mode over),
// then swaps the new rule set in and reconciles the proxies: a proxy whose
// spec is deeply equal keeps running untouched (open connections survive),
// a changed or removed one is stopped gracefully and a new or changed one
// is started. A rules-only change never touches a listener.
//
// A seed set to 0 by mut keeps the current seed.
//
// If mut fails, the config is invalid, or a listener cannot be bound, the
// previous config and rule set stay in place, proxies started by this
// Apply are released and proxies it stopped are restarted (best effort;
// a proxy that cannot be restarted reports the error in Status), and the
// error is returned. Nothing is stopped before every new Handler and
// upstream TLS configuration is built and every listener that does not
// reuse the port of a stopping proxy is bound, so only a failed bind of a
// port freed by this very Apply can touch running proxies.
//
// Proxy specs are compared deeply after defaults, an absent tls or pg
// block counting as equal to an empty one.
func (e *Engine) Apply(mut func(c *rules.Config) error) (uint64, error) {
	if mut == nil {
		return 0, errors.New("engine: nil mutation")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("engine: closed")
	}
	cur := e.cfg.Load()
	next := cur.DeepCopy()
	if err := mut(next); err != nil {
		return 0, err
	}
	// mut may keep a reference to its argument: publish a private copy.
	next = next.DeepCopy()
	next.ApplyDefaults()
	if next.Seed == 0 {
		next.Seed = cur.Seed
	}
	prev := e.rs.Load()
	rs, err := rules.Compile(next, prev.Version()+1, prev)
	if err != nil {
		return 0, err
	}
	commit := func() {
		e.cfg.Store(next)
		e.rs.Store(rs)
		lc := next.Log
		e.logCfg.Store(&lc)
	}
	var started, stopped []string
	if e.started {
		started, stopped, err = e.reconcile(cur, next, commit)
		if err != nil {
			return 0, err
		}
	} else {
		commit()
	}
	e.emitConfig(applyDetail(rs.Version(), next, started, stopped))
	return rs.Version(), nil
}

func applyDetail(version uint64, cfg *rules.Config, started, stopped []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "apply v%d: %d proxies, %d rules", version, len(cfg.Proxies), len(cfg.Rules))
	if len(stopped) > 0 {
		fmt.Fprintf(&b, "; stopped %s", strings.Join(stopped, ","))
	}
	if len(started) > 0 {
		fmt.Fprintf(&b, "; started %s", strings.Join(started, ","))
	}
	return b.String()
}

// specEqual reports whether two proxy specs (with defaults applied) run
// the same proxy. They are compared deeply, except that an absent tls or
// pg block equals an empty one: the two only differ in how the config was
// written (YAML export, a JSON body), and restarting the proxy for that
// would drop its open connections.
func specEqual(a, b rules.ProxySpec) bool {
	return reflect.DeepEqual(canonicalSpec(a), canonicalSpec(b))
}

func canonicalSpec(s rules.ProxySpec) rules.ProxySpec {
	if s.TLS != nil && *s.TLS == (rules.TLSSpec{}) {
		s.TLS = nil
	}
	if s.PG != nil && *s.PG == (rules.PGOptions{}) {
		s.PG = nil
	}
	return s
}

// listenPort returns the port of a listen address, "" when it cannot be
// parsed or is 0 (a fresh ephemeral port never collides).
func listenPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "0" {
		return ""
	}
	return port
}

// reconcile moves the running proxies from cur to next and calls commit
// (which publishes next) once every new listener is bound. The caller
// holds e.mu.
func (e *Engine) reconcile(cur, next *rules.Config, commit func()) (started, stopped []string, err error) {
	oldSpecs := map[string]rules.ProxySpec{}
	for _, s := range cur.Proxies {
		oldSpecs[s.Name] = s
	}
	newNames := map[string]bool{}
	var toStart []rules.ProxySpec
	for _, s := range next.Proxies {
		newNames[s.Name] = true
		old, existed := oldSpecs[s.Name]
		if existed && specEqual(old, s) {
			continue
		}
		if s.Enabled {
			toStart = append(toStart, s)
		}
	}
	var toStop []rules.ProxySpec
	stopPorts := map[string]bool{}
	for _, s := range cur.Proxies {
		changed := !newNames[s.Name]
		if !changed {
			for _, n := range next.Proxies {
				if n.Name == s.Name {
					changed = !specEqual(s, n)
					break
				}
			}
		}
		if !changed || !e.mgr.Running(s.Name) {
			continue
		}
		toStop = append(toStop, s)
		if p := listenPort(s.Listen); p != "" {
			stopPorts[p] = true
		}
	}

	var prepared []*proxy.Prepared
	abortAll := func() {
		for _, pp := range prepared {
			pp.Abort()
		}
	}
	// Phase 1: build every new Handler and upstream TLS config, and bind
	// every listener that cannot collide with a proxy about to stop.
	// Nothing running has been touched yet, so any failure here leaves
	// the previous state untouched.
	var late []*proxy.Prepared
	for _, s := range toStart {
		pp, err := e.mgr.Build(s)
		if err != nil {
			abortAll()
			return nil, nil, err
		}
		prepared = append(prepared, pp)
		if p := listenPort(s.Listen); p != "" && stopPorts[p] {
			late = append(late, pp)
			continue
		}
		if err := pp.Listen(); err != nil {
			abortAll()
			return nil, nil, err
		}
	}
	// Phase 2: stop changed and removed proxies.
	names := make([]string, 0, len(toStop))
	for _, s := range toStop {
		names = append(names, s.Name)
	}
	e.mgr.StopMany(names)
	// Phase 3: bind listeners that reuse a freed port. Only a bind can
	// fail now.
	for _, pp := range late {
		if err := pp.Listen(); err != nil {
			abortAll()
			e.restore(toStop)
			return nil, nil, err
		}
	}
	// Phase 4: publish the new state and serve.
	commit()
	for _, s := range toStop {
		e.setStartErr(s.Name, nil)
	}
	for _, pp := range prepared {
		err := e.mgr.Commit(pp)
		e.setStartErr(pp.Name(), err)
		if err == nil {
			started = append(started, pp.Name())
		}
	}
	for name := range oldSpecs {
		if !newNames[name] {
			e.setStartErr(name, nil)
		}
	}
	sort.Strings(names)
	sort.Strings(started)
	return started, names, nil
}

// restore restarts proxies stopped by a failed Apply, best effort.
func (e *Engine) restore(specs []rules.ProxySpec) {
	for _, s := range specs {
		if err := e.mgr.Start(s); err != nil {
			e.logger.Error("proxy could not be restored after a failed apply", "proxy", s.Name, "err", err)
			e.setStartErr(s.Name, fmt.Errorf("restore after failed apply: %w", err))
			continue
		}
		e.setStartErr(s.Name, nil)
	}
}
