// Package engine holds snag's runtime state: the current configuration,
// the compiled rules.RuleSet (published atomically), the proxy.Manager that
// runs the listeners and the events.Bus every decision is published on.
//
// Mutations (Apply, SetPanic, Reset, Start, Close, rule expiry) are
// serialized by one mutex. Rules with a deadline (expires_at, or a ttl
// resolved into one) are deleted by a timer once it passes, through the
// same commit path as Apply. Readers (RuleSet, Config, Status, Version, Seed, Panic) never wait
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
	"maps"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/proxy"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
	"github.com/zuhef/snag/internal/scenario"
)

// Options configures an Engine. The zero value is usable: events go to a
// new in-memory Bus, logs are discarded, and only tcp, pg, redis and mysql
// proxies can run.
type Options struct {
	// Factories builds the adapter Handler of each protocol. The engine
	// provides pg, redis and mysql itself (an entry here overrides it); tcp
	// proxies are relayed by the proxy manager and need none. A proxy whose
	// protocol has no factory fails to start with a clear error.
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
	// Clock tells the time for rule deadlines and timed panic mode and
	// runs the expiry timer. Nil uses clock.Real.
	Clock clock.Clock
	// OnCommit, when set, is called after every commit of a new
	// configuration (New, Apply, Reset and rule expiry) with a deep copy of
	// it, and after every scenario commit with the unchanged one. It runs
	// with the engine's mutation lock held: it must not block and must not
	// call a method that mutates the engine (that deadlocks); the readers
	// (RuleSet, Config, Version, Scenarios and the like) are safe and see
	// the commit.
	OnCommit func(cfg *rules.Config)
	// OnEffective, when set, is called after every commit (including
	// scenario transitions, start, stop and the rollback when panic mode
	// ends the running scenarios) with the names of the rules enabled in
	// the rule set in force, base and running scenarios, in rule order. It
	// runs like OnCommit, after it, under the same rules.
	OnEffective func(enabled []string)
	// FilesRoot is the directory body_file paths are read from, kept open
	// for the engine's life. Nil: a config that references one is
	// refused. FilesRootPath is its resolved path, for display.
	FilesRoot     *os.Root
	FilesRootPath string
	// RunRecorder, when set, installs har.Manager's run recorder, which
	// records every http proxy whatever the config's captures say; its
	// Name and Proxy are ignored; Enabled false reserves its max_bytes and
	// records nothing. Its max_bytes is reserved out of
	// rules.MaxCaptureBytesTotal: a config whose captures do not leave
	// room for it is refused. Nil: none.
	RunRecorder *har.CaptureConfig
	// OTelRemote are the non-loopback trace export destinations the
	// operator allowed (at most rules.MaxOTelRemote, each as
	// rules.ParseHostPort returns it). A config cannot widen them.
	OTelRemote []rules.HostPort
	// Version is the build version exported spans carry. Empty: "dev".
	Version string
	// CA is the local CA that proxies terminating client TLS mint their
	// certificates from. Nil: there is none, and such proxies fail to
	// start.
	CA localca.Source
}

// ProxyStatus is the runtime status of one configured proxy.
type ProxyStatus = proxy.Status

// TLSStatus describes the client TLS termination of a running proxy
// (ProxyStatus.TLS).
type TLSStatus = proxy.TLSStatus

// Engine is snag's runtime. Create it with New, start the listeners with
// Start and release everything with Close.
type Engine struct {
	logger   *slog.Logger
	bus      *events.Bus
	ownBus   bool
	mgr      *proxy.Manager
	har      *har.Manager
	clock    clock.Clock
	onCommit func(cfg *rules.Config)

	mu      sync.Mutex // serializes mutations
	started bool
	closed  bool

	// Expiry state, guarded by mu. mono holds the monotonic deadlines of
	// rules whose deadline this process resolved from a ttl (at most one
	// per rule). The one expiry timer is re-armed after every commit and
	// panic change; timerGen invalidates callbacks of replaced timers.
	mono     map[string]monoDeadline
	timer    clock.Timer
	timerGen uint64
	// expiryPauseUntil is when rule expiry may run again after the timer
	// committed an expiry (zero: no pause). Every re-arm honours it, so
	// expiry commits stay at most ten a second whatever else wakes or
	// re-arms the timer.
	expiryPauseUntil time.Time
	// panicDeadline is when timed panic mode ends (nil: none). Written
	// under mu, read without it.
	panicDeadline atomic.Pointer[time.Time]

	cfg    atomic.Pointer[rules.Config] // committed config; never mutated
	rs     atomic.Pointer[rules.RuleSet]
	logCfg atomic.Pointer[rules.LogConfig]

	errMu     sync.Mutex
	startErrs map[string]string // proxy name -> why it is not running

	closeOnce sync.Once
	closeErr  error

	// Scenario runs. runs is published like rs: written under mu, read
	// without it, replaced and never modified.
	onEffective        func(enabled []string)
	runs               atomic.Pointer[runTable]
	runSeq             uint64        // runs started; guarded by mu
	scenarioGen        atomic.Uint64 // see ScenarioGen
	scenarioPauseUntil time.Time     // like expiryPauseUntil, for scenario transitions; guarded by mu
	// panicPending counts SetPanic and SetPanicTTL calls that want mu: a
	// timer callback steps aside for them.
	panicPending atomic.Int32
	// compileFault, set by tests only, makes compileLocked fail with its
	// error.
	compileFault func(validate bool) error

	// phaseStats holds the phase stats of the runs in runs, published
	// like runs.
	phaseStats atomic.Pointer[statsTable]

	// rollbackFailed is set when a scenario rollback could not compile and
	// panic mode was turned on over the rule set that still holds the
	// overlay; turning panic off recompiles first. Guarded by mu.
	rollbackFailed bool

	filesRoot *os.Root
	// files holds every body_file path the committed config references,
	// so a commit that adds no reference and changes no mock block (expiry,
	// Reset, panic, rule edits) never touches the filesystem. Guarded by
	// mu.
	files map[string]fileEntry
	// loadSlot admits one batch of body_file reads at a time; filesWait
	// and readFile are swapped by tests.
	loadSlot  chan struct{}
	filesWait time.Duration
	readFile  func(root *os.Root, name string, max int64) ([]byte, safefile.FileID, error)
	// loadSeq numbers the batches in the order they read.
	loadSeq atomic.Uint64

	filesRootPath string
	// runReserve is the run recorder's max_bytes, 0 without one.
	runReserve int64

	// exp is the bus tap that exports spans; tapErr is why it could not be
	// installed (another engine's tap is on the bus), which refuses any
	// otel block.
	exp        *otel.Exporter
	tapErr     error
	otelRemote []rules.HostPort
	ca         localca.Source
	// otelFault, set by tests only, makes CheckOTel fail with its error.
	otelFault error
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
	e := &Engine{
		logger:    opts.Logger,
		startErrs: map[string]string{},
		clock:     opts.Clock,
		onCommit:  opts.OnCommit,

		har:           har.NewManager(),
		onEffective:   opts.OnEffective,
		filesRoot:     opts.FilesRoot,
		filesRootPath: opts.FilesRootPath,
		loadSlot:      make(chan struct{}, 1),
		filesWait:     filesWait,
		readFile:      safefile.ReadConfined,
	}
	if e.logger == nil {
		e.logger = slog.New(slog.DiscardHandler)
	}
	if e.clock == nil {
		e.clock = clock.Real
	}
	if r := opts.RunRecorder; r != nil {
		if r.MaxBytes < rules.MinCaptureMaxBytes || r.MaxBytes > rules.MaxCaptureMaxBytes ||
			r.MaxEntries < 1 || r.MaxEntries > rules.MaxCaptureMaxEntries {
			return nil, fmt.Errorf("engine: run recorder: max_entries %d or max_bytes %d out of range", r.MaxEntries, r.MaxBytes)
		}
		e.runReserve = r.MaxBytes
	}
	if err := rules.CheckOTelRemote(opts.OTelRemote); err != nil {
		return nil, fmt.Errorf("engine: %w", err)
	}
	e.otelRemote = opts.OTelRemote
	e.ca = opts.CA
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := e.checkRunReserve(c); err != nil {
		return nil, err
	}
	now := e.clock.Now()
	dropped, mono, err := normalizeTTL(c, nil, now, nil)
	if err != nil {
		return nil, err
	}
	for _, name := range dropped {
		e.logger.Warn("rule expired before start; dropped", "rule", name)
	}
	files, err := e.mockFilesLocked(c, c, nil)
	if need, ok := err.(*errNeedFiles); ok {
		staged, lerr := e.loadFiles(need.refs)
		if lerr != nil {
			return nil, lerr
		}
		files, err = e.mockFilesLocked(c, c, staged)
	}
	if err != nil {
		return nil, err
	}
	rs, err := e.compileLocked(c, nil, 1, nil, true)
	if err != nil {
		return nil, err
	}
	if rs, err = attachMocks(rs, c, files, nil); err != nil {
		return nil, err
	}
	e.files = files
	e.mono = mono
	e.reconcileCaptures(c) // a new manager: nothing to clear
	if opts.RunRecorder != nil {
		e.har.SetRunRecorder(*opts.RunRecorder)
	}
	e.cfg.Store(c)
	e.rs.Store(rs)
	lc := c.Log
	e.logCfg.Store(&lc)

	factories := map[rules.Protocol]adapter.Factory{rules.ProtocolPG: newPGHandler, rules.ProtocolRedis: newRedisHandler, rules.ProtocolMySQL: newMySQLHandler}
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
		Captures:      e.har.Recorders,
		Log:           e.logConfig,
		Emit:          e.bus.Publish,
		Logger:        e.logger,
		Factories:     factories,
		ShutdownGrace: opts.ShutdownGrace,
		PollInterval:  opts.PollInterval,
		CA:            opts.CA,
	})
	if err != nil {
		if e.ownBus {
			e.bus.Close()
		}
		return nil, err
	}
	e.mgr = mgr
	e.exp = otel.NewExporter(otel.ExporterOptions{Clock: e.clock, Logger: e.logger, Version: opts.Version,
		Remote: e.otelRemote, OwnAddrs: e.ownAddrs})
	e.tapErr = e.bus.SetTap(e.exp)
	if err := e.CheckOTel(c.OTel); err != nil {
		e.bus.ClearTap(e.exp)
		mgr.Close()
		if e.ownBus {
			e.bus.Close()
		}
		return nil, err
	}
	e.exp.Start()
	e.mu.Lock()
	if len(dropped) > 0 {
		e.emitConfig("start: dropped expired rules "+strings.Join(dropped, ","), dropped)
	}
	e.afterCommitLocked(now)
	e.mu.Unlock()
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
		e.stopTimerLocked()
		e.shutdownRunsLocked()
		e.mu.Unlock()
		e.closeErr = e.mgr.Close()
		// In-flight requests have published their spans: flush them.
		e.exp.Shutdown(context.Background())
		e.bus.ClearTap(e.exp)
		if e.ownBus {
			if err := e.bus.Close(); err != nil && e.closeErr == nil {
				e.closeErr = err
			}
		}
	})
	return e.closeErr
}

// CAInfo describes the local CA of Options.CA without any key material;
// ok is false when there is none. A persistent CA is read from its files
// on each call.
func (e *Engine) CAInfo() (info localca.Info, ok bool) {
	if e.ca == nil {
		return localca.Info{Source: "none"}, false
	}
	return e.ca.Info()
}

// RuleSet returns the current rule set. Never nil.
func (e *Engine) RuleSet() *rules.RuleSet { return e.rs.Load() }

// Config returns a deep copy of the current configuration.
func (e *Engine) Config() *rules.Config { return e.cfg.Load().DeepCopy() }

// Bus returns the event bus.
func (e *Engine) Bus() *events.Bus { return e.bus }

// Version returns the version of the current rule set. It increases with
// every successful Apply and Reset, and every scenario commit.
func (e *Engine) Version() uint64 { return e.rs.Load().Version() }

// Seed returns the global seed.
func (e *Engine) Seed() uint64 { return e.cfg.Load().Seed }

// Panic reports whether panic mode is on.
func (e *Engine) Panic() bool { return e.rs.Load().Panic() }

// SetPanic turns panic mode on or off: while on, every rule is bypassed,
// including the shaping of connections that are already open. It does not
// change the version, except that turning it on ends every running
// scenario (result panic) in a commit that does, and turning it off after
// a failed scenario rollback recompiles the rules without any scenario
// first (if that fails, panic mode stays on). Turning it off resumes no
// scenario. It clears any panic deadline: SetPanic(true) is
// indefinite, also when timed panic mode was on.
func (e *Engine) SetPanic(on bool) {
	e.panicPending.Add(1)
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.panicPending.Add(-1) // before the unlock: a callback armed below must not skip
	if e.closed {
		return
	}
	e.panicDeadline.Store(nil)
	state := "off"
	if on {
		state = "on"
	}
	e.setPanicLocked(on, "panic "+state)
	e.rearmLocked(e.clock.Now(), 0)
}

// Reset disables every rule, recompiles them without carrying over any
// trigger state, and resets the statistics. Rules whose deadline has
// passed are deleted; the others keep their deadline. Proxies, panic mode
// and its deadline are kept. It returns the new version.
func (e *Engine) Reset() (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("engine: closed")
	}
	now := e.clock.Now()
	committed := e.cfg.Load()
	next := committed.DeepCopy()
	for i := range next.Rules {
		next.Rules[i].Enabled = false
	}
	expired, mono, err := normalizeTTL(next, committed, now, e.mono)
	if err != nil {
		return 0, err
	}
	cur := e.rs.Load()
	tab, ended := planRuns(e.runTab(), now, endAll(scenario.ResultReset))
	rs, err := e.compileLocked(next, tab, cur.Version()+1, nil, true)
	if err != nil {
		return 0, err
	}
	// Restarts every route's sequence; e.files covers next, so no I/O.
	if rs, err = attachMocks(rs, next, e.files, nil); err != nil {
		return 0, err
	}
	rs = rs.WithPanic(cur.Panic())
	e.cfg.Store(next)
	e.rs.Store(rs)
	e.runs.Store(&tab)
	e.mono = mono
	cleared := e.reconcileCaptures(next) // the captures are unchanged: keeps their entries
	e.bus.ResetStats()
	detail := fmt.Sprintf("reset v%d: %d rules disabled, statistics cleared", rs.Version(), len(next.Rules))
	e.emitConfig(withExpired(withCleared(detail, cleared), expired), expired)
	e.runEventsLocked(ended, rs.Version(), false, true, now)
	e.afterCommitLocked(now)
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

// emitConfig publishes the config event of a commit or panic change.
// Every expired rule adds an Applied entry {rule, "expire"} (the Bus keeps
// the first events.MaxApplied); Rule and Action mirror the first.
func (e *Engine) emitConfig(detail string, expired []string) {
	ev := events.Event{Kind: events.KindConfig, Detail: detail}
	if len(expired) > 0 {
		ev.Applied = make([]events.Applied, len(expired))
		for i, name := range expired {
			ev.Applied[i] = events.Applied{Rule: name, Action: ActionExpire}
		}
		ev.Rule, ev.Action = expired[0], ActionExpire
	}
	e.bus.Publish(ev)
}

// Apply runs mut on a deep copy of the configuration, applies defaults,
// validates and compiles it (carrying trigger state and panic mode over),
// then swaps the new rule set in and reconciles the proxies: a proxy whose
// spec is deeply equal keeps running untouched (open connections survive),
// a changed or removed one is stopped gracefully and a new or changed one
// is started. A rules-only change never touches a listener.
//
// A seed set to 0 by mut keeps the current seed. Rule deadlines are
// resolved and expired rules deleted as described on ApplyReport.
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
// block counting as equal to an empty one, and mock blocks ignored. A
// running proxy whose tls.client_ca_file was replaced or edited since it
// was built (or can no longer be stat'ed) counts as changed, so an Apply
// of the same config rebuilds it, or fails while the file is unusable;
// rule expiry and mock reloads do not look at the file.
//
// mut may run more than once, as on ApplyReport.
func (e *Engine) Apply(mut func(c *rules.Config) error) (uint64, error) {
	res, err := e.ApplyReport(mut)
	return res.Version, err
}

// ApplyResult is what a successful ApplyReport committed.
type ApplyResult struct {
	// Version is the new rule set version.
	Version uint64
	// Expired names the rules this commit deleted because their deadline
	// had passed, in rule order.
	Expired []string
	// Config is a copy of the committed configuration, which the caller
	// may keep and modify. Reading a rule from it (rather than from a
	// later Config call) is not racing with other commits.
	Config *rules.Config
}

// ApplyReport is Apply that also reports the rules the commit deleted
// because their deadline had passed. Before compiling, every rule with a
// ttl gets the deadline now+ttl (its ttl is dropped), a deadline written
// by this mutation more than 168h ahead is a validation error, and every
// rule whose deadline has passed is deleted.
//
// A commit that references body_file paths not read yet, or changes the
// responses of a mock route, reads them outside the lock and then tries again: mut may run
// more than once and may read engine state or time. A read that fails is
// a ValidationErrors naming the field; ErrFilesBusy, ErrFilesTimeout and
// ErrFilesChanged report a read that could not finish.
func (e *Engine) ApplyReport(mut func(c *rules.Config) error) (ApplyResult, error) {
	if mut == nil {
		return ApplyResult{}, errors.New("engine: nil mutation")
	}
	return e.applyFiles(mut, commitApply, nil)
}

// applyFiles is ApplyReport for a commit of kind that starts with staged
// already read.
func (e *Engine) applyFiles(mut func(c *rules.Config) error, kind string, staged map[string]fileEntry) (ApplyResult, error) {
	for loads := 0; ; loads++ {
		res, err := func() (ApplyResult, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.closed {
				return ApplyResult{}, errors.New("engine: closed")
			}
			return e.applyLocked(mut, kind, e.clock.Now(), staged)
		}()
		need, ok := err.(*errNeedFiles)
		if !ok {
			return res, err
		}
		if loads == maxFileLoads {
			return ApplyResult{}, ErrFilesChanged
		}
		files, err := e.loadFiles(need.refs)
		if err != nil {
			return ApplyResult{}, err
		}
		if staged == nil {
			staged = files
		} else {
			maps.Copy(staged, files)
		}
	}
}

// Commit kinds of applyLocked.
const (
	commitApply  = "apply"
	commitExpire = "expire"
	// commitReload is followed by what was reloaded, for the event detail.
	commitReload = "mock reload "
)

// applyLocked is the commit path of Apply and rule expiry: mutate a copy,
// apply defaults, validate, normalize deadlines, compile (carrying trigger
// state and panic mode over), swap, reconcile proxies, emit the config
// event and run the post-commit hook. staged holds body_file contents read
// for this commit; it returns *errNeedFiles, without committing, when more
// must be read. The caller holds e.mu.
func (e *Engine) applyLocked(mut func(c *rules.Config) error, kind string, now time.Time, staged map[string]fileEntry) (ApplyResult, error) {
	cur := e.cfg.Load()
	next := cur.DeepCopy()
	if err := mut(next); err != nil {
		return ApplyResult{}, err
	}
	// mut may keep a reference to its argument: publish a private copy.
	next = next.DeepCopy()
	next.ApplyDefaults()
	if next.Seed == 0 {
		next.Seed = cur.Seed
	}
	if err := next.Validate(); err != nil {
		return ApplyResult{}, err
	}
	if err := e.checkRunReserve(next); err != nil {
		return ApplyResult{}, err
	}
	// Only a changed block is checked: rule expiry and unrelated changes
	// must not fail over a block that was accepted before.
	if !reflect.DeepEqual(next.OTel, cur.OTel) {
		if err := e.CheckOTel(next.OTel); err != nil {
			return ApplyResult{}, err
		}
	}
	expired, mono, err := normalizeTTL(next, cur, now, e.mono)
	if err != nil {
		return ApplyResult{}, err
	}
	files, err := e.mockFilesLocked(cur, next, staged)
	if err != nil {
		return ApplyResult{}, err
	}
	prev := e.rs.Load()
	tab, changed := e.planApplyLocked(next, now)
	rs, err := e.compileLocked(next, tab, prev.Version()+1, prev, true)
	if err != nil {
		return ApplyResult{}, err
	}
	if rs, err = attachMocks(rs, next, files, prev.Mocks()); err != nil {
		return ApplyResult{}, err
	}
	// Runs once, only on success, before new proxies serve: "*" covers a
	// new proxy's first request. Panic, scenario, fail-safe and mock-reset
	// commits leave cfg unchanged, so they need no capture reconcile.
	var cleared []string
	commit := func() {
		e.files = files
		e.cfg.Store(next)
		e.rs.Store(rs)
		lc := next.Log
		e.logCfg.Store(&lc)
		e.mono = mono
		e.runs.Store(&tab)
		cleared = e.reconcileCaptures(next)
	}
	var started, stopped []string
	if e.started {
		started, stopped, err = e.reconcile(cur, next, commit, kind == commitApply)
		if err != nil {
			return ApplyResult{}, err
		}
	} else {
		commit()
	}
	var detail string
	if kind == commitExpire {
		detail = withCleared(fmt.Sprintf("expire v%d: deleted %s (ttl reached)", rs.Version(), strings.Join(expired, ",")), cleared)
		e.expiryPauseUntil = now.Add(minExpiryRearm)
	} else if what, ok := strings.CutPrefix(kind, commitReload); ok {
		detail = withExpired(withCleared(fmt.Sprintf("mock reload v%d: %s", rs.Version(), what), cleared), expired)
	} else {
		detail = withExpired(applyDetail(rs.Version(), next, started, stopped, cleared), expired)
	}
	e.emitConfig(detail, expired)
	e.runEventsLocked(changed, rs.Version(), !reflect.DeepEqual(cur.Scenarios, next.Scenarios), true, now)
	e.afterCommitLocked(now)
	return ApplyResult{Version: rs.Version(), Expired: expired, Config: next.DeepCopy()}, nil
}

// withExpired appends "; expired a,b" to a commit detail when rules
// expired.
func withExpired(detail string, expired []string) string {
	if len(expired) == 0 {
		return detail
	}
	return detail + "; expired " + strings.Join(expired, ",")
}

func applyDetail(version uint64, cfg *rules.Config, started, stopped, cleared []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "apply v%d: %d proxies, %d rules", version, len(cfg.Proxies), len(cfg.Rules))
	b.WriteString(withCleared("", cleared))
	if len(stopped) > 0 {
		fmt.Fprintf(&b, "; stopped %s", strings.Join(stopped, ","))
	}
	if len(started) > 0 {
		fmt.Fprintf(&b, "; started %s", strings.Join(started, ","))
	}
	return b.String()
}

// specEqual reports whether two proxy specs (with defaults applied) run
// the same proxy. They are compared deeply, except that an absent tls, pg
// or mysql block equals an empty one: the two only differ in how the config was
// written (YAML export, a JSON body), and restarting the proxy for that
// would drop its open connections.
func specEqual(a, b rules.ProxySpec) bool {
	return reflect.DeepEqual(canonicalSpec(a), canonicalSpec(b))
}

func canonicalSpec(s rules.ProxySpec) rules.ProxySpec {
	// The mock table is served from the rule set: a mock-only edit must
	// not restart the listener.
	s.Mock = nil
	if s.TLS != nil && reflect.ValueOf(*s.TLS).IsZero() { // cert_names: [] is nil after defaults
		s.TLS = nil
	}
	if s.PG != nil && *s.PG == (rules.PGOptions{}) {
		s.PG = nil
	}
	if s.MySQL != nil && *s.MySQL == (rules.MySQLOptions{}) {
		s.MySQL = nil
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
// (which publishes next) once every new listener is bound. With
// recheckCA, a running proxy whose tls.client_ca_file was replaced or
// edited since it was built counts as changed, so applying the same
// config again picks the new file up. The caller holds e.mu.
func (e *Engine) reconcile(cur, next *rules.Config, commit func(), recheckCA bool) (started, stopped []string, err error) {
	oldSpecs := map[string]rules.ProxySpec{}
	for _, s := range cur.Proxies {
		oldSpecs[s.Name] = s
	}
	caChanged := map[string]bool{}
	if recheckCA {
		for _, s := range next.Proxies {
			if old, ok := oldSpecs[s.Name]; ok && specEqual(old, s) && e.mgr.ClientCAChanged(s.Name) {
				caChanged[s.Name] = true
			}
		}
	}
	newNames := map[string]bool{}
	var toStart []rules.ProxySpec
	for _, s := range next.Proxies {
		newNames[s.Name] = true
		old, existed := oldSpecs[s.Name]
		if existed && specEqual(old, s) && !caChanged[s.Name] {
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
					changed = !specEqual(s, n) || caChanged[n.Name]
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
