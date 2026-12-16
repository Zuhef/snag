package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/pg"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// pgStatementDetailLen bounds the normalized statement text recorded in an
// event when log.pg_statements is on.
const pgStatementDetailLen = 200

// sqlstateAdminShutdown is what pg_terminate sends.
const sqlstateAdminShutdown = "57P01"

// pgHandler is the adapter.Handler of a Postgres proxy. It wraps a
// pg.Relay and is the relay's Injector: decisions come from
// RuleSet.Evaluate with phase startup or statement.
//
// Events: every statement the relay shows the Injector (each simple Query
// and the first Execute of each bound portal, see package pg) produces
// exactly one terminal event: pass, or fault listing the actions that took
// effect, with ReqID set. DurMS of a statement event is the delay snag
// injected (0 for a pass); snag does not time the upstream's answer.
// Statements the relay does not inspect (SQL PREPARE, oversized messages,
// client_tls passthrough) produce no event. A startup fault produces one
// fault event without ReqID (it is connection-level, like L4 faults); a
// startup that passes produces none. On a connection whose client TLS
// snag terminated, the statement, startup fault and error events this
// handler emits carry event.tls (the proxy's connection events do not); a
// failed client handshake produces one error event with its class only,
// or none for a probe. A login on such a connection that the server
// refuses because SCRAM channel binding cannot pass the termination
// produces one error event that says so (the relay's error text). With
// tls.client_auth optional or require a plaintext startup is refused and
// produces one error event.
type pgHandler struct {
	env    *adapter.Env
	relay  *pg.Relay
	logger *slog.Logger

	mu     sync.Mutex
	closed bool
	conns  map[uint64]*pgConn
	wg     sync.WaitGroup
}

// pgConn is the per-connection state of a pgHandler.
type pgConn struct {
	cancel context.CancelFunc

	mu  sync.Mutex
	rng *rand.Rand // jitter, seeded fnv64a(seed || connID)
	// ended is set when an injected fault (a startup fault, pg_terminate
	// or a FATAL pg_error) ends the session, which the relay reports as
	// an error that is not a proxy error.
	ended bool
	// startup is set once the relay consulted Startup, i.e. the client
	// sent a complete StartupMessage.
	startup bool
	// tls describes the client's terminated TLS, nil on a plaintext
	// session. Set before the startup, never written again.
	tls *events.TLSInfo
	// handshake is set while the client's TLS handshake runs.
	handshake bool
}

var _ adapter.Factory = newPGHandler

// newPGHandler builds the Handler of a pg proxy. It implements
// adapter.Factory.
func newPGHandler(env *adapter.Env) (adapter.Handler, error) {
	if env == nil || env.RuleSet == nil || env.Emit == nil || env.Dial == nil || env.NextReqID == nil {
		return nil, errors.New("pg adapter: env must set RuleSet, Emit, Dial and NextReqID")
	}
	terminate := env.Spec.TerminatesClientTLS()
	switch {
	case terminate && env.ClientTLS == nil:
		return nil, errors.New("pg adapter: pg.client_tls: terminate needs a server TLS config")
	case !terminate && env.ClientTLS != nil:
		return nil, errors.New("pg adapter: this proxy relays plaintext and cannot terminate client TLS")
	}
	h := &pgHandler{env: env, logger: env.Logger, conns: map[uint64]*pgConn{}}
	if h.logger == nil {
		h.logger = slog.New(slog.DiscardHandler)
	}
	if h.env.Log == nil {
		h.env.Log = func() rules.LogConfig { return rules.LogConfig{} }
	}
	opts := pg.Options{
		ClientTLS:   pg.ClientTLSDeny,
		UpstreamTLS: env.UpstreamTLS,
		Logger:      h.logger,
	}
	switch {
	case env.Spec.PG != nil && env.Spec.PG.ClientTLS == rules.ClientTLSPassthrough:
		opts.ClientTLS = pg.ClientTLSPassthrough
	case terminate:
		opts.ClientTLS, opts.ClientTLSConfig, opts.OnClientTLS = pg.ClientTLSTerminate, env.ClientTLS, h.clientTLS
		opts.OnClientHandshake = h.clientHandshake
		// The config's own ClientAuth, so the refusal cannot disagree with
		// the certificate check it protects.
		opts.RequireClientTLS = env.ClientTLS.ClientAuth != tls.NoClientCert
		if env.UpstreamTLS != nil {
			// The client binds SCRAM to snag's certificate, the server
			// checks it against its own.
			h.logger.Warn("proxy " + env.Spec.Name + ": clients that connect with TLS cannot use SCRAM channel binding through snag; set channel_binding=disable on the client, or connect snag to the server without TLS")
		}
	}
	h.relay = pg.New(pg.DialFunc(env.Dial), h, opts)
	return h, nil
}

// ServeConn implements adapter.Handler.
func (h *pgHandler) ServeConn(ctx context.Context, c net.Conn, connID uint64) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		c.Close()
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	s := connSeed(h.env.RuleSet().Seed(), connID)
	pc := &pgConn{cancel: cancel, rng: rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))}
	h.conns[connID] = pc
	h.wg.Add(1)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.conns, connID)
		h.mu.Unlock()
		cancel()
		h.wg.Done()
	}()

	err := h.relay.HandleConn(cctx, c, connID)
	c.Close()
	pc.mu.Lock()
	ended := pc.ended
	startup := pc.startup
	ti := pc.tls
	pc.mu.Unlock()
	if err == nil || ended || cctx.Err() != nil || adapter.L4FaultEnded(c) {
		return
	}
	var he *adapter.ClientHandshakeError
	if errors.As(err, &he) {
		// Only the class is published; an empty one is a probe.
		if he.Class != "" {
			h.env.Emit(events.Event{Kind: events.KindError, ConnID: connID, Detail: he.Error()})
		}
		return
	}
	if errors.Is(err, pg.ErrClientTLSRequired) {
		h.env.Emit(events.Event{Kind: events.KindError, ConnID: connID, Detail: "client TLS required: plaintext startup refused"})
		return
	}
	if !startup && adapter.ClientHangup(err) {
		// The client left before sending a StartupMessage (a port probe,
		// a pool closing a fresh connection): not a proxy error.
		return
	}
	h.logger.Debug("pg connection ended", "conn_id", connID, "err", err)
	h.env.Emit(events.Event{Kind: events.KindError, ConnID: connID, Detail: err.Error(), TLS: ti})
}

// clientHandshake marks a connection whose client TLS handshake starts
// (pg.Options.OnClientHandshake); after Shutdown it is ended at once.
func (h *pgHandler) clientHandshake(connID uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if pc := h.conns[connID]; pc != nil {
		pc.mu.Lock()
		pc.handshake = true
		pc.mu.Unlock()
		if h.closed {
			pc.cancel()
		}
	}
}

// clientTLS records the terminated TLS of a connection (pg.Options.OnClientTLS).
func (h *pgHandler) clientTLS(connID uint64, cs tls.ConnectionState) {
	if pc := h.conn(connID); pc != nil {
		pc.mu.Lock()
		pc.tls, pc.handshake = adapter.TLSInfoFrom(cs), false
		pc.mu.Unlock()
	}
}

// tlsInfo is the event.tls of connection pc, nil on a plaintext session.
func (pc *pgConn) tlsInfo() *events.TLSInfo {
	if pc == nil {
		return nil
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.tls
}

// Shutdown implements adapter.Handler: no new connections are served,
// connections in their client TLS handshake are closed, running sessions
// get until ctx is done, then they are closed.
func (h *pgHandler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	// A connection still in its TLS handshake holds no session: end it now
	// instead of waiting for a stalled client.
	for _, pc := range h.conns {
		pc.mu.Lock()
		if pc.handshake {
			pc.cancel()
		}
		pc.mu.Unlock()
	}
	h.mu.Unlock()
	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	var err error
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		err = ctx.Err()
	}
	h.mu.Lock()
	for _, pc := range h.conns {
		pc.cancel()
	}
	h.mu.Unlock()
	<-done
	return err
}

func (h *pgHandler) conn(id uint64) *pgConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// jitter returns a uniform offset in [-j, +j] milliseconds drawn from the
// connection's RNG.
func (h *pgHandler) jitter(pc *pgConn, j int) time.Duration {
	if j <= 0 {
		return 0
	}
	var n int
	if pc != nil {
		pc.mu.Lock()
		n = pc.rng.IntN(2*j+1) - j
		pc.mu.Unlock()
	} else {
		n = rand.IntN(2*j+1) - j
	}
	return time.Duration(n) * time.Millisecond
}

// decide maps the fired rules of one phase to a pg.Fault. Delays add up;
// the first pg_error or pg_terminate wins and later ones are ignored.
// applied lists the actions that took effect.
func (h *pgHandler) decide(pc *pgConn, fired []rules.Fired, phase rules.Phase) (f *pg.Fault, applied []events.Applied, sqlstate string) {
	var out pg.Fault
	terminal := false
	for _, fd := range fired {
		for _, a := range fd.Actions {
			switch {
			case a.PGDelay != nil:
				d := time.Duration(a.PGDelay.MS)*time.Millisecond + h.jitter(pc, a.PGDelay.JitterMS)
				out.Delay += max(0, d)
			case a.PGError != nil && !terminal:
				if a.PGError.Phase != "" && a.PGError.Phase != phase {
					continue
				}
				out.Error = &pg.ErrorSpec{Severity: a.PGError.Severity, SQLState: a.PGError.SQLState, Message: a.PGError.Message}
				sqlstate = a.PGError.SQLState
				terminal = true
			case a.PGTerminate != nil && !terminal:
				out.Terminate = true
				sqlstate = sqlstateAdminShutdown
				terminal = true
			default:
				continue
			}
			applied = append(applied, events.AppliedFrom(fd, a.Kind()))
		}
	}
	if len(applied) == 0 {
		return nil, nil, ""
	}
	return &out, applied, sqlstate
}

// Startup implements pg.Injector.
func (h *pgHandler) Startup(connID uint64, user, database string) *pg.Fault {
	spec := &h.env.Spec
	pc := h.conn(connID)
	pc.markStartup()
	rs := h.env.RuleSet()
	if !rs.Wants(spec.Name, rules.ProtocolPG, rules.PhaseStartup) {
		return nil
	}
	fired := rs.Evaluate(&rules.Facts{Proxy: spec.Name, Protocol: rules.ProtocolPG, Phase: rules.PhaseStartup, ConnID: connID})
	f, applied, sqlstate := h.decide(pc, fired, rules.PhaseStartup)
	if f == nil {
		return nil
	}
	if f.Error != nil || f.Terminate {
		pc.markEnded()
	}
	h.env.Emit(events.Event{
		Kind:          events.KindFault,
		ConnID:        connID,
		TLS:           pc.tlsInfo(),
		Rule:          applied[0].Rule,
		Action:        applied[0].Action,
		Scenario:      applied[0].Scenario,
		ScenarioPhase: applied[0].ScenarioPhase,
		Applied:       applied,
		SQLState:      sqlstate,
		DurMS:         durMS(f.Delay),
		Detail:        fmt.Sprintf("startup user=%q database=%q", user, database),
	})
	return f
}

// Statement implements pg.Injector.
func (h *pgHandler) Statement(connID uint64, sql string, _ bool) *pg.Fault {
	spec := &h.env.Spec
	pc := h.conn(connID)
	ev := events.Event{Kind: events.KindPass, ConnID: connID, ReqID: h.env.NextReqID(), TLS: pc.tlsInfo()}
	if h.env.Log().PGStatements {
		ev.Detail = events.NormalizeSQL(sql, pgStatementDetailLen)
	}
	rs := h.env.RuleSet()
	if ts := rs.Trace(); ts != nil {
		span := otel.StartSQL(ts, sql)
		span.SetIDs(&ev)
	}
	var f *pg.Fault
	if rs.Wants(spec.Name, rules.ProtocolPG, rules.PhaseStatement) {
		fired := rs.Evaluate(&rules.Facts{
			Proxy: spec.Name, Protocol: rules.ProtocolPG, Phase: rules.PhaseStatement,
			ConnID: connID, Statement: sql,
		})
		var applied []events.Applied
		f, applied, ev.SQLState = h.decide(pc, fired, rules.PhaseStatement)
		if f != nil {
			if f.Terminate || (f.Error != nil && isFatal(f.Error.Severity)) {
				pc.markEnded()
			}
			ev.Kind = events.KindFault
			ev.Applied = applied
			ev.Rule, ev.Action = applied[0].Rule, applied[0].Action
			ev.Scenario, ev.ScenarioPhase = applied[0].Scenario, applied[0].ScenarioPhase
			ev.DurMS = durMS(f.Delay)
		}
	}
	h.env.Emit(ev)
	return f
}

// markEnded records that an injected fault ends the session.
func (pc *pgConn) markEnded() {
	if pc == nil {
		return
	}
	pc.mu.Lock()
	pc.ended = true
	pc.mu.Unlock()
}

// markStartup records that the client sent its StartupMessage.
func (pc *pgConn) markStartup() {
	if pc == nil {
		return
	}
	pc.mu.Lock()
	pc.startup = true
	pc.mu.Unlock()
}

func isFatal(severity string) bool {
	return strings.EqualFold(severity, rules.SeverityFatal) || strings.EqualFold(severity, "PANIC")
}

func durMS(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// connSeed is fnv64a(bigEndian(seed) || bigEndian(connID)).
func connSeed(seed, connID uint64) uint64 {
	h := fnv.New64a()
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], seed)
	binary.BigEndian.PutUint64(b[8:], connID)
	h.Write(b[:])
	return h.Sum64()
}
