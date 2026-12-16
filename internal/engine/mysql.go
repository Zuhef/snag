package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
	mysqllex "github.com/zuhef/snag/internal/sqllex/mysql"
)

// mysqlStatementDetailLen bounds the normalized statement text recorded in
// an event when log.mysql_statements is on.
const mysqlStatementDetailLen = 200

// mysqlHandler is the adapter.Handler of a MySQL proxy. It wraps a
// mysql.Relay and is the relay's Injector: decisions come from
// RuleSet.Evaluate with phase startup or statement.
//
// Events: every statement the relay inspects (see package mysql) produces
// exactly one terminal event, pass or fault, with ReqID set. It is emitted
// when the statement's outcome is known, so Applied lists only the
// actions that took effect, MySQL.Errno and SQLState are those of the
// error the client got, and DurMS runs from the statement's first byte
// until its response is handed to the client connection (or until its end
// without one). An error action ruled out before the decision (long_data,
// bind_budget, or an unclassified statement without rollback) is left out
// and MySQL.Skipped says why; one the relay reports as not applied (a
// refused rollback, a server error in place of the SIGNAL or its prelude, a
// statement it can no longer fault) is dropped from Applied with Skipped
// empty, and MySQL.Rollback stays set when the requested ROLLBACK ran
// before the server failed the SIGNAL. A startup fault produces one fault
// event without ReqID; a startup that passes produces none. Events hold
// statement text only with log.mysql_statements, normalized. On a
// connection whose client TLS snag terminated, the statement and error
// events this handler emits carry event.tls (the startup fault is decided
// before the greeting, so before any TLS, and the proxy's connection
// events do not); a failed client handshake produces one error event with
// its class only, or none for a probe.
type mysqlHandler struct {
	env    *adapter.Env
	relay  *mysql.Relay
	logger *slog.Logger

	mu     sync.Mutex
	closed bool
	conns  map[uint64]*mysqlConn
	wg     sync.WaitGroup
}

// mysqlConn is the per-connection state of a mysqlHandler.
type mysqlConn struct {
	cancel context.CancelFunc

	mu  sync.Mutex
	rng *rand.Rand // jitter, seeded fnv64a(seed || connID)
	// tls describes the client's terminated TLS, nil on a plaintext
	// session. Set before the handshake response, never written again.
	tls *events.TLSInfo
	// handshake is set while the client's TLS handshake runs.
	handshake bool
}

// mysqlToken is the pending terminal event of one statement.
type mysqlToken struct {
	ev events.Event
	// term is the index in ev.Applied of the decided terminal action, -1
	// when there is none.
	term int
	// rollback is set when the decided error rolls the transaction back.
	rollback bool
	// err is the decided error, nil when there is none.
	err *mysql.ErrorSpec
	// delays are the contributing delays, for DelayActive.
	delays []ruleDelay
}

var (
	_ adapter.Factory = newMySQLHandler
	_ mysql.Injector  = (*mysqlHandler)(nil)
)

// newMySQLHandler builds the Handler of a mysql proxy. It implements
// adapter.Factory.
func newMySQLHandler(env *adapter.Env) (adapter.Handler, error) {
	if env == nil || env.RuleSet == nil || env.Emit == nil || env.Dial == nil || env.NextReqID == nil {
		return nil, errors.New("mysql adapter: env must set RuleSet, Emit, Dial and NextReqID")
	}
	terminate := env.Spec.TerminatesClientTLS()
	switch {
	case terminate && env.ClientTLS == nil:
		return nil, errors.New("mysql adapter: mysql.client_tls: terminate needs a server TLS config")
	case !terminate && env.ClientTLS != nil:
		return nil, errors.New("mysql adapter: this proxy relays plaintext and cannot terminate client TLS")
	case env.ClientTLS != nil && env.ClientTLS.ClientAuth != tls.NoClientCert:
		// Validation refuses client_auth on mysql; a plaintext client would
		// skip the check, so a config that asks for certificates fails closed.
		return nil, errors.New("mysql adapter: mysql proxies do not check client certificates")
	}
	h := &mysqlHandler{env: env, logger: env.Logger, conns: map[uint64]*mysqlConn{}}
	if h.logger == nil {
		h.logger = slog.New(slog.DiscardHandler)
	}
	if h.env.Log == nil {
		h.env.Log = func() rules.LogConfig { return rules.LogConfig{} }
	}
	opts := mysql.Options{ClientTLS: mysql.ClientTLSDeny, UpstreamTLS: env.UpstreamTLS, Logger: h.logger}
	switch {
	case env.Spec.MySQL != nil && env.Spec.MySQL.ClientTLS == rules.ClientTLSPassthrough:
		opts.ClientTLS = mysql.ClientTLSPassthrough
	case terminate:
		opts.ClientTLS, opts.ClientTLSConfig, opts.OnClientTLS = mysql.ClientTLSTerminate, env.ClientTLS, h.clientTLS
		opts.OnClientHandshake = h.clientHandshake
	default:
		h.logger.Info("client TLS is denied: clients that prefer TLS continue in plaintext, clients that require it fail (use client_tls: terminate (with tls.upstream and tls.cert_names) to terminate it with the local CA, or client_tls: passthrough to relay TLS untouched)")
	}
	if opts.ClientTLS != mysql.ClientTLSPassthrough && env.UpstreamTLS != nil {
		fix := "warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough"
		if terminate {
			fix = "connect the client with TLS, " + fix
		}
		h.logger.Warn("caching_sha2_password full authentication cannot work over tls.upstream from a plaintext client; " + fix)
	}
	h.relay = mysql.New(mysql.DialFunc(env.Dial), h, opts)
	return h, nil
}

// ServeConn implements adapter.Handler.
func (h *mysqlHandler) ServeConn(ctx context.Context, c net.Conn, connID uint64) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		c.Close()
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	s := connSeed(h.env.RuleSet().Seed(), connID)
	pc := &mysqlConn{cancel: cancel, rng: rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))}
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

	// The relay returns nil for a client that hangs up and for every end
	// a fault causes, so an error here is a proxy error.
	err := h.relay.HandleConn(cctx, c, connID)
	c.Close()
	if err == nil || cctx.Err() != nil || adapter.L4FaultEnded(c) {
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
	h.logger.Debug("mysql connection ended", "conn_id", connID, "err", err)
	h.env.Emit(events.Event{Kind: events.KindError, ConnID: connID, Detail: err.Error(), TLS: pc.tlsInfo()})
}

// clientHandshake marks a connection whose client TLS handshake starts
// (mysql.Options.OnClientHandshake); after Shutdown it is ended at once.
func (h *mysqlHandler) clientHandshake(connID uint64) {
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

// clientTLS records the terminated TLS of a connection
// (mysql.Options.OnClientTLS).
func (h *mysqlHandler) clientTLS(connID uint64, cs tls.ConnectionState) {
	if pc := h.conn(connID); pc != nil {
		pc.mu.Lock()
		pc.tls, pc.handshake = adapter.TLSInfoFrom(cs), false
		pc.mu.Unlock()
	}
}

// tlsInfo is the event.tls of connection pc, nil on a plaintext session.
func (pc *mysqlConn) tlsInfo() *events.TLSInfo {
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
func (h *mysqlHandler) Shutdown(ctx context.Context) error {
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

func (h *mysqlHandler) conn(id uint64) *mysqlConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// jitter returns a uniform offset in [-j, +j] milliseconds drawn from the
// connection's RNG.
func (h *mysqlHandler) jitter(pc *mysqlConn, j int) time.Duration {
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

// mysqlSkip is why the relay cannot apply e to the statement st, "" when
// it can: it says so itself in st.Skip, and refuses an error without
// rollback on an unclassified statement.
func mysqlSkip(e *rules.MySQLErrorAction, st *mysql.StatementInfo) string {
	if st.Skip != "" {
		return st.Skip
	}
	if st.Class == mysqllex.Unclassified && (e.Rollback == nil || !*e.Rollback) {
		return mysqllex.Unclassified
	}
	return ""
}

// decide maps the fired rules of one phase to a mysql.Fault and fills tok.
// Delays add up; the first error or terminate that applies to the
// statement (st, nil at startup) wins and later ones are ignored.
// tok.ev.Applied lists the actions that took effect.
func (h *mysqlHandler) decide(rs *rules.RuleSet, fired []rules.Fired, phase rules.Phase, st *mysql.StatementInfo, tok *mysqlToken) *mysql.Fault {
	var f mysql.Fault
	pc := h.conn(tok.ev.ConnID)
	mi := tok.ev.MySQL
	for _, fd := range fired {
		for _, a := range fd.Actions {
			switch e := a.MySQLError; {
			case a.MySQLDelay != nil && phase == rules.PhaseStatement:
				d := max(0, time.Duration(a.MySQLDelay.MS)*time.Millisecond+h.jitter(pc, a.MySQLDelay.JitterMS))
				f.Delay += d
				tok.delays = append(tok.delays, ruleDelay{rule: fd.Rule.Name, gen: rs.RuleGen(fd.Rule.Name), d: d})
			case f.Error != nil || f.Terminate:
				continue
			case e != nil:
				if e.Phase != phase {
					continue
				}
				if st != nil {
					if skip := mysqlSkip(e, st); skip != "" {
						if mi.Skipped == "" {
							mi.Skipped = skip
						}
						continue
					}
				}
				f.Error = &mysql.ErrorSpec{
					Errno: uint16(e.Errno), SQLState: e.SQLState, Message: e.Message,
					Rollback: e.Rollback != nil && *e.Rollback, Close: e.Close != nil && *e.Close,
				}
				tok.term, tok.err = len(tok.ev.Applied), f.Error
				tok.rollback = st != nil && (f.Error.Rollback || st.Class == mysqllex.Commit)
			case a.MySQLTerminate != nil && phase == rules.PhaseStatement:
				f.Terminate = true
				tok.term = len(tok.ev.Applied)
			default:
				continue
			}
			tok.ev.Applied = append(tok.ev.Applied, events.AppliedFrom(fd, a.Kind()))
		}
	}
	if len(tok.ev.Applied) == 0 {
		return nil
	}
	tok.ev.Kind = events.KindFault
	a0 := tok.ev.Applied[0]
	tok.ev.Rule, tok.ev.Action, tok.ev.Scenario, tok.ev.ScenarioPhase = a0.Rule, a0.Action, a0.Scenario, a0.ScenarioPhase
	return &f
}

// Startup implements mysql.Injector.
func (h *mysqlHandler) Startup(connID uint64) *mysql.Fault {
	spec := &h.env.Spec
	rs := h.env.RuleSet()
	if !rs.Wants(spec.Name, rules.ProtocolMySQL, rules.PhaseStartup) {
		return nil
	}
	fired := rs.Evaluate(&rules.Facts{Proxy: spec.Name, Protocol: rules.ProtocolMySQL, Phase: rules.PhaseStartup, ConnID: connID})
	tok := &mysqlToken{term: -1, ev: events.Event{ConnID: connID, Detail: "startup", MySQL: &events.MySQLInfo{Command: "startup"}}}
	f := h.decide(rs, fired, rules.PhaseStartup, nil, tok)
	if f == nil || f.Error == nil {
		return nil
	}
	tok.ev.MySQL.Errno = int(f.Error.Errno)
	h.env.Emit(tok.ev)
	return f
}

// Statement implements mysql.Injector.
func (h *mysqlHandler) Statement(connID uint64, st mysql.StatementInfo) (*mysql.Fault, mysql.Token) {
	spec := &h.env.Spec
	tok := &mysqlToken{term: -1, ev: events.Event{
		Kind: events.KindPass, ConnID: connID, ReqID: h.env.NextReqID(),
		MySQL: &events.MySQLInfo{Command: st.Command}, TLS: h.conn(connID).tlsInfo(),
	}}
	if h.env.Log().MySQLStatements {
		tok.ev.Detail = events.NormalizeMySQL(st.SQL, mysqlStatementDetailLen)
	}
	rs := h.env.RuleSet()
	if ts := rs.Trace(); ts != nil {
		span := otel.StartSQL(ts, st.SQL)
		span.SetIDs(&tok.ev)
	}
	if !rs.Wants(spec.Name, rules.ProtocolMySQL, rules.PhaseStatement) {
		return nil, tok
	}
	fired := rs.Evaluate(&rules.Facts{
		Proxy: spec.Name, Protocol: rules.ProtocolMySQL, Phase: rules.PhaseStatement, ConnID: connID, Statement: st.SQL,
	})
	return h.decide(rs, fired, rules.PhaseStatement, &st, tok), tok
}

// DelayActive implements mysql.Injector: the delays whose rules are still
// active with the generation they fired with, none in panic mode.
func (h *mysqlHandler) DelayActive(t mysql.Token) time.Duration {
	tok, ok := t.(*mysqlToken)
	if !ok {
		return 0
	}
	rs := h.env.RuleSet()
	if rs.Panic() {
		return 0
	}
	var d time.Duration
	for _, p := range tok.delays {
		if rs.RuleActive(p.rule, p.gen) {
			d += p.d
		}
	}
	return d
}

// Done implements mysql.Injector: it settles the token's event with what
// became of the statement and emits it.
func (h *mysqlHandler) Done(t mysql.Token, out mysql.Outcome) {
	tok, ok := t.(*mysqlToken)
	if !ok {
		return
	}
	ev := tok.ev
	mi := ev.MySQL
	ev.DurMS = durMS(out.Dur)
	if out.NotApplied && tok.term >= 0 {
		ev.Applied = append(ev.Applied[:tok.term:tok.term], ev.Applied[tok.term+1:]...)
		if len(ev.Applied) == 0 {
			ev.Kind, ev.Rule, ev.Action, ev.Scenario, ev.ScenarioPhase = events.KindPass, "", "", "", ""
		} else {
			a0 := ev.Applied[0]
			ev.Rule, ev.Action, ev.Scenario, ev.ScenarioPhase = a0.Rule, a0.Action, a0.Scenario, a0.ScenarioPhase
		}
	}
	// A refused ROLLBACK that the error asked for still answers with the
	// error's own errno and SQLSTATE; another error means the server ran the
	// ROLLBACK and then failed the SIGNAL.
	mi.Rollback = tok.rollback && (!out.NotApplied || out.Kind == mysql.OutcomeErrored && tok.err.Rollback &&
		(out.Errno != tok.err.Errno || out.SQLState != tok.err.SQLState))
	if out.Kind == mysql.OutcomeErrored {
		mi.Errno, ev.SQLState = int(out.Errno), out.SQLState
	}
	h.env.Emit(ev)
}
