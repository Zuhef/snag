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
	"github.com/zuhef/snag/internal/adapters/redis"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// redisHandler is the adapter.Handler of a Redis proxy. It wraps a
// redis.Relay and is the relay's Injector: decisions come from
// RuleSet.Evaluate with phase startup or command.
//
// Events: every command the relay inspects, and every inline request,
// produces exactly one terminal event, pass or fault, with ReqID set. It is
// emitted when the command's outcome is known, so Applied lists only the
// actions that took effect and DurMS runs from the command's first byte
// until its reply is handed to the client connection (or until its end
// without one). Commands past
// the relay's cap of commands awaiting a reply produce no event. A startup
// fault produces one fault event without ReqID; a startup that passes
// produces none. Events never hold a command argument other than the first
// examined key, and that only with log.redis_keys. On a proxy that
// terminates client TLS every event after the handshake carries the
// connection's TLS session, and a failed handshake is one error event
// unless it was a probe, an L4 fault ended it, or Shutdown cancelled it.
type redisHandler struct {
	env    *adapter.Env
	relay  *redis.Relay
	logger *slog.Logger

	mu     sync.Mutex
	closed bool
	conns  map[uint64]*redisConn
	wg     sync.WaitGroup
}

// redisConn is the per-connection state of a redisHandler.
type redisConn struct {
	cancel context.CancelFunc

	mu  sync.Mutex
	rng *rand.Rand // jitter, seeded fnv64a(seed || connID)
	// ended is set when a startup error ended the connection; the relay
	// itself returns nil when redis_drop or redis_terminate ends it.
	ended bool
	// reported is set once the connection's proxy error was emitted.
	reported bool
	// started is set when Startup ran: on a proxy that terminates client
	// TLS, the handshake is over.
	started bool
	// tls is the client TLS session, nil without one. Every event of the
	// connection carries it.
	tls *events.TLSInfo
}

// redisToken is the pending terminal event of one command.
type redisToken struct {
	pc *redisConn
	ev events.Event
	// kind is the decided terminal action and term its index in
	// ev.Applied (-1 when there is none).
	kind rules.ActionKind
	term int
	// delays are the contributing delays, for DelayActive.
	delays []ruleDelay
}

// ruleDelay is one delay action of a decision: its rule, the rule's
// generation when it fired and the delay drawn.
type ruleDelay struct {
	rule string
	gen  uint64
	d    time.Duration
}

var (
	_ adapter.Factory = newRedisHandler
	_ redis.Injector  = (*redisHandler)(nil)
)

// newRedisHandler builds the Handler of a redis proxy. It implements
// adapter.Factory.
func newRedisHandler(env *adapter.Env) (adapter.Handler, error) {
	if env == nil || env.RuleSet == nil || env.Emit == nil || env.Dial == nil || env.NextReqID == nil {
		return nil, errors.New("redis adapter: env must set RuleSet, Emit, Dial and NextReqID")
	}
	if env.Spec.TerminatesClientTLS() && env.ClientTLS == nil {
		return nil, errors.New("redis adapter: tls.client: terminate needs a server TLS config")
	}
	h := &redisHandler{env: env, logger: env.Logger, conns: map[uint64]*redisConn{}}
	if h.logger == nil {
		h.logger = slog.New(slog.DiscardHandler)
	}
	if h.env.Log == nil {
		h.env.Log = func() rules.LogConfig { return rules.LogConfig{} }
	}
	h.relay = redis.New(redis.DialFunc(env.Dial), h, redis.Options{UpstreamTLS: env.UpstreamTLS, ClientTLS: env.ClientTLS, Logger: h.logger})
	return h, nil
}

// ServeConn implements adapter.Handler.
func (h *redisHandler) ServeConn(ctx context.Context, c net.Conn, connID uint64) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		c.Close()
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	s := connSeed(h.env.RuleSet().Seed(), connID)
	pc := &redisConn{cancel: cancel, rng: rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))}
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

	// The relay itself returns nil when the client hangs up, so an error
	// here is a proxy error, also one that wraps an EOF from the upstream.
	err := h.relay.HandleConn(cctx, c, connID)
	c.Close()
	if err == nil || cctx.Err() != nil || adapter.L4FaultEnded(c) {
		return
	}
	h.logger.Debug("redis connection ended", "conn_id", connID, "err", err)
	h.report(pc, connID, err.Error())
}

// Shutdown implements adapter.Handler: no new connections are served,
// running sessions get until ctx is done, then they are closed.
func (h *redisHandler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	if h.env.ClientTLS != nil {
		// Connections still before or in their TLS handshake hold no
		// command: end them now instead of waiting for a stalled client.
		for _, pc := range h.conns {
			pc.mu.Lock()
			started := pc.started
			pc.mu.Unlock()
			if !started {
				pc.cancel()
			}
		}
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

// tlsInfo returns the connection's client TLS session, nil without one.
func (pc *redisConn) tlsInfo() *events.TLSInfo {
	if pc == nil {
		return nil
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.tls
}

// markEnded records that an injected fault ends the connection.
func (pc *redisConn) markEnded() {
	if pc == nil {
		return
	}
	pc.mu.Lock()
	pc.ended = true
	pc.mu.Unlock()
}

func (h *redisHandler) conn(id uint64) *redisConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// report emits the connection's one proxy error, unless a startup fault
// ended the connection.
func (h *redisHandler) report(pc *redisConn, connID uint64, detail string) {
	if pc != nil {
		pc.mu.Lock()
		skip := pc.ended || pc.reported
		pc.reported = true
		pc.mu.Unlock()
		if skip {
			return
		}
	}
	h.env.Emit(events.Event{Kind: events.KindError, ConnID: connID, Detail: detail, TLS: pc.tlsInfo()})
}

// jitter returns a uniform offset in [-j, +j] milliseconds drawn from the
// connection's RNG.
func (h *redisHandler) jitter(pc *redisConn, j int) time.Duration {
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

// redisApplies reports whether the relay can carry out the terminal action
// k on the command info describes, as the relay itself decides.
func redisApplies(k rules.ActionKind, info *resp.CommandInfo) bool {
	switch k {
	case rules.KindRedisMiss:
		return info.MissAllowed
	case rules.KindRedisWatchAbort:
		return info.Class == resp.ClassExec
	case rules.KindRedisDrop:
		return info.Passthrough == ""
	}
	return true
}

// decide maps the fired rules of one phase to a redis.Fault and fills tok.
// Delays add up; the first terminal action that applies to the command
// (info, nil at startup) wins and later ones are ignored. tok.ev.Applied
// lists the actions that took effect.
func (h *redisHandler) decide(rs *rules.RuleSet, fired []rules.Fired, phase rules.Phase, info *resp.CommandInfo, tok *redisToken) *redis.Fault {
	var f redis.Fault
	for _, fd := range fired {
		for _, a := range fd.Actions {
			k := a.Kind()
			switch {
			case a.RedisDelay != nil && phase == rules.PhaseCommand:
				d := max(0, time.Duration(a.RedisDelay.MS)*time.Millisecond+h.jitter(tok.pc, a.RedisDelay.JitterMS))
				f.Delay += d
				tok.delays = append(tok.delays, ruleDelay{rule: fd.Rule.Name, gen: rs.RuleGen(fd.Rule.Name), d: d})
			case f.Kind != "":
				continue
			case a.RedisError != nil:
				if a.RedisError.Phase != phase {
					continue
				}
				// The decision keeps its own copy: the relay renders it
				// when the reply is swapped, after any later config swap.
				ea := *a.RedisError
				f.Error = &ea
				tok.ev.Redis.Error = ea.Code
				f.Kind, tok.term = k, len(tok.ev.Applied)
			case phase == rules.PhaseCommand && (a.RedisMiss != nil || a.RedisWatchAbort != nil || a.RedisDrop != nil || a.RedisTerminate != nil):
				if !redisApplies(k, info) {
					continue
				}
				f.Kind, tok.term = k, len(tok.ev.Applied)
			default:
				continue
			}
			tok.ev.Applied = append(tok.ev.Applied, events.AppliedFrom(fd, k))
		}
	}
	if len(tok.ev.Applied) == 0 {
		return nil
	}
	tok.kind = f.Kind
	tok.ev.Kind = events.KindFault
	a0 := tok.ev.Applied[0]
	tok.ev.Rule, tok.ev.Action, tok.ev.Scenario, tok.ev.ScenarioPhase = a0.Rule, a0.Action, a0.Scenario, a0.ScenarioPhase
	return &f
}

// Startup implements redis.Injector.
func (h *redisHandler) Startup(connID uint64, cs *tls.ConnectionState) *redis.Fault {
	pc := h.conn(connID)
	if pc != nil {
		pc.mu.Lock()
		pc.started = true
		if cs != nil {
			pc.tls = adapter.TLSInfoFrom(*cs)
		}
		pc.mu.Unlock()
	}
	spec := &h.env.Spec
	rs := h.env.RuleSet()
	if !rs.Wants(spec.Name, rules.ProtocolRedis, rules.PhaseStartup) {
		return nil
	}
	fired := rs.Evaluate(&rules.Facts{Proxy: spec.Name, Protocol: rules.ProtocolRedis, Phase: rules.PhaseStartup, ConnID: connID})
	tok := &redisToken{pc: pc, term: -1, ev: events.Event{ConnID: connID, Detail: "startup", Redis: &events.RedisInfo{}, TLS: pc.tlsInfo()}}
	f := h.decide(rs, fired, rules.PhaseStartup, nil, tok)
	if f == nil || f.Error == nil {
		return nil
	}
	pc.markEnded()
	h.env.Emit(tok.ev)
	return f
}

// Command implements redis.Injector.
func (h *redisHandler) Command(connID uint64, info *resp.CommandInfo, keys []string) (*redis.Fault, redis.Token) {
	spec := &h.env.Spec
	pc := h.conn(connID)
	tok := &redisToken{pc: pc, term: -1, ev: events.Event{
		Kind: events.KindPass, ConnID: connID, ReqID: h.env.NextReqID(), Method: info.Method(),
		Redis: &events.RedisInfo{Keys: len(keys)}, TLS: pc.tlsInfo(),
	}}
	if len(keys) > 0 && h.env.Log().RedisKeys {
		tok.ev.Redis.Key = events.EscapeKey([]byte(keys[0]))
	}
	rs := h.env.RuleSet()
	if !rs.Wants(spec.Name, rules.ProtocolRedis, rules.PhaseCommand) {
		return nil, tok
	}
	fired := rs.Evaluate(&rules.Facts{
		Proxy: spec.Name, Protocol: rules.ProtocolRedis, Phase: rules.PhaseCommand, ConnID: connID,
		RedisCommand: info.Name, RedisKnown: info.Known, RedisProtected: info.Protected,
		RedisKeys: keys, RedisCategories: uint32(info.Categories),
	})
	return h.decide(rs, fired, rules.PhaseCommand, info, tok), tok
}

// Passthrough implements redis.Injector.
func (h *redisHandler) Passthrough(connID uint64, reason string) redis.Token {
	pc := h.conn(connID)
	return &redisToken{pc: pc, term: -1, ev: events.Event{
		Kind: events.KindPass, ConnID: connID, ReqID: h.env.NextReqID(), Method: "unknown",
		Redis: &events.RedisInfo{Passthrough: reason}, TLS: pc.tlsInfo(),
	}}
}

// DelayActive implements redis.Injector: the delays whose rules are still
// active with the generation they fired with, none in panic mode.
func (h *redisHandler) DelayActive(t redis.Token) time.Duration {
	tok, ok := t.(*redisToken)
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

// Done implements redis.Injector: it settles the token's event with what
// became of the command and emits it.
func (h *redisHandler) Done(t redis.Token, out redis.Outcome) {
	tok, ok := t.(*redisToken)
	if !ok {
		return
	}
	ev := tok.ev
	ev.DurMS = durMS(out.Dur)
	ri := ev.Redis
	if out.NotApplied && tok.term >= 0 {
		ev.Applied = append(ev.Applied[:tok.term:tok.term], ev.Applied[tok.term+1:]...)
		ri.Error = ""
		if len(ev.Applied) == 0 {
			ev.Kind, ev.Rule, ev.Action, ev.Scenario, ev.ScenarioPhase = events.KindPass, "", "", "", ""
		} else {
			a0 := ev.Applied[0]
			ev.Rule, ev.Action, ev.Scenario, ev.ScenarioPhase = a0.Rule, a0.Action, a0.Scenario, a0.ScenarioPhase
		}
	}
	applied := tok.term >= 0 && !out.NotApplied
	switch out.Kind {
	case redis.OutcomeReplied:
		if applied && tok.kind == rules.KindRedisMiss {
			ri.Reply = "miss"
		}
	case redis.OutcomeSwapped:
		if applied && tok.kind == rules.KindRedisWatchAbort {
			ri.Reply = "watch_abort"
		}
	case redis.OutcomeClosed:
		ri.Reply = "lost"
	case redis.OutcomeDropped:
		ri.Reply = "dropped"
	case redis.OutcomePassthrough:
		ri.Passthrough = out.Passthrough
	}
	h.env.Emit(ev)
}

// Error implements redis.Injector: a proxy error after which the
// connection carries on uninspected.
func (h *redisHandler) Error(connID uint64, detail string) {
	h.report(h.conn(connID), connID, detail)
}
