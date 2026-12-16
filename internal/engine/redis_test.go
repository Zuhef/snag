package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/redis"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// redisArgs encodes a multibulk command.
func redisArgs(args ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b.String()
}

// redisInfo classifies and examines a command as the relay does and
// returns what the relay hands Injector.Command.
func redisInfo(t testing.TB, args ...string) (*resp.CommandInfo, []string) {
	t.Helper()
	cr := resp.NewCommandReader(strings.NewReader(redisArgs(args...)))
	if k, err := cr.Next(); err != nil || k != resp.Multibulk {
		t.Fatalf("Next: %v %v", k, err)
	}
	info, err := resp.Classify(cr)
	if err != nil {
		t.Fatal(err)
	}
	if err := info.Examine(cr); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, len(info.Keys))
	for i, p := range info.Keys {
		keys[i] = string(cr.Arg(p))
	}
	return info, keys
}

// redisUpstream is a small Redis-like server on loopback. It answers what
// the relay's substitutes need (the unknown-command error naming the
// command, MULTI/EXEC/DISCARD state, a miss for renamed keys) and a few
// test words: "blackhole" is never answered, "twice" is answered twice
// (an unsolicited reply), "badframe" gets a frame no reply starts with
// after 100ms, "nonceleak" gets the error the connection's last unknown
// command got, and SUBSCRIBE gets its confirmation and then a raw echo.
// With holdFor > 0 nothing is answered until that many commands arrived;
// with wrongNonce unknown commands get an error naming another command.
type redisUpstream struct {
	addr       string
	holdFor    int
	wrongNonce bool

	mu   sync.Mutex
	got  [][]byte // every argument received, in order
	cmds int
}

func newRedisUpstream(t testing.TB) *redisUpstream {
	t.Helper()
	u := &redisUpstream{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.addr = ln.Addr().String()
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					c.Close()
				}()
				u.serve(c)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return u
}

// received reports whether any argument the upstream received contains s.
func (u *redisUpstream) received(s string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, a := range u.got {
		if bytes.Contains(a, []byte(s)) {
			return true
		}
	}
	return false
}

func (u *redisUpstream) serve(c net.Conn) {
	cr := resp.NewCommandReader(c)
	multi, dirty, queued := false, false, 0
	var held strings.Builder
	var lastErr string
	for {
		k, err := cr.Next()
		if err != nil {
			return
		}
		var args [][]byte
		switch k {
		case resp.Inline:
			line, err := cr.Reader().ReadBytes('\n')
			if err != nil {
				return
			}
			args = bytes.Fields(line)
		case resp.Multibulk:
			for {
				ok, err := cr.ReadArg()
				if err != nil {
					return
				}
				if !ok {
					break
				}
			}
			for i := range cr.NArgs() {
				args = append(args, bytes.Clone(cr.Arg(i)))
			}
			if err := cr.WriteRest(io.Discard); err != nil {
				return
			}
		}
		if len(args) == 0 {
			continue
		}
		u.mu.Lock()
		u.got = append(u.got, args...)
		u.cmds++
		n, hold, wrong := u.cmds, u.holdFor, u.wrongNonce
		u.mu.Unlock()
		name := strings.ToLower(string(args[0]))
		arg1 := ""
		if len(args) > 1 {
			arg1 = string(args[1])
		}
		var rep string
		switch {
		case strings.HasPrefix(name, "snag.") && wrong:
			rep = "-ERR unknown command 'snag.0000000000000000', with args beginning with: \r\n"
		case strings.HasPrefix(name, "snag."):
			rep = "-ERR unknown command '" + string(args[0]) + "', with args beginning with: \r\n"
			lastErr, dirty = rep, dirty || multi
		case name == "nonceleak":
			rep = lastErr
		case name == "multi":
			multi, dirty, queued, rep = true, false, 0, "+OK\r\n"
		case name == "discard" && !multi:
			rep = "-ERR DISCARD without MULTI\r\n"
		case name == "discard":
			multi, rep = false, "+OK\r\n"
		case name == "exec" && !multi:
			rep = "-ERR EXEC without MULTI\r\n"
		case name == "exec" && dirty:
			multi, rep = false, "-EXECABORT Transaction discarded because of previous errors.\r\n"
		case name == "exec":
			multi, rep = false, fmt.Sprintf("*%d\r\n%s", queued, strings.Repeat("+OK\r\n", queued))
		case multi:
			queued, rep = queued+1, "+QUEUED\r\n"
		case name == "blackhole":
			continue
		case name == "twice":
			rep = "+OK\r\n+OK\r\n"
		case name == "badframe":
			time.Sleep(100 * time.Millisecond)
			rep = "?\r\n"
		case name == "subscribe":
			if _, err := io.WriteString(c, "*3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n"); err != nil {
				return
			}
			_, _ = io.Copy(c, cr.Reader())
			return
		case name == "ping":
			rep = "+PONG\r\n"
		case name == "hello" && arg1 == "3":
			rep = "%1\r\n+proto\r\n:3\r\n"
		case name == "hello":
			rep = "*2\r\n$5\r\nproto\r\n:2\r\n"
		case name == "get" && strings.Contains(arg1, "snag-miss"):
			rep = "$-1\r\n"
		case name == "get":
			rep = "$1\r\nv\r\n"
		case name == "incr":
			rep = ":1\r\n"
		default:
			rep = "+OK\r\n"
		}
		if hold > 0 && n < hold {
			held.WriteString(rep)
			continue
		}
		if held.Len() > 0 {
			rep = held.String() + rep
			held.Reset()
		}
		if _, err := io.WriteString(c, rep); err != nil {
			return
		}
	}
}

// redisRig runs a redisHandler on a fake Env: its own rule set, log
// settings, event list and request IDs, and a redisUpstream.
type redisRig struct {
	t    *testing.T
	h    *redisHandler
	up   *redisUpstream
	rs   atomic.Pointer[rules.RuleSet]
	log  atomic.Pointer[rules.LogConfig]
	reqs atomic.Uint64
	ids  atomic.Uint64

	mu  sync.Mutex
	evs []events.Event
}

const redisRigProxy = `proxies:
  - {name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: %q}
`

func newRedisRig(t *testing.T, ruleYAML string, logKeys bool) *redisRig {
	t.Helper()
	r := &redisRig{t: t, up: newRedisUpstream(t)}
	doc := fmt.Sprintf("seed: 11\nlog: {redis_keys: %v}\n"+redisRigProxy, logKeys, r.up.addr)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	r.rs.Store(rs)
	lc := cfg.Log
	r.log.Store(&lc)
	h, err := newRedisHandler(&adapter.Env{
		Spec:    cfg.Proxies[0],
		RuleSet: r.rs.Load,
		Log:     func() rules.LogConfig { return *r.log.Load() },
		Emit: func(e events.Event) {
			r.mu.Lock()
			r.evs = append(r.evs, e)
			r.mu.Unlock()
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", r.up.addr)
		},
		NextReqID: func() uint64 { return r.reqs.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	r.h = h.(*redisHandler)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.h.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	return r
}

// setRules replaces the rules, compiling against the current rule set so
// unchanged rules keep their generation.
func (r *redisRig) setRules(ruleYAML string) {
	r.t.Helper()
	doc := fmt.Sprintf("seed: 11\n"+redisRigProxy, r.up.addr)
	if ruleYAML != "" {
		doc += "rules:\n" + ruleYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		r.t.Fatal(err)
	}
	prev := r.rs.Load()
	rs, err := rules.Compile(cfg, prev.Version()+1, prev)
	if err != nil {
		r.t.Fatal(err)
	}
	r.rs.Store(rs)
}

// addConn registers a connection as ServeConn does, for calls made
// directly on the Injector.
func (r *redisRig) addConn(id uint64) *redisConn {
	pc := &redisConn{cancel: func() {}, rng: rand.New(rand.NewPCG(id, id))}
	r.h.mu.Lock()
	r.h.conns[id] = pc
	r.h.mu.Unlock()
	return pc
}

func (r *redisRig) events() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.evs)
}

func (r *redisRig) only(t *testing.T) events.Event {
	t.Helper()
	evs := r.events()
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1: %+v", len(evs), evs)
	}
	r.mu.Lock()
	r.evs = nil
	r.mu.Unlock()
	return evs[0]
}

// serve runs ServeConn for one loopback connection and returns the
// client side and a channel closed when ServeConn returned.
func (r *redisRig) serve() (net.Conn, uint64, chan struct{}) {
	r.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { client.Close() })
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	id := 1000 + r.ids.Add(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.h.ServeConn(r.t.Context(), srv, id)
	}()
	return client, id, done
}

func waitDone(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ServeConn did not return")
	}
}

// connEvents returns the events of one connection with the given kind.
func (r *redisRig) connEvents(id uint64, kind string) []events.Event {
	var out []events.Event
	for _, e := range r.events() {
		if e.ConnID == id && e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func appliedNames(e events.Event) []string {
	var out []string
	for _, a := range e.Applied {
		out = append(out, a.Rule+"/"+a.Action)
	}
	return out
}

// TestRedisDecide checks the combination rule: delays add up, the first
// terminal action that applies to the command wins and later terminal
// actions are neither carried out nor listed; nothing is emitted before
// Done.
func TestRedisDecide(t *testing.T) {
	r := newRedisRig(t, `
  - {name: d1, proxy: cache, actions: [{redis_delay: {ms: 10, jitter_ms: 5}}]}
  - {name: m1, proxy: cache, actions: [redis_miss]}
  - {name: e1, proxy: cache, actions: [{redis_error: {preset: redis_readonly}}]}
  - {name: t1, proxy: cache, actions: [redis_terminate]}
  - {name: d2, proxy: cache, actions: [{redis_delay: {ms: 20}}]}
`, false)
	r.addConn(5)
	info, keys := redisInfo(t, "SET", "k", "v")
	f, tok := r.h.Command(5, info, keys)
	if f == nil || f.Kind != rules.KindRedisError || f.Error == nil || f.Error.Code != "READONLY" ||
		f.Error.Message != "You can't write against a read only replica." {
		t.Fatalf("fault %+v", f)
	}
	if f.Delay < 25*time.Millisecond || f.Delay > 35*time.Millisecond {
		t.Fatalf("delay %v, want 30ms +/- 5ms", f.Delay)
	}
	if evs := r.events(); len(evs) != 0 {
		t.Fatalf("events before Done: %+v", evs)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeSwapped, Dur: 42 * time.Millisecond})
	ev := r.only(t)
	if ev.Kind != events.KindFault || ev.ReqID != 1 || ev.ConnID != 5 || ev.Method != "set" || ev.DurMS != 42 ||
		ev.Rule != "d1" || ev.Action != "redis_delay" || ev.Detail != "" || ev.Status != 0 || ev.SQLState != "" ||
		!slices.Equal(appliedNames(ev), []string{"d1/redis_delay", "e1/redis_error", "d2/redis_delay"}) ||
		ev.Redis == nil || *ev.Redis != (events.RedisInfo{Keys: 1, Error: "READONLY"}) {
		t.Fatalf("event %+v redis %+v", ev, ev.Redis)
	}

	// A read on the miss list: redis_miss applies and wins.
	info, keys = redisInfo(t, "GET", "k")
	f, tok = r.h.Command(5, info, keys)
	if f == nil || f.Kind != rules.KindRedisMiss || f.Error != nil {
		t.Fatalf("fault %+v", f)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
	ev = r.only(t)
	if !slices.Equal(appliedNames(ev), []string{"d1/redis_delay", "m1/redis_miss", "d2/redis_delay"}) ||
		*ev.Redis != (events.RedisInfo{Keys: 1, Reply: "miss"}) {
		t.Fatalf("event %+v redis %+v", ev, ev.Redis)
	}
}

// TestRedisApplicability checks the applicability inputs: redis_watch_abort
// only on EXEC, redis_drop not on a passthrough trigger, redis_miss only on
// the miss list; a skipped terminal action lets a later one win.
func TestRedisApplicability(t *testing.T) {
	r := newRedisRig(t, `
  - {name: w1, proxy: cache, actions: [redis_watch_abort]}
  - {name: x1, proxy: cache, actions: [redis_drop]}
`, false)
	r.addConn(6)
	for _, c := range []struct {
		args []string
		kind rules.ActionKind
	}{
		{[]string{"EXEC"}, rules.KindRedisWatchAbort},
		{[]string{"GET", "k"}, rules.KindRedisDrop},
		{[]string{"SUBSCRIBE", "ch"}, ""},
	} {
		info, keys := redisInfo(t, c.args...)
		f, tok := r.h.Command(6, info, keys)
		if c.kind == "" && f != nil || c.kind != "" && (f == nil || f.Kind != c.kind) {
			t.Fatalf("%v: fault %+v, want %q", c.args, f, c.kind)
		}
		r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
		if ev := r.only(t); c.kind == "" && (ev.Kind != events.KindPass || len(ev.Applied) != 0) {
			t.Fatalf("%v: event %+v", c.args, ev)
		}
	}

	r.setRules(`
  - {name: m1, proxy: cache, actions: [redis_miss]}
  - {name: e1, proxy: cache, actions: [{redis_error: {code: BUSY}}]}
`)
	info, keys := redisInfo(t, "INCR", "k")
	f, tok := r.h.Command(6, info, keys)
	if f == nil || f.Kind != rules.KindRedisError || f.Error.Code != "BUSY" || f.Error.Message != "injected fault" {
		t.Fatalf("fault %+v", f)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeSwapped})
	if ev := r.only(t); !slices.Equal(appliedNames(ev), []string{"e1/redis_error"}) {
		t.Fatalf("event %+v", ev)
	}

	// Startup-phase actions do not act on commands.
	r.setRules(`
  - {name: s1, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
`)
	f, tok = r.h.Command(6, info, keys)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
	if ev := r.only(t); f != nil || ev.Kind != events.KindPass {
		t.Fatalf("fault %+v event %+v", f, ev)
	}
}

// TestRedisDoneOutcomes checks the event of every Outcome kind, with Applied
// finalised from Outcome.NotApplied.
func TestRedisDoneOutcomes(t *testing.T) {
	r := newRedisRig(t, `
  - {name: e1, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {code: BUSY, message: "m"}}]}
  - {name: w1, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}
  - {name: m1, proxy: cache, match: {redis_command: get}, actions: [redis_miss]}
  - {name: x1, proxy: cache, match: {redis_command: incr}, actions: [redis_drop]}
  - {name: t1, proxy: cache, match: {redis_command: del}, actions: [redis_terminate]}
  - {name: d2, proxy: cache, match: {redis_command: set}, actions: [{redis_delay: {ms: 5}}]}
`, false)
	type want struct {
		kind, rule, reply, errCode, pass string
		applied                          []string
	}
	setBoth := []string{"e1/redis_error", "d2/redis_delay"}
	cases := []struct {
		name string
		args []string
		out  redis.Outcome
		want want
	}{
		{"replied", []string{"PING"}, redis.Outcome{Kind: redis.OutcomeReplied},
			want{kind: events.KindPass}},
		{"swapped error", []string{"SET", "k", "v"}, redis.Outcome{Kind: redis.OutcomeSwapped},
			want{kind: events.KindFault, rule: "e1", errCode: "BUSY", applied: setBoth}},
		{"error cut by close", []string{"SET", "k", "v"}, redis.Outcome{Kind: redis.OutcomeClosed, NotApplied: true},
			want{kind: events.KindFault, rule: "d2", reply: "lost", applied: []string{"d2/redis_delay"}}},
		{"error abandoned by raw switch", []string{"SET", "k", "v"}, redis.Outcome{Kind: redis.OutcomePassthrough, NotApplied: true, Passthrough: "unsolicited"},
			want{kind: events.KindFault, rule: "d2", pass: "unsolicited", applied: []string{"d2/redis_delay"}}},
		{"miss", []string{"GET", "k"}, redis.Outcome{Kind: redis.OutcomeReplied},
			want{kind: events.KindFault, rule: "m1", reply: "miss", applied: []string{"m1/redis_miss"}}},
		{"miss not applied", []string{"GET", "k"}, redis.Outcome{Kind: redis.OutcomeReplied, NotApplied: true},
			want{kind: events.KindPass}},
		{"watch abort", []string{"EXEC"}, redis.Outcome{Kind: redis.OutcomeSwapped},
			want{kind: events.KindFault, rule: "w1", reply: "watch_abort", applied: []string{"w1/redis_watch_abort"}}},
		{"watch abort without MULTI", []string{"EXEC"}, redis.Outcome{Kind: redis.OutcomeSwapped, NotApplied: true},
			want{kind: events.KindPass}},
		{"watch abort with unknown protocol", []string{"EXEC"}, redis.Outcome{Kind: redis.OutcomeClosed, NotApplied: true},
			want{kind: events.KindPass, reply: "lost"}},
		{"dropped", []string{"INCR", "k"}, redis.Outcome{Kind: redis.OutcomeDropped},
			want{kind: events.KindFault, rule: "x1", reply: "dropped", applied: []string{"x1/redis_drop"}}},
		{"drop abandoned", []string{"INCR", "k"}, redis.Outcome{Kind: redis.OutcomePassthrough, NotApplied: true, Passthrough: "framing"},
			want{kind: events.KindPass, pass: "framing"}},
		{"drop cut by a proxy error", []string{"INCR", "k"}, redis.Outcome{Kind: redis.OutcomeClosed, NotApplied: true},
			want{kind: events.KindPass, reply: "lost"}},
		{"terminated", []string{"DEL", "k"}, redis.Outcome{Kind: redis.OutcomeTerminated},
			want{kind: events.KindFault, rule: "t1", applied: []string{"t1/redis_terminate"}}},
		{"lost", []string{"PING"}, redis.Outcome{Kind: redis.OutcomeClosed},
			want{kind: events.KindPass, reply: "lost"}},
		{"subscribe", []string{"SUBSCRIBE", "ch"}, redis.Outcome{Kind: redis.OutcomePassthrough, Passthrough: resp.PassSubscribe},
			want{kind: events.KindPass, pass: "subscribe"}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := uint64(100 + i)
			pc := r.addConn(id)
			info, keys := redisInfo(t, c.args...)
			_, tok := r.h.Command(id, info, keys)
			c.out.Dur = 7500 * time.Microsecond
			r.h.Done(tok, c.out)
			ev := r.only(t)
			w := c.want
			if ev.Kind != w.kind || ev.Rule != w.rule || !slices.Equal(appliedNames(ev), w.applied) ||
				ev.DurMS != 7.5 || ev.ReqID == 0 || ev.ConnID != id || ev.Method != info.Method() {
				t.Fatalf("event %+v", ev)
			}
			if ev.Redis == nil || ev.Redis.Reply != w.reply || ev.Redis.Error != w.errCode ||
				ev.Redis.Passthrough != w.pass || ev.Redis.Keys != len(keys) || ev.Redis.Key != "" {
				t.Fatalf("redis %+v", ev.Redis)
			}
			if w.kind == events.KindFault && ev.Action != strings.SplitN(w.applied[0], "/", 2)[1] {
				t.Fatalf("action %q", ev.Action)
			}
			// A drop settled at teardown may never have been reached, so
			// no outcome hides the connection's proxy error.
			pc.mu.Lock()
			ended := pc.ended
			pc.mu.Unlock()
			if ended {
				t.Fatal("Done marked the connection ended")
			}
		})
	}
}

// TestRedisPassthroughToken checks the event of an inline request.
func TestRedisPassthroughToken(t *testing.T) {
	r := newRedisRig(t, `
  - {name: e1, proxy: cache, actions: [{redis_error: {code: BUSY}}]}
`, true)
	r.addConn(9)
	tok := r.h.Passthrough(9, resp.PassInline)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomePassthrough, Passthrough: resp.PassInline, Dur: time.Millisecond})
	ev := r.only(t)
	if ev.Kind != events.KindPass || ev.ReqID == 0 || ev.Method != "unknown" || ev.Rule != "" || ev.DurMS != 1 ||
		*ev.Redis != (events.RedisInfo{Passthrough: "inline"}) {
		t.Fatalf("event %+v redis %+v", ev, ev.Redis)
	}
	// The connection ended before the inline request was relayed.
	tok = r.h.Passthrough(9, resp.PassInline)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeClosed})
	ev = r.only(t)
	if ev.Kind != events.KindPass || *ev.Redis != (events.RedisInfo{Passthrough: "inline", Reply: "lost"}) {
		t.Fatalf("event %+v redis %+v", ev, ev.Redis)
	}
	// Tokens that are not the handler's are ignored.
	r.h.Done(nil, redis.Outcome{Kind: redis.OutcomeReplied})
	r.h.Done("other", redis.Outcome{Kind: redis.OutcomeReplied})
	if r.h.DelayActive(nil) != 0 || len(r.events()) != 0 {
		t.Fatal("foreign token used")
	}
}

// TestRedisKeyGate checks log.redis_keys: off, events hold only the number
// of examined keys; on, the first examined key, escaped; never another
// argument.
func TestRedisKeyGate(t *testing.T) {
	r := newRedisRig(t, `
  - {name: e1, proxy: cache, match: {redis_key: "sess*"}, actions: [{redis_error: {code: BUSY}}]}
`, false)
	r.addConn(3)
	key := "sess\x00ion:\xff\\top-secret-key"
	info, keys := redisInfo(t, "MSET", key, "secret-value-1", "second-key", "secret-value-2")
	f, tok := r.h.Command(3, info, keys)
	if f == nil || f.Kind != rules.KindRedisError {
		t.Fatalf("fault %+v: the rule sees the raw key", f)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeSwapped})
	ev := r.only(t)
	b, _ := json.Marshal(ev)
	if ev.Redis.Keys != 2 || ev.Redis.Key != "" || strings.Contains(string(b), "secret") || strings.Contains(string(b), "sess") {
		t.Fatalf("gate off: %s", b)
	}

	r.log.Store(&rules.LogConfig{RedisKeys: true})
	f, tok = r.h.Command(3, info, keys)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeSwapped})
	ev = r.only(t)
	b, _ = json.Marshal(ev)
	if f == nil || ev.Redis.Keys != 2 || ev.Redis.Key != `sess\x00ion:\xff\x5ctop-secret-key` ||
		strings.Contains(string(b), "secret-value") || strings.Contains(string(b), "second-key") {
		t.Fatalf("gate on: %s", b)
	}
	if ev.Redis.Key != events.EscapeKey([]byte(key)) {
		t.Fatalf("key %q", ev.Redis.Key)
	}
	// A key past the event bound is cut.
	long := strings.Repeat("k", 300)
	info, keys = redisInfo(t, "GET", long)
	_, tok = r.h.Command(3, info, keys)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
	if ev := r.only(t); len(ev.Redis.Key) != events.MaxRedisKeyBytes {
		t.Fatalf("long key: %d bytes", len(ev.Redis.Key))
	}
}

// TestRedisDelayActive checks the delay still in force: 0 in panic mode,
// less once a contributing rule is removed, disabled or changed, unchanged
// by edits to other rules.
func TestRedisDelayActive(t *testing.T) {
	const both = `
  - {name: d1, proxy: cache, actions: [{redis_delay: {ms: 100}}]}
  - {name: d2, proxy: cache, actions: [{redis_delay: {ms: 200}}]}
  - {name: other, proxy: cache, match: {redis_command: nope}, actions: [{redis_delay: {ms: 1}}]}
`
	r := newRedisRig(t, both, false)
	r.addConn(4)
	info, keys := redisInfo(t, "GET", "k")
	f, tok := r.h.Command(4, info, keys)
	if f == nil || f.Delay != 300*time.Millisecond || f.Kind != "" {
		t.Fatalf("fault %+v", f)
	}
	check := func(what string, want time.Duration) {
		t.Helper()
		if got := r.h.DelayActive(tok); got != want {
			t.Fatalf("%s: DelayActive %v, want %v", what, got, want)
		}
	}
	check("unchanged", 300*time.Millisecond)
	cur := r.rs.Load()
	r.rs.Store(cur.WithPanic(true))
	check("panic", 0)
	r.rs.Store(cur)
	check("panic off", 300*time.Millisecond)
	r.setRules(strings.Replace(both, "ms: 1}", "ms: 2}", 1))
	check("other rule edited", 300*time.Millisecond)
	r.setRules(`
  - {name: d1, proxy: cache, actions: [{redis_delay: {ms: 100}}]}
`)
	check("d2 removed", 100*time.Millisecond)
	r.setRules(`
  - {name: d1, proxy: cache, enabled: false, actions: [{redis_delay: {ms: 100}}]}
`)
	check("d1 disabled", 0)
	r.setRules(`
  - {name: d1, proxy: cache, actions: [{redis_delay: {ms: 100}}]}
  - {name: d2, proxy: cache, actions: [{redis_delay: {ms: 200}}]}
`)
	check("re-added rules are new rules", 0)
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
	r.only(t)

	// In panic mode nothing is decided at all.
	r.rs.Store(r.rs.Load().WithPanic(true))
	f, tok = r.h.Command(4, info, keys)
	if f != nil || r.h.DelayActive(tok) != 0 {
		t.Fatalf("panic: fault %+v", f)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
	if ev := r.only(t); ev.Kind != events.KindPass || ev.ReqID == 0 {
		t.Fatalf("panic event %+v", ev)
	}
}

// TestRedisErrorKeptAcrossSwap checks that the error a decision carries
// does not change when the rule set is replaced before Done.
func TestRedisErrorKeptAcrossSwap(t *testing.T) {
	r := newRedisRig(t, `
  - {name: e1, proxy: cache, actions: [{redis_error: {code: BUSY, message: "first"}}]}
`, false)
	r.addConn(8)
	info, keys := redisInfo(t, "SET", "k", "v")
	f, tok := r.h.Command(8, info, keys)
	r.setRules(`
  - {name: e1, proxy: cache, actions: [{redis_error: {code: LOADING, message: "second"}}]}
`)
	info2, keys2 := redisInfo(t, "SET", "k", "v")
	f2, tok2 := r.h.Command(8, info2, keys2)
	if f.Error.Code != "BUSY" || f.Error.Message != "first" || f2.Error.Code != "LOADING" {
		t.Fatalf("faults %+v %+v", f.Error, f2.Error)
	}
	r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeSwapped})
	r.h.Done(tok2, redis.Outcome{Kind: redis.OutcomeSwapped})
	evs := r.events()
	if len(evs) != 2 || evs[0].Redis.Error != "BUSY" || evs[1].Redis.Error != "LOADING" {
		t.Fatalf("events %+v", evs)
	}
}

// TestRedisJitterDeterminism checks that redis_delay jitter comes from the
// connection's seeded generator: the same seed and connection ID give the
// same delays.
func TestRedisJitterDeterminism(t *testing.T) {
	const rule = `
  - {name: j, proxy: cache, actions: [{redis_delay: {ms: 100, jitter_ms: 50}}]}
`
	delays := func(connID uint64) []time.Duration {
		r := newRedisRig(t, rule, false)
		client, _, done := r.serveID(connID)
		defer func() { client.Close(); waitDone(t, done) }()
		waitFor(t, "connection registered", func() bool { return r.h.conn(connID) != nil })
		var out []time.Duration
		info, keys := redisInfo(t, "GET", "k")
		for range 20 {
			f, tok := r.h.Command(connID, info, keys)
			out = append(out, f.Delay)
			r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
		}
		return out
	}
	a, b, c := delays(7), delays(7), delays(8)
	if !slices.Equal(a, b) {
		t.Fatalf("same seed and connection, different delays:\n%v\n%v", a, b)
	}
	if slices.Equal(a, c) {
		t.Fatalf("different connections, same delays: %v", a)
	}
	for _, d := range a {
		if d < 50*time.Millisecond || d > 150*time.Millisecond {
			t.Fatalf("delay %v out of 100ms +/- 50ms", d)
		}
	}
}

// serveID is serve with a chosen connection ID.
func (r *redisRig) serveID(id uint64) (net.Conn, uint64, chan struct{}) {
	r.t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.h.ServeConn(r.t.Context(), b, id)
	}()
	return a, id, done
}

// TestRedisDecisionDeterminism checks that the same seed and the same
// commands give the same faulted positions.
func TestRedisDecisionDeterminism(t *testing.T) {
	const rule = `
  - {name: p, proxy: cache, trigger: {percent: 30}, actions: [{redis_error: {code: BUSY}}]}
  - {name: n, proxy: cache, match: {redis_command: "inc*"}, trigger: {every_nth: 3}, scope: route, actions: [redis_miss, redis_drop]}
`
	run := func() []bool {
		r := newRedisRig(t, rule, false)
		r.addConn(2)
		var out []bool
		for i := range 300 {
			args := []string{"GET", fmt.Sprint("k", i)}
			if i%4 == 0 {
				args = []string{"INCR", "c"}
			}
			info, keys := redisInfo(t, args...)
			f, tok := r.h.Command(2, info, keys)
			out = append(out, f != nil)
			r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
		}
		return out
	}
	a, b := run(), run()
	if !slices.Equal(a, b) {
		t.Fatal("same seed, different fault positions")
	}
	if n := countTrue(a); n < 50 || n > 200 {
		t.Fatalf("%d faults of 300", n)
	}
}

func countTrue(b []bool) int {
	n := 0
	for _, v := range b {
		if v {
			n++
		}
	}
	return n
}

// countingInjector wraps a redisHandler and counts the tokens it hands out
// and the Done calls for each.
type countingInjector struct {
	*redisHandler
	mu    sync.Mutex
	done  map[redis.Token]int
	order []redis.Token
}

func (c *countingInjector) track(tok redis.Token) redis.Token {
	c.mu.Lock()
	c.done[tok] += 0
	c.order = append(c.order, tok)
	c.mu.Unlock()
	return tok
}

func (c *countingInjector) Command(id uint64, info *resp.CommandInfo, keys []string) (*redis.Fault, redis.Token) {
	f, tok := c.redisHandler.Command(id, info, keys)
	return f, c.track(tok)
}

func (c *countingInjector) Passthrough(id uint64, reason string) redis.Token {
	return c.track(c.redisHandler.Passthrough(id, reason))
}

func (c *countingInjector) Done(tok redis.Token, out redis.Outcome) {
	c.mu.Lock()
	c.done[tok]++
	c.mu.Unlock()
	c.redisHandler.Done(tok, out)
}

// count installs a countingInjector in front of the rig's handler, with a
// short reply wait.
func (r *redisRig) count() *countingInjector {
	ci := &countingInjector{redisHandler: r.h, done: map[redis.Token]int{}}
	r.h.relay = redis.New(redis.DialFunc(r.h.env.Dial), ci, redis.Options{ReplyWait: 200 * time.Millisecond})
	return ci
}

// TestRedisDoneOncePerToken runs random command streams, rules and client
// endings through the relay and checks that every token is settled exactly
// once, that each yields exactly one terminal event, and that a connection
// reports at most one error.
func TestRedisDoneOncePerToken(t *testing.T) {
	checkGoroutines(t)
	r := newRedisRig(t, "", false)
	ci := r.count()
	rng := rand.New(rand.NewPCG(1, 2))
	pieces := []string{
		redisArgs("GET", "k"), redisArgs("SET", "k", "v"), redisArgs("INCR", "k"), redisArgs("DEL", "k"),
		redisArgs("MULTI"), redisArgs("EXEC"), redisArgs("DISCARD"), redisArgs("PING"),
		redisArgs("BLACKHOLE"), redisArgs("TWICE"), redisArgs("BADFRAME"), redisArgs("SUBSCRIBE", "ch"),
		"PING\r\n", "*1\r\n$x\r\n", redisArgs("POST", "/"), "\r\n", "*2\r\n$3\r\nGET\r\n$5\r\nab",
	}
	actions := []string{
		"{redis_delay: {ms: 20, jitter_ms: 10}}", "{redis_error: {code: BUSY}}", "redis_miss",
		"redis_watch_abort", "redis_drop", "redis_terminate",
	}
	for iter := range 60 {
		var rs strings.Builder
		for i := range 1 + rng.IntN(4) {
			fmt.Fprintf(&rs, "  - {name: r%d, proxy: cache, trigger: {percent: %d}, actions: [%s]}\n",
				i, 5+rng.IntN(30), actions[rng.IntN(len(actions))])
		}
		r.setRules(rs.String())
		client, id, done := r.serve()
		var stream strings.Builder
		for range 1 + rng.IntN(40) {
			stream.WriteString(pieces[rng.IntN(len(pieces))])
		}
		go func() { _, _ = io.Copy(io.Discard, client) }()
		_, _ = io.WriteString(client, stream.String())
		switch rng.IntN(3) {
		case 0:
			_ = client.(*net.TCPConn).CloseWrite()
		case 1:
			time.Sleep(time.Duration(rng.IntN(30)) * time.Millisecond)
			client.Close()
		case 2:
			_ = client.(*net.TCPConn).SetLinger(0)
			client.Close()
		}
		waitDone(t, done)
		if n := len(r.connEvents(id, events.KindError)); n > 1 {
			t.Fatalf("iteration %d: %d error events: %+v", iter, n, r.connEvents(id, events.KindError))
		}
	}
	ci.mu.Lock()
	defer ci.mu.Unlock()
	terminal := 0
	for _, e := range r.events() {
		if e.Kind == events.KindPass || e.Kind == events.KindFault {
			terminal++
			if e.ReqID == 0 || e.Redis == nil {
				t.Fatalf("terminal event %+v", e)
			}
		}
	}
	if len(ci.order) == 0 || terminal != len(ci.order) || uint64(terminal) != r.reqs.Load() {
		t.Fatalf("%d tokens, %d request IDs, %d terminal events", len(ci.order), r.reqs.Load(), terminal)
	}
	for i, tok := range ci.order {
		if ci.done[tok] != 1 {
			t.Fatalf("token %d settled %d times", i, ci.done[tok])
		}
	}
}

// TestRedisOverCapNoEvent checks that commands past the relay's cap of
// commands awaiting a reply get no token and no event.
func TestRedisOverCapNoEvent(t *testing.T) {
	checkGoroutines(t)
	r := newRedisRig(t, "", false)
	r.up.mu.Lock()
	r.up.holdFor = 1100
	r.up.mu.Unlock()
	ci := r.count()
	client, _, done := r.serve()
	var b strings.Builder
	for range 1100 {
		b.WriteString(redisArgs("PING"))
	}
	go func() { _, _ = io.WriteString(client, b.String()) }()
	rr := resp.NewReplyReader(client)
	for i := range 1100 {
		if _, err := rr.Next(); err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
		if err := rr.Copy(io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	client.Close()
	waitDone(t, done)
	ci.mu.Lock()
	tokens := len(ci.order)
	ci.mu.Unlock()
	terminal := len(r.events())
	if tokens < 1024 || tokens >= 1100 || terminal != tokens {
		t.Fatalf("%d tokens, %d events for 1100 commands", tokens, terminal)
	}
}

// TestRedisErrorEvents checks that every proxy error yields exactly one
// error event for its connection, and that hangups and the endings faults
// cause yield none.
func TestRedisErrorEvents(t *testing.T) {
	checkGoroutines(t)
	cases := []struct {
		name  string
		rules string
		send  func(c net.Conn)
		want  string // "" for no error event
		up    func(u *redisUpstream)
	}{
		{"client TLS", "", func(c net.Conn) { c.Write([]byte{0x16, 3, 1, 0, 5}) }, "client sent a TLS handshake", nil},
		{"guard", "", func(c net.Conn) { io.WriteString(c, redisArgs("PING")+redisArgs("POST", "/")) }, "HTTP request", nil},
		{"protocol error", "", func(c net.Conn) { io.WriteString(c, "*1\r\n$x\r\n") }, "client sent an invalid request", nil},
		{"unsolicited reply", "", func(c net.Conn) {
			io.WriteString(c, redisArgs("TWICE"))
			time.Sleep(50 * time.Millisecond)
			io.WriteString(c, redisArgs("BADFRAME")+redisArgs("TWICE"))
			time.Sleep(300 * time.Millisecond)
		}, "upstream sent a reply with no command outstanding", nil},
		{"framing", "", func(c net.Conn) {
			io.WriteString(c, redisArgs("BADFRAME")+redisArgs("TWICE"))
			time.Sleep(300 * time.Millisecond)
		}, "relaying the connection uninspected", nil},
		{"framing with a swap due", `
  - {name: e, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {code: BUSY}}]}
`, func(c net.Conn) { io.WriteString(c, redisArgs("BADFRAME")+redisArgs("SET", "k", "v")) }, "); closing", nil},
		{"swap answered for another command", `
  - {name: e, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {code: BUSY}}]}
`, func(c net.Conn) { io.WriteString(c, redisArgs("SET", "k", "v")) }, "reply did not match the substituted command",
			func(u *redisUpstream) { u.wrongNonce = true }},
		{"substitute's answer at a forwarded command", `
  - {name: e, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {code: BUSY}}]}
`, func(c net.Conn) {
			io.WriteString(c, redisArgs("SET", "k", "v"))
			time.Sleep(50 * time.Millisecond)
			io.WriteString(c, redisArgs("NONCELEAK"))
		}, "reply order lost", nil},
		// A drop still pending when a proxy error ends the connection
		// hides nothing: the error is reported.
		{"swap answered for another command with a drop pending", `
  - {name: e, proxy: cache, match: {redis_command: set}, actions: [{redis_error: {code: BUSY}}]}
  - {name: x, proxy: cache, match: {redis_command: incr}, actions: [redis_drop]}
`, func(c net.Conn) { io.WriteString(c, redisArgs("SET", "k", "v")+redisArgs("INCR", "k")) }, "reply did not match the substituted command",
			func(u *redisUpstream) { u.wrongNonce = true }},
		{"framing with a swap due and a drop pending", `
  - {name: e, proxy: cache, match: {redis_command: get}, actions: [{redis_error: {code: BUSY}}]}
  - {name: x, proxy: cache, match: {redis_command: incr}, actions: [redis_drop]}
`, func(c net.Conn) {
			io.WriteString(c, redisArgs("BADFRAME")+redisArgs("GET", "k")+redisArgs("INCR", "k"))
		}, "); closing", nil},
		{"terminate", `
  - {name: t, proxy: cache, match: {redis_command: del}, actions: [redis_terminate]}
`, func(c net.Conn) { io.WriteString(c, redisArgs("GET", "k")+redisArgs("DEL", "k")+"*1\r\n$x\r\n") }, "", nil},
		{"drop", `
  - {name: x, proxy: cache, match: {redis_command: incr}, actions: [redis_drop]}
`, func(c net.Conn) { io.WriteString(c, redisArgs("INCR", "k")+"*1\r\n$x\r\n") }, "", nil},
		{"startup error", `
  - {name: s, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
`, func(c net.Conn) { io.WriteString(c, "*1\r\n$x\r\n") }, "", nil},
		{"hangup before a byte", "", func(c net.Conn) {}, "", nil},
		{"hangup mid-request", "", func(c net.Conn) { io.WriteString(c, "*2\r\n$3\r\nGET\r\n$5\r\nab") }, "", nil},
		{"reset", "", func(c net.Conn) {
			io.WriteString(c, redisArgs("BLACKHOLE"))
			time.Sleep(20 * time.Millisecond)
			_ = c.(*net.TCPConn).SetLinger(0)
		}, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRedisRig(t, c.rules, false)
			if c.up != nil {
				r.up.mu.Lock()
				c.up(r.up)
				r.up.mu.Unlock()
			}
			client, id, done := r.serve()
			var got bytes.Buffer
			read := make(chan struct{})
			go func() { _, _ = io.Copy(&got, client); close(read) }()
			c.send(client)
			client.Close()
			waitDone(t, done)
			errs := r.connEvents(id, events.KindError)
			if c.want == "" && len(errs) != 0 || c.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Detail, c.want)) {
				t.Fatalf("error events %+v, want one with %q", errs, c.want)
			}
			<-read
			if strings.Contains(got.String(), "snag.") {
				t.Fatalf("client got a substitute's name: %q", got.String())
			}
		})
	}
}

// TestRedisProtocolUnknownWatchAbort checks redis_watch_abort after a HELLO
// queued inside MULTI: the connection closes with one error event and
// EXEC's event lists no action and reports its reply lost.
func TestRedisProtocolUnknownWatchAbort(t *testing.T) {
	checkGoroutines(t)
	r := newRedisRig(t, `
  - {name: wa, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}
`, false)
	client, id, done := r.serve()
	io.WriteString(client, redisArgs("MULTI")+redisArgs("HELLO", "3")+redisArgs("EXEC"))
	got, _ := io.ReadAll(client)
	waitDone(t, done)
	if string(got) != "+OK\r\n+QUEUED\r\n" {
		t.Fatalf("client got %q", got)
	}
	errs := r.connEvents(id, events.KindError)
	if len(errs) != 1 || !strings.Contains(errs[0].Detail, "protocol version unknown") {
		t.Fatalf("error events %+v", errs)
	}
	var exec []events.Event
	for _, e := range r.connEvents(id, events.KindPass) {
		if e.Method == "exec" {
			exec = append(exec, e)
		}
	}
	if len(exec) != 1 || len(exec[0].Applied) != 0 || exec[0].Redis.Reply != "lost" || len(r.connEvents(id, events.KindFault)) != 0 {
		t.Fatalf("exec events %+v", exec)
	}
}

// TestRedisUpstreamErrors checks that a failure to reach the upstream is
// one error event, also when it looks like a hangup.
func TestRedisUpstreamErrors(t *testing.T) {
	checkGoroutines(t)
	for _, c := range []struct {
		name string
		env  func(r *redisRig, env *adapter.Env)
		want string
	}{
		{"refused", func(r *redisRig, env *adapter.Env) {
			addr := freePort(t)
			env.Dial = func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
		}, "upstream unavailable"},
		{"TLS handshake cut", func(r *redisRig, env *adapter.Env) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
			env.Dial = func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ln.Addr().String())
			}
			env.UpstreamTLS = &tls.Config{ServerName: "cache.test", MinVersion: tls.VersionTLS12}
		}, "upstream TLS handshake"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRedisRig(t, "", false)
			env := *r.h.env
			c.env(r, &env)
			h, err := newRedisHandler(&env)
			if err != nil {
				t.Fatal(err)
			}
			r.h = h.(*redisHandler)
			client, id, done := r.serve()
			io.WriteString(client, redisArgs("PING"))
			waitDone(t, done)
			errs := r.connEvents(id, events.KindError)
			if len(errs) != 1 || !strings.Contains(errs[0].Detail, c.want) {
				t.Fatalf("error events %+v, want one with %q", errs, c.want)
			}
		})
	}
}

// TestRedisStartupFault checks the startup fault: the error line on
// accept, one fault event without ReqID and no error event.
func TestRedisStartupFault(t *testing.T) {
	checkGoroutines(t)
	r := newRedisRig(t, `
  - {name: s, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
`, false)
	client, id, done := r.serve()
	got, _ := io.ReadAll(client)
	waitDone(t, done)
	if string(got) != "-ERR max number of clients reached\r\n" {
		t.Fatalf("got %q", got)
	}
	evs := r.events()
	if len(evs) != 1 {
		t.Fatalf("events %+v", evs)
	}
	ev := evs[0]
	if ev.Kind != events.KindFault || ev.ConnID != id || ev.ReqID != 0 || ev.Detail != "startup" ||
		ev.Rule != "s" || ev.Action != "redis_error" || ev.Redis == nil || *ev.Redis != (events.RedisInfo{Error: "ERR"}) ||
		r.reqs.Load() != 0 {
		t.Fatalf("event %+v redis %+v", ev, ev.Redis)
	}
}

// redisEngine starts an engine with one redis proxy in front of upstream.
func redisEngine(t *testing.T, upstream, extra string, opts Options) *Engine {
	t.Helper()
	doc := fmt.Sprintf("seed: 21\n%s\n"+redisRigProxy, extra, upstream)
	return newEngine(t, doc, opts)
}

func redisRead(t *testing.T, rr *resp.ReplyReader) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := rr.Next(); err != nil {
		t.Fatal(err)
	}
	if err := rr.Copy(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestRedisThroughEngine runs commands through an engine: faults reach the
// client, events carry the proxy and protocol, and every terminal event of
// a connection comes before its conn_close.
func TestRedisThroughEngine(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	e := redisEngine(t, up.addr, `rules:
  - {name: ro, proxy: cache, match: {redis_category: write}, actions: [{redis_error: {preset: redis_readonly}}]}
  - {name: cold, proxy: cache, match: {redis_command: get, redis_key: "session:*"}, actions: [redis_miss]}
  - {name: slow, proxy: cache, match: {redis_command: ping}, actions: [{redis_delay: {ms: 50}}]}
`, Options{})
	c := dial(t, status(t, e, "cache").Addr)
	io.WriteString(c, redisArgs("SET", "k", "v")+redisArgs("GET", "session:1")+redisArgs("GET", "other")+redisArgs("PING"))
	rr := resp.NewReplyReader(c)
	for _, want := range []string{"-READONLY You can't write against a read only replica.\r\n", "$-1\r\n", "$1\r\nv\r\n", "+PONG\r\n"} {
		if got := redisRead(t, rr); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	closeSeq := recent(e, events.KindConnClose)[0].Seq
	var kinds []string
	for _, ev := range e.Bus().Recent(events.Query{Limit: 100}) {
		if ev.Kind != events.KindPass && ev.Kind != events.KindFault {
			continue
		}
		if ev.Seq > closeSeq || ev.Proxy != "cache" || ev.Protocol != "redis" {
			t.Fatalf("event %+v after conn_close %d", ev, closeSeq)
		}
		kinds = append(kinds, ev.Method+":"+ev.Kind)
	}
	if !slices.Equal(kinds, []string{"set:fault", "get:fault", "get:pass", "ping:fault"}) {
		t.Fatalf("events %v", kinds)
	}
	if ping := e.Bus().Recent(events.Query{Kind: events.KindFault, Limit: 100}); ping[len(ping)-1].DurMS < 50 {
		t.Fatalf("ping dur_ms %v, want the delay included", ping[len(ping)-1].DurMS)
	}
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestRedisL4FaultIsNotAnError checks that a connection an L4 fault ends
// gets no error event from the redis handler.
func TestRedisL4FaultIsNotAnError(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	e := redisEngine(t, up.addr, `rules:
  - {name: rst, proxy: cache, actions: [{reset_peer: {after_ms: 30}}]}
`, Options{})
	c := dial(t, status(t, e, "cache").Addr)
	io.WriteString(c, redisArgs("BLACKHOLE"))
	_, _ = io.Copy(io.Discard, c)
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events for an L4 reset: %+v", errs)
	}
}

// TestRedisConfigSwapKeepsErrorLine changes a rule while its command waits
// out the rule's delay: the delay ends early and the client still gets the
// error line decided before the change.
func TestRedisConfigSwapKeepsErrorLine(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	e := redisEngine(t, up.addr, `rules:
  - {name: e1, proxy: cache, actions: [{redis_delay: {ms: 5000}}, {redis_error: {code: BUSY, message: first}}]}
`, Options{})
	c := dial(t, status(t, e, "cache").Addr)
	start := time.Now()
	io.WriteString(c, redisArgs("SET", "k", "v"))
	time.Sleep(100 * time.Millisecond)
	if _, err := e.Apply(setRule(rules.Rule{Name: "e1", Proxy: "cache", Enabled: true, Actions: []rules.Action{
		{RedisDelay: &rules.RedisDelayAction{MS: 10}},
		{RedisError: &rules.RedisErrorAction{Code: "LOADING", Message: "second"}},
	}})); err != nil {
		t.Fatal(err)
	}
	rr := resp.NewReplyReader(c)
	if got := redisRead(t, rr); got != "-BUSY first\r\n" {
		t.Fatalf("got %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("delay not cut by the rule change: %v", d)
	}
	io.WriteString(c, redisArgs("SET", "k", "v"))
	if got := redisRead(t, rr); got != "-LOADING second\r\n" {
		t.Fatalf("after the change got %q", got)
	}
	c.Close()
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	faults := recent(e, events.KindFault)
	if len(faults) != 2 || faults[0].Redis.Error != "BUSY" || faults[1].Redis.Error != "LOADING" || up.received("SET") {
		t.Fatalf("faults %+v", faults)
	}
}

// TestRedisDelayEndsOnExpiry checks that a redis_delay ends when its rule
// expires.
func TestRedisDelayEndsOnExpiry(t *testing.T) {
	checkGoroutines(t)
	up := newRedisUpstream(t)
	e, fc := ttlEngine(t, fmt.Sprintf("version: 1\nseed: 7\n"+redisRigProxy+`rules:
  - {name: slow, proxy: cache, ttl: 10s, actions: [{redis_delay: {ms: 60000}}]}
`, up.addr), Options{ShutdownGrace: 200 * time.Millisecond, PollInterval: 10 * time.Millisecond})
	if err := e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := dial(t, status(t, e, "cache").Addr)
	io.WriteString(c, redisArgs("PING"))
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	fc.Advance(11 * time.Second)
	if got := redisRead(t, resp.NewReplyReader(c)); got != "+PONG\r\n" {
		t.Fatalf("got %q", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("delay did not end on expiry: %v", d)
	}
	waitFor(t, "ping event", func() bool { return len(recent(e, events.KindFault)) == 1 })
	if ev := recent(e, events.KindFault)[0]; !slices.Equal(appliedNames(ev), []string{"slow/redis_delay"}) {
		t.Fatalf("event %+v", ev)
	}
}

// TestRedisEngineDeterminism runs the same commands through two engines
// with the same seed: the same positions are faulted.
func TestRedisEngineDeterminism(t *testing.T) {
	checkGoroutines(t)
	run := func() []string {
		up := newRedisUpstream(t)
		e := redisEngine(t, up.addr, `rules:
  - {name: p, proxy: cache, trigger: {percent: 25}, actions: [{redis_error: {code: BUSY}}]}
  - {name: m, proxy: cache, match: {redis_command: get}, trigger: {every_nth: 4}, scope: route, actions: [redis_miss]}
`, Options{})
		c := dial(t, status(t, e, "cache").Addr)
		var b strings.Builder
		for i := range 200 {
			if i%3 == 0 {
				b.WriteString(redisArgs("INCR", "n"))
			} else {
				b.WriteString(redisArgs("GET", fmt.Sprint("k", i)))
			}
		}
		io.WriteString(c, b.String())
		rr := resp.NewReplyReader(c)
		for range 200 {
			redisRead(t, rr)
		}
		c.Close()
		waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
		var evs []events.Event
		for _, ev := range e.Bus().Recent(events.Query{Limit: 1000}) {
			if ev.Kind == events.KindPass || ev.Kind == events.KindFault {
				evs = append(evs, ev)
			}
		}
		slices.SortFunc(evs, func(a, b events.Event) int { return int(a.ReqID) - int(b.ReqID) })
		var out []string
		for _, ev := range evs {
			out = append(out, ev.Kind+":"+ev.Rule)
		}
		return out
	}
	a, b := run(), run()
	if len(a) != 200 || !slices.Equal(a, b) {
		t.Fatalf("different fault positions:\n%v\n%v", a, b)
	}
	if !slices.Contains(a, "fault:p") || !slices.Contains(a, "fault:m") || !slices.Contains(a, "pass:") {
		t.Fatalf("faults %v", a)
	}
}

// plantedSecret never appears in an event or a log line.
const plantedSecret = "Pl4nted-S3cret-9f1c"

// redisSecretCommands carry plantedSecret in every argument that is not a
// command name or a key, and once as the name of an unknown command.
func redisSecretCommands() []string {
	return []string{
		redisArgs("AUTH", plantedSecret),
		redisArgs("AUTH", "default", plantedSecret),
		redisArgs("HELLO", "3", "AUTH", "default", plantedSecret),
		redisArgs("CONFIG", "SET", "requirepass", plantedSecret),
		redisArgs("ACL", "SETUSER", "u1", "on", ">"+plantedSecret, "~*"),
		redisArgs("MIGRATE", "127.0.0.1", "1", "", "0", "100", "AUTH", plantedSecret, "KEYS", "k"),
		redisArgs("SET", "k", plantedSecret),
		redisArgs("EVAL", "return '"+plantedSecret+"'", "0"),
		redisArgs(plantedSecret, "arg"),
		redisArgs("CLIENT", "SETNAME", plantedSecret),
	}
}

// TestRedisRedaction sends secrets in every kind of argument through an
// engine with faults on every command, and checks that neither events nor
// logs ever hold one, with log.redis_keys off and on; with it on, only the
// first key of a command is recorded. The same holds on a proxy that
// terminates client TLS.
func TestRedisRedaction(t *testing.T) {
	checkGoroutines(t)
	for _, tlsOn := range []bool{false, true} {
		for _, keys := range []bool{false, true} {
			t.Run(fmt.Sprintf("tls=%v/redis_keys=%v", tlsOn, keys), func(t *testing.T) {
				up := newRedisUpstream(t)
				var mu sync.Mutex
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
				extra := fmt.Sprintf(`log: {redis_keys: %v}
rules:
  - {name: ms, proxy: cache, match: {redis_key: "secret-key-*"}, actions: [redis_miss]}
  - {name: e1, proxy: cache, match: {redis_command: "*"}, trigger: {every_nth: 2}, actions: [{redis_error: {code: BUSY}}]}
  - {name: d1, proxy: cache, actions: [{redis_delay: {ms: 1}}]}
`, keys)
				var e *Engine
				var c net.Conn
				if tlsOn {
					src := ephemeralCA(t)
					info, _ := src.Info()
					pool := x509.NewCertPool()
					if !pool.AppendCertsFromPEM([]byte(info.RootPEM)) {
						t.Fatal("no root")
					}
					e = newEngine(t, fmt.Sprintf(`seed: 21
proxies:
  - {name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: %q, tls: {client: terminate, cert_names: [localhost]}}
`, up.addr)+extra, Options{Logger: logger, CA: src})
					c = tls.Client(dial(t, status(t, e, "cache").Addr), &tls.Config{RootCAs: pool, ServerName: "localhost"})
				} else {
					e = redisEngine(t, up.addr, extra, Options{Logger: logger})
					c = dial(t, status(t, e, "cache").Addr)
				}
				all := redisSecretCommands()
				all = append(all, redisArgs("MGET", "secret-key-1", "second-"+plantedSecret))
				io.WriteString(c, strings.Join(all, "")+"*1\r\n$x\r\n")
				_, _ = io.Copy(io.Discard, c)
				waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
				if !up.received(plantedSecret) {
					t.Fatal("the secrets never reached the upstream")
				}
				var terminal int
				for _, ev := range e.Bus().Recent(events.Query{Limit: 1000}) {
					b, _ := json.Marshal(ev)
					if strings.Contains(strings.ToLower(string(b)), strings.ToLower(plantedSecret)) {
						t.Fatalf("event records a secret: %s", b)
					}
					if ev.Kind == events.KindPass || ev.Kind == events.KindFault {
						terminal++
						if ev.Method == "mget" && (keys != (ev.Redis.Key == "secret-key-1") || ev.Redis.Keys != 2 || ev.Redis.Reply != "miss") {
							t.Fatalf("mget event %s", b)
						}
						if (ev.TLS != nil) != tlsOn {
							t.Fatalf("event tls %+v", ev.TLS)
						}
					}
				}
				if terminal != len(all) {
					t.Fatalf("%d terminal events for %d commands", terminal, len(all))
				}
				unknown := e.Bus().Recent(events.Query{Limit: 1000})
				if !slices.ContainsFunc(unknown, func(ev events.Event) bool { return ev.Method == "unknown" }) {
					t.Fatal("no event for the unknown command")
				}
				mu.Lock()
				defer mu.Unlock()
				if strings.Contains(strings.ToLower(logs.String()), strings.ToLower(plantedSecret)) {
					t.Fatalf("log records a secret:\n%s", logs.String())
				}
			})
		}
	}
}

// redisLiveURL returns the address and password of the server in
// SNAG_TEST_REDIS_URL, skipping when it is unset.
func redisLiveURL(t *testing.T) (addr, user, pass string) {
	t.Helper()
	raw := os.Getenv("SNAG_TEST_REDIS_URL")
	if raw == "" {
		t.Skip("SNAG_TEST_REDIS_URL not set; run scripts/redis-test-server.sh start")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "redis" || u.Host == "" {
		t.Fatal("SNAG_TEST_REDIS_URL must be redis://[user]:password@host:port/db")
	}
	pass, _ = u.User.Password()
	user = u.User.Username()
	if user == "" {
		user = "default"
	}
	return u.Host, user, pass
}

// TestRedisEngineLive runs faults through an engine in front of a real
// server: the server's password goes through AUTH and is never recorded.
func TestRedisEngineLive(t *testing.T) {
	checkGoroutines(t)
	addr, user, pass := redisLiveURL(t)
	e := redisEngine(t, addr, `rules:
  - {name: ro, proxy: cache, match: {redis_command: set, redis_key: "snag-engine-live:*"}, actions: [{redis_error: {preset: redis_readonly}}]}
  - {name: cold, proxy: cache, match: {redis_command: get, redis_key: "snag-engine-live:*"}, actions: [redis_miss]}
  - {name: wa, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}
  - {name: lost, proxy: cache, match: {redis_command: incr, redis_key: "snag-engine-live:*"}, actions: [redis_drop]}
`, Options{})
	c := dial(t, status(t, e, "cache").Addr)
	rr := resp.NewReplyReader(c)
	steps := []struct{ cmd, want string }{
		{redisArgs("AUTH", user, pass), "+OK\r\n"},
		{redisArgs("SET", "snag-engine-live:k", "v"), "-READONLY You can't write against a read only replica.\r\n"},
		{redisArgs("GET", "snag-engine-live:k"), "$-1\r\n"},
		{redisArgs("MULTI"), "+OK\r\n"},
		{redisArgs("PING"), "+QUEUED\r\n"},
		{redisArgs("EXEC"), "*-1\r\n"},
		{redisArgs("EXEC"), "-ERR EXEC without MULTI\r\n"},
	}
	for _, s := range steps {
		io.WriteString(c, s.cmd)
		if got := redisRead(t, rr); got != s.want {
			t.Fatalf("%q: got %q, want %q", s.cmd, got, s.want)
		}
	}
	io.WriteString(c, redisArgs("INCR", "snag-engine-live:n"))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("after redis_drop: n=%d err=%v", n, err)
	}
	waitFor(t, "conn_close", func() bool { return len(recent(e, events.KindConnClose)) == 1 })
	var got []string
	for _, ev := range e.Bus().Recent(events.Query{Limit: 100}) {
		b, _ := json.Marshal(ev)
		if pass != "" && strings.Contains(string(b), pass) {
			t.Fatalf("event records the password: %s", b)
		}
		if ev.Kind == events.KindPass || ev.Kind == events.KindFault {
			got = append(got, ev.Method+":"+ev.Kind+":"+ev.Redis.Reply)
		}
	}
	want := []string{"auth:pass:", "set:fault:", "get:fault:miss", "multi:pass:", "ping:pass:",
		"exec:fault:watch_abort", "exec:pass:", "incr:fault:dropped"}
	if !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	if errs := recent(e, events.KindError); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestScenarioAttributionRedis: command and startup faults carry the owner
// from the rule set that decided them, even once the next phase's rule set
// is in place by Done; an action dropped at Done takes its owner with it,
// and a command left with none is a pass without an owner.
func TestScenarioAttributionRedis(t *testing.T) {
	r := newRedisRig(t, "", false)
	cfg, err := rules.Load([]byte(fmt.Sprintf("seed: 11\n"+redisRigProxy, r.up.addr) + `rules:
  - {name: e, proxy: cache, actions: [{redis_error: {code: READONLY}}]}
  - {name: d, proxy: cache, match: {redis_command: set}, actions: [{redis_delay: {ms: 1}}]}
  - {name: boot, proxy: cache, actions: [{redis_error: {code: LOADING, phase: startup}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	phase := func(p string) *rules.RuleSet {
		o := rules.OverlayRule{Enabled: true, Scenario: "s", ScenarioPhase: p}
		rs, err := rules.CompileOverlay(cfg, rules.Overlay{"e": o, "boot": o}, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	a, b := phase("a"), phase("b")
	r.addConn(5)
	r.rs.Store(a)
	if f := r.h.Startup(5, nil); f == nil {
		t.Fatal("no startup fault")
	}
	ev := r.only(t)
	if fmt.Sprint(ev.Applied) != fmt.Sprint([]events.Applied{{Rule: "boot", Action: "redis_error", Scenario: "s", ScenarioPhase: "a"}}) ||
		ev.Scenario != "s" || ev.ScenarioPhase != "a" {
		t.Fatalf("startup event %+v", ev)
	}

	r.addConn(6)
	for _, c := range []struct {
		name string
		cmd  []string
		out  redis.Outcome
		want []events.Applied
		sc   string
	}{
		{"applied", []string{"SET", "k", "v"}, redis.Outcome{Kind: redis.OutcomeSwapped},
			[]events.Applied{{Rule: "e", Action: "redis_error", Scenario: "s", ScenarioPhase: "a"}, {Rule: "d", Action: "redis_delay"}}, "s"},
		{"error not applied", []string{"SET", "k", "v"}, redis.Outcome{Kind: redis.OutcomeClosed, NotApplied: true},
			[]events.Applied{{Rule: "d", Action: "redis_delay"}}, ""},
		{"nothing left", []string{"GET", "k"}, redis.Outcome{Kind: redis.OutcomeClosed, NotApplied: true}, nil, ""},
	} {
		r.rs.Store(a)
		info, keys := redisInfo(t, c.cmd...)
		f, tok := r.h.Command(6, info, keys)
		if f == nil || f.Error == nil {
			t.Fatalf("%s: fault %+v", c.name, f)
		}
		r.rs.Store(b) // the next phase lands before the outcome is known
		r.h.Done(tok, c.out)
		ev := r.only(t)
		rule, kind := "", events.KindPass
		if len(c.want) > 0 {
			rule, kind = c.want[0].Rule, events.KindFault
		}
		if fmt.Sprint(ev.Applied) != fmt.Sprint(c.want) || ev.Kind != kind || ev.Rule != rule || ev.Scenario != c.sc ||
			ev.ScenarioPhase != map[string]string{"s": "a"}[c.sc] {
			t.Fatalf("%s: event %+v", c.name, ev)
		}
	}
}

// TestScenarioDelayRedis: a delay decided in one phase stays in force when
// the next phase keeps its rule as it is, and is cut when a phase changes
// the rule's actions or turns it off.
func TestScenarioDelayRedis(t *testing.T) {
	r := newRedisRig(t, "", false)
	cfg, err := rules.Load([]byte(fmt.Sprintf("seed: 11\n"+redisRigProxy, r.up.addr) + `rules:
  - {name: d, proxy: cache, enabled: false, actions: [{redis_delay: {ms: 100}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	var prev *rules.RuleSet
	phase := func(name string, on bool, ms int) *rules.RuleSet {
		o := rules.OverlayRule{Enabled: on, Scenario: "s", ScenarioPhase: name}
		if ms != 0 {
			o.Override = &rules.RuleOverride{Actions: []rules.Action{{RedisDelay: &rules.RedisDelayAction{MS: ms}}}}
		}
		rs, err := rules.CompileOverlay(cfg, rules.Overlay{"d": o}, 1, prev)
		if err != nil {
			t.Fatal(err)
		}
		prev = rs
		return rs
	}
	r.addConn(4)
	info, keys := redisInfo(t, "GET", "k")
	for _, c := range []struct {
		next string
		on   bool
		ms   int
		want time.Duration
	}{
		{"same", true, 0, 100 * time.Millisecond},
		{"changed", true, 50, 0},
		{"off", false, 0, 0},
	} {
		prev = nil
		r.rs.Store(phase("a", true, 0))
		f, tok := r.h.Command(4, info, keys)
		if f == nil || f.Delay != 100*time.Millisecond {
			t.Fatalf("%s: fault %+v", c.next, f)
		}
		r.rs.Store(phase(c.next, c.on, c.ms))
		if got := r.h.DelayActive(tok); got != c.want {
			t.Fatalf("%s: DelayActive %v, want %v", c.next, got, c.want)
		}
		r.h.Done(tok, redis.Outcome{Kind: redis.OutcomeReplied})
		if ev := r.only(t); ev.Scenario != "s" || ev.ScenarioPhase != "a" {
			t.Fatalf("%s: event %+v", c.next, ev)
		}
	}
}
