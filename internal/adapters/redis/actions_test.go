package redis

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// actionCell is one cell of the connection state x fault action table,
// run against redisLike.
type actionCell struct {
	name    string
	srv     func(*redisLike) // server set-up: password, ACL, keys
	pre     string           // requests sent and answered first
	preWant string
	fault   func(*resp.CommandInfo, []string) *Fault
	send    string
	// want is everything the client receives after preWant, until the
	// connection ends; {null} is the null bulk and {nullarr} the null
	// array of the protocol version.
	want string
	// closes: the relay ends the connection by itself; otherwise the
	// client half-closes after send.
	closes  bool
	saw     string // the server's commands, the substitute as "snag."
	tok     int    // token of the faulted command
	out     OutcomeKind
	na      bool   // Outcome.NotApplied
	key     string // key whose existence is checked afterwards
	exists  bool
	renamed bool  // the server received a renamed key
	toks    int   // number of tokens, when not 0
	err     error // HandleConn's result
	slow    bool  // ends only at ReplyWait
}

const (
	repOK       = "+OK\r\n"
	repQueued   = "+QUEUED\r\n"
	repPong     = "+PONG\r\n"
	repInjected = "-ERR injected\r\n"
	repSub      = "*3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n"
)

var errInjected = errFault("ERR", "injected")

func needAuth(r *redisLike) { r.password = "pw" }

func withKey(r *redisLike) { r.set("k", "v") }

func denyDiscard(r *redisLike) { r.denyDiscard = true }

// actionTable covers every state x action cell of the relay's fault table:
// applicable cells carry the action out, the others forward the command
// untouched and report it not applied.
var actionTable = []actionCell{
	// Normal connection.
	{name: "normal/error", fault: faultOn("set", errFault("READONLY", "You can't write against a read only replica.")),
		send: cmd("SET", "k", "1") + cmd("EXISTS", "k"), want: "-READONLY You can't write against a read only replica.\r\n:0\r\n",
		saw: "snag. EXISTS", out: OutcomeSwapped, key: "k"},
	{name: "normal/miss", srv: withKey, fault: faultOn("get", kindFault(rules.KindRedisMiss)),
		send: cmd("GET", "k"), want: "{null}", saw: "GET", out: OutcomeReplied, renamed: true},
	{name: "normal/watch_abort", fault: faultOn("exec", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("EXEC") + cmd("PING"), want: resp.ExecWithoutMulti + repPong, saw: "DISCARD PING", out: OutcomeSwapped, na: true},
	{name: "normal/drop", fault: faultOn("incr", kindFault(rules.KindRedisDrop)),
		send: cmd("PING") + cmd("INCR", "n") + cmd("PING"), closes: true, want: repPong,
		saw: "PING INCR", tok: 1, out: OutcomeDropped, key: "n", exists: true, toks: 2},
	{name: "normal/terminate", fault: faultOn("set", kindFault(rules.KindRedisTerminate)),
		send: cmd("SET", "k", "1"), closes: true, out: OutcomeTerminated, key: "k"},

	// Not yet authenticated: substitutes are rejected or refused as the
	// server refuses everything before AUTH.
	{name: "noauth/error", srv: needAuth, fault: faultOn("set", errInjected),
		send: cmd("SET", "k", "1"), want: repInjected, saw: "snag.", out: OutcomeSwapped, key: "k"},
	{name: "noauth/miss", srv: needAuth, fault: faultOn("get", kindFault(rules.KindRedisMiss)),
		send: cmd("GET", "k"), want: "-NOAUTH Authentication required.\r\n", saw: "GET", out: OutcomeReplied, renamed: true},
	{name: "noauth/watch_abort", srv: needAuth, fault: faultOn("exec", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("EXEC"), want: "-EXECABORT Transaction discarded because of: NOAUTH Authentication required.\r\n",
		saw: "DISCARD", out: OutcomeSwapped, na: true},
	{name: "noauth/error-on-exec", srv: needAuth, fault: faultOn("exec", errInjected),
		send: cmd("EXEC"), want: repInjected, saw: "DISCARD", out: OutcomeSwapped},
	{name: "noauth/drop", srv: needAuth, fault: faultOn("incr", kindFault(rules.KindRedisDrop)),
		send: cmd("INCR", "n"), closes: true, saw: "INCR", out: OutcomeDropped, key: "n"},
	{name: "noauth/terminate", srv: needAuth, fault: faultOn("set", kindFault(rules.KindRedisTerminate)),
		send: cmd("SET", "k", "1"), closes: true, out: OutcomeTerminated},

	// Inside MULTI.
	{name: "multi/error", pre: cmd("MULTI"), preWant: repOK,
		fault: faultOn("set", errFault("OOM", "command not allowed when used memory > 'maxmemory'.")),
		send:  cmd("SET", "k", "1") + cmd("EXEC") + cmd("EXISTS", "k"),
		want:  "-OOM command not allowed when used memory > 'maxmemory'.\r\n-EXECABORT Transaction discarded because of previous errors.\r\n:0\r\n",
		saw:   "MULTI snag. EXEC EXISTS", tok: 1, out: OutcomeSwapped, key: "k"},
	{name: "multi/miss", srv: withKey, pre: cmd("MULTI"), preWant: repOK, fault: faultOn("get", kindFault(rules.KindRedisMiss)),
		send: cmd("GET", "k") + cmd("EXEC"), want: repQueued + "*1\r\n{null}", saw: "MULTI GET EXEC", tok: 1, out: OutcomeReplied, renamed: true},
	{name: "multi/watch_abort-na", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("set", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("SET", "k", "1") + cmd("EXEC"), want: repQueued + "*1\r\n+OK\r\n", saw: "MULTI SET EXEC", tok: 1,
		out: OutcomeReplied, na: true, key: "k", exists: true},
	{name: "multi/drop", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("set", kindFault(rules.KindRedisDrop)),
		send: cmd("SET", "k", "1") + cmd("EXEC"), closes: true, saw: "MULTI SET", tok: 1, out: OutcomeDropped, key: "k", toks: 2},
	{name: "multi/terminate", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("set", kindFault(rules.KindRedisTerminate)),
		send: cmd("SET", "k", "1"), closes: true, saw: "MULTI", tok: 1, out: OutcomeTerminated, key: "k"},

	// EXEC itself.
	{name: "exec/error", pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued, fault: faultOn("exec", errInjected),
		send: cmd("EXEC") + cmd("EXISTS", "k") + cmd("SET", "j", "1"), want: repInjected + ":0\r\n" + repOK,
		saw: "MULTI SET DISCARD EXISTS SET", tok: 2, out: OutcomeSwapped, key: "k"},
	{name: "exec/miss-na", pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued, fault: faultOn("exec", kindFault(rules.KindRedisMiss)),
		send: cmd("EXEC"), want: "*1\r\n+OK\r\n", saw: "MULTI SET EXEC", tok: 2, out: OutcomeReplied, na: true, key: "k", exists: true},
	{name: "exec/watch_abort", pre: cmd("WATCH", "k") + cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repOK + repQueued,
		fault: faultOn("exec", kindFault(rules.KindRedisWatchAbort)),
		send:  cmd("EXEC") + cmd("EXISTS", "k"), want: "{nullarr}:0\r\n", saw: "WATCH MULTI SET DISCARD EXISTS", tok: 3, out: OutcomeSwapped, key: "k"},
	{name: "exec/drop", pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued, fault: faultOn("exec", kindFault(rules.KindRedisDrop)),
		send: cmd("EXEC"), closes: true, saw: "MULTI SET EXEC", tok: 2, out: OutcomeDropped, key: "k", exists: true},
	{name: "exec/terminate", pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued, fault: faultOn("exec", kindFault(rules.KindRedisTerminate)),
		send: cmd("EXEC"), closes: true, saw: "MULTI SET", tok: 2, out: OutcomeTerminated, key: "k"},

	// DISCARD itself.
	{name: "discard/error", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", errInjected),
		send: cmd("PING") + cmd("DISCARD") + cmd("EXEC"), want: repQueued + repInjected + resp.ExecWithoutMulti,
		saw: "MULTI PING DISCARD EXEC", tok: 2, out: OutcomeSwapped},
	{name: "discard/miss-na", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", kindFault(rules.KindRedisMiss)),
		send: cmd("DISCARD"), want: repOK, saw: "MULTI DISCARD", tok: 1, out: OutcomeReplied, na: true},
	{name: "discard/watch_abort-na", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("DISCARD"), want: repOK, saw: "MULTI DISCARD", tok: 1, out: OutcomeReplied, na: true},
	{name: "discard/drop", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", kindFault(rules.KindRedisDrop)),
		send: cmd("DISCARD"), closes: true, saw: "MULTI DISCARD", tok: 1, out: OutcomeDropped},
	{name: "discard/terminate", pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", kindFault(rules.KindRedisTerminate)),
		send: cmd("DISCARD"), closes: true, saw: "MULTI", tok: 1, out: OutcomeTerminated},

	// MULTI itself: after an error the server is not in MULTI, so the
	// commands after it run one by one.
	{name: "multi-itself/error", fault: faultOn("multi", errFault("NOPERM", "no")),
		send: cmd("MULTI") + cmd("SET", "k", "1") + cmd("EXEC"), want: "-NOPERM no\r\n" + repOK + resp.ExecWithoutMulti,
		saw: "snag. SET EXEC", out: OutcomeSwapped, key: "k", exists: true},
	{name: "multi-itself/miss-na", fault: faultOn("multi", kindFault(rules.KindRedisMiss)),
		send: cmd("MULTI") + cmd("EXEC"), want: repOK + "*0\r\n", saw: "MULTI EXEC", out: OutcomeReplied, na: true},
	{name: "multi-itself/watch_abort-na", fault: faultOn("multi", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("MULTI") + cmd("EXEC"), want: repOK + "*0\r\n", saw: "MULTI EXEC", out: OutcomeReplied, na: true},
	{name: "multi-itself/drop", fault: faultOn("multi", kindFault(rules.KindRedisDrop)),
		send: cmd("MULTI"), closes: true, saw: "MULTI", out: OutcomeDropped},
	{name: "multi-itself/terminate", fault: faultOn("multi", kindFault(rules.KindRedisTerminate)),
		send: cmd("MULTI"), closes: true, out: OutcomeTerminated},

	// A passthrough trigger: an error keeps the connection inspected,
	// actions that need its reply do not apply.
	{name: "trigger/error", fault: faultOn("subscribe", errInjected),
		send: cmd("SUBSCRIBE", "ch") + cmd("PING"), want: repInjected + repPong, saw: "snag. PING", out: OutcomeSwapped, toks: 2},
	{name: "trigger/miss-na", fault: faultOn("subscribe", kindFault(rules.KindRedisMiss)),
		send: cmd("SUBSCRIBE", "ch"), want: repSub, saw: "SUBSCRIBE", out: OutcomePassthrough, na: true},
	{name: "trigger/watch_abort-na", fault: faultOn("subscribe", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("SUBSCRIBE", "ch"), want: repSub, saw: "SUBSCRIBE", out: OutcomePassthrough, na: true},
	{name: "trigger/drop-na", fault: faultOn("subscribe", kindFault(rules.KindRedisDrop)),
		send: cmd("SUBSCRIBE", "ch"), want: repSub, saw: "SUBSCRIBE", out: OutcomePassthrough, na: true},
	{name: "trigger/terminate", fault: faultOn("subscribe", kindFault(rules.KindRedisTerminate)),
		send: cmd("SUBSCRIBE", "ch"), closes: true, out: OutcomeTerminated},
	// After a trigger was forwarded no rule applies again.
	{name: "after-trigger", fault: faultOn("get", errInjected),
		send: cmd("SUBSCRIBE", "ch") + cmd("GET", "k"), want: repSub + cmd("GET", "k"), saw: "SUBSCRIBE", out: OutcomePassthrough, toks: 1},

	// Blocking commands.
	{name: "blocking/error", fault: faultOn("blpop", errInjected),
		send: cmd("BLPOP", "q", "0") + cmd("PING"), want: repInjected + repPong, saw: "snag. PING", out: OutcomeSwapped},
	{name: "blocking/miss-na-write", fault: faultOn("blpop", kindFault(rules.KindRedisMiss)),
		send: cmd("BLPOP", "q", "1"), want: "{nullarr}", saw: "BLPOP", out: OutcomeReplied, na: true},
	{name: "blocking/miss-na-block0", fault: faultOn("xread", kindFault(rules.KindRedisMiss)),
		send: cmd("XREAD", "BLOCK", "0", "STREAMS", "s", "0"), want: "{nullarr}", saw: "XREAD", out: OutcomeReplied, na: true},
	{name: "blocking/miss-xread-timeout", fault: faultOn("xread", kindFault(rules.KindRedisMiss)),
		send: cmd("XREAD", "BLOCK", "200", "STREAMS", "s", "0"), want: "{nullarr}", saw: "XREAD", out: OutcomeReplied, renamed: true},
	{name: "blocking/drop", fault: faultOn("blpop", kindFault(rules.KindRedisDrop)),
		send: cmd("BLPOP", "q", "0"), closes: true, saw: "BLPOP", out: OutcomeDropped, slow: true},
	{name: "blocking/terminate", fault: faultOn("blpop", kindFault(rules.KindRedisTerminate)),
		send: cmd("BLPOP", "q", "0"), closes: true, out: OutcomeTerminated},

	// A DISCARD substitute refused while MULTI stays open (an ACL user
	// without +discard): claiming the transaction ended would desync the
	// client, so the connection closes; on the client's own DISCARD the
	// server's state is what the client would have had.
	{name: "discard-refused/watch_abort", srv: denyDiscard, pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued,
		fault: faultOn("exec", kindFault(rules.KindRedisWatchAbort)),
		send:  cmd("EXEC"), closes: true, saw: "MULTI SET DISCARD", tok: 2, out: OutcomeClosed, na: true, key: "k", err: errMismatch},
	{name: "discard-refused/error-on-exec", srv: denyDiscard, pre: cmd("MULTI") + cmd("SET", "k", "1"), preWant: repOK + repQueued,
		fault: faultOn("exec", errInjected),
		send:  cmd("EXEC"), closes: true, saw: "MULTI SET DISCARD", tok: 2, out: OutcomeClosed, key: "k", err: errMismatch},
	{name: "discard-refused/error-on-discard", srv: denyDiscard, pre: cmd("MULTI"), preWant: repOK, fault: faultOn("discard", errInjected),
		send: cmd("DISCARD") + cmd("EXEC"), want: repInjected + "-EXECABORT Transaction discarded because of previous errors.\r\n",
		saw: "MULTI DISCARD EXEC", tok: 1, out: OutcomeSwapped},
	{name: "discard-refused/watch_abort-no-multi", srv: denyDiscard, fault: faultOn("exec", kindFault(rules.KindRedisWatchAbort)),
		send: cmd("EXEC"), closes: true, saw: "DISCARD", out: OutcomeClosed, na: true, err: errMismatch},
}

// TestStateActionTable runs every cell of the state x action table
// against a fake server, in RESP2 and RESP3.
func TestStateActionTable(t *testing.T) {
	checkLeaks(t)
	for _, proto := range []int{2, 3} {
		for _, c := range actionTable {
			if proto == 3 && strings.HasPrefix(c.name, "noauth/") {
				// A connection that has not authenticated speaks RESP2:
				// HELLO 3 needs authentication.
				continue
			}
			t.Run(c.name+map[int]string{2: "/resp2", 3: "/resp3"}[proto], func(t *testing.T) {
				runActionCell(t, c, proto)
			})
		}
	}
}

func runActionCell(t *testing.T, c actionCell, proto int) {
	srv := &redisLike{}
	if c.srv != nil {
		c.srv(srv)
	}
	inj := &testInjector{command: c.fault}
	// Only the cells that end at ReplyWait get a short one, so a busy
	// machine cannot make a quick cell look slow.
	wait := 5 * time.Second
	if c.slow {
		wait = 300 * time.Millisecond
	}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{ReplyWait: wait})
	pre, preWant, saw, off := c.pre, c.preWant, c.saw, 0
	nulls := strings.NewReplacer("{null}", "$-1\r\n", "{nullarr}", resp.NullArray)
	if proto == 3 {
		pre, preWant, off = cmd("HELLO", "3")+pre, "%1\r\n+proto\r\n:3\r\n"+preWant, 1
		saw = strings.TrimSpace("HELLO " + saw)
		nulls = strings.NewReplacer("{null}", "_\r\n", "{nullarr}", resp.Null)
	}
	if pre != "" {
		h.send(pre)
		got := make([]byte, len(preWant))
		_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(h.rr.Reader(), got); err != nil || string(got) != preWant {
			t.Fatalf("set-up answered %q, %v; want %q", got, err, preWant)
		}
	}
	start := time.Now()
	h.send(c.send)
	if !c.closes {
		_ = h.client.(*net.TCPConn).CloseWrite()
	}
	if got, want := h.expectEOF(), nulls.Replace(c.want); got != want {
		t.Fatalf("client got %q, want %q", got, want)
	}
	if d := time.Since(start); c.slow != (d >= wait) {
		t.Fatalf("closed after %v (ReplyWait %v)", d, wait)
	}
	if err := h.wait(); !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
		t.Fatalf("HandleConn: %v, want %v", err, c.err)
	}
	toks := inj.tokens()
	if c.toks != 0 && len(toks)-off != c.toks {
		t.Fatalf("%d tokens, want %d", len(toks)-off, c.toks)
	}
	if o := toks[c.tok+off].out; o.Kind != c.out || o.NotApplied != c.na {
		t.Fatalf("outcome %+v, want kind %d not applied %v", o, c.out, c.na)
	}
	if c.out == OutcomePassthrough && toks[c.tok+off].out.Passthrough != resp.PassSubscribe {
		t.Fatalf("passthrough reason %q", toks[c.tok+off].out.Passthrough)
	}
	var names []string
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		names = srv.names()
		for i, n := range names {
			if substituteName.MatchString(n) {
				names[i] = "snag."
			}
		}
		if strings.Join(names, " ") == saw || time.Now().After(deadline) {
			break
		}
	}
	if got := strings.Join(names, " "); got != saw {
		t.Fatalf("server saw %q, want %q", got, saw)
	}
	if c.key != "" {
		if _, ok := srv.key(c.key); ok != c.exists {
			t.Fatalf("key %q exists: %v, want %v", c.key, ok, c.exists)
		}
	}
	renamed := false
	srv.mu.Lock()
	for _, argv := range srv.argvs {
		for _, a := range argv[1:] {
			renamed = renamed || bytes.Contains(a, []byte("\x00snag-miss:"))
		}
	}
	srv.mu.Unlock()
	if renamed != c.renamed {
		t.Fatalf("server received a renamed key: %v, want %v", renamed, c.renamed)
	}
}

func TestDelaySemantics(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	up := fakeServer(t, srv.serve)
	// timed sends req and returns the client's bytes up to want, and when
	// they were complete.
	timed := func(t *testing.T, h *harness, req, want string) time.Duration {
		t.Helper()
		start := time.Now()
		h.send(req)
		got := make([]byte, len(want))
		_ = h.client.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(h.rr.Reader(), got); err != nil || string(got) != want {
			t.Fatalf("client got %q, %v; want %q", got, err, want)
		}
		return time.Since(start)
	}
	t.Run("shrinks", func(t *testing.T) {
		// One of two contributing rules is removed 50ms in: the delay
		// ends at the remaining rule's 150ms.
		var first time.Time
		inj := &testInjector{
			command: faultOn("ping", &Fault{Delay: 5 * time.Second}),
			delayActive: func(*testTok) time.Duration {
				if first.IsZero() {
					first = time.Now()
				}
				if time.Since(first) < 50*time.Millisecond {
					return 5 * time.Second
				}
				return 150 * time.Millisecond
			},
		}
		h := newHarness(t, up, inj, Options{})
		if d := timed(t, h, cmd("PING"), repPong); d < 150*time.Millisecond || d > 2*time.Second {
			t.Fatalf("delay lasted %v", d)
		}
	})
	t.Run("never-extends", func(t *testing.T) {
		inj := &testInjector{
			command:     faultOn("ping", &Fault{Delay: 100 * time.Millisecond}),
			delayActive: func(*testTok) time.Duration { return time.Minute },
		}
		h := newHarness(t, up, inj, Options{})
		if d := timed(t, h, cmd("PING"), repPong); d < 100*time.Millisecond || d > time.Second {
			t.Fatalf("delay lasted %v", d)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		inj := &testInjector{command: faultOn("ping", &Fault{Delay: time.Minute})}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING"))
		waitFor(t, func() bool { return len(inj.tokens()) == 1 })
		start := time.Now()
		h.cancel()
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("cancel took %v", d)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("cancelled-before-error", func(t *testing.T) {
		// The connection ends during the delay: the injected error was
		// never sent, so the action is reported as not carried out.
		f := errFault("ERR", "injected")
		f.Delay = time.Minute
		inj := &testInjector{command: faultOn("ping", f)}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING"))
		waitFor(t, func() bool { return len(inj.tokens()) == 1 })
		h.cancel()
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed || !o.NotApplied {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("then-error", func(t *testing.T) {
		f := errFault("ERR", "injected")
		f.Delay = 100 * time.Millisecond
		inj := &testInjector{command: faultOn("get", f)}
		h := newHarness(t, up, inj, Options{})
		if d := timed(t, h, cmd("GET", "k"), repInjected); d < 100*time.Millisecond {
			t.Fatalf("answered after %v", d)
		}
		h.client.Close()
		_ = h.wait()
		if o := inj.outcome(0); o.Kind != OutcomeSwapped || o.Dur < 100*time.Millisecond {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("then-drop", func(t *testing.T) {
		inj := &testInjector{command: faultOn("incr", &Fault{Delay: 100 * time.Millisecond, Kind: rules.KindRedisDrop})}
		h := newHarness(t, up, inj, Options{})
		start := time.Now()
		h.send(cmd("INCR", "dropped"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if d := time.Since(start); d < 100*time.Millisecond {
			t.Fatalf("closed after %v", d)
		}
		_ = h.wait()
		if o := inj.outcome(0); o.Kind != OutcomeDropped {
			t.Fatalf("outcome %+v", o)
		}
		if _, ok := srv.key("dropped"); !ok {
			t.Fatal("the dropped command did not run")
		}
	})
	t.Run("pipeline-waits", func(t *testing.T) {
		// Commands pipelined after a delayed one wait behind it, and their
		// time includes the wait.
		inj := &testInjector{command: faultOn("ping", &Fault{Delay: 150 * time.Millisecond})}
		h := newHarness(t, up, inj, Options{})
		if d := timed(t, h, cmd("PING")+cmd("ECHO", "x"), repPong+"$1\r\nx\r\n"); d < 150*time.Millisecond {
			t.Fatalf("answered after %v", d)
		}
		h.client.Close()
		_ = h.wait()
		if o := inj.outcome(1); o.Kind != OutcomeReplied || o.Dur < 150*time.Millisecond {
			t.Fatalf("ECHO outcome %+v", o)
		}
	})
}

// TestProtocolErrorWait: after a client protocol error the replies still
// due are awaited for at most ReplyWait, and a client hang-up is passed
// to the server, which ends the wait when it closes.
func TestProtocolErrorWait(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	const bad = "*1\r\n+PING\r\n"
	wantErr := "client sent an invalid request (Protocol error: expected '$'); closing as Redis does"
	t.Run("never-answered", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{ReplyWait: 200 * time.Millisecond})
		start := time.Now()
		h.send(cmd("PING") + bad)
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
			t.Fatalf("closed after %v", d)
		}
		if err := h.wait(); err == nil || err.Error() != wantErr {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("client-hangs-up", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING") + bad)
		waitFor(t, func() bool { return len(inj.tokens()) == 1 })
		time.Sleep(20 * time.Millisecond)
		start := time.Now()
		h.client.Close()
		if err := h.wait(); err == nil || err.Error() != wantErr {
			t.Fatalf("HandleConn: %v", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("closed after %v", d)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed {
			t.Fatalf("outcome %+v", o)
		}
	})
}

// TestNonceAtFaultedDiscard: a duplicated substitute error landing on the
// DISCARD that stands in for a faulted DISCARD is a moved reply: the
// relay closes instead of swapping it.
func TestNonceAtFaultedDiscard(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	srv.extra = func(args [][]byte) (string, bool, bool) {
		if substituteName.Match(args[0]) {
			e := "-ERR unknown command '" + string(args[0]) + "', with args beginning with: \r\n"
			return e + e, true, true
		}
		return "", false, false
	}
	inj := &testInjector{command: func(c *resp.CommandInfo, _ []string) *Fault {
		if c.Name == "get" || c.Name == "discard" {
			return errInjected
		}
		return nil
	}}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("GET", "k") + cmd("DISCARD"))
	if got := h.expectEOF(); got != repInjected {
		t.Fatalf("client got %q", got)
	}
	if err := h.wait(); !errors.Is(err, errMismatch) {
		t.Fatalf("HandleConn: %v", err)
	}
	if o := inj.outcome(1); o.Kind != OutcomeClosed {
		t.Fatalf("DISCARD outcome %+v", o)
	}
}

// TestDropPendingAtProxyError: a redis_drop the relay never reached,
// because a proxy error ended the connection first, is not reported as
// carried out.
func TestDropPendingAtProxyError(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	srv.extra = func(args [][]byte) (string, bool, bool) {
		if substituteName.Match(args[0]) {
			return "-ERR something else\r\n", true, true
		}
		return "", false, false
	}
	inj := &testInjector{command: func(c *resp.CommandInfo, _ []string) *Fault {
		switch c.Name {
		case "get":
			return errInjected
		case "incr":
			return kindFault(rules.KindRedisDrop)
		}
		return nil
	}}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("GET", "k") + cmd("INCR", "n"))
	_ = h.expectEOF()
	if err := h.wait(); !errors.Is(err, errMismatch) {
		t.Fatalf("HandleConn: %v", err)
	}
	if o := inj.outcome(1); o.Kind != OutcomeClosed || !o.NotApplied {
		t.Fatalf("INCR outcome %+v, want closed and not applied", o)
	}
}
