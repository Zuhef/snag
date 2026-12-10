package redis

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// These tests drive the relay against the real server named by
// SNAG_TEST_REDIS_URL (scripts/redis-test-server.sh start) and skip
// without it.

type liveServer struct {
	host, user, pass string
}

func liveURL(t *testing.T) liveServer {
	t.Helper()
	raw := os.Getenv("SNAG_TEST_REDIS_URL")
	if raw == "" {
		t.Skip("SNAG_TEST_REDIS_URL not set; run scripts/redis-test-server.sh start")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "redis" || u.Host == "" {
		t.Fatal("SNAG_TEST_REDIS_URL must be redis://[user]:password@host:port/db")
	}
	ls := liveServer{host: u.Host, user: u.User.Username()}
	ls.pass, _ = u.User.Password()
	if ls.user == "" {
		ls.user = "default"
	}
	return ls
}

// liveRelay starts a relay in front of the live server and logs in
// through it with protocol version proto.
func liveRelay(t *testing.T, inj *testInjector, proto int) *harness {
	t.Helper()
	ls := liveURL(t)
	return liveRelayAs(t, inj, proto, ls.user, ls.pass)
}

// liveRelayAs is liveRelay logging in as user.
func liveRelayAs(t *testing.T, inj *testInjector, proto int, user, pass string) *harness {
	t.Helper()
	ls := liveURL(t)
	h := newHarness(t, ls.host, inj, Options{ReplyWait: liveReplyWait})
	if proto == 3 {
		h.send(cmd("HELLO", "3", "AUTH", user, pass))
		if r := h.reply(); !strings.HasPrefix(r, "%") {
			t.Fatalf("HELLO 3: %q", r)
		}
	} else {
		h.send(cmd("AUTH", user, pass))
		if r := h.reply(); r != "+OK\r\n" {
			t.Fatalf("AUTH: %q", r)
		}
	}
	return h
}

// liveReplyWait bounds the relay's waits for replies in live tests.
const liveReplyWait = 2 * time.Second

// liveNoDiscardUser creates an ACL user that may run every command but
// DISCARD, and returns its name and password.
func liveNoDiscardUser(t *testing.T) (string, string) {
	t.Helper()
	var b [8]byte
	_, _ = rand.Read(b[:])
	user, pass := "snag-relay-test-"+hex.EncodeToString(b[:4]), hex.EncodeToString(b[4:])
	d := liveDirect(t)
	if r := d.do("ACL", "SETUSER", user, "on", ">"+pass, "+@all", "-discard", "~*", "&*"); r != "+OK\r\n" {
		t.Fatalf("ACL SETUSER: %q", r)
	}
	t.Cleanup(func() { d.do("ACL", "DELUSER", user) })
	return user, pass
}

// checkOutcome fails unless token i ended with kind and notApplied.
func checkOutcome(t *testing.T, inj *testInjector, i int, kind OutcomeKind, notApplied bool) {
	t.Helper()
	if o := inj.outcome(i); o.Kind != kind || o.NotApplied != notApplied {
		t.Fatalf("token %d outcome %+v, want kind %d not applied %v", i, o, kind, notApplied)
	}
}

// direct is a RESP2 connection straight to the live server.
type direct struct {
	t  *testing.T
	c  net.Conn
	rr *resp.ReplyReader
}

func liveDirect(t *testing.T) *direct {
	t.Helper()
	ls := liveURL(t)
	c, err := net.DialTimeout("tcp", ls.host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	d := &direct{t: t, c: c, rr: resp.NewReplyReader(c)}
	if r := d.do("AUTH", ls.user, ls.pass); r != "+OK\r\n" {
		t.Fatalf("AUTH: %q", r)
	}
	return d
}

func (d *direct) do(args ...string) string {
	d.t.Helper()
	_ = d.c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := d.c.Write([]byte(cmd(args...))); err != nil {
		d.t.Fatal(err)
	}
	if _, err := d.rr.Next(); err != nil {
		d.t.Fatal(err)
	}
	var b strings.Builder
	if err := d.rr.Copy(&b); err != nil {
		d.t.Fatal(err)
	}
	return b.String()
}

// liveKey returns a key unique to this run.
func liveKey(t *testing.T, name string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	k := "snag-relay-test:" + name + ":" + hex.EncodeToString(b[:])
	d := liveDirect(t)
	t.Cleanup(func() { d.do("DEL", k) })
	return k
}

// expect reads one reply per want.
func (h *harness) expect(wants ...string) {
	h.t.Helper()
	for i, w := range wants {
		if got := h.reply(); got != w {
			h.t.Fatalf("reply %d = %q, want %q", i, got, w)
		}
	}
}

func nullBulk(proto int) string {
	if proto == 3 {
		return "_\r\n"
	}
	return "$-1\r\n"
}

func nullExec(proto int) string {
	if proto == 3 {
		return resp.Null
	}
	return resp.NullArray
}

// TestLiveSubstituteEchoesNonce checks the server names the unknown
// command in its error, which swap verification relies on.
func TestLiveSubstituteEchoesNonce(t *testing.T) {
	d := liveDirect(t)
	var n resp.Nonce
	_, _ = rand.Read(n[:])
	if _, err := d.c.Write(n.Command()); err != nil {
		t.Fatal(err)
	}
	rep, err := d.rr.Next()
	if err != nil || !rep.IsError() || !strings.Contains(string(rep.Text), "snag."+n.Hex()) {
		t.Fatalf("server answered %q, %v", rep.Text, err)
	}
}

// TestLiveStateActions covers the state x action table against the real
// server, in RESP2 and RESP3.
func TestLiveStateActions(t *testing.T) {
	checkLeaks(t)
	for _, proto := range []int{2, 3} {
		p := strconv.Itoa(proto)
		t.Run("normal-error-"+p, func(t *testing.T) {
			k := liveKey(t, "e")
			inj := &testInjector{command: faultOn("set", errFault("READONLY", "You can't write against a read only replica."))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SET", k, "1") + cmd("EXISTS", k))
			h.expect("-READONLY You can't write against a read only replica.\r\n", ":0\r\n")
		})
		t.Run("normal-miss-"+p, func(t *testing.T) {
			k := liveKey(t, "m")
			liveDirect(t).do("SET", k, "v")
			inj := &testInjector{command: faultOn("get", kindFault(rules.KindRedisMiss))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("GET", k) + cmd("DBSIZE"))
			h.expect(nullBulk(proto))
			_ = h.reply()
			if o := inj.outcome(1); o.Kind != OutcomeReplied || o.NotApplied {
				t.Fatalf("outcome %+v", o)
			}
			if r := liveDirect(t).do("SCAN", "0", "MATCH", "*snag-miss*", "COUNT", "1000"); !strings.HasSuffix(r, "*0\r\n") {
				t.Fatalf("miss key created: %q", r)
			}
		})
		t.Run("normal-watch-abort-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("EXEC") + cmd("PING"))
			h.expect(resp.ExecWithoutMulti, "+PONG\r\n")
			if o := inj.outcome(1); o.Kind != OutcomeSwapped || !o.NotApplied {
				t.Fatalf("outcome %+v", o)
			}
		})
		t.Run("normal-drop-"+p, func(t *testing.T) {
			k := liveKey(t, "d")
			inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("PING") + cmd("INCR", k))
			if got := h.expectEOF(); got != "+PONG\r\n" {
				t.Fatalf("client got %q", got)
			}
			if r := liveDirect(t).do("GET", k); r != "$1\r\n1\r\n" {
				t.Fatalf("INCR did not run: %q", r)
			}
		})
		t.Run("normal-terminate-"+p, func(t *testing.T) {
			k := liveKey(t, "t")
			inj := &testInjector{command: faultOn("set", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SET", k, "1"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
				t.Fatalf("SET ran: %q", r)
			}
		})
		t.Run("normal-terminate-pipelined-"+p, func(t *testing.T) {
			// A command forwarded before the terminated one in the same
			// read reaches the server and runs; its reply is lost.
			k := liveKey(t, "tp")
			inj := &testInjector{command: faultOn("get", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SET", k, "1") + cmd("GET", k))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeClosed, false)
			checkOutcome(t, inj, 2, OutcomeTerminated, false)
			liveEventually(t, k)
		})
		t.Run("guard-pipelined-"+p, func(t *testing.T) {
			k := liveKey(t, "gp")
			inj := &testInjector{}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SET", k, "1") + cmd("POST", "/"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			if err := h.wait(); err == nil || err.Error() != errGuard.Error() {
				t.Fatalf("HandleConn: %v", err)
			}
			checkOutcome(t, inj, 1, OutcomeClosed, false)
			liveEventually(t, k)
		})
		t.Run("multi-error-"+p, func(t *testing.T) {
			k := liveKey(t, "me")
			inj := &testInjector{command: faultOn("set", errFault("OOM", "command not allowed when used memory > 'maxmemory'."))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC") + cmd("EXISTS", k))
			h.expect("+OK\r\n", "-OOM command not allowed when used memory > 'maxmemory'.\r\n")
			if r := h.reply(); !strings.HasPrefix(r, "-EXECABORT") {
				t.Fatalf("EXEC: %q", r)
			}
			h.expect(":0\r\n")
		})
		t.Run("multi-miss-"+p, func(t *testing.T) {
			k := liveKey(t, "mm")
			liveDirect(t).do("SET", k, "v")
			inj := &testInjector{command: faultOn("get", kindFault(rules.KindRedisMiss))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("GET", k) + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n", "*1\r\n"+nullBulk(proto))
		})
		t.Run("multi-drop-"+p, func(t *testing.T) {
			k := liveKey(t, "md")
			inj := &testInjector{command: faultOn("set", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			if got := h.expectEOF(); got != "+OK\r\n" {
				t.Fatalf("client got %q", got)
			}
			time.Sleep(50 * time.Millisecond)
			if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
				t.Fatalf("queued command ran: %q", r)
			}
		})
		t.Run("exec-error-"+p, func(t *testing.T) {
			k, w := liveKey(t, "xe"), liveKey(t, "xew")
			inj := &testInjector{command: faultOn("exec", errFault("ERR", "injected"))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("WATCH", w) + cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC") + cmd("EXISTS", k))
			h.expect("+OK\r\n", "+OK\r\n", "+QUEUED\r\n", "-ERR injected\r\n", ":0\r\n")
			inj.setCommand(nil)
			h.send(cmd("EXEC"))
			h.expect(resp.ExecWithoutMulti)
			// The DISCARD substitute also unwatched w: a change to w no
			// longer aborts the next transaction.
			liveDirect(t).do("SET", w, "changed")
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n", "*1\r\n+OK\r\n")
		})
		t.Run("exec-watch-abort-"+p, func(t *testing.T) {
			k := liveKey(t, "xw")
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("WATCH", k) + cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC") + cmd("EXISTS", k))
			h.expect("+OK\r\n", "+OK\r\n", "+QUEUED\r\n", nullExec(proto), ":0\r\n")
			if o := inj.outcome(4); o.Kind != OutcomeSwapped || o.NotApplied {
				t.Fatalf("outcome %+v", o)
			}
		})
		t.Run("exec-watch-abort-refused-transaction-"+p, func(t *testing.T) {
			// The server would answer -EXECABORT for a transaction holding a
			// refused command; the relay keeps no transaction state, so the
			// client gets the WATCH-conflict null. Nothing runs either way.
			k := liveKey(t, "xr")
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k) + cmd("SET", k, "1") + cmd("EXEC") + cmd("EXISTS", k))
			h.expect("+OK\r\n", "-ERR wrong number of arguments for 'set' command\r\n", "+QUEUED\r\n", nullExec(proto), ":0\r\n")
			checkOutcome(t, inj, 4, OutcomeSwapped, false)
		})
		t.Run("exec-drop-"+p, func(t *testing.T) {
			k := liveKey(t, "xd")
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			if got := h.expectEOF(); got != "+OK\r\n+QUEUED\r\n" {
				t.Fatalf("client got %q", got)
			}
			if r := liveDirect(t).do("EXISTS", k); r != ":1\r\n" {
				t.Fatalf("transaction did not run: %q", r)
			}
		})
		t.Run("discard-error-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("discard", errFault("ERR", "injected"))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("PING") + cmd("DISCARD") + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n", "-ERR injected\r\n", resp.ExecWithoutMulti)
		})
		t.Run("multi-itself-error-"+p, func(t *testing.T) {
			k := liveKey(t, "mi")
			inj := &testInjector{command: faultOn("multi", errFault("NOPERM", "no"))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			h.expect("-NOPERM no\r\n", "+OK\r\n", resp.ExecWithoutMulti)
		})
		t.Run("trigger-error-"+p, func(t *testing.T) {
			inj := &testInjector{command: func(c *resp.CommandInfo, _ []string) *Fault {
				if c.Passthrough != "" || c.Name == "ping" {
					return errFault("ERR", "injected")
				}
				return nil
			}}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SUBSCRIBE", "ch") + cmd("PING"))
			h.expect("-ERR injected\r\n", "-ERR injected\r\n")
		})
		t.Run("trigger-replconf-ack-"+p, func(t *testing.T) {
			inj := &testInjector{}
			h := liveRelay(t, inj, proto)
			h.send(cmd("REPLCONF", "ACK", "1") + cmd("PING"))
			h.expect("+PONG\r\n")
			if o := inj.outcome(1); o.Kind != OutcomePassthrough || o.Passthrough != resp.PassReplication {
				t.Fatalf("outcome %+v", o)
			}
			if n := len(inj.tokens()); n != 2 {
				t.Fatalf("%d tokens", n)
			}
		})
		t.Run("exec-watch-abort-protocol-unknown-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("HELLO", "3") + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n")
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			if err := h.wait(); err != errProtocolUnknown {
				t.Fatalf("HandleConn: %v", err)
			}
		})
		t.Run("blocking-miss-xread-timeout-"+p, func(t *testing.T) {
			k := liveKey(t, "xr")
			liveDirect(t).do("XADD", k, "*", "f", "v")
			inj := &testInjector{command: faultOn("xread", kindFault(rules.KindRedisMiss))}
			h := liveRelay(t, inj, proto)
			start := time.Now()
			h.send(cmd("XREAD", "BLOCK", "200", "STREAMS", k, "0"))
			h.expect(map[int]string{2: "*-1\r\n", 3: "_\r\n"}[proto])
			if d := time.Since(start); d < 150*time.Millisecond {
				t.Fatalf("returned after %v", d)
			}
		})
		t.Run("unauthenticated-error-miss-"+p, func(t *testing.T) {
			ls := liveURL(t)
			inj := &testInjector{command: func(c *resp.CommandInfo, _ []string) *Fault {
				switch c.Name {
				case "get":
					return kindFault(rules.KindRedisMiss)
				case "set":
					return errFault("ERR", "injected")
				}
				return nil
			}}
			h := newHarness(t, ls.host, inj, Options{})
			h.send(cmd("SET", "k", "v") + cmd("GET", "k"))
			h.expect("-ERR injected\r\n")
			if r := h.reply(); !strings.HasPrefix(r, "-NOAUTH") {
				t.Fatalf("GET before AUTH: %q", r)
			}
		})
		t.Run("normal-delay-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("ping", &Fault{Delay: 100 * time.Millisecond})}
			h := liveRelay(t, inj, proto)
			start := time.Now()
			h.send(cmd("PING") + cmd("ECHO", "x"))
			h.expect("+PONG\r\n", "$1\r\nx\r\n")
			if d := time.Since(start); d < 100*time.Millisecond {
				t.Fatalf("answered after %v", d)
			}
			h.client.Close()
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeReplied, false)
			if o := inj.outcome(2); o.Dur < 100*time.Millisecond {
				t.Fatalf("ECHO outcome %+v", o)
			}
		})
		t.Run("unauthenticated-actions-"+p, func(t *testing.T) {
			// A connection that has not authenticated speaks RESP2 until
			// HELLO with AUTH, so this row is the same for both versions.
			ls := liveURL(t)
			for _, tc := range []struct {
				name, send, want string
				f                *Fault
				closes           bool
				out              OutcomeKind
				na               bool
			}{
				{"watch-abort", cmd("EXEC"), "-EXECABORT Transaction discarded because of: NOAUTH Authentication required.\r\n", kindFault(rules.KindRedisWatchAbort), false, OutcomeSwapped, true},
				{"error-on-exec", cmd("EXEC"), "-ERR injected\r\n", errFault("ERR", "injected"), false, OutcomeSwapped, false},
				{"drop", cmd("INCR", "k"), "", kindFault(rules.KindRedisDrop), true, OutcomeDropped, false},
				{"terminate", cmd("INCR", "k"), "", kindFault(rules.KindRedisTerminate), true, OutcomeTerminated, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault { return tc.f }}
					h := newHarness(t, ls.host, inj, Options{})
					h.send(tc.send)
					if tc.closes {
						if got := h.expectEOF(); got != tc.want {
							t.Fatalf("client got %q", got)
						}
						_ = h.wait()
					} else {
						h.expect(tc.want)
						h.client.Close()
						_ = h.wait()
					}
					checkOutcome(t, inj, 0, tc.out, tc.na)
				})
			}
		})
		t.Run("multi-watch-abort-na-"+p, func(t *testing.T) {
			k := liveKey(t, "mw")
			inj := &testInjector{command: faultOn("set", kindFault(rules.KindRedisWatchAbort))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n", "*1\r\n+OK\r\n")
			checkOutcome(t, inj, 2, OutcomeReplied, true)
		})
		t.Run("multi-terminate-"+p, func(t *testing.T) {
			k := liveKey(t, "mt")
			inj := &testInjector{command: faultOn("set", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI"))
			h.expect("+OK\r\n")
			h.send(cmd("SET", k, "1") + cmd("EXEC"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 2, OutcomeTerminated, false)
			time.Sleep(50 * time.Millisecond)
			if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
				t.Fatalf("queued command ran: %q", r)
			}
		})
		t.Run("exec-miss-na-"+p, func(t *testing.T) {
			k := liveKey(t, "xm")
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisMiss))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
			h.expect("+OK\r\n", "+QUEUED\r\n", "*1\r\n+OK\r\n")
			checkOutcome(t, inj, 3, OutcomeReplied, true)
		})
		t.Run("exec-terminate-"+p, func(t *testing.T) {
			k := liveKey(t, "xt")
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("MULTI") + cmd("SET", k, "1"))
			h.expect("+OK\r\n", "+QUEUED\r\n")
			h.send(cmd("EXEC"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 3, OutcomeTerminated, false)
			time.Sleep(50 * time.Millisecond)
			if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
				t.Fatalf("transaction ran: %q", r)
			}
		})
		for _, tc := range []struct {
			name string
			f    *Fault
		}{
			{"miss-na", kindFault(rules.KindRedisMiss)},
			{"watch-abort-na", kindFault(rules.KindRedisWatchAbort)},
		} {
			t.Run("discard-"+tc.name+"-"+p, func(t *testing.T) {
				inj := &testInjector{command: faultOn("discard", tc.f)}
				h := liveRelay(t, inj, proto)
				h.send(cmd("MULTI") + cmd("DISCARD") + cmd("EXEC"))
				h.expect("+OK\r\n", "+OK\r\n", resp.ExecWithoutMulti)
				checkOutcome(t, inj, 2, OutcomeReplied, true)
			})
			t.Run("multi-itself-"+tc.name+"-"+p, func(t *testing.T) {
				inj := &testInjector{command: faultOn("multi", tc.f)}
				h := liveRelay(t, inj, proto)
				h.send(cmd("MULTI") + cmd("EXEC"))
				h.expect("+OK\r\n", "*0\r\n")
				checkOutcome(t, inj, 1, OutcomeReplied, true)
			})
		}
		for _, tc := range []struct {
			name, cmd string
			kind      rules.ActionKind
			out       OutcomeKind
		}{
			{"discard-drop", "discard", rules.KindRedisDrop, OutcomeDropped},
			{"discard-terminate", "discard", rules.KindRedisTerminate, OutcomeTerminated},
			{"multi-itself-drop", "multi", rules.KindRedisDrop, OutcomeDropped},
			{"multi-itself-terminate", "multi", rules.KindRedisTerminate, OutcomeTerminated},
		} {
			t.Run(tc.name+"-"+p, func(t *testing.T) {
				inj := &testInjector{command: faultOn(tc.cmd, kindFault(tc.kind))}
				h := liveRelay(t, inj, proto)
				want, tok := "", 1
				if tc.cmd == "discard" {
					h.send(cmd("MULTI"))
					h.expect("+OK\r\n")
					tok = 2
				}
				h.send(cmd(strings.ToUpper(tc.cmd)))
				if got := h.expectEOF(); got != want {
					t.Fatalf("client got %q", got)
				}
				_ = h.wait()
				checkOutcome(t, inj, tok, tc.out, false)
			})
		}
		subReply := map[int]string{2: "*3\r\n", 3: ">3\r\n"}[proto] + "$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n"
		for _, tc := range []struct {
			name string
			kind rules.ActionKind
		}{
			{"miss", rules.KindRedisMiss},
			{"watch-abort", rules.KindRedisWatchAbort},
			{"drop", rules.KindRedisDrop},
		} {
			t.Run("trigger-"+tc.name+"-na-"+p, func(t *testing.T) {
				inj := &testInjector{command: faultOn("subscribe", kindFault(tc.kind))}
				h := liveRelay(t, inj, proto)
				h.send(cmd("SUBSCRIBE", "ch"))
				h.expect(subReply)
				h.client.Close()
				_ = h.wait()
				checkOutcome(t, inj, 1, OutcomePassthrough, true)
			})
		}
		t.Run("trigger-terminate-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("subscribe", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SUBSCRIBE", "ch"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeTerminated, false)
		})
		t.Run("after-trigger-"+p, func(t *testing.T) {
			inj := &testInjector{command: faultOn("ping", errFault("ERR", "injected"))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("SUBSCRIBE", "ch") + cmd("PING"))
			h.expect(subReply, map[int]string{2: "*2\r\n$4\r\npong\r\n$0\r\n\r\n", 3: "+PONG\r\n"}[proto])
			if n := len(inj.tokens()); n != 2 {
				t.Fatalf("%d tokens", n)
			}
		})
		t.Run("blocking-error-"+p, func(t *testing.T) {
			k := liveKey(t, "be")
			inj := &testInjector{command: faultOn("blpop", errFault("ERR", "injected"))}
			h := liveRelay(t, inj, proto)
			start := time.Now()
			h.send(cmd("BLPOP", k, "0") + cmd("PING"))
			h.expect("-ERR injected\r\n", "+PONG\r\n")
			if d := time.Since(start); d > time.Second {
				t.Fatalf("answered after %v", d)
			}
		})
		t.Run("blocking-miss-na-"+p, func(t *testing.T) {
			k := liveKey(t, "bm")
			liveDirect(t).do("XADD", k, "1-1", "f", "v")
			inj := &testInjector{command: func(c *resp.CommandInfo, _ []string) *Fault {
				if c.Name == "blpop" || c.Name == "xread" {
					return kindFault(rules.KindRedisMiss)
				}
				return nil
			}}
			h := liveRelay(t, inj, proto)
			// BLPOP is a write; XREAD BLOCK 0 would block forever on a
			// missing key: both reach the server untouched.
			h.send(cmd("RPUSH", k+":l", "x") + cmd("BLPOP", k+":l", "1") + cmd("DEL", k+":l") + cmd("XREAD", "BLOCK", "0", "STREAMS", k, "0"))
			h.expect(":1\r\n")
			if r := h.reply(); !strings.Contains(r, "\r\nx\r\n") {
				t.Fatalf("BLPOP: %q", r)
			}
			_ = h.reply()
			if r := h.reply(); !strings.Contains(r, "1-1") {
				t.Fatalf("XREAD: %q", r)
			}
			checkOutcome(t, inj, 2, OutcomeReplied, true)
			checkOutcome(t, inj, 4, OutcomeReplied, true)
		})
		t.Run("blocking-drop-"+p, func(t *testing.T) {
			k := liveKey(t, "bd")
			inj := &testInjector{command: faultOn("blpop", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			start := time.Now()
			h.send(cmd("BLPOP", k, "0"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			if d := time.Since(start); d < liveReplyWait-100*time.Millisecond {
				t.Fatalf("closed after %v", d)
			}
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeDropped, false)
		})
		t.Run("blocking-terminate-"+p, func(t *testing.T) {
			k := liveKey(t, "bt")
			inj := &testInjector{command: faultOn("blpop", kindFault(rules.KindRedisTerminate))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("BLPOP", k, "0"))
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeTerminated, false)
		})
		t.Run("discard-refused-"+p, func(t *testing.T) {
			// For a user who may not run DISCARD, the server keeps MULTI
			// open when the substitute is refused: the relay closes
			// rather than tell the client the transaction is over.
			user, pass := liveNoDiscardUser(t)
			for _, f := range []*Fault{kindFault(rules.KindRedisWatchAbort), errFault("ERR", "injected")} {
				k := liveKey(t, "dr")
				inj := &testInjector{command: faultOn("exec", f)}
				h := liveRelayAs(t, inj, proto, user, pass)
				h.send(cmd("MULTI") + cmd("SET", k, "1") + cmd("EXEC"))
				h.expect("+OK\r\n", "+QUEUED\r\n")
				if got := h.expectEOF(); got != "" {
					t.Fatalf("%s: client got %q", f.Kind, got)
				}
				if err := h.wait(); !errors.Is(err, errMismatch) {
					t.Fatalf("%s: HandleConn: %v", f.Kind, err)
				}
				checkOutcome(t, inj, 3, OutcomeClosed, f.Kind == rules.KindRedisWatchAbort)
				time.Sleep(50 * time.Millisecond)
				if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
					t.Fatalf("transaction ran: %q", r)
				}
			}
			// On the client's own DISCARD the refusal leaves the server as
			// it would have been: the injected error replaces NOPERM.
			inj := &testInjector{command: faultOn("discard", errFault("ERR", "injected"))}
			h := liveRelayAs(t, inj, proto, user, pass)
			h.send(cmd("MULTI") + cmd("DISCARD") + cmd("EXEC"))
			h.expect("+OK\r\n", "-ERR injected\r\n", "-EXECABORT Transaction discarded because of previous errors.\r\n")
		})
	}
}

// TestLiveHalfClose: a client that stops sending right after a bad
// request or a dropped command gets what the server answers a half-closed
// stream: the replies before it, then the error line or the close.
func TestLiveHalfClose(t *testing.T) {
	checkLeaks(t)
	for _, proto := range []int{2, 3} {
		p := strconv.Itoa(proto)
		t.Run("protocol-error-"+p, func(t *testing.T) {
			inj := &testInjector{}
			h := liveRelay(t, inj, proto)
			h.send(cmd("PING") + cmd("ECHO", "x") + "*1\r\n+PING\r\n")
			h.client.(*net.TCPConn).CloseWrite()
			if got, want := h.expectEOF(), "+PONG\r\n$1\r\nx\r\n-ERR Protocol error: expected '$'\r\n"; got != want {
				t.Fatalf("client got %q, want %q", got, want)
			}
			if err := h.wait(); err == nil {
				t.Fatal("HandleConn: no error")
			}
		})
		t.Run("late-protocol-error-"+p, func(t *testing.T) {
			// Part of the bad command has reached the server already.
			k := liveKey(t, "hl")
			big := strings.Repeat("x", 70<<10)
			inj := &testInjector{}
			h := liveRelay(t, inj, proto)
			h.send(cmd("PING") + "*3\r\n$3\r\nSET\r\n$" + strconv.Itoa(len(k)) + "\r\n" + k + "\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big + "!!")
			h.client.(*net.TCPConn).CloseWrite()
			if got, want := h.expectEOF(), "+PONG\r\n-ERR Protocol error: expected CRLF\r\n"; got != want {
				t.Fatalf("client got %q, want %q", got, want)
			}
			if err := h.wait(); err == nil {
				t.Fatal("HandleConn: no error")
			}
			checkOutcome(t, inj, 2, OutcomeClosed, false)
			if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
				t.Fatalf("SET ran: %q", r)
			}
		})
		// A decided request cut short past the window by a bad length or
		// by the end of the stream gets no reply of its own and nothing
		// standing in for it reaches the server.
		for _, tc := range []struct {
			name  string
			fault *Fault
		}{
			{"error", errFault("ERR", "boom")},
			{"drop", kindFault(rules.KindRedisDrop)},
		} {
			for _, end := range []struct{ name, tail, line string }{
				{"bad-length", "\r\n$abc\r\n", "-ERR Protocol error: invalid bulk length\r\n"},
				{"eof", "", ""},
			} {
				t.Run("cut-"+tc.name+"-"+end.name+"-"+p, func(t *testing.T) {
					k := liveKey(t, "hc")
					big := strings.Repeat("v", 100000)
					inj := &testInjector{command: faultOn("set", tc.fault)}
					h := liveRelay(t, inj, proto)
					h.send(cmd("PING") + "*4\r\n$3\r\nSET\r\n$" + strconv.Itoa(len(k)) + "\r\n" + k + "\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big + end.tail)
					time.Sleep(100 * time.Millisecond)
					h.client.(*net.TCPConn).CloseWrite()
					if got, want := h.expectEOF(), "+PONG\r\n"+end.line; got != want {
						t.Fatalf("client got %q, want %q", got, want)
					}
					if err := h.wait(); (err == nil) != (end.line == "") {
						t.Fatalf("HandleConn: %v", err)
					}
					checkOutcome(t, inj, 1, OutcomeReplied, false)
					checkOutcome(t, inj, 2, OutcomeClosed, true)
					if r := liveDirect(t).do("EXISTS", k); r != ":0\r\n" {
						t.Fatalf("SET ran: %q", r)
					}
				})
			}
		}
		t.Run("cut-before-forwarding-"+p, func(t *testing.T) {
			// Nothing of the unfinished request went upstream: the replies
			// due still arrive, as from the server.
			for range 5 {
				inj := &testInjector{}
				h := liveRelay(t, inj, proto)
				h.send(cmd("PING") + cmd("ECHO", "x") + "*2\r\n$3\r\nGET\r\n$1\r\nk")
				h.client.(*net.TCPConn).CloseWrite()
				if got, want := h.expectEOF(), "+PONG\r\n$1\r\nx\r\n"; got != want {
					t.Fatalf("client got %q, want %q", got, want)
				}
				if err := h.wait(); err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
				checkOutcome(t, inj, 1, OutcomeReplied, false)
				checkOutcome(t, inj, 2, OutcomeReplied, false)
			}
		})
		t.Run("drop-"+p, func(t *testing.T) {
			k := liveKey(t, "hd")
			inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			h.send(cmd("PING") + cmd("INCR", k) + cmd("PING"))
			h.client.(*net.TCPConn).CloseWrite()
			if got := h.expectEOF(); got != "+PONG\r\n" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			checkOutcome(t, inj, 2, OutcomeDropped, false)
			if r := liveDirect(t).do("GET", k); r != "$1\r\n1\r\n" {
				t.Fatalf("INCR did not run: %q", r)
			}
		})
		t.Run("blocking-drop-"+p, func(t *testing.T) {
			// The server ends a blocked command on the half-close passed
			// on, so the wait ends without its reply.
			k := liveKey(t, "hb")
			inj := &testInjector{command: faultOn("blpop", kindFault(rules.KindRedisDrop))}
			h := liveRelay(t, inj, proto)
			start := time.Now()
			h.send(cmd("BLPOP", k, "0"))
			h.client.(*net.TCPConn).CloseWrite()
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			if d := time.Since(start); d > liveReplyWait {
				t.Fatalf("closed after %v", d)
			}
			_ = h.wait()
			checkOutcome(t, inj, 1, OutcomeDropped, false)
		})
	}
}

// liveEventually waits until k exists on the server, which may run a
// command after the relay closed.
func liveEventually(t *testing.T, k string) {
	t.Helper()
	d := liveDirect(t)
	deadline := time.Now().Add(5 * time.Second)
	for d.do("EXISTS", k) != ":1\r\n" {
		if time.Now().After(deadline) {
			t.Fatalf("%s was not set", k)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestLivePipeline pipelines 1000 commands with every 7th faulted.
func TestLivePipeline(t *testing.T) {
	checkLeaks(t)
	k := liveKey(t, "p")
	inj := &testInjector{command: func(_ *resp.CommandInfo, keys []string) *Fault {
		if len(keys) == 1 && strings.HasSuffix(keys[0], ":7") {
			return errFault("ERR", "injected")
		}
		return nil
	}}
	h := liveRelay(t, inj, 2)
	var b strings.Builder
	for i := range 1000 {
		suffix := ""
		if i%7 == 0 {
			suffix = ":7"
		}
		b.WriteString(cmd("INCR", k+suffix))
	}
	h.send(b.String())
	n := 0
	for i := range 1000 {
		r := h.reply()
		if i%7 == 0 {
			if r != "-ERR injected\r\n" {
				t.Fatalf("reply %d = %q", i, r)
			}
			continue
		}
		n++
		if r != ":"+strconv.Itoa(n)+"\r\n" {
			t.Fatalf("reply %d = %q, want :%d", i, r, n)
		}
	}
	if r := liveDirect(t).do("EXISTS", k+":7"); r != ":0\r\n" {
		t.Fatalf("a faulted INCR ran: %q", r)
	}
}

// TestLiveInline relays an inline request and the rest of the connection
// uninspected.
func TestLiveInline(t *testing.T) {
	checkLeaks(t)
	ls := liveURL(t)
	inj := &testInjector{}
	h := newHarness(t, ls.host, inj, Options{})
	h.send("AUTH " + ls.user + " " + ls.pass + "\r\nPING\r\n" + cmd("ECHO", "x"))
	h.expect("+OK\r\n", "+PONG\r\n", "$1\r\nx\r\n")
	if n := len(inj.tokens()); n != 1 || inj.tokens()[0].name != resp.PassInline {
		t.Fatalf("tokens %+v", inj.tokens())
	}
}
