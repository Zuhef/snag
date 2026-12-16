//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// The tests in this file run the snag binary in front of the real server
// named by SNAG_TEST_REDIS_URL (scripts/redis-test-server.sh start prints
// one) and skip without it. Proxied and direct connections select database
// redisTestDB and use keys under a per-test prefix, so they do not disturb
// other tests sharing the server.

// redisTestDB is the database the tests below write to.
const redisTestDB = "13"

// redisIO bounds every read and write of the test clients.
const redisIO = 10 * time.Second

// TestUnknownCommandEchoesName checks that the server names the unknown
// substitute command in its error, before AUTH, in RESP2 and RESP3 and
// inside MULTI, which every redis_error swap relies on. Every test that
// uses the server makes the same check once through redisFromEnv; this
// test reports it on its own.
func TestUnknownCommandEchoesName(t *testing.T) {
	srv := redisFromEnv(t)
	if err := checkUnknownEcho(srv); err != nil {
		t.Fatal(err)
	}
}

// TestRedisStateActionTable runs each cell of the connection state x action
// table against the real server, in RESP2 and RESP3, and checks what the
// client receives and what the server holds afterwards.
func TestRedisStateActionTable(t *testing.T) {
	e := startRedisSnag(t, "", "")
	readonly := "-READONLY You can't write against a read only replica.\r\n"
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			t.Run("normal/error", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k := e.key(t, "k")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k))
				before := dbsize(t, d)
				c.expect(readonly, "SET", k, "v")
				c.expect("+PONG\r\n", "PING")
				wantExists(t, d, k, 0)
				if after := dbsize(t, d); after != before {
					t.Errorf("DBSIZE went from %d to %d: the faulted SET ran", before, after)
				}
			})
			t.Run("normal/miss", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k := e.key(t, "k")
				d.expect("+OK\r\n", "SET", k, "v")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_key: %q}, actions: [redis_miss]}`, k))
				c.expect(nullBulk(proto), "GET", k)
				c.expect(":0\r\n", "EXISTS", k)
				c.expect(":-2\r\n", "TTL", k)
				c.expect("+none\r\n", "TYPE", k)
				d.expect("$1\r\nv\r\n", "GET", k)
				wantNoMissKeys(t, d)
			})
			t.Run("normal/watch_abort", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, proto)
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
				since := e.lastSeq(t)
				c.expect(d.do("EXEC"), "EXEC")
				c.expect("+PONG\r\n", "PING")
				ev := e.terminal(t, since, "exec")
				if ev.Kind != client.KindPass || len(ev.Applied) != 0 {
					t.Errorf("EXEC without MULTI: event %s %+v, want pass with nothing applied", ev.Kind, ev.Applied)
				}
			})
			t.Run("normal/drop", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k := e.key(t, "k")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: incr, redis_key: %q}, actions: [redis_drop]}`, k))
				since := e.lastSeq(t)
				c.write(respCmd("PING") + respCmd("INCR", k))
				c.endsAfter(t, "+PONG\r\n")
				d.expect("$1\r\n1\r\n", "GET", k)
				ev := e.terminal(t, since, "incr")
				if ev.Kind != client.KindFault || ev.Action != "redis_drop" || ev.Redis == nil || ev.Redis.Reply != "dropped" {
					t.Errorf("dropped INCR: event %s", evJSON(ev))
				}
			})
			t.Run("normal/terminate", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k1, k2 := e.key(t, "k1"), e.key(t, "k2")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [redis_terminate]}`, k2))
				c.write(respCmd("INCR", k1) + respCmd("SET", k2, "v"))
				c.endsAfterSome(t, ":1\r\n")
				waitFor(t, "the INCR forwarded before the terminate to run", func() bool { return d.do("GET", k1) == "$1\r\n1\r\n" })
				wantExists(t, d, k2, 0)
			})

			// A connection that has not sent AUTH cannot switch to RESP3,
			// so this row runs in RESP2 only.
			if proto == 2 {
				t.Run("unauthenticated/error", func(t *testing.T) {
					c, d, raw := e.anon(t), e.direct(t, 2), e.rawDirect(t)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k))
					c.expect(readonly, "SET", k, "v")
					c.expect(raw.do("PING"), "PING")
					wantExists(t, d, k, 0)
				})
				t.Run("unauthenticated/miss", func(t *testing.T) {
					c, raw := e.anon(t), e.rawDirect(t)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_key: %q}, actions: [redis_miss]}`, k))
					c.expect(raw.do("GET", k), "GET", k)
				})
				t.Run("unauthenticated/watch_abort", func(t *testing.T) {
					c, raw := e.anon(t), e.rawDirect(t)
					e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
					c.expect(raw.do("EXEC"), "EXEC")
					c.expect(raw.do("PING"), "PING")
				})
				t.Run("unauthenticated/drop", func(t *testing.T) {
					c, d := e.anon(t), e.direct(t, 2)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: incr, redis_key: %q}, actions: [redis_drop]}`, k))
					c.send("INCR", k)
					c.endsAfter(t)
					wantExists(t, d, k, 0)
				})
				t.Run("unauthenticated/terminate", func(t *testing.T) {
					c, d := e.anon(t), e.direct(t, 2)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [redis_terminate]}`, k))
					c.send("SET", k, "v")
					c.endsAfter(t)
					wantExists(t, d, k, 0)
				})
			}

			t.Run("multi/error", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				k := e.key(t, "k")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k))
				before := dbsize(t, d)
				c.expect("+OK\r\n", "MULTI")
				wantInMulti(t, d, id, true)
				c.expect(readonly, "SET", k, "v")
				c.expect("-EXECABORT Transaction discarded because of previous errors.\r\n", "EXEC")
				wantInMulti(t, d, id, false)
				wantExists(t, d, k, 0)
				if after := dbsize(t, d); after != before {
					t.Errorf("DBSIZE went from %d to %d", before, after)
				}
			})
			t.Run("multi/miss", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k := e.key(t, "k")
				d.expect("+OK\r\n", "SET", k, "v")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [redis_miss]}`, k))
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "GET", k)
				c.expect("*1\r\n"+nullBulk(proto), "EXEC")
				d.expect("$1\r\nv\r\n", "GET", k)
				wantNoMissKeys(t, d)
			})
			for _, a := range []string{"drop", "terminate"} {
				t.Run("multi/"+a, func(t *testing.T) {
					c, d := e.dial(t, proto), e.direct(t, 2)
					id := clientID(t, c)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [redis_%s]}`, k, a))
					c.expect("+OK\r\n", "MULTI")
					wantInMulti(t, d, id, true)
					c.send("SET", k, "v")
					c.endsAfter(t)
					wantGone(t, d, id)
					wantExists(t, d, k, 0)
				})
			}

			t.Run("exec/error", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				k := e.key(t, "k")
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [{redis_error: {code: TRYAGAIN, message: "injected at exec"}}]}`)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "SET", k, "v")
				c.expect("-TRYAGAIN injected at exec\r\n", "EXEC")
				wantInMulti(t, d, id, false)
				c.expect("+PONG\r\n", "PING")
				wantExists(t, d, k, 0)
			})
			t.Run("exec/watch_abort", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				k := e.key(t, "k")
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
				since, before := e.lastSeq(t), dbsize(t, d)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "SET", k, "v")
				c.expect(nullArray(proto), "EXEC")
				wantInMulti(t, d, id, false)
				c.expect("+PONG\r\n", "PING")
				wantExists(t, d, k, 0)
				if after := dbsize(t, d); after != before {
					t.Errorf("DBSIZE went from %d to %d", before, after)
				}
				ev := e.terminal(t, since, "exec")
				if ev.Kind != client.KindFault || ev.Action != "redis_watch_abort" || ev.Redis == nil || ev.Redis.Reply != "watch_abort" {
					t.Errorf("aborted EXEC: event %s", evJSON(ev))
				}
			})
			t.Run("exec/drop", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k := e.key(t, "k")
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [redis_drop]}`)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "SET", k, "v")
				c.send("EXEC")
				c.endsAfter(t)
				d.expect("$1\r\nv\r\n", "GET", k)
			})
			t.Run("exec/terminate", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				k := e.key(t, "k")
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: exec}, actions: [redis_terminate]}`)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "SET", k, "v")
				c.send("EXEC")
				c.endsAfter(t)
				wantGone(t, d, id)
				wantExists(t, d, k, 0)
			})

			t.Run("discard/error", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				k1, k2 := e.key(t, "k1"), e.key(t, "k2")
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: discard}, actions: [{redis_error: {code: ERR, message: "injected at discard"}}]}`)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "SET", k1, "v")
				c.expect("-ERR injected at discard\r\n", "DISCARD")
				wantInMulti(t, d, id, false)
				c.expect("+OK\r\n", "SET", k2, "v")
				wantExists(t, d, k1, 0)
				wantExists(t, d, k2, 1)
			})
			for _, a := range []string{"drop", "terminate"} {
				t.Run("discard/"+a, func(t *testing.T) {
					c, d := e.dial(t, proto), e.direct(t, 2)
					id := clientID(t, c)
					k := e.key(t, "k")
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: discard}, actions: [redis_%s]}`, a))
					c.expect("+OK\r\n", "MULTI")
					c.expect("+QUEUED\r\n", "SET", k, "v")
					c.send("DISCARD")
					c.endsAfter(t)
					wantGone(t, d, id)
					wantExists(t, d, k, 0)
				})
			}

			t.Run("multi itself/error", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: multi}, actions: [{redis_error: {code: NOPERM, message: "injected at multi"}}]}`)
				// A user whose ACL denies MULTI gets the same: the server's
				// NOPERM, then the commands after it run one by one.
				pw := make([]byte, 16)
				if _, err := rand.Read(pw); err != nil {
					t.Fatal(err)
				}
				user, pass := fmt.Sprintf("snag-nomulti-%d-%d", os.Getpid(), keySeq.Add(1)), hex.EncodeToString(pw)
				d.expect("+OK\r\n", "ACL", "SETUSER", user, "reset", "on", ">"+pass, "+@all", "-multi", "~snag-it:*")
				t.Cleanup(func() { d.do("ACL", "DELUSER", user) })
				acl := dialRESP(t, e.srv.addr)
				acl.expect("+OK\r\n", "AUTH", user, pass)
				if proto == 3 {
					if got := acl.do("HELLO", "3"); !strings.HasPrefix(got, "%") {
						t.Fatalf("HELLO 3: %q", got)
					}
				}
				acl.expect("+OK\r\n", "SELECT", redisTestDB)
				for _, s := range []struct {
					c     *respConn
					multi string
				}{{c, "-NOPERM injected at multi\r\n"}, {acl, "-NOPERM this user has no permissions to run the 'multi' command\r\n"}} {
					id := clientID(t, s.c)
					k := e.key(t, "k")
					s.c.expect(s.multi, "MULTI")
					wantInMulti(t, d, id, false)
					s.c.expect("+OK\r\n", "SET", k, "v")
					s.c.expect("-ERR EXEC without MULTI\r\n", "EXEC")
					wantInMulti(t, d, id, false)
					wantExists(t, d, k, 1)
				}
			})
			for _, a := range []string{"drop", "terminate"} {
				t.Run("multi itself/"+a, func(t *testing.T) {
					c, d := e.dial(t, proto), e.direct(t, 2)
					id := clientID(t, c)
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: multi}, actions: [redis_%s]}`, a))
					c.send("MULTI")
					c.endsAfter(t)
					wantGone(t, d, id)
				})
			}

			t.Run("trigger/error", func(t *testing.T) {
				c := e.dial(t, proto)
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: subscribe}, actions: [{redis_error: {code: ERR, message: "injected at subscribe"}}]}`)
				since := e.lastSeq(t)
				c.expect("-ERR injected at subscribe\r\n", "SUBSCRIBE", "snag-it-ch")
				// Not subscribed and still inspected: the rule fires again.
				c.expect("+PONG\r\n", "PING")
				c.expect("-ERR injected at subscribe\r\n", "SUBSCRIBE", "snag-it-ch")
				if ev := e.terminal(t, since, "ping"); ev.Redis != nil && ev.Redis.Passthrough != "" {
					t.Errorf("PING after a faulted SUBSCRIBE: passthrough %q", ev.Redis.Passthrough)
				}
			})
			for _, a := range []string{"miss", "drop"} {
				t.Run("trigger/"+a, func(t *testing.T) {
					c, d := e.dial(t, proto), e.direct(t, proto)
					// A glob, since a literal subscribe is refused for redis_miss.
					e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: "subscrib?"}, actions: [redis_%s]}`, a))
					since := e.lastSeq(t)
					c.expect(d.do("SUBSCRIBE", "snag-it-ch"), "SUBSCRIBE", "snag-it-ch")
					ev := e.terminal(t, since, "subscribe")
					if ev.Kind != client.KindPass || ev.Redis == nil || ev.Redis.Passthrough != "subscribe" {
						t.Errorf("SUBSCRIBE with an inapplicable redis_%s: event %s", a, evJSON(ev))
					}
				})
			}
			t.Run("trigger/terminate", func(t *testing.T) {
				c := e.dial(t, proto)
				e.addRule(t, `{name: cell, proxy: cache, match: {redis_command: subscribe}, actions: [redis_terminate]}`)
				c.send("SUBSCRIBE", "snag-it-ch")
				c.endsAfter(t)
			})

			t.Run("after a trigger", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				k1, k2, k3 := e.key(t, "k1"), e.key(t, "k2"), e.key(t, "k3")
				d.expect("+OK\r\n", "SET", k1, "v")
				e.addRule(t, fmt.Sprintf(`{name: cell-error, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k2))
				e.addRule(t, fmt.Sprintf(`{name: cell-miss, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [redis_miss]}`, k1))
				e.addRule(t, `{name: cell-wa, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
				e.addRule(t, fmt.Sprintf(`{name: cell-drop, proxy: cache, match: {redis_command: incr, redis_key: %q}, actions: [redis_drop]}`, k3))
				e.addRule(t, `{name: cell-term, proxy: cache, match: {redis_command: ping}, actions: [redis_terminate]}`)
				c.send("REPLCONF", "ACK", "1")
				c.expect("+OK\r\n", "SET", k2, "v")
				c.expect("$1\r\nv\r\n", "GET", k1)
				c.expect("+OK\r\n", "MULTI")
				c.expect("+QUEUED\r\n", "INCR", k3)
				c.expect("*1\r\n:1\r\n", "EXEC")
				c.expect(":2\r\n", "INCR", k3)
				c.expect("+PONG\r\n", "PING")
				wantExists(t, d, k2, 1)
			})

			t.Run("blocking/error", func(t *testing.T) {
				c := e.dial(t, proto)
				k := e.key(t, "list")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: blpop, redis_key: %q}, actions: [{redis_error: {code: ERR, message: "injected at blpop"}}]}`, k))
				start := time.Now()
				c.expect("-ERR injected at blpop\r\n", "BLPOP", k, "0")
				within(t, "faulted BLPOP k 0", time.Since(start), 0, 2*time.Second)
			})
			t.Run("blocking/miss", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				s := e.key(t, "stream")
				if r := d.do("XADD", s, "*", "f", "v"); !strings.HasPrefix(r, "$") {
					t.Fatalf("XADD: %q", r)
				}
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: xread, redis_key: %q}, actions: [redis_miss]}`, s))
				since := e.lastSeq(t)
				start := time.Now()
				c.expect(nullArray(proto), "XREAD", "BLOCK", "200", "STREAMS", s, "0")
				within(t, "XREAD BLOCK 200 with redis_miss", time.Since(start), 190*time.Millisecond, 5*time.Second)
				// BLOCK 0 would block forever on a missing key, so the
				// command goes through untouched and reads the entry.
				if r := c.do("XREAD", "BLOCK", "0", "STREAMS", s, "0"); !strings.Contains(r, "$1\r\nf\r\n$1\r\nv\r\n") {
					t.Errorf("XREAD BLOCK 0: %q, want the stream's entry", r)
				}
				wantNoMissKeys(t, d)
				evs := e.waitEvents(t, since, 2, func(ev client.Event) bool { return ev.Method == "xread" })
				if ev := evs[0]; ev.Kind != client.KindFault || ev.Action != "redis_miss" || ev.Redis == nil || ev.Redis.Reply != "miss" || ev.DurMS < 190 {
					t.Errorf("XREAD BLOCK 200: event %s, want redis_miss applied", evJSON(ev))
				}
				if ev := evs[1]; ev.Kind != client.KindPass || len(ev.Applied) != 0 {
					t.Errorf("XREAD BLOCK 0: event %s, want a pass", evJSON(ev))
				}
			})
			t.Run("blocking/drop", func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				id := clientID(t, c)
				l, k := e.key(t, "list"), e.key(t, "k")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: incr, redis_key: %q}, actions: [redis_drop]}`, k))
				start := time.Now()
				c.write(respCmd("BLPOP", l, "0") + respCmd("INCR", k))
				if got := c.ends(t, redisReplyWait+15*time.Second); len(got) != 0 {
					t.Errorf("replies before the end: %q", got)
				}
				within(t, "redis_drop behind BLPOP k 0", time.Since(start), redisReplyWait-time.Second, redisReplyWait+15*time.Second)
				wantGone(t, d, id)
				// The server never got past the blocked BLPOP.
				wantExists(t, d, k, 0)
			})
			t.Run("blocking/terminate", func(t *testing.T) {
				c := e.dial(t, proto)
				k := e.key(t, "list")
				e.addRule(t, fmt.Sprintf(`{name: cell, proxy: cache, match: {redis_command: blpop, redis_key: %q}, actions: [redis_terminate]}`, k))
				start := time.Now()
				c.send("BLPOP", k, "0")
				c.endsAfter(t)
				within(t, "terminated BLPOP k 0", time.Since(start), 0, 2*time.Second)
			})
		})
	}
}

// redisReplyWait is how long a dropped command's connection waits for
// replies still due before it closes.
const redisReplyWait = 30 * time.Second

// TestRedisCrossProtocol sends what a browser sends to a loopback port: an
// HTTP request whose body holds a Redis command. Whatever the rules, the
// connection ends before the command runs.
func TestRedisCrossProtocol(t *testing.T) {
	e := startRedisSnag(t, "", "")
	d0 := e.directDB(t, 2, "0")
	d0.do("DEL", "pwned")
	body := "SET pwned 1\r\n"
	headers := "Host: 127.0.0.1:6379\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: text/plain\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	payloads := map[string]string{
		"inline POST":    "POST / HTTP/1.1\r\n" + headers,
		"multibulk POST": respCmd("POST") + "/ HTTP/1.1\r\n" + headers + respCmd("SET", "pwned", "1"),
	}
	for _, rule := range []struct{ name, trigger string }{{"100%", ""}, {"50%", "trigger: {percent: 50}, "}} {
		t.Run(rule.name, func(t *testing.T) {
			e.addRule(t, fmt.Sprintf(`{name: catch-all, proxy: cache, %sactions: [{redis_error: {code: ERR, message: injected}}]}`, rule.trigger))
			// The rule is live: it faults ordinary commands.
			live := e.dial(t, 2)
			faulted := 0
			for i := 0; i < 20; i++ {
				if live.do("PING") == "-ERR injected\r\n" {
					faulted++
				}
			}
			if faulted == 0 {
				t.Fatalf("the catch-all rule faulted none of 20 PINGs")
			}
			for name, p := range payloads {
				for _, auth := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/auth=%v", name, auth), func(t *testing.T) {
						for i := 0; i < 200; i++ {
							c := dialRESP(t, e.addr)
							if auth {
								c.expect("+OK\r\n", "AUTH", e.srv.user, e.srv.pass)
							}
							c.write(p)
							c.endsAfter(t)
							c.c.Close()
							if t.Failed() {
								t.Fatalf("attempt %d", i)
							}
						}
						wantExists(t, d0, "pwned", 0)
					})
				}
			}
		})
	}
}

// TestRedisMultiNeverFaultedByCatchAll checks that rules matching every
// command never fault MULTI, so a SET queued behind it never runs outside
// the transaction.
func TestRedisMultiNeverFaultedByCatchAll(t *testing.T) {
	e := startRedisSnag(t, "", "")
	// Each rule also faults a command it must match, so that a rule that
	// never fires cannot pass.
	for _, m := range []struct {
		match   string
		control []string
	}{
		{"{}", []string{"SET", "k", "1"}}, {`{redis_command: "*"}`, []string{"SET", "k", "1"}},
		{"{redis_category: transaction}", []string{"EXEC"}}, {"{redis_category: fast}", []string{"GET", "k"}},
	} {
		for _, proto := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s/RESP%d", m.match, proto), func(t *testing.T) {
				c, d := e.dial(t, proto), e.direct(t, 2)
				e.addRule(t, fmt.Sprintf(`{name: catch-all, proxy: cache, match: %s, actions: [{redis_error: {code: ERR, message: injected}}]}`, m.match))
				k := e.key(t, "t")
				control := append([]string(nil), m.control...)
				if len(control) > 1 {
					control[1] = k
				}
				c.expect("-ERR injected\r\n", control...)
				wantExists(t, d, k, 0)
				for i := 0; i < 20; i++ {
					d.do("DEL", k)
					c.write(respCmd("MULTI") + respCmd("SET", k, "1") + respCmd("EXEC"))
					multi, set, exec := c.read(), c.read(), c.read()
					if multi != "+OK\r\n" {
						t.Fatalf("MULTI got %q", multi)
					}
					if set == "+OK\r\n" {
						t.Fatalf("SET ran outside the transaction")
					}
					want := 0
					if exec == "*1\r\n+OK\r\n" {
						want = 1
					}
					wantExists(t, d, k, want)
					if t.Failed() {
						t.Fatalf("iteration %d: SET got %q, EXEC got %q", i, set, exec)
					}
				}
			})
		}
	}
}

// TestRedisReplconfAck checks that REPLCONF ACK, which gets no reply,
// switches the connection to uninspected relay.
func TestRedisReplconfAck(t *testing.T) {
	e := startRedisSnag(t, "", "")
	e.addRule(t, `{name: ping-error, proxy: cache, match: {redis_command: ping}, actions: [{redis_error: {code: ERR, message: injected}}]}`)
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			c := e.dial(t, proto)
			since := e.lastSeq(t)
			c.write(respCmd("REPLCONF", "ACK", "1") + respCmd("PING"))
			if got := c.read(); got != "+PONG\r\n" {
				t.Fatalf("PING after REPLCONF ACK: %q", got)
			}
			ev := e.terminal(t, since, "replconf")
			if ev.Kind != client.KindPass || ev.Redis == nil || ev.Redis.Passthrough != "replication" {
				t.Errorf("REPLCONF event %s, want pass with passthrough replication", evJSON(ev))
			}
			e.noMoreTerminal(t, since, ev.ConnID, 1)
		})
	}
}

// TestRedisHelloInsideMulti checks that redis_watch_abort closes the
// connection when a HELLO queued in the transaction leaves the protocol of
// the EXEC reply unknown.
func TestRedisHelloInsideMulti(t *testing.T) {
	e := startRedisSnag(t, "", "")
	e.addRule(t, `{name: wa, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			c, d := e.dial(t, proto), e.direct(t, 2)
			id := clientID(t, c)
			since := e.lastSeq(t)
			c.expect("+OK\r\n", "MULTI")
			c.expect("+QUEUED\r\n", "HELLO", strconv.Itoa(5-proto))
			c.send("EXEC")
			c.endsAfter(t)
			wantGone(t, d, id)
			ev := e.terminal(t, since, "exec")
			if ev.Kind != client.KindPass || len(ev.Applied) != 0 || ev.Redis == nil || ev.Redis.Reply != "lost" {
				t.Errorf("EXEC event %s, want pass with reply lost", evJSON(ev))
			}
			errs := e.waitEvents(t, since, 1, func(ev client.Event) bool { return ev.Kind == client.KindError })
			if !strings.Contains(errs[0].Detail, "protocol version unknown after HELLO inside MULTI") {
				t.Errorf("error event %q", errs[0].Detail)
			}
		})
	}
}

// TestRedisWatchAbortOutsideMulti checks that redis_watch_abort on an EXEC
// without MULTI answers as the server does and leaves the WATCH in place.
func TestRedisWatchAbortOutsideMulti(t *testing.T) {
	e := startRedisSnag(t, "", "")
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			c, d := e.dial(t, proto), e.direct(t, 2)
			k, k2 := e.key(t, "watched"), e.key(t, "k2")
			r := e.addRule(t, `{name: wa, proxy: cache, match: {redis_command: exec}, actions: [redis_watch_abort]}`)
			since := e.lastSeq(t)
			c.expect("+OK\r\n", "WATCH", k)
			c.expect("-ERR EXEC without MULTI\r\n", "EXEC")
			ev := e.terminal(t, since, "exec")
			if ev.Kind != client.KindPass || len(ev.Applied) != 0 || ev.Redis == nil || ev.Redis.Reply != "" {
				t.Errorf("EXEC event %s, want a plain pass", evJSON(ev))
			}
			// With the rule gone, the server's own null proves the key is
			// still watched.
			e.deleteRule(t, r)
			d.expect("+OK\r\n", "SET", k, "changed")
			c.expect("+OK\r\n", "MULTI")
			c.expect("+QUEUED\r\n", "SET", k2, "v")
			c.expect(nullArray(proto), "EXEC")
			wantExists(t, d, k2, 0)
		})
	}
}

// TestRedisPipelineEvery7th sends pipelines of 1000 commands with every
// seventh faulted and checks replies, server state and events by position.
func TestRedisPipelineEvery7th(t *testing.T) {
	e := startRedisSnag(t, "", "")
	for _, proto := range []int{2, 3} {
		t.Run(fmt.Sprintf("RESP%d", proto), func(t *testing.T) {
			c, d := e.dial(t, proto), e.direct(t, 2)
			p := e.key(t, "p:")
			e.addRule(t, fmt.Sprintf(`{name: seventh, proxy: cache, match: {redis_command: set, redis_key: %q}, trigger: {every_nth: 7}, actions: [{redis_error: {code: ERR, message: seventh}}]}`, p+"*"))
			since := e.lastSeq(t)
			const n = 1000
			keys := make([]string, n)
			var pipe strings.Builder
			for i := range keys {
				keys[i] = p + strconv.Itoa(i)
				pipe.WriteString(respCmd("SET", keys[i], strconv.Itoa(i)))
			}
			werr := make(chan error, 1)
			go func() {
				_ = c.c.SetWriteDeadline(time.Now().Add(redisIO))
				_, err := io.WriteString(c.c, pipe.String())
				werr <- err
			}()
			for i := 0; i < n; i++ {
				want := "+OK\r\n"
				if (i+1)%7 == 0 {
					want = "-ERR seventh\r\n"
				}
				if got := c.read(); got != want {
					t.Fatalf("reply %d: %q, want %q", i, got, want)
				}
			}
			if err := <-werr; err != nil {
				t.Fatal(err)
			}
			got := d.do(append([]string{"MGET"}, keys...)...)
			var want strings.Builder
			want.WriteString("*" + strconv.Itoa(n) + "\r\n")
			for i := 0; i < n; i++ {
				if (i+1)%7 == 0 {
					want.WriteString("$-1\r\n")
				} else {
					s := strconv.Itoa(i)
					want.WriteString("$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n")
				}
			}
			if got != want.String() {
				t.Errorf("server state after the pipeline differs from every seventh SET faulted")
			}
			evs := e.waitEvents(t, since, n, func(ev client.Event) bool { return ev.Method == "set" })
			for i, ev := range evs {
				if fault := ev.Kind == client.KindFault; fault != ((i+1)%7 == 0) || i > 0 && ev.ReqID <= evs[i-1].ReqID {
					t.Fatalf("event %d: kind %s req_id %d", i, ev.Kind, ev.ReqID)
				}
			}
		})
	}
}

// TestRedisDelayCutByPanic checks that a 10s redis_delay ends as soon as
// panic mode turns on.
func TestRedisDelayCutByPanic(t *testing.T) {
	e := startRedisSnag(t, "", "")
	c, d := e.dial(t, 2), e.direct(t, 2)
	k := e.key(t, "k")
	d.expect("+OK\r\n", "SET", k, "v")
	e.addRule(t, fmt.Sprintf(`{name: slow, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [{redis_delay: {ms: 10000}}]}`, k))
	t.Cleanup(func() { e.snag.CLI("panic", "off") })
	start := time.Now()
	c.send("GET", k)
	time.Sleep(300 * time.Millisecond)
	e.snag.CLI("panic", "on")
	if got := c.read(); got != "$1\r\nv\r\n" {
		t.Fatalf("GET: %q", got)
	}
	within(t, "GET delayed 10s with panic turned on after 300ms", time.Since(start), 290*time.Millisecond, 3*time.Second)
}

// TestRedisPassthroughTriggers sends each command whose reply count snag
// cannot predict and checks that the connection is relayed uninspected
// from then on: the rule faulting PING no longer applies.
func TestRedisPassthroughTriggers(t *testing.T) {
	e := startRedisSnag(t, "", "")
	e.addRule(t, `{name: ping-error, proxy: cache, match: {redis_command: ping}, actions: [{redis_error: {code: ERR, message: injected}}]}`)
	// Each step sends its trigger through c and checks what follows; d is
	// a direct connection for comparison.
	type step struct {
		name, method, reason string
		run                  func(t *testing.T, c, d *respConn)
	}
	subscribe := func(cmd string, args ...string) func(t *testing.T, c, d *respConn) {
		return func(t *testing.T, c, d *respConn) {
			c.expect(d.do(append([]string{cmd}, args...)...), append([]string{cmd}, args...)...)
			c.expect(d.do("PING"), "PING")
		}
	}
	steps := []step{
		{"subscribe", "subscribe", "subscribe", subscribe("SUBSCRIBE", "snag-it-ch")},
		{"psubscribe", "psubscribe", "subscribe", subscribe("PSUBSCRIBE", "snag-it-*")},
		{"ssubscribe", "ssubscribe", "subscribe", subscribe("SSUBSCRIBE", "snag-it-ch")},
		{"unsubscribe", "unsubscribe", "subscribe", subscribe("UNSUBSCRIBE")},
		{"punsubscribe", "punsubscribe", "subscribe", subscribe("PUNSUBSCRIBE")},
		{"sunsubscribe", "sunsubscribe", "subscribe", subscribe("SUNSUBSCRIBE")},
		{"monitor", "monitor", "monitor", func(t *testing.T, c, d *respConn) {
			c.expect("+OK\r\n", "MONITOR")
			d.do("ECHO", "snag-it-monitored")
			for {
				line, err := c.readLine(redisIO)
				if err != nil {
					t.Fatalf("MONITOR: %v", err)
				}
				if strings.Contains(line, `"snag-it-monitored"`) {
					return
				}
			}
		}},
		{"client reply off", "client|reply", "client_reply", func(t *testing.T, c, _ *respConn) {
			c.send("CLIENT", "REPLY", "OFF")
			c.send("PING")
			c.expect("+OK\r\n", "CLIENT", "REPLY", "ON")
			c.expect("+PONG\r\n", "PING")
		}},
		{"client reply skip", "client|reply", "client_reply", func(t *testing.T, c, _ *respConn) {
			c.send("CLIENT", "REPLY", "SKIP")
			c.send("PING")
			c.expect("+PONG\r\n", "PING")
		}},
		{"replconf ack", "replconf", "replication", func(t *testing.T, c, _ *respConn) {
			c.send("REPLCONF", "ACK", "1")
			c.expect("+PONG\r\n", "PING")
		}},
		{"replconf listening-port", "replconf", "replication", func(t *testing.T, c, _ *respConn) {
			c.expect("+OK\r\n", "REPLCONF", "LISTENING-PORT", "0")
			c.expect("+PONG\r\n", "PING")
		}},
		// Sent before AUTH: the server refuses them, so the shared test
		// server never starts a full resync (which would write a snapshot
		// to its directory). The refusal comes back uninspected.
		{"psync", "psync", "replication", func(t *testing.T, c, _ *respConn) {
			c.send("PSYNC", "?", "-1")
			c.expectRead("-NOAUTH Authentication required.\r\n")
			c.expect("-NOAUTH Authentication required.\r\n", "PING")
		}},
		{"sync", "sync", "replication", func(t *testing.T, c, _ *respConn) {
			c.send("SYNC")
			c.expectRead("-NOAUTH Authentication required.\r\n")
			c.expect("-NOAUTH Authentication required.\r\n", "PING")
		}},
		{"inline", "unknown", "inline", func(t *testing.T, c, _ *respConn) {
			c.write("PING\r\n")
			c.expectRead("+PONG\r\n")
			c.expect("+PONG\r\n", "PING")
		}},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			var c *respConn
			if s.method == "psync" || s.method == "sync" {
				c = e.anon(t)
			} else {
				c = e.dial(t, 2)
			}
			d := e.direct(t, 2)
			since := e.lastSeq(t)
			s.run(t, c, d)
			ev := e.terminal(t, since, s.method)
			if ev.Kind != client.KindPass || ev.Redis == nil || ev.Redis.Passthrough != s.reason {
				t.Errorf("trigger event %s, want pass with passthrough %s", evJSON(ev), s.reason)
			}
			e.noMoreTerminal(t, since, ev.ConnID, 1)
		})
	}
}

// TestRedisUpstreamTLS relays through TLS to the server named by
// SNAG_TEST_REDIS_TLS_URL (rediss://...), verified with the CA file in
// SNAG_TEST_REDIS_TLS_CA, or else to a TLS-only redis-server of its own.
func TestRedisUpstreamTLS(t *testing.T) {
	var srv redisServer
	var ca string
	if raw := os.Getenv("SNAG_TEST_REDIS_TLS_URL"); raw != "" {
		srv = parseRedisURL(t, raw, "rediss")
		if ca = os.Getenv("SNAG_TEST_REDIS_TLS_CA"); ca == "" {
			t.Fatal("SNAG_TEST_REDIS_TLS_CA must name the CA file of the server in SNAG_TEST_REDIS_TLS_URL")
		}
	} else {
		srv, ca = startTLSRedis(t)
	}
	host, _, _ := net.SplitHostPort(srv.addr)
	e := startRedisSnagAt(t, srv, yamlf("    tls: { upstream: true, ca_file: %q, server_name: %q }\n", ca, host), "")
	c := e.dial(t, 3)
	k := e.key(t, "k")
	e.addRule(t, fmt.Sprintf(`{name: ro, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k))
	c.expect("-READONLY You can't write against a read only replica.\r\n", "SET", k, "v")
	c.expect("_\r\n", "GET", k)
	c.expect("+PONG\r\n", "PING")
}

// TestRedisPlantedSecret sends a secret key, value and password through the
// proxy and searches every place snag writes events or logs to: without
// log.redis_keys none of them appears; with it, only the first key of a
// command appears, escaped.
func TestRedisPlantedSecret(t *testing.T) { testRedisPlantedSecret(t, false) }

// TestRedisPlantedSecretTLS is TestRedisPlantedSecret on a proxy that
// terminates client TLS: it records nothing more.
func TestRedisPlantedSecretTLS(t *testing.T) { testRedisPlantedSecret(t, true) }

func testRedisPlantedSecret(t *testing.T, tlsOn bool) {
	srv := redisFromEnv(t)
	dir := t.TempDir()
	logFile := filepath.Join(dir, "events.jsonl")
	proxyExtra, args := "", []string{"--log-level", "debug"}
	if tlsOn {
		proxyExtra, args = "    tls: {client: terminate, cert_names: [localhost]}\n", append(args, "--ephemeral-ca")
	}
	e := startRedisSnagAt(t, srv, proxyExtra, yamlf(`log: { file: %q }
rules:
  - {name: secret-delay, proxy: cache, match: {redis_key: "snag-it-secret-*"}, actions: [{redis_delay: {ms: 1}}]}
  - {name: secret-echo, proxy: cache, match: {redis_command: echo}, actions: [{redis_error: {code: ERR, message: injected}}]}
`, logFile), args...)
	ctx := ctxFor(t, time.Minute)
	if tlsOn {
		e.tls = &tls.Config{RootCAs: snagCAPool(t, e.snag), ServerName: "localhost"}
	}
	stream, err := e.snag.Client.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var streamed syncBuffer
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		for f := range stream.Frames() {
			if f.Event != nil {
				b, _ := json.Marshal(f.Event)
				streamed.Write(append(b, '\n'))
			}
		}
	}()
	tok := func() string {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	keyTok, key2Tok, valTok := tok(), tok(), tok()
	// The first key holds bytes that are not printable, so that its
	// recorded form is visibly escaped.
	key := "snag-it-secret-" + keyTok + "\x01\xff"
	key2 := "snag-it-secret-" + key2Tok
	val := "value-" + valTok
	escaped := "snag-it-secret-" + keyTok + `\x01\xff`
	// seen counts the traffic rounds sent, each with one MSET.
	seen := 0

	traffic := func(t *testing.T) {
		c := e.dial(t, 2)
		c.expect("+OK\r\n", "SET", key, val)
		c.expect("$"+strconv.Itoa(len(val))+"\r\n"+val+"\r\n", "GET", key)
		c.expect("+OK\r\n", "MSET", key, val, key2, val)
		c.expect("-ERR injected\r\n", "ECHO", val)
		c.expect("+OK\r\n", "CLIENT", "SETNAME", "name-"+valTok)
		c.expect("$"+strconv.Itoa(len(val))+"\r\n"+val+"\r\n", "EVAL", "return redis.call('GET', KEYS[1]) -- "+valTok, "1", key)
		// A secret sent as the command name is recorded as unknown.
		if r := c.do(val, key); !strings.HasPrefix(r, "-ERR unknown command") {
			t.Fatalf("unknown command: %q", r)
		}
		c.expect("+OK\r\n", "AUTH", e.srv.user, e.srv.pass)
		// A connection that ends in a proxy error writes a debug line.
		g := e.dial(t, 2)
		g.send("POST", val)
		g.endsAfter(t)
	}
	// sinks returns what each place snag records events or logs to holds,
	// once the events of the traffic sent after since are out. The event
	// sinks must show the traffic, so an empty one cannot pass.
	eventSinks := []string{"API log", "snag log --json", "snag log", "event file", "event stream"}
	sinks := func(t *testing.T, since uint64) map[string]string {
		for _, ev := range e.waitEvents(t, since, 8, func(ev client.Event) bool { return ev.Kind == client.KindPass || ev.Kind == client.KindFault }) {
			if (ev.TLS != nil) != tlsOn {
				t.Fatalf("%s event tls %+v", ev.Kind, ev.TLS)
			}
		}
		out := map[string]string{}
		waitFor(t, "every event sink to show the MSET", func() bool {
			evs, err := e.snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Limit: 10000})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(evs)
			out["API log"] = string(b)
			out["snag log --json"] = e.snag.CLI("log", "--json", "--limit", "10000")
			out["snag log"] = e.snag.CLI("log", "--limit", "10000")
			f, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatal(err)
			}
			out["event file"] = string(f)
			out["event stream"] = streamed.String()
			for _, name := range eventSinks {
				if strings.Count(out[name], "mset") < seen {
					return false
				}
			}
			return true
		})
		out["stderr"] = e.snag.Stderr()
		out["stdout"] = e.snag.stdout.String()
		if !strings.Contains(out["stderr"], "level=DEBUG") {
			t.Errorf("snag's stderr holds no debug log")
		}
		return out
	}
	secrets := map[string]string{"password": e.srv.pass, "value": valTok, "second key": key2Tok}
	wantNoSecrets := func(t *testing.T, out map[string]string) {
		t.Helper()
		for sink, h := range out {
			h = strings.ToLower(h)
			for what, s := range secrets {
				if strings.Contains(h, strings.ToLower(s)) {
					t.Errorf("%s: the %s was recorded", sink, what)
				}
			}
		}
	}

	t.Run("redis_keys off", func(t *testing.T) {
		since := e.lastSeq(t)
		traffic(t)
		seen++
		out := sinks(t, since)
		secrets["first key"] = keyTok
		wantNoSecrets(t, out)
		delete(secrets, "first key")
		if !strings.Contains(out["API log"], `"method":"unknown"`) {
			t.Errorf("no event recorded the secret command name as unknown")
		}
	})
	t.Run("redis_keys on", func(t *testing.T) {
		cfg, err := e.snag.Client.Config(ctxFor(t, 10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Log.RedisKeys = true
		if _, err := e.snag.Client.PutConfig(ctxFor(t, 10*time.Second), cfg); err != nil {
			t.Fatal(err)
		}
		since := e.lastSeq(t)
		traffic(t)
		seen++
		out := sinks(t, since)
		wantNoSecrets(t, out)
		// Wherever the first key appears, it appears escaped: as written
		// by EscapeKey, or that text JSON-encoded.
		for sink, h := range out {
			for i := strings.Index(h, keyTok); i >= 0; i = next(h, keyTok, i) {
				rest := h[i+len(keyTok):]
				if !strings.HasPrefix(rest, `\x01\xff`) && !strings.HasPrefix(rest, `\\x01\\xff`) {
					t.Errorf("%s: the first key is recorded without escaping", sink)
					break
				}
			}
		}
		for _, sink := range []string{"API log", "snag log --json", "snag log", "event file", "event stream"} {
			if !strings.Contains(out[sink], keyTok) {
				t.Errorf("%s: the first key is not recorded with log.redis_keys", sink)
			}
		}
		evs := e.waitEvents(t, since, 1, func(ev client.Event) bool { return ev.Method == "mset" })
		if evs[0].Redis == nil || evs[0].Redis.Key != escaped || evs[0].Redis.Keys != 2 {
			t.Errorf("MSET event %s, want key %q and keys 2", evJSON(evs[0]), escaped)
		}
	})
	stream.Close()
	<-streamDone
}

// TestRedisConfigRoundTrip checks that GET /v1/config, PUT back, is the
// identity for a config using every redis field, and that the redis proxy
// keeps serving its open connections across it.
func TestRedisConfigRoundTrip(t *testing.T) {
	srv := redisFromEnv(t)
	e := startRedisSnagAt(t, srv, "", `log: { redis_keys: true }
rules:
  - {name: ro, proxy: cache, enabled: false, match: {redis_category: write}, trigger: {percent: 5}, actions: [{redis_error: {preset: redis_readonly}}]}
  - {name: full, proxy: cache, enabled: false, match: {redis_command: "set", redis_key: "a:*"}, actions: [{redis_error: {code: OOM, message: "custom text"}}]}
  - {name: maxclients, proxy: cache, enabled: false, actions: [{redis_error: {preset: redis_max_clients, phase: startup}}]}
  - {name: slow, proxy: cache, enabled: false, match: {redis_command: hgetall}, actions: [{redis_delay: {ms: 250, jitter_ms: 50}}]}
  - {name: cold, proxy: cache, enabled: false, match: {redis_command: get, redis_key: "session:*"}, trigger: {every_nth: 3}, actions: [redis_miss]}
  - {name: cas, proxy: cache, enabled: false, match: {redis_command: exec}, actions: [redis_watch_abort]}
  - {name: lost, proxy: cache, enabled: false, match: {redis_command: "incr*"}, scope: connection, trigger: {first_n: 1}, actions: [redis_drop]}
  - {name: crash, proxy: cache, enabled: false, match: {redis_command: "flush*"}, actions: [redis_terminate]}
`)
	c := e.dial(t, 2)
	c.expect("+PONG\r\n", "PING")
	get := func() []byte {
		req, _ := http.NewRequestWithContext(ctxFor(t, 10*time.Second), http.MethodGet, e.snag.API+"/v1/config", nil)
		req.Header.Set("Authorization", "Bearer "+e.snag.Token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/config: %d %v %s", res.StatusCode, err, b)
		}
		return b
	}
	first := get()
	for _, field := range []string{`"protocol":"redis"`, `"redis_keys":true`, `"redis_category":"write"`, `"redis_command":"set"`, `"redis_key":"a:*"`,
		`"preset":"redis_readonly"`, `"phase":"startup"`, `"redis_delay"`, `"redis_miss"`, `"redis_watch_abort"`, `"redis_drop"`, `"redis_terminate"`} {
		if !bytes.Contains(first, []byte(field)) {
			t.Errorf("GET /v1/config lacks %s:\n%s", field, first)
		}
	}
	if _, err := e.snag.Client.PutConfigJSON(ctxFor(t, 10*time.Second), first); err != nil {
		t.Fatal(err)
	}
	if second := get(); !bytes.Equal(first, second) {
		t.Errorf("config changed across GET -> PUT:\n%s\n%s", first, second)
	}
	y1, err := e.snag.Client.ConfigYAML(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.snag.Client.PutConfigYAML(ctxFor(t, 10*time.Second), y1); err != nil {
		t.Fatal(err)
	}
	if y2, err := e.snag.Client.ConfigYAML(ctxFor(t, 10*time.Second)); err != nil || !bytes.Equal(y1, y2) {
		t.Errorf("YAML config changed across export -> import (%v):\n%s\n%s", err, y1, y2)
	}
	c.expect("+PONG\r\n", "PING")
	e.dial(t, 3).expect("+PONG\r\n", "PING")
}

// TestRedisEventFields checks the fields of redis events as the API serves
// them.
func TestRedisEventFields(t *testing.T) {
	e := startRedisSnag(t, "", "")
	t.Run("startup fault", func(t *testing.T) {
		r := e.addRule(t, `{name: full, proxy: cache, actions: [{redis_error: {preset: redis_max_clients, phase: startup}}]}`)
		since := e.lastSeq(t)
		c := dialRESP(t, e.addr)
		if got := c.read(); got != "-ERR max number of clients reached\r\n" {
			t.Fatalf("on connect: %q", got)
		}
		c.endsAfter(t)
		e.deleteRule(t, r)
		ev := e.waitEvents(t, since, 1, func(ev client.Event) bool { return ev.Kind == client.KindFault })[0]
		if ev.Protocol != "redis" || ev.Proxy != "cache" || ev.ReqID != 0 || ev.Detail != "startup" || ev.Rule != "full" ||
			ev.Action != "redis_error" || ev.Redis == nil || ev.Redis.Error != "ERR" || ev.Method != "" {
			t.Errorf("startup fault event %s", evJSON(ev))
		}
	})
	t.Run("commands", func(t *testing.T) {
		d := e.direct(t, 2)
		k := e.key(t, "k")
		d.expect("+OK\r\n", "SET", k, "v")
		e.addRule(t, fmt.Sprintf(`{name: ro, proxy: cache, match: {redis_command: set, redis_key: %q}, actions: [{redis_error: {preset: redis_readonly}}]}`, k))
		e.addRule(t, fmt.Sprintf(`{name: cold, proxy: cache, match: {redis_command: get, redis_key: %q}, actions: [redis_miss]}`, k))
		e.addRule(t, `{name: slow, proxy: cache, match: {redis_command: echo}, actions: [{redis_delay: {ms: 50}}]}`)
		c := e.dial(t, 2)
		since := e.lastSeq(t)
		c.expect("-READONLY You can't write against a read only replica.\r\n", "SET", k, "v2")
		c.expect("$-1\r\n", "GET", k)
		c.expect("$2\r\nhi\r\n", "ECHO", "hi")
		c.expect("*3\r\n$1\r\nv\r\n$-1\r\n$-1\r\n", "MGET", k, e.key(t, "x"), e.key(t, "y"))
		if r := c.do("SNAGITNOSUCHCOMMAND", "x"); !strings.HasPrefix(r, "-ERR unknown command") {
			t.Fatalf("unknown command: %q", r)
		}
		c.write("PING\r\n")
		c.expectRead("+PONG\r\n")
		evs := e.waitEvents(t, since, 6, func(ev client.Event) bool { return ev.Kind == client.KindPass || ev.Kind == client.KindFault })
		check := func(i int, kind, method, rule, action string, ri string) {
			ev := evs[i]
			b, _ := json.Marshal(ev.Redis)
			if ev.Kind != kind || ev.Method != method || ev.Rule != rule || ev.Action != action || string(b) != ri ||
				ev.Protocol != "redis" || ev.Proxy != "cache" || ev.ConnID == 0 || ev.ReqID == 0 || ev.Path != "" || ev.Detail != "" || ev.Status != 0 || ev.SQLState != "" {
				t.Errorf("event %d: %s, want %s %s rule %q action %q redis %s", i, evJSON(ev), kind, method, rule, action, ri)
			}
			if rule != "" && (len(ev.Applied) != 1 || ev.Applied[0].Rule != rule || ev.Applied[0].Action != action) {
				t.Errorf("event %d applied %+v", i, ev.Applied)
			}
		}
		check(0, client.KindFault, "set", "ro", "redis_error", `{"keys":1,"error":"READONLY"}`)
		check(1, client.KindFault, "get", "cold", "redis_miss", `{"keys":1,"reply":"miss"}`)
		check(2, client.KindFault, "echo", "slow", "redis_delay", `{}`)
		check(3, client.KindPass, "mget", "", "", `{"keys":3}`)
		check(4, client.KindPass, "unknown", "", "", `{}`)
		check(5, client.KindPass, "unknown", "", "", `{"passthrough":"inline"}`)
		if evs[2].DurMS < 50 {
			t.Errorf("delayed ECHO dur_ms %v, want at least 50", evs[2].DurMS)
		}
		for i, ev := range evs {
			if ev.DurMS <= 0 {
				t.Errorf("event %d dur_ms %v", i, ev.DurMS)
			}
		}
	})
}

// TestRedisWithFault adds a rule with client.WithFault in front of the
// real server and removes it again; snag log prints the command's hostile
// key escaped, inside one token of one line.
func TestRedisWithFault(t *testing.T) {
	e := startRedisSnag(t, "", "log: {redis_keys: true}\n")
	k := e.key(t, "a\x1b[31m\nb <script>x</script> reply:lost,error:X")
	e.direct(t, 2).expect("+OK\r\n", "SET", k, "v")
	remove, err := client.WithFault(ctxFor(t, 10*time.Second), e.snag.Client, client.Rule{
		Name:    "cold",
		Proxy:   "cache",
		TTL:     client.TTL(time.Minute),
		Match:   client.Match{RedisCommand: "get"},
		Actions: []client.Action{{RedisMiss: &client.Empty{}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := e.dial(t, 2)
	since := e.lastSeq(t)
	c.expect("$-1\r\n", "GET", k)
	ev := e.waitEvents(t, since, 1, func(ev client.Event) bool { return ev.Method == "get" })[0]
	if ev.Kind != client.KindFault || ev.Rule != "cold" || ev.Redis == nil || ev.Redis.Reply != "miss" {
		t.Fatalf("GET event %s", evJSON(ev))
	}
	remove()
	c.expect("$1\r\nv\r\n", "GET", k)

	want := " [cold/redis_miss] get dur="
	tok := "redis=keys:1,reply:miss,key:" + strings.NewReplacer("\x1b", `\x1b`, "\n", `\x0a`, " ", `\x20`, ",", `\x2c`).Replace(k)
	var lines []string
	for _, l := range strings.Split(e.snag.CLI("log", "--limit", "10000"), "\n") {
		if strings.Contains(l, want) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " "+tok) || strings.ContainsAny(lines[0], "\x1b\r") {
		t.Fatalf("snag log lines %q, want one ending in %q", lines, tok)
	}
}

// TestRedisL4Latency checks that connection-level faults reach redis
// proxies: a latency rule on the proxy, or on every proxy, slows every
// round trip.
func TestRedisL4Latency(t *testing.T) {
	for _, proxy := range []string{"cache", `"*"`} {
		t.Run(proxy, func(t *testing.T) {
			e := startRedisSnag(t, "", `rules:
  - {name: lag, proxy: `+proxy+`, actions: [{latency: {ms: 300}}]}
`)
			c := e.dial(t, 2)
			start := time.Now()
			c.expect("+PONG\r\n", "PING")
			within(t, "PING with 300ms of latency", time.Since(start), 290*time.Millisecond, 5*time.Second)
		})
	}
}

// TestRedisMissKeysNeverCreated runs every command of the server's read
// category, with argument shapes for each data type, through a proxy whose
// rule makes every read miss. Each reply snag faulted must be what the
// server answers for a key that does not exist, and no renamed key may
// ever come into existence.
func TestRedisMissKeysNeverCreated(t *testing.T) {
	e := startRedisSnag(t, "", "")
	d := e.direct(t, 2)
	names := strings.Split(d.do("COMMAND", "LIST", "FILTERBY", "ACLCAT", "read"), "\r\n")
	p := e.key(t, "")
	keys := map[string][]string{
		"str":    {"SET", p + "str", "hello"},
		"list":   {"RPUSH", p + "list", "a", "b"},
		"hash":   {"HSET", p + "hash", "f", "v"},
		"set":    {"SADD", p + "set", "a", "b"},
		"zset":   {"ZADD", p + "zset", "1", "a", "2", "b"},
		"geo":    {"GEOADD", p + "geo", "13.36", "38.11", "a"},
		"stream": {"XADD", p + "stream", "1-1", "f", "v"},
		"hll":    {"PFADD", p + "hll", "a"},
	}
	for _, c := range keys {
		if r := d.do(c...); strings.HasPrefix(r, "-") {
			t.Fatalf("%s: %q", c[0], r)
		}
	}
	d.do("XGROUP", "CREATE", p+"stream", "g", "0")
	before := dbsize(t, d)
	e.addRule(t, `{name: all-miss, proxy: cache, actions: [redis_miss]}`)
	stats := func() uint64 {
		s, err := e.snag.Client.Stats(ctxFor(t, 10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return s.Proxies["cache"].FaultsByAction["redis_miss"]
	}
	m0 := stats()
	c := e.dial(t, 2)
	ran, missed := 0, 0
	// names is the array reply split at CRLF: "*N", then "$len", name pairs.
	for i := 2; i < len(names); i += 2 {
		argv0 := strings.Split(names[i], "|")
		switch argv0[0] {
		case "keys", "scan", "randomkey", "dbsize", "lolwut", "touch", "memory":
			// No key to miss, or a side effect on the key's access time.
			continue
		}
		for kind := range keys {
			k := p + kind
			for _, tail := range [][]string{{k}, {k, "0"}, {k, "0", "-1"}, {k, "f"}, {k, "g"}, {k, k}, {"STREAMS", k, "0"},
				{k, "FROMLONLAT", "0", "0", "BYRADIUS", "1", "m"}, {k, "13.36", "38.11", "100", "km"}, {"2", k, k}} {
				argv := append(append([]string{}, argv0...), tail...)
				m := stats()
				got := c.do(argv...)
				ran++
				if stats() == m {
					continue
				}
				missed++
				// The same command on a key that does not exist.
				gone := append([]string{}, argv...)
				for j := range gone {
					if gone[j] == k {
						gone[j] = p + "nosuchkey"
					}
				}
				want := d.do(gone...)
				if got != strings.ReplaceAll(want, p+"nosuchkey", k) {
					t.Errorf("%q missed: %q, without the key the server says %q", argv, got, want)
				}
			}
		}
	}
	t.Logf("%d commands run, %d made to miss", ran, missed)
	if missed == 0 || stats()-m0 != uint64(missed) {
		t.Errorf("%d misses counted, %d seen", stats()-m0, missed)
	}
	wantNoMissKeys(t, d)
	if after := dbsize(t, d); after != before {
		t.Errorf("DBSIZE went from %d to %d", before, after)
	}
	for kind, cmd := range keys {
		if got := d.do("TYPE", p+kind); got == "+none\r\n" {
			t.Errorf("%s key gone after %s", kind, cmd[0])
		}
	}
}

// ---- helpers ----

// redisServer is a server the tests connect to directly.
type redisServer struct{ addr, user, pass string }

var (
	echoOnce sync.Once
	echoErr  error
)

// redisFromEnv returns the server in SNAG_TEST_REDIS_URL, skipping when it
// is unset. It fails when the server does not name an unknown command in
// its error, as TestUnknownCommandEchoesName checks.
func redisFromEnv(t testing.TB) redisServer {
	t.Helper()
	raw := os.Getenv("SNAG_TEST_REDIS_URL")
	if raw == "" {
		t.Skip("SNAG_TEST_REDIS_URL not set (scripts/redis-test-server.sh start prints one)")
	}
	srv := parseRedisURL(t, raw, "redis")
	echoOnce.Do(func() { echoErr = checkUnknownEcho(srv) })
	if echoErr != nil {
		t.Fatal(echoErr)
	}
	return srv
}

// parseRedisURL parses scheme://[user]:password@host:port/db without ever
// putting the password in a message.
func parseRedisURL(t testing.TB, raw, scheme string) redisServer {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || u.Host == "" || u.User == nil {
		t.Fatalf("the test server URL must be %s://[user]:password@host:port/db", scheme)
	}
	pass, _ := u.User.Password()
	user := u.User.Username()
	if user == "" {
		user = "default"
	}
	return redisServer{addr: u.Host, user: user, pass: pass}
}

// checkUnknownEcho sends the substitute name snag uses before AUTH, after
// it in RESP2 and RESP3, and inside MULTI, and checks that every error
// names it.
func checkUnknownEcho(srv redisServer) error {
	c, err := net.DialTimeout("tcp", srv.addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(redisIO))
	r := bufio.NewReader(c)
	const name = "snag.0123456789abcdef"
	sub := respCmd(name)
	steps := []struct {
		cmd  string
		echo bool
	}{
		{sub, true},
		{respCmd("AUTH", srv.user, srv.pass), false},
		{sub, true},
		{respCmd("HELLO", "3"), false},
		{sub, true},
		{respCmd("MULTI"), false},
		{sub, true},
		{respCmd("DISCARD"), false},
	}
	for i, s := range steps {
		if _, err := io.WriteString(c, s.cmd); err != nil {
			return err
		}
		got, err := readFrame(r)
		if err != nil {
			return fmt.Errorf("step %d: %v", i, err)
		}
		if s.echo && (got[0] != '-' || !strings.Contains(got, name)) {
			return fmt.Errorf("step %d: the server answered the unknown command %s with %q, which does not name it; redis_error cannot work with this server", i, name, got)
		}
		if !s.echo && got[0] == '-' {
			return fmt.Errorf("step %d failed: %q", i, strings.SplitN(got, " ", 2)[0])
		}
	}
	return nil
}

// redisEnv is a snag process with one redis proxy, "cache", in front of a
// server.
type redisEnv struct {
	srv  redisServer
	snag *snagProc
	addr string
	// tls, when set, is the client TLS config of the connections that
	// login (and so dial) opens to the proxy; anon stays plaintext.
	tls *tls.Config
}

// startRedisSnag starts snag with a redis proxy in front of the server in
// SNAG_TEST_REDIS_URL. proxyExtra is appended to the proxy entry, extra to
// the config.
func startRedisSnag(t *testing.T, proxyExtra, extra string, args ...string) *redisEnv {
	t.Helper()
	return startRedisSnagAt(t, redisFromEnv(t), proxyExtra, extra, args...)
}

func startRedisSnagAt(t *testing.T, srv redisServer, proxyExtra, extra string, args ...string) *redisEnv {
	t.Helper()
	p := startSnag(t, yamlf(`version: 1
seed: 11
proxies:
  - name: cache
    protocol: redis
    listen: 127.0.0.1:0
    upstream: %s
%s%s`, srv.addr, proxyExtra, extra), args...)
	return &redisEnv{srv: srv, snag: p, addr: p.Addr("cache")}
}

// keySeq numbers the keys of a test process, so that reruns (-count)
// never find a key an earlier run left.
var keySeq atomic.Uint64

// key returns a key unique to the call, the test and the process.
func (e *redisEnv) key(t testing.TB, name string) string {
	return fmt.Sprintf("snag-it:%d:%d:%s:%s", os.Getpid(), keySeq.Add(1), t.Name(), name)
}

// dial opens an authenticated connection through the proxy in RESP proto,
// on redisTestDB.
func (e *redisEnv) dial(t testing.TB, proto int) *respConn {
	t.Helper()
	return e.login(t, e.addr, proto, redisTestDB)
}

// direct opens an authenticated connection to the server itself.
func (e *redisEnv) direct(t testing.TB, proto int) *respConn {
	t.Helper()
	return e.login(t, e.srv.addr, proto, redisTestDB)
}

func (e *redisEnv) directDB(t testing.TB, proto int, db string) *respConn {
	t.Helper()
	return e.login(t, e.srv.addr, proto, db)
}

// anon opens a connection through the proxy that has not sent AUTH.
func (e *redisEnv) anon(t testing.TB) *respConn { return dialRESP(t, e.addr) }

// rawDirect opens a connection to the server that has not sent AUTH.
func (e *redisEnv) rawDirect(t testing.TB) *respConn { return dialRESP(t, e.srv.addr) }

func (e *redisEnv) login(t testing.TB, addr string, proto int, db string) *respConn {
	t.Helper()
	c := dialRESP(t, addr)
	if e.tls != nil && addr == e.addr {
		tc := tls.Client(c.c, e.tls)
		c.c, c.r = tc, bufio.NewReader(tc)
	}
	c.expect("+OK\r\n", "AUTH", e.srv.user, e.srv.pass)
	if proto == 3 {
		if got := c.do("HELLO", "3"); !strings.HasPrefix(got, "%") {
			t.Fatalf("HELLO 3: %q", got)
		}
	}
	c.expect("+OK\r\n", "SELECT", db)
	return c
}

// addRule adds a rule (YAML) and deletes it when the test ends.
func (e *redisEnv) addRule(t testing.TB, doc string) *client.Rule {
	t.Helper()
	r, err := e.snag.Client.AddRuleYAML(ctxFor(t, 10*time.Second), []byte(doc))
	if err != nil {
		t.Fatalf("add rule %s: %v", doc, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.snag.Client.DeleteRule(ctx, r.Name); err != nil && !client.IsNotFound(err) {
			t.Errorf("delete rule %s: %v", r.Name, err)
		}
	})
	return r
}

func (e *redisEnv) deleteRule(t testing.TB, r *client.Rule) {
	t.Helper()
	if err := e.snag.Client.DeleteRule(ctxFor(t, 10*time.Second), r.Name); err != nil {
		t.Fatal(err)
	}
}

// lastSeq returns the Seq of the newest event.
func (e *redisEnv) lastSeq(t testing.TB) uint64 {
	t.Helper()
	evs, err := e.snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		return 0
	}
	return evs[len(evs)-1].Seq
}

// waitEvents waits until at least n events of proxy cache after since
// satisfy match, and returns those, in Seq order.
func (e *redisEnv) waitEvents(t testing.TB, since uint64, n int, match func(client.Event) bool) []client.Event {
	t.Helper()
	var got []client.Event
	for deadline := time.Now().Add(10 * time.Second); ; {
		evs, err := e.snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "cache", SinceSeq: since, Limit: 10000})
		if err != nil {
			t.Fatal(err)
		}
		got = got[:0]
		for _, ev := range evs {
			if match(ev) {
				got = append(got, ev)
			}
		}
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d matching events after seq %d, want %d", len(got), since, n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// terminal returns the one terminal event of method after since.
func (e *redisEnv) terminal(t testing.TB, since uint64, method string) client.Event {
	t.Helper()
	evs := e.waitEvents(t, since, 1, func(ev client.Event) bool {
		return ev.Method == method && (ev.Kind == client.KindPass || ev.Kind == client.KindFault)
	})
	if len(evs) != 1 {
		t.Errorf("%d terminal %s events, want 1", len(evs), method)
	}
	return evs[0]
}

// noMoreTerminal checks that connection connID has exactly n terminal
// events after since.
func (e *redisEnv) noMoreTerminal(t testing.TB, since, connID uint64, n int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	evs := e.waitEvents(t, since, n, func(ev client.Event) bool {
		return ev.ConnID == connID && (ev.Kind == client.KindPass || ev.Kind == client.KindFault)
	})
	if len(evs) != n {
		t.Errorf("connection %d has %d terminal events, want %d: %+v", connID, len(evs), n, evs)
	}
}

// next returns the index of the next sub in s after index i, or -1.
func next(s, sub string, i int) int {
	j := strings.Index(s[i+1:], sub)
	if j < 0 {
		return -1
	}
	return i + 1 + j
}

// evJSON renders an event for failure messages.
func evJSON(ev client.Event) string {
	b, _ := json.Marshal(ev)
	return string(b)
}

// respConn is a minimal RESP client.
type respConn struct {
	t testing.TB
	c net.Conn
	r *bufio.Reader
}

func dialRESP(t testing.TB, addr string) *respConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &respConn{t: t, c: c, r: bufio.NewReader(c)}
}

// respCmd encodes args as a multibulk request.
func respCmd(args ...string) string {
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
	}
	return b.String()
}

func (c *respConn) write(s string) {
	c.t.Helper()
	_ = c.c.SetWriteDeadline(time.Now().Add(redisIO))
	if _, err := io.WriteString(c.c, s); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *respConn) send(args ...string) {
	c.t.Helper()
	c.write(respCmd(args...))
}

// read returns the next reply, framed.
func (c *respConn) read() string {
	c.t.Helper()
	_ = c.c.SetReadDeadline(time.Now().Add(redisIO))
	s, err := readFrame(c.r)
	if err != nil {
		c.t.Fatalf("read: %v (got %q)", err, s)
	}
	return s
}

// readLine returns the next line, CRLF included.
func (c *respConn) readLine(d time.Duration) (string, error) {
	_ = c.c.SetReadDeadline(time.Now().Add(d))
	return c.r.ReadString('\n')
}

func (c *respConn) do(args ...string) string {
	c.t.Helper()
	c.send(args...)
	return c.read()
}

func (c *respConn) expect(want string, args ...string) {
	c.t.Helper()
	c.send(args...)
	c.expectRead(want)
}

func (c *respConn) expectRead(want string) {
	c.t.Helper()
	if got := c.read(); got != want {
		c.t.Fatalf("got %q, want %q", got, want)
	}
}

// endsAfter reads the replies left on the connection and checks that they
// are exactly want and that the connection then ends in EOF within redisIO.
func (c *respConn) endsAfter(t testing.TB, want ...string) {
	t.Helper()
	if got := c.ends(t, redisIO); strings.Join(got, "") != strings.Join(want, "") {
		t.Errorf("replies before the end %q, want %q", got, want)
	}
}

// endsAfterSome is endsAfter for replies that may be lost: the replies
// read must be a prefix of want.
func (c *respConn) endsAfterSome(t testing.TB, want ...string) {
	t.Helper()
	got := c.ends(t, redisIO)
	if len(got) > len(want) || strings.Join(got, "") != strings.Join(want[:len(got)], "") {
		t.Errorf("replies before the end %q, want a prefix of %q", got, want)
	}
}

// ends reads replies until the connection ends, checks that it ends in EOF
// within d and returns the replies.
func (c *respConn) ends(t testing.TB, d time.Duration) []string {
	t.Helper()
	_ = c.c.SetReadDeadline(time.Now().Add(d))
	var got []string
	for {
		s, err := readFrame(c.r)
		switch {
		case err == nil:
			got = append(got, s)
			continue
		case errors.Is(err, io.EOF) && s == "":
		case errors.Is(err, syscall.ECONNRESET):
			t.Errorf("connection reset instead of closed (replies %q)", got)
		default:
			t.Errorf("connection did not end in EOF: %v (replies %q, partial %q)", err, got, s)
		}
		return got
	}
}

// readFrame reads one top-level reply and returns its bytes. An attribute
// is returned together with the reply it decorates.
func readFrame(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return line, err
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return line, fmt.Errorf("malformed line %q", line)
	}
	n := 0
	switch line[0] {
	case '+', '-', ':', '_', '#', ',', '(':
		return line, nil
	case '$', '!', '=', '*', '~', '>', '%', '|':
		if n, err = strconv.Atoi(line[1 : len(line)-2]); err != nil {
			return line, fmt.Errorf("malformed length %q", line)
		}
	default:
		return line, fmt.Errorf("unknown reply type %q", line)
	}
	if n < 0 {
		return line, nil
	}
	var b strings.Builder
	b.WriteString(line)
	switch line[0] {
	case '$', '!', '=':
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return b.String(), io.ErrUnexpectedEOF
		}
		b.Write(buf)
		return b.String(), nil
	case '%', '|':
		n *= 2
	}
	if line[0] == '|' {
		n++
	}
	for i := 0; i < n; i++ {
		s, err := readFrame(r)
		b.WriteString(s)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return b.String(), err
		}
	}
	return b.String(), nil
}

func nullBulk(proto int) string {
	if proto == 3 {
		return "_\r\n"
	}
	return "$-1\r\n"
}

func nullArray(proto int) string {
	if proto == 3 {
		return "_\r\n"
	}
	return "*-1\r\n"
}

// clientID returns the server's id of the connection behind c.
func clientID(t testing.TB, c *respConn) string {
	t.Helper()
	r := c.do("CLIENT", "ID")
	if !strings.HasPrefix(r, ":") {
		t.Fatalf("CLIENT ID: %q", r)
	}
	return strings.TrimSpace(r[1:])
}

// clientFlags returns the flags of client id as CLIENT LIST shows them,
// and whether the client exists.
func clientFlags(t testing.TB, d *respConn, id string) (string, bool) {
	t.Helper()
	r := d.do("CLIENT", "LIST", "ID", id)
	_, body, _ := strings.Cut(r, "\r\n")
	for _, f := range strings.Fields(body) {
		if v, ok := strings.CutPrefix(f, "flags="); ok {
			return v, true
		}
	}
	return "", false
}

func wantInMulti(t testing.TB, d *respConn, id string, want bool) {
	t.Helper()
	flags, ok := clientFlags(t, d, id)
	if !ok {
		t.Fatalf("client %s is gone", id)
	}
	if strings.Contains(flags, "x") != want {
		t.Errorf("client %s flags %q, want in MULTI %v", id, flags, want)
	}
}

// wantGone waits until client id has left the server.
func wantGone(t testing.TB, d *respConn, id string) {
	t.Helper()
	waitFor(t, "client "+id+" to leave the server", func() bool {
		_, ok := clientFlags(t, d, id)
		return !ok
	})
}

func wantExists(t testing.TB, d *respConn, key string, want int) {
	t.Helper()
	if got := d.do("EXISTS", key); got != ":"+strconv.Itoa(want)+"\r\n" {
		t.Errorf("EXISTS %q: %q, want %d", key, got, want)
	}
}

func dbsize(t testing.TB, d *respConn) int {
	t.Helper()
	r := d.do("DBSIZE")
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(r, ":")))
	if err != nil {
		t.Fatalf("DBSIZE: %q", r)
	}
	return n
}

// wantNoMissKeys checks that no renamed miss key exists in the database.
func wantNoMissKeys(t testing.TB, d *respConn) {
	t.Helper()
	cursor := "0"
	for {
		r := d.do("SCAN", cursor, "MATCH", "*snag-miss*", "COUNT", "1000")
		// *2 $n cursor *m ...
		rest := strings.SplitN(r, "\r\n", 4)
		if len(rest) < 4 {
			t.Fatalf("SCAN: %q", r)
		}
		cursor = rest[2]
		if !strings.HasPrefix(rest[3], "*0\r\n") {
			t.Fatalf("miss keys exist: %q", rest[3])
		}
		if cursor == "0" {
			return
		}
	}
}

// waitFor polls cond for up to 10s.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
