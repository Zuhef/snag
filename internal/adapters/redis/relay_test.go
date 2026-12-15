package redis

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

func TestPlainPipelineInOrder(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	inj := &testInjector{}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	var b strings.Builder
	for i := range 100 {
		b.WriteString(cmd("ECHO", strconv.Itoa(i)))
	}
	h.send(b.String())
	for i := range 100 {
		want := fmt.Sprintf("$%d\r\n%d\r\n", len(strconv.Itoa(i)), i)
		if got := h.reply(); got != want {
			t.Fatalf("reply %d = %q, want %q", i, got, want)
		}
	}
	h.client.(*net.TCPConn).CloseWrite()
	if rest := h.expectEOF(); rest != "" {
		t.Fatalf("after the last reply: %q", rest)
	}
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	toks := inj.tokens()
	if len(toks) != 100 {
		t.Fatalf("%d tokens, want 100", len(toks))
	}
	for i, tok := range toks {
		if tok.out.Kind != OutcomeReplied || tok.name != "echo" {
			t.Fatalf("token %d: %+v %s", i, tok.out, tok.name)
		}
	}
}

// TestPipelineRandomFaults pipelines 10k commands with errors, misses,
// delays, DISCARD substitutes, watch aborts in and out of MULTI and passes
// mixed at random: the client gets exactly one reply per command, in
// order, and never the nonce.
func TestPipelineRandomFaults(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	rng := mrand.New(mrand.NewPCG(1, 2))
	const n = 10000
	var reqs, wants []string
	var faults []*Fault // per command, in order
	var outs []Outcome  // per command: the expected kind and NotApplied
	add := func(req, want string, f *Fault, out OutcomeKind, na bool) {
		reqs, wants, faults = append(reqs, req), append(wants, want), append(faults, f)
		outs = append(outs, Outcome{Kind: out, NotApplied: na})
	}
	for i := 0; len(reqs) < n; i++ {
		k := strconv.Itoa(i)
		v := "v:k" + k
		val := fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
		switch rng.IntN(8) {
		case 0, 1: // pass
			add(cmd("GET", "k"+k), val, nil, OutcomeReplied, false)
		case 2: // error
			add(cmd("GET", "e"+k), "-READONLY You can't write against a read only replica.\r\n",
				errFault("READONLY", "You can't write against a read only replica."), OutcomeSwapped, false)
		case 3: // miss
			add(cmd("GET", "m"+k), "$-1\r\n", kindFault(rules.KindRedisMiss), OutcomeReplied, false)
		case 4: // error on DISCARD outside MULTI: the DISCARD substitute errors
			add(cmd("DISCARD"), "-ERR injected\r\n", errInjected, OutcomeSwapped, false)
		case 5: // delay only
			add(cmd("GET", "k"+k), val, &Fault{Delay: 100 * time.Microsecond}, OutcomeReplied, false)
		case 6: // watch abort outside MULTI: not carried out
			add(cmd("EXEC"), resp.ExecWithoutMulti, kindFault(rules.KindRedisWatchAbort), OutcomeSwapped, true)
		case 7: // watch abort inside MULTI
			add(cmd("MULTI"), "+OK\r\n", nil, OutcomeReplied, false)
			add(cmd("SET", "w"+k, "1"), "+QUEUED\r\n", nil, OutcomeReplied, false)
			add(cmd("EXEC"), resp.NullArray, kindFault(rules.KindRedisWatchAbort), OutcomeSwapped, false)
		}
	}
	var mu sync.Mutex
	next := 0
	inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault {
		mu.Lock()
		defer mu.Unlock()
		next++
		return faults[next-1]
	}}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	// Batches stay below the cap, so every command is inspected and the
	// Injector's calls follow the commands one for one.
	const batch = 1000
	for start := 0; start < len(reqs); start += batch {
		end := min(start+batch, len(reqs))
		go func(s string) { _, _ = io.WriteString(h.client, s) }(strings.Join(reqs[start:end], ""))
		for i := start; i < end; i++ {
			if got := h.reply(); got != wants[i] {
				t.Fatalf("reply %d = %q, want %q", i, got, wants[i])
			}
		}
	}
	h.client.Close()
	_ = h.wait()
	h.cancel()
	if errs := inj.errors(); len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	for i, tok := range inj.tokens() {
		if tok.out.Kind != outs[i].Kind || tok.out.NotApplied != outs[i].NotApplied {
			t.Fatalf("command %d (%s) outcome %+v, want %+v", i, tok.name, tok.out, outs[i])
		}
	}
}

// TestSwapAtEachPosition faults one command of a pipeline at every
// position in turn.
func TestSwapAtEachPosition(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	up := fakeServer(t, srv.serve)
	const n = 8
	for k := range n {
		inj := &testInjector{command: func(c *resp.CommandInfo, keys []string) *Fault {
			if keys[0] == "k"+strconv.Itoa(k) {
				return errFault("ERR", "boom")
			}
			return nil
		}}
		h := newHarness(t, up, inj, Options{})
		var b strings.Builder
		for i := range n {
			b.WriteString(cmd("GET", "k"+strconv.Itoa(i)))
		}
		h.send(b.String())
		for i := range n {
			want := "$4\r\nv:k" + strconv.Itoa(i) + "\r\n"
			if i == k {
				want = "-ERR boom\r\n"
			}
			if got := h.reply(); got != want {
				t.Fatalf("fault at %d: reply %d = %q, want %q", k, i, got, want)
			}
		}
		h.client.Close()
		_ = h.wait()
		if o := inj.outcome(k); o.Kind != OutcomeSwapped {
			t.Fatalf("faulted outcome %+v", o)
		}
	}
}

// TestOverCapRunsMerge pipelines more commands than may be inspected
// while the server withholds every reply: the client is never blocked,
// commands past the cap are forwarded uninspected and every reply arrives
// in order.
func TestOverCapRunsMerge(t *testing.T) {
	checkLeaks(t)
	const n = maxPending + 300
	release := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		var replies bytes.Buffer
		for i := range n {
			args, err := readCmd(cr)
			if err != nil {
				return
			}
			fmt.Fprintf(&replies, "$%d\r\n%s\r\n", len(args[1]), args[1])
			if i == n-1 {
				close(release)
			}
		}
		_, _ = c.Write(replies.Bytes())
		for {
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "+PONG\r\n")
		}
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	var b strings.Builder
	for i := range n {
		b.WriteString(cmd("ECHO", strconv.Itoa(i)))
	}
	h.send(b.String())
	select {
	case <-release:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay blocked the pipeline at the cap")
	}
	for i := range n {
		if got, want := h.reply(), fmt.Sprintf("$%d\r\n%d\r\n", len(strconv.Itoa(i)), i); got != want {
			t.Fatalf("reply %d = %q, want %q", i, got, want)
		}
	}
	if got := len(inj.tokens()); got != maxPending {
		t.Fatalf("%d commands inspected, want %d", got, maxPending)
	}
	// Once replies drained, commands are inspected again.
	h.send(cmd("PING"))
	_ = h.reply()
	if got := len(inj.tokens()); got != maxPending+1 {
		t.Fatalf("%d commands inspected after the drain, want %d", got, maxPending+1)
	}
}

// TestOverCapHelloMakesProtocolUnknown: a HELLO forwarded uninspected
// makes the protocol version unknown, so a later redis_watch_abort closes.
func TestOverCapHelloMakesProtocolUnknown(t *testing.T) {
	checkLeaks(t)
	const n = maxPending + 1
	srv := &redisLike{}
	gate := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		<-gate
		srv.serve(c)
	})
	inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
	h := newHarness(t, up, inj, Options{})
	var b strings.Builder
	for range n - 1 {
		b.WriteString(cmd("PING"))
	}
	b.WriteString(cmd("HELLO", "2"))
	h.send(b.String())
	// Wait until the HELLO was forwarded uninspected.
	waitFor(t, func() bool { return len(inj.tokens()) == maxPending })
	time.Sleep(50 * time.Millisecond)
	close(gate)
	for range n {
		_ = h.reply()
	}
	h.send(cmd("MULTI") + cmd("EXEC"))
	if got := h.reply(); got != "+OK\r\n" {
		t.Fatalf("MULTI: %q", got)
	}
	if rest := h.expectEOF(); rest != "" {
		t.Fatalf("EXEC answered %q with an unknown protocol", rest)
	}
	if err := h.wait(); !errors.Is(err, errProtocolUnknown) {
		t.Fatalf("HandleConn: %v", err)
	}
	toks := inj.tokens()
	if o := toks[len(toks)-1].out; o.Kind != OutcomeClosed || !o.NotApplied {
		t.Fatalf("EXEC outcome %+v", o)
	}
}

func waitFor(t testing.TB, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestPassthroughTriggers: once a trigger is forwarded the connection is
// relayed raw both ways, byte for byte, with no further decisions.
func TestPassthroughTriggers(t *testing.T) {
	checkLeaks(t)
	cases := []struct {
		name, req, reason, reply string
	}{
		{"subscribe", cmd("SUBSCRIBE", "ch"), resp.PassSubscribe, "*3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n"},
		{"psubscribe", cmd("PSUBSCRIBE", "c*"), resp.PassSubscribe, "*3\r\n$10\r\npsubscribe\r\n$2\r\nc*\r\n:1\r\n"},
		{"ssubscribe", cmd("SSUBSCRIBE", "ch"), resp.PassSubscribe, "*3\r\n$10\r\nssubscribe\r\n$2\r\nch\r\n:1\r\n"},
		{"unsubscribe", cmd("UNSUBSCRIBE"), resp.PassSubscribe, "*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n"},
		{"punsubscribe", cmd("PUNSUBSCRIBE"), resp.PassSubscribe, "*3\r\n$12\r\npunsubscribe\r\n$-1\r\n:0\r\n"},
		{"sunsubscribe", cmd("SUNSUBSCRIBE"), resp.PassSubscribe, "*3\r\n$12\r\nsunsubscribe\r\n$-1\r\n:0\r\n"},
		{"monitor", cmd("MONITOR"), resp.PassMonitor, "+OK\r\n"},
		{"client-reply-off", cmd("CLIENT", "REPLY", "OFF"), resp.PassClientReply, ""},
		{"client-reply-skip", cmd("client", "reply", "skip"), resp.PassClientReply, ""},
		{"replconf-ack", cmd("REPLCONF", "ACK", "1"), resp.PassReplication, ""},
		{"replconf-getack", cmd("REPLCONF", "GETACK", "*"), resp.PassReplication, ""},
		{"sync", cmd("SYNC"), resp.PassReplication, "+FULLRESYNC 0000000000000000000000000000000000000000 0\r\n"},
		{"psync", cmd("PSYNC", "?", "-1"), resp.PassReplication, "+FULLRESYNC 0000000000000000000000000000000000000000 0\r\n"},
		{"inline", "PING\r\n", resp.PassInline, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inj := &testInjector{doneCh: make(chan *testTok, 8)}
			// The server answers PING, then the trigger with its own reply
			// (or none), then echoes the rest raw.
			h := newHarness(t, fakeServer(t, func(c net.Conn) {
				cr := resp.NewCommandReader(c)
				if _, err := readCmd(cr); err != nil {
					return
				}
				_, _ = io.WriteString(c, "+PONG\r\n")
				if tc.reason != resp.PassInline {
					if _, err := readCmd(cr); err != nil {
						return
					}
					_, _ = io.WriteString(c, tc.reply)
				}
				_, _ = io.Copy(c, cr.Reader())
			}), inj, Options{})
			h.send(cmd("PING"))
			if got := h.reply(); got != "+PONG\r\n" {
				t.Fatalf("PING: %q", got)
			}
			<-inj.doneCh
			h.send(tc.req)
			select {
			case tok := <-inj.doneCh:
				if tok.out.Kind != OutcomePassthrough || tok.out.Passthrough != tc.reason {
					t.Fatalf("trigger outcome %+v", tok.out)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("trigger not settled")
			}
			want := tc.reply
			if tc.reason == resp.PassInline {
				want = tc.req
			}
			// Bytes that are not a valid request pass untouched now.
			raw := "*1\r\n$4\r\nPINGxx\r\n\x00\xff"
			h.send(raw)
			want += raw
			_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
			got := make([]byte, len(want))
			if _, err := io.ReadFull(io.MultiReader(h.rr.Reader(), h.client), got); err != nil || string(got) != want {
				t.Fatalf("raw relay: %q, %v; want %q", got, err, want)
			}
			if n := len(inj.tokens()); n != 2 {
				t.Fatalf("%d tokens, want 2", n)
			}
			h.client.Close()
			if err := h.wait(); err != nil {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// TestPassthroughOverCap: a trigger over the cap still switches the
// connection, without a token.
func TestPassthroughOverCap(t *testing.T) {
	checkLeaks(t)
	gate := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		<-gate
		cr := resp.NewCommandReader(c)
		for range maxPending {
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "+PONG\r\n")
		}
		if _, err := readCmd(cr); err != nil {
			return
		}
		_, _ = io.Copy(c, cr.Reader())
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(strings.Repeat(cmd("PING"), maxPending) + cmd("REPLCONF", "ACK", "1"))
	waitFor(t, func() bool { return len(inj.tokens()) == maxPending })
	close(gate)
	for range maxPending {
		if got := h.reply(); got != "+PONG\r\n" {
			t.Fatalf("PING: %q", got)
		}
	}
	h.send("anything\r\n")
	got := make([]byte, len("anything\r\n"))
	_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(io.MultiReader(h.rr.Reader(), h.client), got); err != nil || string(got) != "anything\r\n" {
		t.Fatalf("raw: %q, %v", got, err)
	}
	h.client.Close()
	_ = h.wait()
	if n := len(inj.tokens()); n != maxPending {
		t.Fatalf("%d tokens, want %d", n, maxPending)
	}
}

// TestNoReplyEntriesWakeBackend: a trigger without a reply on an idle
// connection is settled at once, not when the server next speaks.
func TestNoReplyEntriesWakeBackend(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	inj := &testInjector{doneCh: make(chan *testTok, 4)}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("PING"))
	_ = h.reply()
	<-inj.doneCh
	time.Sleep(20 * time.Millisecond) // the backend now waits for upstream bytes
	h.send(cmd("REPLCONF", "ACK", "1"))
	select {
	case tok := <-inj.doneCh:
		if tok.out.Kind != OutcomePassthrough {
			t.Fatalf("outcome %+v", tok.out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("REPLCONF ACK not settled while the server is silent")
	}
	h.send(cmd("PING"))
	if got := h.reply(); got != cmd("PING") {
		t.Fatalf("raw echo: %q", got)
	}
}

func TestProtocolTrackingAndWatchAbort(t *testing.T) {
	checkLeaks(t)
	cases := []struct {
		name, setup, want string
		notApplied        bool
	}{
		{"resp2", "", resp.NullArray, false},
		{"resp3", cmd("HELLO", "3"), resp.Null, false},
		{"resp3-reset", cmd("HELLO", "3") + cmd("RESET"), resp.NullArray, false},
		{"resp3-back-to-2", cmd("HELLO", "3") + cmd("HELLO", "2"), resp.NullArray, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := &redisLike{}
			inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
			h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
			h.send(tc.setup + cmd("MULTI") + cmd("SET", "a", "1") + cmd("EXEC") + cmd("PING"))
			for range strings.Count(tc.setup, "*") {
				_ = h.reply()
			}
			for _, w := range []string{"+OK\r\n", "+QUEUED\r\n", tc.want, "+PONG\r\n"} {
				if got := h.reply(); got != w {
					t.Fatalf("got %q, want %q", got, w)
				}
			}
			names := srv.names()
			if names[len(names)-2] != "DISCARD" {
				t.Fatalf("server saw %q", names)
			}
		})
	}
	t.Run("no-multi", func(t *testing.T) {
		srv := &redisLike{}
		inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("EXEC"))
		if got := h.reply(); got != resp.ExecWithoutMulti {
			t.Fatalf("got %q", got)
		}
		h.send(cmd("PING"))
		_ = h.reply()
		if o := inj.outcome(0); o.Kind != OutcomeSwapped || !o.NotApplied {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("hello-queued", func(t *testing.T) {
		srv := &redisLike{}
		inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("MULTI") + cmd("HELLO", "3") + cmd("EXEC"))
		for _, w := range []string{"+OK\r\n", "+QUEUED\r\n"} {
			if got := h.reply(); got != w {
				t.Fatalf("got %q, want %q", got, w)
			}
		}
		if rest := h.expectEOF(); rest != "" {
			t.Fatalf("EXEC answered %q", rest)
		}
		if err := h.wait(); !errors.Is(err, errProtocolUnknown) {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(2); o.Kind != OutcomeClosed || !o.NotApplied {
			t.Fatalf("outcome %+v", o)
		}
	})
}

// TestSwapVerification: a swap whose reply is not the expected error
// closes; a forwarded command answered with the nonce closes without
// relaying it.
func TestSwapVerification(t *testing.T) {
	checkLeaks(t)
	t.Run("swap-without-nonce", func(t *testing.T) {
		srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
			if bytes.HasPrefix(args[0], []byte("snag.")) {
				return "-ERR something else\r\n", true, true
			}
			return "", false, false
		}}
		inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("PING") + cmd("GET", "k"))
		if got := h.reply(); got != "+PONG\r\n" {
			t.Fatalf("PING: %q", got)
		}
		if rest := h.expectEOF(); rest != "" {
			t.Fatalf("after mismatch: %q", rest)
		}
		if err := h.wait(); !errors.Is(err, errMismatch) {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(1); o.Kind != OutcomeClosed {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("nonce-at-forward", func(t *testing.T) {
		// The server answers the substitute twice: the second error with
		// the nonce lands on the forwarded command after it.
		var name []byte
		srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
			if bytes.HasPrefix(args[0], []byte("snag.")) {
				name = args[0]
				e := "-ERR unknown command '" + string(args[0]) + "'\r\n"
				return e + e, true, true
			}
			return "", false, false
		}}
		inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("GET", "k") + cmd("PING"))
		if got := h.reply(); got != "-ERR x\r\n" {
			t.Fatalf("GET: %q", got)
		}
		rest := h.expectEOF()
		if strings.Contains(rest, "snag.") || len(name) == 0 {
			t.Fatalf("client got %q", rest)
		}
		if err := h.wait(); !errors.Is(err, errOrderLost) {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(1); o.Kind != OutcomeClosed {
			t.Fatalf("PING outcome %+v", o)
		}
	})
	t.Run("watch-abort-blob-noauth", func(t *testing.T) {
		// Only a simple error's text is quoted in the aborted EXEC: a blob
		// error can hold CR and LF.
		srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
			if string(args[0]) == "DISCARD" {
				return "!19\r\nNOAUTH x\r\n+OK\r\n:1\r\n\r\n", true, true
			}
			return "", false, false
		}}
		inj := &testInjector{command: faultOn("exec", kindFault(rules.KindRedisWatchAbort))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("EXEC"))
		if rest := h.expectEOF(); rest != "" {
			t.Fatalf("client got %q", rest)
		}
		if err := h.wait(); !errors.Is(err, errMismatch) {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed || !o.NotApplied {
			t.Fatalf("outcome %+v", o)
		}
	})
	t.Run("discard-substitute", func(t *testing.T) {
		srv := &redisLike{}
		inj := &testInjector{command: faultOn("exec", errFault("EXECABORT", "Transaction discarded"))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("MULTI") + cmd("SET", "a", "1") + cmd("EXEC") + cmd("EXEC"))
		for _, w := range []string{"+OK\r\n", "+QUEUED\r\n", "-EXECABORT Transaction discarded\r\n", "-EXECABORT Transaction discarded\r\n"} {
			if got := h.reply(); got != w {
				t.Fatalf("got %q, want %q", got, w)
			}
		}
		if n := srv.names(); strings.Join(n, " ") != "MULTI SET DISCARD DISCARD" {
			t.Fatalf("server saw %v", n)
		}
	})
}

// TestUnknownNameAnsweredAsTransaction: a name the relay cannot classify
// (a NUL in it) may still run as EXEC, MULTI or DISCARD on the server, as
// a hash collision in its command table can make it do. The relay keeps
// no transaction state of its own and checks every substitute's answer,
// so the client is never told the transaction is in a state the server
// is not in.
func TestUnknownNameAnsweredAsTransaction(t *testing.T) {
	checkLeaks(t)
	wa := kindFault(rules.KindRedisWatchAbort)
	execAbort := "-EXECABORT Transaction discarded because of previous errors.\r\n"
	for _, tc := range []struct {
		name  string
		fault func(*resp.CommandInfo, []string) *Fault
		send  string
		want  string
		err   error
	}{
		{"hidden-multi/watch_abort", faultOn("exec", wa),
			cmd("multi\x00x") + cmd("SET", "k", "1") + cmd("EXEC") + cmd("EXISTS", "k"),
			"+OK\r\n+QUEUED\r\n" + resp.NullArray + ":0\r\n", nil},
		{"hidden-exec/watch_abort", faultOn("exec", wa),
			cmd("exec\x00x") + cmd("EXEC"),
			"-ERR EXEC without MULTI\r\n" + resp.ExecWithoutMulti, nil},
		{"hidden-exec-in-multi/watch_abort", faultOn("exec", wa),
			cmd("MULTI") + cmd("SET", "k", "1") + cmd("exec\x00x") + cmd("EXEC") + cmd("EXISTS", "k"),
			"+OK\r\n+QUEUED\r\n*1\r\n+OK\r\n" + resp.ExecWithoutMulti + ":1\r\n", nil},
		{"hidden-multi/error", faultOn("get", errFault("ERR", "injected")),
			cmd("multi\x00x") + cmd("GET", "k") + cmd("EXEC"),
			"+OK\r\n-ERR injected\r\n" + execAbort, nil},
		{"hidden-multi/error-on-exec", faultOn("exec", errFault("ERR", "injected")),
			cmd("multi\x00x") + cmd("SET", "k", "1") + cmd("EXEC") + cmd("PING") + cmd("EXISTS", "k"),
			"+OK\r\n+QUEUED\r\n-ERR injected\r\n+PONG\r\n:0\r\n", nil},
		{"hidden-discard/error-on-exec", faultOn("exec", errFault("ERR", "injected")),
			cmd("MULTI") + cmd("discard\x00x") + cmd("EXEC") + cmd("PING"),
			"+OK\r\n+OK\r\n-ERR injected\r\n+PONG\r\n", nil},
		{"hidden-multi/hello-queued", faultOn("exec", wa),
			cmd("multi\x00x") + cmd("HELLO", "3") + cmd("EXEC"),
			"+OK\r\n+QUEUED\r\n", errProtocolUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &redisLike{nulRuns: true}
			inj := &testInjector{command: tc.fault}
			h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
			h.send(tc.send)
			if tc.err == nil {
				_ = h.client.(*net.TCPConn).CloseWrite()
			}
			if got := h.expectEOF(); got != tc.want {
				t.Fatalf("client got %q, want %q", got, tc.want)
			}
			if err := h.wait(); !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) {
				t.Fatalf("HandleConn: %v", err)
			}
			unknown := 0
			for _, tok := range inj.tokens() {
				if c := tok.info; c.Name == "" {
					unknown++
					if c.Known || c.Class != resp.ClassNone {
						t.Fatalf("a NUL name classified %+v", c)
					}
				}
			}
			if unknown != 1 {
				t.Fatalf("%d commands decided as unknown, want 1", unknown)
			}
		})
	}
}

// TestOneErrorPerConnection: once a proxy error was reported and the
// connection relayed uninspected, a server that later names the
// substitute still has the connection closed, without a second error.
func TestOneErrorPerConnection(t *testing.T) {
	checkLeaks(t)
	for _, tc := range []struct {
		name   string
		reply2 string // the reply after the substitute's
		detail string
	}{
		{"unsolicited", "-DENIED x\r\n", unsolicitedDetail},
		{"framing", "+P\rX\r\n", framingDetail("expected CRLF", false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeServer(t, func(c net.Conn) {
				cr := resp.NewCommandReader(c)
				args, err := readCmd(cr)
				if err != nil {
					return
				}
				nonceErr := "-ERR unknown command '" + string(args[0]) + "'\r\n"
				_, _ = io.WriteString(c, nonceErr)
				if tc.name == "framing" {
					if _, err := readCmd(cr); err != nil {
						return
					}
				} else {
					time.Sleep(50 * time.Millisecond)
				}
				_, _ = io.WriteString(c, tc.reply2)
				time.Sleep(50 * time.Millisecond)
				_, _ = io.WriteString(c, nonceErr)
				_, _ = io.Copy(io.Discard, c)
			})
			inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
			h := newHarness(t, up, inj, Options{})
			h.send(cmd("GET", "k"))
			if got := h.reply(); got != "-ERR x\r\n" {
				t.Fatalf("GET: %q", got)
			}
			if tc.name == "framing" {
				h.send(cmd("PING"))
			}
			if got := h.expectEOF(); got != tc.reply2 {
				t.Fatalf("client got %q", got)
			}
			if err := h.wait(); err != nil {
				t.Fatalf("HandleConn: %v", err)
			}
			if errs := inj.errors(); len(errs) != 1 || errs[0] != tc.detail {
				t.Fatalf("errors %q", errs)
			}
		})
	}
}

func TestUnsolicitedReply(t *testing.T) {
	checkLeaks(t)
	push := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		if _, err := readCmd(cr); err != nil {
			return
		}
		_, _ = io.WriteString(c, "+PONG\r\n")
		<-push
		_, _ = io.WriteString(c, "-ERR max number of clients reached\r\n")
		_, _ = io.Copy(c, cr.Reader())
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("PING"))
	_ = h.reply()
	close(push)
	if got := h.reply(); got != "-ERR max number of clients reached\r\n" {
		t.Fatalf("unsolicited: %q", got)
	}
	waitFor(t, func() bool { return len(inj.errors()) == 1 })
	if e := inj.errors()[0]; e != unsolicitedDetail {
		t.Fatalf("error %q", e)
	}
	h.send(cmd("GET", "k"))
	if got := h.reply(); got != cmd("GET", "k") {
		t.Fatalf("raw: %q", got)
	}
	if n := len(inj.tokens()); n != 1 {
		t.Fatalf("%d tokens after the switch", n)
	}
	h.client.Close()
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
}

// TestUnsolicitedRace sends an unsolicited reply while a faulted command
// is decided: the swap completes, or the decision is abandoned and the
// original command forwarded, or the relay closes with one error event.
// The nonce never reaches the client and every token is settled once.
func TestUnsolicitedRace(t *testing.T) {
	checkLeaks(t)
	seen := map[OutcomeKind]int{}
	defer func() { t.Logf("outcomes: %v", seen) }()
	for i := range 300 {
		var got [][]byte
		gotCh := make(chan [][]byte, 1)
		delay := time.Duration(mrand.IntN(400)) * time.Microsecond
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				time.Sleep(delay)
				_, _ = io.WriteString(c, "-DENIED unsolicited\r\n")
			}()
			var seen [][]byte
			defer func() { <-sent; gotCh <- seen }()
			for {
				args, err := readCmd(cr)
				if err != nil {
					return
				}
				seen = append(seen, args[0])
				if bytes.HasPrefix(args[0], []byte("snag.")) {
					_, _ = io.WriteString(c, "-ERR unknown command '"+string(args[0])+"'\r\n")
				} else {
					_, _ = io.WriteString(c, "+PONG\r\n")
				}
			}
		})
		inj := &testInjector{command: faultOn("ping", errFault("ERR", "x"))}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING"))
		h.client.(*net.TCPConn).CloseWrite()
		_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		var b bytes.Buffer
		_, _ = io.Copy(&b, h.client)
		h.client.Close()
		err := h.wait()
		got = <-gotCh
		h.cancel()
		inj.checkDone(t)
		out := b.String()
		if strings.Contains(out, "snag.") {
			t.Fatalf("run %d: nonce reached the client: %q", i, out)
		}
		toks := inj.tokens()
		if len(toks) == 0 {
			// The switch came before the decision: forwarded uninspected.
			if len(got) == 0 || string(got[0]) != "PING" {
				t.Fatalf("run %d: undecided but server got %q", i, got)
			}
			continue
		}
		o := toks[0].out
		seen[o.Kind]++
		switch {
		case o.Kind == OutcomeSwapped:
			if !strings.Contains(out, "-ERR x\r\n") {
				t.Fatalf("run %d: swapped but client got %q", i, out)
			}
		case o.Kind == OutcomePassthrough:
			if len(got) == 0 || string(got[0]) != "PING" || !o.NotApplied {
				t.Fatalf("run %d: abandoned but server got %q (%+v)", i, got, o)
			}
		case o.Kind == OutcomeClosed:
			if !errors.Is(err, errMismatch) {
				t.Fatalf("run %d: closed with %v", i, err)
			}
		default:
			t.Fatalf("run %d: outcome %+v", i, o)
		}
	}
}

func TestUpstreamFraming(t *testing.T) {
	checkLeaks(t)
	t.Run("raw-after", func(t *testing.T) {
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			for range 3 {
				if _, err := readCmd(cr); err != nil {
					return
				}
			}
			_, _ = io.WriteString(c, "+OK\r\n*2\r\n+a\r\n?bad\r\n")
			_, _ = io.Copy(c, cr.Reader())
		})
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("SET", "a", "1") + cmd("GET", "a") + cmd("GET", "b"))
		want := "+OK\r\n*2\r\n+a\r\n?bad\r\n"
		got := make([]byte, len(want))
		_ = h.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(io.MultiReader(h.rr.Reader(), h.client), got); err != nil || string(got) != want {
			t.Fatalf("got %q, %v", got, err)
		}
		waitFor(t, func() bool { return len(inj.errors()) == 1 })
		if e := inj.errors()[0]; !strings.HasPrefix(e, "upstream reply not understood (") || !strings.HasSuffix(e, "relaying the connection uninspected") {
			t.Fatalf("error %q", e)
		}
		for i, w := range []OutcomeKind{OutcomeReplied, OutcomePassthrough, OutcomePassthrough} {
			if o := inj.outcome(i); o.Kind != w || (w == OutcomePassthrough && o.Passthrough != passFraming) {
				t.Fatalf("outcome %d: %+v", i, o)
			}
		}
		h.client.Close()
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
	})
	t.Run("swap-outstanding", func(t *testing.T) {
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			for range 2 {
				if _, err := readCmd(cr); err != nil {
					return
				}
			}
			_, _ = io.WriteString(c, "+OK\r\n?bad\r\n")
			_, _ = io.Copy(io.Discard, c)
		})
		inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("SET", "a", "1") + cmd("GET", "a"))
		if got := h.reply(); got != "+OK\r\n" {
			t.Fatalf("SET: %q", got)
		}
		if rest := h.expectEOF(); rest != "" {
			t.Fatalf("after framing error: %q", rest)
		}
		err := h.wait()
		if err == nil || !strings.HasPrefix(err.Error(), "upstream reply not understood (") || !strings.HasSuffix(err.Error(), "); closing") {
			t.Fatalf("HandleConn: %v", err)
		}
		if len(inj.errors()) != 0 {
			t.Fatalf("also reported as continuing: %v", inj.errors())
		}
	})
}

func TestDrop(t *testing.T) {
	checkLeaks(t)
	t.Run("answered", func(t *testing.T) {
		srv := &redisLike{}
		inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		h.send(cmd("PING") + cmd("INCR", "n") + cmd("PING"))
		if got := h.expectEOF(); got != "+PONG\r\n" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
		if o := inj.outcome(1); o.Kind != OutcomeDropped {
			t.Fatalf("outcome %+v", o)
		}
		if n := srv.names(); strings.Join(n, " ") != "PING INCR" {
			t.Fatalf("server saw %v", n)
		}
	})
	t.Run("never-answered", func(t *testing.T) {
		up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
		h := newHarness(t, up, inj, Options{ReplyWait: 200 * time.Millisecond})
		start := time.Now()
		h.send(cmd("PING") + cmd("INCR", "n"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
			t.Fatalf("closed after %v", d)
		}
		_ = h.wait()
		if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeClosed || b.Kind != OutcomeDropped {
			t.Fatalf("outcomes %+v %+v", a, b)
		}
	})
	t.Run("client-hangs-up", func(t *testing.T) {
		// The server closes on the half-close passed on, as Redis does.
		up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		inj := &testInjector{command: faultOn("incr", kindFault(rules.KindRedisDrop))}
		h := newHarness(t, up, inj, Options{})
		h.send(cmd("PING") + cmd("INCR", "n"))
		waitFor(t, func() bool { return len(inj.tokens()) == 2 })
		start := time.Now()
		h.client.Close()
		_ = h.wait()
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("closed after %v", d)
		}
		if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeClosed || b.Kind != OutcomeDropped {
			t.Fatalf("outcomes %+v %+v", a, b)
		}
	})
}

func TestTerminate(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
		return "", false, string(args[0]) == "BLPOP"
	}}
	inj := &testInjector{command: faultOn("ping", kindFault(rules.KindRedisTerminate))}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("BLPOP", "q", "0"))
	waitFor(t, func() bool { return len(srv.names()) == 1 })
	h.send(cmd("PING"))
	if got := h.expectEOF(); got != "" {
		t.Fatalf("client got %q", got)
	}
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeClosed || b.Kind != OutcomeTerminated {
		t.Fatalf("outcomes %+v %+v", a, b)
	}
	if n := srv.names(); len(n) != 1 {
		t.Fatalf("server saw %v", n)
	}
}

func TestClientProtocolError(t *testing.T) {
	checkLeaks(t)
	for _, tc := range []struct{ name, bad, reason string }{
		{"crlf", "*1\r\n$4\r\nPINGxx", "expected CRLF"},
		{"dollar", "*1\r\n+PING\r\n", "expected '$'"},
		{"bulk", "*1\r\n$-1\r\n", "invalid bulk length"},
		{"count", "*01\r\n", "invalid multibulk length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &redisLike{}
			inj := &testInjector{}
			h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
			h.send(cmd("PING") + tc.bad)
			want := "+PONG\r\n-ERR Protocol error: " + tc.reason + "\r\n"
			if got := h.expectEOF(); got != want {
				t.Fatalf("client got %q, want %q", got, want)
			}
			err := h.wait()
			if err == nil || err.Error() != "client sent an invalid request (Protocol error: "+tc.reason+"); closing as Redis does" {
				t.Fatalf("HandleConn: %v", err)
			}
			if n := srv.names(); len(n) != 1 {
				t.Fatalf("server saw %v", n)
			}
		})
	}
	t.Run("late", func(t *testing.T) {
		// The bad byte comes after the window: part of the command has
		// gone upstream, so the upstream connection is closed too.
		gotEOF := make(chan struct{})
		up := fakeServer(t, func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "+PONG\r\n")
			_, _ = io.Copy(io.Discard, cr.Reader())
			close(gotEOF)
		})
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		big := strings.Repeat("x", 70<<10)
		h.send(cmd("PING") + "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big + "!!")
		if got, want := h.expectEOF(), "+PONG\r\n-ERR Protocol error: expected CRLF\r\n"; got != want {
			t.Fatalf("client got %q, want %q", got, want)
		}
		select {
		case <-gotEOF:
		case <-time.After(5 * time.Second):
			t.Fatal("upstream not closed")
		}
		if o := inj.outcome(1); o.Kind != OutcomeClosed {
			t.Fatalf("SET outcome %+v", o)
		}
	})
}

func TestCrossProtocolGuard(t *testing.T) {
	checkLeaks(t)
	for _, name := range []string{"POST", "post", "Host:", "host:"} {
		srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
			return "", false, string(args[0]) == "BLPOP"
		}}
		inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault { return errFault("ERR", "x") }}
		h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
		inj.setCommand(nil)
		h.send(cmd("BLPOP", "q", "0"))
		waitFor(t, func() bool { return len(srv.names()) == 1 })
		inj.setCommand(func(*resp.CommandInfo, []string) *Fault { return errFault("ERR", "x") })
		h.send(cmd(name, "/") + cmd("PING"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("%s: client got %q", name, got)
		}
		if err := h.wait(); !errors.Is(err, errGuard) {
			t.Fatalf("%s: HandleConn: %v", name, err)
		}
		if n := len(inj.tokens()); n != 1 {
			t.Fatalf("%s: %d decisions", name, n)
		}
		if o := inj.outcome(0); o.Kind != OutcomeClosed {
			t.Fatalf("%s: outcome %+v", name, o)
		}
		if n := srv.names(); len(n) != 1 {
			t.Fatalf("%s: server saw %v", name, n)
		}
	}
	t.Run("over-cap", func(t *testing.T) {
		up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send(strings.Repeat(cmd("PING"), maxPending) + cmd("POST", "/"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); !errors.Is(err, errGuard) {
			t.Fatalf("HandleConn: %v", err)
		}
	})
}

func TestConnectionSetup(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	up := fakeServer(t, srv.serve)
	t.Run("probe", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		time.Sleep(50 * time.Millisecond)
		if h.dials.Load() != 0 {
			t.Fatal("dialed before the first client byte")
		}
		h.client.Close()
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
		if h.dials.Load() != 0 || len(inj.tokens()) != 0 || len(inj.errors()) != 0 {
			t.Fatal("a port probe was acted on")
		}
	})
	t.Run("first-byte-dials", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send("*")
		waitFor(t, func() bool { return h.dials.Load() == 1 })
		h.send("1\r\n$4\r\nPING\r\n")
		if got := h.reply(); got != "+PONG\r\n" {
			t.Fatalf("PING: %q", got)
		}
	})
	t.Run("client-tls", func(t *testing.T) {
		inj := &testInjector{}
		h := newHarness(t, up, inj, Options{})
		h.send("\x16\x03\x01\x00")
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); !errors.Is(err, errClientTLS) || !strings.Contains(err.Error(), "set tls.client: terminate") {
			t.Fatalf("HandleConn: %v", err)
		}
		if h.dials.Load() != 0 {
			t.Fatal("dialed for a TLS client")
		}
	})
	t.Run("startup-error", func(t *testing.T) {
		inj := &testInjector{startup: func(uint64) *Fault { return errFault("ERR", "max number of clients reached") }}
		h := newHarness(t, up, inj, Options{})
		if got := h.expectEOF(); got != "-ERR max number of clients reached\r\n" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); err != nil {
			t.Fatalf("HandleConn: %v", err)
		}
		if h.dials.Load() != 0 {
			t.Fatal("dialed after a startup error")
		}
	})
	t.Run("upstream-down", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := ln.Addr().String()
		ln.Close()
		inj := &testInjector{}
		h := newHarness(t, addr, inj, Options{})
		h.send(cmd("PING"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); err == nil || !strings.HasPrefix(err.Error(), "upstream unavailable: ") {
			t.Fatalf("HandleConn: %v", err)
		}
	})
}

func TestHalfCloseDeliversReplies(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	inj := &testInjector{}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("PING") + cmd("ECHO", "x"))
	h.client.(*net.TCPConn).CloseWrite()
	if got := h.expectEOF(); got != "+PONG\r\n$1\r\nx\r\n" {
		t.Fatalf("client got %q", got)
	}
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
}

// TestHalfCloseAfterProtocolErrorOrDrop: a client that stops sending right
// after a bad request or a dropped command still gets the replies due
// before it, then the error line or the close, as Redis answers a
// half-closed stream.
func TestHalfCloseAfterProtocolErrorOrDrop(t *testing.T) {
	checkLeaks(t)
	big := strings.Repeat("x", 70<<10)
	for _, tc := range []struct {
		name, send, want string
		fault            *Fault
		err              string
		out              OutcomeKind // of the last token
	}{
		{"protocol-error", cmd("PING") + cmd("PING") + "*1\r\n$x\r\n", "+PONG\r\n+PONG\r\n-ERR Protocol error: invalid bulk length\r\n",
			nil, "invalid bulk length", OutcomeReplied},
		{"late-protocol-error", cmd("PING") + "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big + "!!",
			"+PONG\r\n-ERR Protocol error: expected CRLF\r\n", nil, "expected CRLF", OutcomeClosed},
		{"drop", cmd("PING") + cmd("INCR", "n") + cmd("PING"), "+PONG\r\n", kindFault(rules.KindRedisDrop), "", OutcomeDropped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &redisLike{}
			inj := &testInjector{command: faultOn("incr", tc.fault)}
			h := newHarness(t, fakeServer(t, srv.serve), inj, Options{ReplyWait: 5 * time.Second})
			start := time.Now()
			h.send(tc.send)
			h.client.(*net.TCPConn).CloseWrite()
			if got := h.expectEOF(); got != tc.want {
				t.Fatalf("client got %q, want %q", got, tc.want)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("closed after %v", d)
			}
			err := h.wait()
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || err.Error() != "client sent an invalid request (Protocol error: "+tc.err+"); closing as Redis does") {
				t.Fatalf("HandleConn: %v", err)
			}
			toks := inj.tokens()
			if o := toks[len(toks)-1].out; o.Kind != tc.out {
				t.Fatalf("last outcome %+v", o)
			}
		})
	}
}

// TestCutDecidedRequest: a decided request whose arguments past the
// window end in a bad byte or in the end of the client's stream is not
// answered: the client gets the replies before it, then the error line or
// the close, and a terminal action decided for it is reported as not
// carried out. Nothing standing in for it reaches the server.
func TestCutDecidedRequest(t *testing.T) {
	checkLeaks(t)
	big := strings.Repeat("x", 70<<10)
	req := "*3\r\n$4\r\nHGET\r\n$1\r\nk\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big
	for _, fc := range []struct {
		name  string
		fault *Fault
	}{
		{"none", nil},
		{"error", errFault("ERR", "injected")},
		{"drop", kindFault(rules.KindRedisDrop)},
		{"miss", kindFault(rules.KindRedisMiss)},
		{"delayed-error", &Fault{Delay: time.Millisecond, Kind: rules.KindRedisError, Error: &rules.RedisErrorAction{Code: "ERR", Message: "injected"}}},
	} {
		for _, end := range []struct{ name, tail, line string }{
			{"protocol-error", "!!", "-ERR Protocol error: expected CRLF\r\n"},
			{"eof", "", ""},
		} {
			t.Run(fc.name+"-"+end.name, func(t *testing.T) {
				srv := &redisLike{}
				inj := &testInjector{command: faultOn("hget", fc.fault)}
				h := newHarness(t, fakeServer(t, srv.serve), inj, Options{ReplyWait: 5 * time.Second})
				h.send(cmd("PING") + req + end.tail)
				// Time for a reply to whatever went upstream to come back.
				time.Sleep(100 * time.Millisecond)
				h.client.(*net.TCPConn).CloseWrite()
				if got, want := h.expectEOF(), "+PONG\r\n"+end.line; got != want {
					t.Fatalf("client got %q, want %q", got, want)
				}
				err := h.wait()
				if end.line == "" && err != nil || end.line != "" && err == nil {
					t.Fatalf("HandleConn: %v", err)
				}
				if o := inj.outcome(1); o.Kind != OutcomeClosed || o.NotApplied != (fc.fault != nil) {
					t.Fatalf("HGET outcome %+v", o)
				}
				if n := srv.names(); strings.Join(n, " ") != "PING" {
					t.Fatalf("server saw %q", n)
				}
			})
		}
	}
}

// TestCutBeforeForwarding: a client stream that ends inside a request
// before any of it went upstream is a half-close after the last complete
// request: every reply due still arrives.
func TestCutBeforeForwarding(t *testing.T) {
	checkLeaks(t)
	for _, cut := range []struct{ name, tail string }{
		{"next", "*2\r\n$3"},
		{"classify", "*2\r\n$3\r\nGE"},
		{"examine", "*2\r\n$3\r\nGET\r\n$1\r\nk"},
	} {
		t.Run(cut.name, func(t *testing.T) {
			srv := &redisLike{}
			up := fakeServer(t, srv.serve)
			for range 10 {
				inj := &testInjector{}
				h := newHarness(t, up, inj, Options{ReplyWait: 5 * time.Second})
				h.send(cmd("PING") + cmd("ECHO", "x") + cut.tail)
				h.client.(*net.TCPConn).CloseWrite()
				if got, want := h.expectEOF(), "+PONG\r\n$1\r\nx\r\n"; got != want {
					t.Fatalf("client got %q, want %q", got, want)
				}
				if err := h.wait(); err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
				for i, tok := range inj.tokens() {
					if tok.out.Kind != OutcomeReplied {
						t.Fatalf("token %d (%s) %+v", i, tok.name, tok.out)
					}
				}
			}
		})
	}
}

// TestCloseRunsForwardedCommands: redis_terminate and the guard close
// both connections, but a command forwarded before them in the same read
// still reaches the server and runs; its reply is lost.
func TestCloseRunsForwardedCommands(t *testing.T) {
	checkLeaks(t)
	for _, tc := range []struct{ name, last string }{
		{"terminate", cmd("GET", "x")},
		{"guard", cmd("POST", "/")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &redisLike{}
			inj := &testInjector{command: faultOn("get", kindFault(rules.KindRedisTerminate))}
			h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
			h.send(cmd("SET", "k", "1") + tc.last)
			if got := h.expectEOF(); got != "" {
				t.Fatalf("client got %q", got)
			}
			_ = h.wait()
			waitFor(t, func() bool { _, ok := srv.key("k"); return ok })
			if o := inj.outcome(0); o.Kind != OutcomeClosed {
				t.Fatalf("SET outcome %+v", o)
			}
		})
	}
}

// TestRawTailReleased: in an uninspected relay, bytes that could begin the
// substitute's name are held only while more are on the way, so a stream
// that pauses after them, such as a disk-based full resync whose payload
// has no trailing CRLF, is not stalled.
func TestRawTailReleased(t *testing.T) {
	checkLeaks(t)
	quit := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		if _, err := readCmd(resp.NewCommandReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "+FULLRESYNC 0123 0\r\n$4\r\nabcs")
		<-quit
	})
	t.Cleanup(func() { close(quit) })
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("PSYNC", "?", "-1"))
	want := "+FULLRESYNC 0123 0\r\n$4\r\nabcs"
	_ = h.client.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(h.client, got); err != nil || string(got) != want {
		t.Fatalf("client got %q, %v", got, err)
	}
	h.cancel()
	_ = h.wait()
}

func TestDelayEndsEarly(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	start := time.Now()
	inj := &testInjector{
		command: faultOn("ping", &Fault{Delay: 10 * time.Second}),
		delayActive: func(*testTok) time.Duration {
			if time.Since(start) > 100*time.Millisecond {
				return 0
			}
			return 10 * time.Second
		},
	}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("PING"))
	if got := h.reply(); got != "+PONG\r\n" {
		t.Fatalf("PING: %q", got)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("delay lasted %v", d)
	}
}

func TestMissRenamesKeys(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	inj := &testInjector{command: faultOn("mget", kindFault(rules.KindRedisMiss))}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("MGET", "a", "bb"))
	_ = h.reply()
	srv.mu.Lock()
	argv := srv.argvs[0]
	srv.mu.Unlock()
	for i, k := range []string{"a", "bb"} {
		got := string(argv[i+1])
		if !strings.HasPrefix(got, k+"\x00snag-miss:") || len(got) != len(k)+27 {
			t.Fatalf("key %d sent as %q", i, got)
		}
	}
	if k := inj.tokens()[0].keys; strings.Join(k, ",") != "a,bb" {
		t.Fatalf("keys %q", k)
	}
}

// TestPushAndAttribute: top-level pushes and attributes take no FIFO
// position; an attribute before a substituted reply is dropped with it.
func TestPushAndAttribute(t *testing.T) {
	checkLeaks(t)
	const push = ">2\r\n$10\r\ninvalidate\r\n*1\r\n$1\r\nk\r\n"
	const attr = "|1\r\n+ttl\r\n:3\r\n"
	srv := &redisLike{extra: func(args [][]byte) (string, bool, bool) {
		switch {
		case bytes.HasPrefix(args[0], []byte("snag.")):
			return push + attr + "-ERR unknown command '" + string(args[0]) + "'\r\n", true, true
		case string(args[0]) == "GET":
			return attr + "$1\r\nv\r\n" + push, true, true
		}
		return "", false, false
	}}
	inj := &testInjector{command: faultOn("ping", errFault("ERR", "x"))}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send(cmd("PING") + cmd("GET", "k"))
	for _, w := range []string{push, "-ERR x\r\n", attr, "$1\r\nv\r\n", push} {
		if got := h.reply(); got != w {
			t.Fatalf("got %q, want %q", got, w)
		}
	}
	if a, b := inj.outcome(0), inj.outcome(1); a.Kind != OutcomeSwapped || b.Kind != OutcomeReplied {
		t.Fatalf("outcomes %+v %+v", a, b)
	}
}

// TestTeardownSettlesEveryToken cancels the context with replies due and
// a delay in progress.
func TestTeardownSettlesEveryToken(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	inj := &testInjector{command: faultOn("echo", &Fault{Delay: time.Minute})}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("PING") + cmd("GET", "a") + cmd("ECHO", "x"))
	waitFor(t, func() bool { return len(inj.tokens()) == 3 })
	start := time.Now()
	h.cancel()
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("teardown took %v", d)
	}
	inj.checkDone(t)
	for i := range 3 {
		if o := inj.outcome(i); o.Kind != OutcomeClosed {
			t.Fatalf("outcome %d: %+v", i, o)
		}
	}
}

func TestUpstreamClosesFirst(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) {
		cr := resp.NewCommandReader(c)
		_, _ = readCmd(cr)
		_, _ = io.WriteString(c, "+OK\r\n")
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("QUIT") + cmd("PING"))
	if got := h.expectEOF(); got != "+OK\r\n" {
		t.Fatalf("client got %q", got)
	}
	if err := h.wait(); err != nil {
		t.Fatalf("HandleConn: %v", err)
	}
	if o := inj.outcome(1); o.Kind != OutcomeClosed {
		t.Fatalf("PING outcome %+v", o)
	}
}

// TestUpstreamTLS relays over a TLS upstream, including a backend woken
// on an idle connection, and bounds a handshake that never completes.
func TestUpstreamTLS(t *testing.T) {
	checkLeaks(t)
	cert, pool := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &redisLike{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); srv.serve(c) }()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	inj := &testInjector{doneCh: make(chan *testTok, 4)}
	h := newHarness(t, ln.Addr().String(), inj, Options{UpstreamTLS: &tls.Config{RootCAs: pool, ServerName: "localhost"}})
	h.send(cmd("PING"))
	if got := h.reply(); got != "+PONG\r\n" {
		t.Fatalf("PING: %q", got)
	}
	<-inj.doneCh
	time.Sleep(20 * time.Millisecond)
	h.send(cmd("REPLCONF", "ACK", "1"))
	select {
	case <-inj.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("not woken")
	}
	h.send(cmd("ECHO", "after"))
	if got := h.reply(); got != cmd("ECHO", "after") {
		t.Fatalf("raw over TLS: %q", got)
	}

	t.Run("handshake-timeout", func(t *testing.T) {
		stuck := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		inj := &testInjector{}
		h := newHarness(t, stuck, inj, Options{UpstreamTLS: &tls.Config{ServerName: "localhost"}, ConnectTimeout: 200 * time.Millisecond})
		start := time.Now()
		h.send(cmd("PING"))
		if got := h.expectEOF(); got != "" {
			t.Fatalf("client got %q", got)
		}
		if err := h.wait(); err == nil || !strings.HasPrefix(err.Error(), "upstream TLS handshake: ") {
			t.Fatalf("HandleConn: %v", err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("took %v", d)
		}
	})
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// TestServeConnectionsConcurrently runs many connections at once through
// one Relay, checking that sessions do not share state.
func TestServeConnectionsConcurrently(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	up := fakeServer(t, srv.serve)
	inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
	errc := make(chan error, 16)
	for range 16 {
		go func() {
			cs, ss := net.Pipe()
			dial := func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", up)
			}
			r := New(dial, inj, Options{})
			done := make(chan error, 1)
			go func() { done <- r.HandleConn(context.Background(), ss, 1) }()
			go func() { _, _ = io.WriteString(cs, cmd("GET", "a")+cmd("PING")) }()
			rr := resp.NewReplyReader(cs)
			var b bytes.Buffer
			for range 2 {
				if _, err := rr.Next(); err != nil {
					errc <- err
					cs.Close()
					<-done
					return
				}
				_ = rr.Copy(&b)
			}
			cs.Close()
			<-done
			if b.String() != "-ERR x\r\n+PONG\r\n" {
				errc <- fmt.Errorf("got %q", b.String())
				return
			}
			errc <- nil
		}()
	}
	for range 16 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	inj.checkDone(t)
}

// TestAbandonedDecision: the connection becomes uninspected while a
// faulted command is being decided; the decision is dropped and the
// original command forwarded.
func TestAbandonedDecision(t *testing.T) {
	checkLeaks(t)
	var got [][]byte
	deciding := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		<-deciding
		_, _ = io.WriteString(c, "-DENIED unsolicited\r\n")
		cr := resp.NewCommandReader(c)
		args, err := readCmd(cr)
		if err != nil {
			return
		}
		got = args
		_, _ = io.WriteString(c, "+PONG\r\n")
		_, _ = io.Copy(io.Discard, c)
	})
	proceed := make(chan struct{})
	inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault {
		close(deciding)
		<-proceed
		return errFault("ERR", "x")
	}}
	h := newHarness(t, up, inj, Options{})
	h.send(cmd("PING"))
	if r := h.reply(); r != "-DENIED unsolicited\r\n" {
		t.Fatalf("unsolicited: %q", r)
	}
	close(proceed)
	if r := h.reply(); r != "+PONG\r\n" {
		t.Fatalf("PING: %q", r)
	}
	if o := inj.outcome(0); o.Kind != OutcomePassthrough || !o.NotApplied || o.Passthrough != passUnsolicited {
		t.Fatalf("outcome %+v", o)
	}
	if len(got) != 1 || string(got[0]) != "PING" {
		t.Fatalf("server got %q", got)
	}
}

// TestEmptyRequests: empty multibulk requests and blank lines take no
// FIFO position and reach no rule.
func TestEmptyRequests(t *testing.T) {
	checkLeaks(t)
	srv := &redisLike{}
	inj := &testInjector{}
	h := newHarness(t, fakeServer(t, srv.serve), inj, Options{})
	h.send("*0\r\n*-1\r\n\r\n \t\r\n\n" + cmd("PING"))
	if got := h.reply(); got != "+PONG\r\n" {
		t.Fatalf("PING: %q", got)
	}
	if n := len(inj.tokens()); n != 1 {
		t.Fatalf("%d tokens", n)
	}
	if n := srv.names(); len(n) != 1 {
		t.Fatalf("server saw %q", n)
	}
}

// TestInlineOverCapHasToken: an inline request is never decided but always
// gets a token, even with the cap reached.
func TestInlineOverCapHasToken(t *testing.T) {
	checkLeaks(t)
	up := fakeServer(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	h.send(strings.Repeat(cmd("PING"), maxPending) + "PING\r\n")
	waitFor(t, func() bool { return len(inj.tokens()) == maxPending+1 })
	if tok := inj.tokens()[maxPending]; tok.name != resp.PassInline {
		t.Fatalf("last token %q", tok.name)
	}
}

// TestLateProtocolErrorOverCap: a command forwarded uninspected whose
// arguments turn out malformed past the window ends its run entry early.
func TestLateProtocolErrorOverCap(t *testing.T) {
	checkLeaks(t)
	gate := make(chan struct{})
	up := fakeServer(t, func(c net.Conn) {
		<-gate
		cr := resp.NewCommandReader(c)
		for {
			if _, err := readCmd(cr); err != nil {
				return
			}
			_, _ = io.WriteString(c, "+PONG\r\n")
		}
	})
	inj := &testInjector{}
	h := newHarness(t, up, inj, Options{})
	big := strings.Repeat("x", 70<<10)
	h.send(strings.Repeat(cmd("PING"), maxPending+1) + "*2\r\n$4\r\nECHO\r\n$" + strconv.Itoa(len(big)) + "\r\n" + big + "!!")
	waitFor(t, func() bool { return len(inj.tokens()) == maxPending })
	time.Sleep(50 * time.Millisecond)
	close(gate)
	want := strings.Repeat("+PONG\r\n", maxPending+1) + "-ERR Protocol error: expected CRLF\r\n"
	if got := h.expectEOF(); got != want {
		t.Fatalf("client got %d bytes, %q...", len(got), got[max(0, len(got)-60):])
	}
}

// TestNonceNeverRelayedRaw covers a server that answers the substitute a
// second time where the relay copies replies uninspected: the connection
// closes before any byte naming the substitute reaches the client.
func TestNonceNeverRelayedRaw(t *testing.T) {
	checkLeaks(t)
	// serve answers PING with +PONG and the substitute with tail(name),
	// then after a SUBSCRIBE copies raw writes from script.
	serve := func(tail func(name string) []string) func(c net.Conn) {
		return func(c net.Conn) {
			cr := resp.NewCommandReader(c)
			var name string
			for {
				args, err := readCmd(cr)
				if err != nil || len(args) == 0 {
					return
				}
				switch a := strings.ToLower(string(args[0])); {
				case strings.HasPrefix(a, "snag."):
					name = string(args[0])
					_, _ = io.WriteString(c, "-ERR unknown command '"+name+"'\r\n")
				case a == "ping":
					_, _ = io.WriteString(c, "+PONG\r\n")
				}
				if name == "" {
					continue
				}
				for _, w := range tail(name) {
					_, _ = io.WriteString(c, w)
					time.Sleep(20 * time.Millisecond)
				}
				name = ""
			}
		}
	}
	dup := func(name string) []string { return []string{"-ERR unknown command '" + name + "'\r\n"} }
	cases := []struct {
		name, send string
		tail       func(string) []string
		pre        []string
	}{
		{"before-inline", cmd("GET", "k") + "PING\r\n", dup, []string{"-ERR x\r\n"}},
		{"empty-fifo", cmd("GET", "k"), dup, []string{"-ERR x\r\n"}},
		{"split-in-raw-stream", cmd("GET", "k") + cmd("SUBSCRIBE", "c"), func(name string) []string {
			return []string{"*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$33\r\nsee " + name[:7], name[7:] + " xxxxxxx\r\n"}
		}, []string{"-ERR x\r\n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inj := &testInjector{command: faultOn("get", errFault("ERR", "x"))}
			h := newHarness(t, fakeServer(t, serve(tc.tail)), inj, Options{})
			h.send(tc.send)
			for _, w := range tc.pre {
				if got := h.reply(); got != w {
					t.Fatalf("reply %q, want %q", got, w)
				}
			}
			if rest := h.expectEOF(); strings.Contains(rest, "snag.") {
				t.Fatalf("client got %q", rest)
			}
			if err := h.wait(); !errors.Is(err, errOrderLost) {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
}

// TestTLSStreamErrors: on a terminated client connection, every TLS
// failure gets the fixed text, while an end of stream, a deadline, a
// closed connection or a transport error, read or write, is passed on
// unchanged.
func TestTLSStreamErrors(t *testing.T) {
	deadline := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	timedOut := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}
	broken := &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
	for _, c := range []struct {
		in, want error
	}{
		{io.EOF, io.EOF},
		{deadline, deadline},
		{timedOut, timedOut},
		{l4.ErrReset, l4.ErrReset},
		{l4.ErrLimit, l4.ErrLimit},
		{l4.ErrStallTimeout, l4.ErrStallTimeout},
		{net.ErrClosed, net.ErrClosed},
		{broken, broken},
		{&net.OpError{Op: "local error", Err: errors.New("tls: bad record MAC")}, errClientTLSStream},
		{&net.OpError{Op: "remote error", Err: errors.New("tls: internal error")}, errClientTLSStream},
		{tls.RecordHeaderError{Msg: "tls: oversized record received"}, errClientTLSStream},
		{errors.New("tls: too many ignored records"), errClientTLSStream},
	} {
		if err := tlsStreamErr(c.in); err != c.want {
			t.Errorf("%v: got %v, want %v", c.in, err, c.want)
		}
	}
}
