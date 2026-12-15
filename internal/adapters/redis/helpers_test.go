package redis

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// testTok is the Token the test injector hands out.
type testTok struct {
	name  string // CommandInfo.Name, or the passthrough reason
	info  *resp.CommandInfo
	keys  []string
	fault *Fault
	dones int
	out   Outcome
}

// testInjector is a configurable Injector that checks Done is called
// exactly once per token.
type testInjector struct {
	mu          sync.Mutex
	startup     func(id uint64) *Fault
	command     func(c *resp.CommandInfo, keys []string) *Fault
	delayActive func(tok *testTok) time.Duration
	toks        []*testTok
	errs        []string
	doneCh      chan *testTok // receives each settled token when set
}

func (t *testInjector) Startup(id uint64, _ *tls.ConnectionState) *Fault {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.startup == nil {
		return nil
	}
	return t.startup(id)
}

func (t *testInjector) Command(_ uint64, c *resp.CommandInfo, keys []string) (*Fault, Token) {
	tok := &testTok{name: c.Name, info: c, keys: keys}
	t.mu.Lock()
	f := t.command
	t.mu.Unlock()
	if f != nil {
		tok.fault = f(c, keys)
	}
	t.mu.Lock()
	t.toks = append(t.toks, tok)
	t.mu.Unlock()
	return tok.fault, tok
}

func (t *testInjector) Passthrough(_ uint64, reason string) Token {
	t.mu.Lock()
	defer t.mu.Unlock()
	tok := &testTok{name: reason}
	t.toks = append(t.toks, tok)
	return tok
}

func (t *testInjector) DelayActive(tok Token) time.Duration {
	t.mu.Lock()
	f := t.delayActive
	t.mu.Unlock()
	if f == nil {
		return tok.(*testTok).fault.Delay
	}
	return f(tok.(*testTok))
}

func (t *testInjector) Done(tok Token, out Outcome) {
	tt := tok.(*testTok)
	t.mu.Lock()
	tt.dones++
	tt.out = out
	ch := t.doneCh
	t.mu.Unlock()
	if ch != nil {
		ch <- tt
	}
}

func (t *testInjector) Error(_ uint64, detail string) {
	t.mu.Lock()
	t.errs = append(t.errs, detail)
	t.mu.Unlock()
}

func (t *testInjector) setCommand(f func(c *resp.CommandInfo, keys []string) *Fault) {
	t.mu.Lock()
	t.command = f
	t.mu.Unlock()
}

// tokens returns the tokens handed out so far.
func (t *testInjector) tokens() []*testTok {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*testTok(nil), t.toks...)
}

func (t *testInjector) errors() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.errs...)
}

// checkDone fails unless every token was settled exactly once.
func (t *testInjector) checkDone(tb testing.TB) {
	tb.Helper()
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, tok := range t.toks {
		if tok.dones != 1 {
			tb.Errorf("token %d (%s) settled %d times", i, tok.name, tok.dones)
		}
	}
}

// outcome returns the outcome of token i.
func (t *testInjector) outcome(i int) Outcome {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.toks[i].out
}

func errFault(code, msg string) *Fault {
	return &Fault{Kind: rules.KindRedisError, Error: &rules.RedisErrorAction{Code: code, Message: msg}}
}

func kindFault(k rules.ActionKind) *Fault { return &Fault{Kind: k} }

// faultOn faults every command named name.
func faultOn(name string, f *Fault) func(*resp.CommandInfo, []string) *Fault {
	return func(c *resp.CommandInfo, _ []string) *Fault {
		if c.Name == name {
			return f
		}
		return nil
	}
}

// fakeServer accepts connections and runs handle on each.
func fakeServer(t testing.TB, handle func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				handle(c)
			})
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

// readCmd reads one request the way a server does: the arguments of a
// multibulk command, or nil for an empty request.
func readCmd(cr *resp.CommandReader) ([][]byte, error) {
	k, err := cr.Next()
	if err != nil {
		return nil, err
	}
	if k == resp.Inline {
		line, err := cr.Reader().ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		return bytes.Fields(line), nil
	}
	if k != resp.Multibulk {
		return nil, nil
	}
	for {
		ok, err := cr.ReadArg()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
	}
	args := make([][]byte, cr.NArgs())
	for i := range args {
		args[i] = bytes.Clone(cr.Arg(i))
	}
	return args, cr.WriteRest(io.Discard)
}

// redisLike answers like a small Redis server: it keeps keys, MULTI state
// (queued commands, a transaction flagged by an error, EXECABORT), the
// protocol version and, with password set, authentication. Unknown
// commands get Redis's error text, before the authentication check as in
// Redis. extra can override answers; an override returning send=false
// sends nothing. After a passthrough trigger it echoes raw bytes back.
type redisLike struct {
	mu    sync.Mutex
	got   [][]byte // the name of each command received
	argvs [][][]byte
	data  map[string]string
	extra func(args [][]byte) (string, bool, bool) // reply, send, handled
	// password, when set, must be given with AUTH before other commands
	// run, as with requirepass.
	password string
	// denyDiscard answers DISCARD with NOPERM, as for an ACL user without
	// +discard; inside MULTI that flags the transaction and keeps it open.
	denyDiscard bool
	// nulRuns runs a name with a NUL in it as the command before the NUL,
	// as a hash collision in the server's command table can make it do.
	nulRuns bool
}

func (r *redisLike) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.got))
	for i, g := range r.got {
		out[i] = string(g)
	}
	return out
}

// key returns the value of k and whether it exists.
func (r *redisLike) key(k string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.data[k]
	return v, ok
}

func (r *redisLike) set(k, v string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.data == nil {
		r.data = map[string]string{}
	}
	r.data[k] = v
}

func (r *redisLike) serve(c net.Conn) {
	cr := resp.NewCommandReader(c)
	multi, dirty, proto, authed := false, false, 2, r.password == ""
	var queued [][][]byte
	for {
		args, err := readCmd(cr)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		r.mu.Lock()
		r.got = append(r.got, args[0])
		r.argvs = append(r.argvs, args)
		extra := r.extra
		r.mu.Unlock()
		if extra != nil {
			if rep, send, handled := extra(args); handled {
				if send {
					if _, err := io.WriteString(c, rep); err != nil {
						return
					}
				}
				continue
			}
		}
		name := strings.ToLower(string(args[0]))
		if i := strings.IndexByte(name, 0); i >= 0 && r.nulRuns {
			name = name[:i]
		}
		var rep string
		switch {
		case strings.HasPrefix(name, "snag.") || strings.IndexByte(name, 0) >= 0:
			rep = fmt.Sprintf("-ERR unknown command '%s', with args beginning with: \r\n", args[0])
			dirty = dirty || multi
		case !authed && name == "auth":
			if string(args[len(args)-1]) != r.password {
				rep = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
			} else {
				authed, rep = true, "+OK\r\n"
			}
		case !authed && name == "exec":
			rep = "-EXECABORT Transaction discarded because of: NOAUTH Authentication required.\r\n"
		case !authed:
			rep = "-NOAUTH Authentication required.\r\n"
		case name == "multi":
			if multi {
				rep = "-ERR MULTI calls can not be nested\r\n"
			} else {
				multi, rep = true, "+OK\r\n"
			}
		case name == "discard" && r.denyDiscard:
			rep = "-NOPERM this user has no permissions to run the 'discard' command\r\n"
			dirty = dirty || multi
		case name == "discard":
			if !multi {
				rep = "-ERR DISCARD without MULTI\r\n"
			} else {
				multi, dirty, queued, rep = false, false, nil, "+OK\r\n"
			}
		case name == "exec":
			switch {
			case !multi:
				rep = "-ERR EXEC without MULTI\r\n"
			case dirty:
				rep = "-EXECABORT Transaction discarded because of previous errors.\r\n"
			default:
				rep = fmt.Sprintf("*%d\r\n", len(queued))
				for _, q := range queued {
					rep += r.answer(q, &proto)
				}
			}
			multi, dirty, queued = false, false, nil
		case multi:
			queued, rep = append(queued, args), "+QUEUED\r\n"
		case name == "replconf" || name == "subscribe" || name == "monitor" || name == "sync" ||
			name == "client" && len(args) > 2 && strings.EqualFold(string(args[1]), "reply"):
			if name == "subscribe" {
				if _, err := io.WriteString(c, "*3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n"); err != nil {
					return
				}
			}
			if name == "monitor" || name == "sync" || name == "client" {
				if _, err := io.WriteString(c, "+OK\r\n"); err != nil {
					return
				}
			}
			// Passthrough: echo the rest raw.
			_, _ = io.Copy(c, cr.Reader())
			return
		default:
			rep = r.answer(args, &proto)
		}
		if _, err := io.WriteString(c, rep); err != nil {
			return
		}
	}
}

// answer runs a command outside MULTI state handling. An empty answer is
// a command that blocks forever.
func (r *redisLike) answer(args [][]byte, proto *int) string {
	name := strings.ToLower(string(args[0]))
	null := "$-1\r\n"
	if *proto == 3 {
		null = "_\r\n"
	}
	arg := func(i int) string {
		if i < len(args) {
			return string(args[i])
		}
		return ""
	}
	switch name {
	case "ping":
		return "+PONG\r\n"
	case "echo":
		return fmt.Sprintf("$%d\r\n%s\r\n", len(arg(1)), arg(1))
	case "get":
		if strings.Contains(arg(1), "snag-miss") {
			return null
		}
		if v, ok := r.key(arg(1)); ok {
			return fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
		}
		v := "v:" + arg(1)
		return fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
	case "set":
		r.set(arg(1), arg(2))
		return "+OK\r\n"
	case "incr":
		v, _ := r.key(arg(1))
		n, _ := strconv.Atoi(v)
		r.set(arg(1), strconv.Itoa(n+1))
		return fmt.Sprintf(":%d\r\n", n+1)
	case "exists":
		if _, ok := r.key(arg(1)); ok {
			return ":1\r\n"
		}
		return ":0\r\n"
	case "blpop":
		if arg(len(args)-1) == "0" {
			return ""
		}
		if *proto == 3 {
			return "_\r\n"
		}
		return "*-1\r\n"
	case "xread":
		if *proto == 3 {
			return "_\r\n"
		}
		return "*-1\r\n"
	case "hello":
		if arg(1) == "3" {
			*proto = 3
			return "%1\r\n+proto\r\n:3\r\n"
		}
		*proto = 2
		return "*2\r\n$5\r\nproto\r\n:2\r\n"
	case "reset":
		*proto = 2
		return "+RESET\r\n"
	}
	return "+OK\r\n"
}

// harness runs a Relay on one loopback connection pair.
type harness struct {
	t      testing.TB
	inj    *testInjector
	relay  *Relay
	dials  atomic.Int64
	client net.Conn
	rr     *resp.ReplyReader
	result chan error
	cancel context.CancelFunc
}

// newHarness starts HandleConn for one connection to a relay in front of
// upstream.
func newHarness(t testing.TB, upstream string, inj *testInjector, opts Options) *harness {
	t.Helper()
	h := &harness{t: t, inj: inj, result: make(chan error, 1)}
	dial := func(ctx context.Context) (net.Conn, error) {
		h.dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream)
	}
	h.relay = New(dial, inj, opts)
	cs, ss := tcpPair(t)
	h.client = cs
	h.rr = resp.NewReplyReader(cs)
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { h.result <- h.relay.HandleConn(ctx, ss, 7) }()
	t.Cleanup(func() {
		cancel()
		cs.Close()
		select {
		case <-h.result:
		case <-time.After(10 * time.Second):
			t.Errorf("HandleConn did not return")
		}
		inj.checkDone(t)
	})
	return h
}

func (h *harness) send(s string) {
	h.t.Helper()
	if _, err := io.WriteString(h.client, s); err != nil {
		h.t.Fatalf("write: %v", err)
	}
}

// reply reads one top-level frame.
func (h *harness) reply() string {
	h.t.Helper()
	_ = h.client.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := h.rr.Next(); err != nil {
		h.t.Fatalf("read reply: %v", err)
	}
	var b bytes.Buffer
	if err := h.rr.Copy(&b); err != nil {
		h.t.Fatalf("read reply: %v", err)
	}
	return b.String()
}

// expectEOF reads until the relay closes the connection and returns what
// came before.
func (h *harness) expectEOF() string {
	h.t.Helper()
	_ = h.client.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(io.MultiReader(h.rr.Reader(), h.client))
	if err != nil && !errors.Is(err, net.ErrClosed) && !isReset(err) {
		h.t.Fatalf("waiting for EOF: %v", err)
	}
	return string(b)
}

func isReset(err error) bool { return err != nil && strings.Contains(err.Error(), "reset") }

// wait returns HandleConn's result.
func (h *harness) wait() error {
	h.t.Helper()
	select {
	case err := <-h.result:
		h.result <- err
		return err
	case <-time.After(10 * time.Second):
		h.t.Fatal("HandleConn did not return")
		return nil
	}
}

func cmd(args ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b.String()
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// checkLeaks fails if goroutines or sockets opened during the
// test are still there shortly after it ended. Register it first so it
// runs after every other cleanup.
func checkLeaks(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	fds := openSockets()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			n, f := runtime.NumGoroutine(), openSockets()
			if n <= before && f <= fds {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("leak: goroutines %d -> %d, sockets %d -> %d\n%s", before, n, fds, f, buf)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

// openSockets counts the process's open sockets.
func openSockets() int {
	ents, _ := os.ReadDir("/proc/self/fd")
	n := 0
	for _, e := range ents {
		if l, _ := os.Readlink("/proc/self/fd/" + e.Name()); strings.HasPrefix(l, "socket:") {
			n++
		}
	}
	return n
}
