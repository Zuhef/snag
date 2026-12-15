package redis

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

var substituteName = regexp.MustCompile(`^snag\.[0-9a-f]{16}$`)

// fuzzServer answers each framed command with a valid reply numbered in
// order of sending (a simple string, integer, bulk string, array or, after
// HELLO 3, a map), now and then preceded by a push or an attribute; the
// unknown-command error for a substitute, +OK for DISCARD, +RESET for
// RESET, and nothing for the replication commands and, in RESP3, for
// SUBSCRIBE. After a passthrough trigger, an inline request or a framing
// error it reads and drops the rest. In misbehaving mode it skips or
// duplicates replies as script says. With tail set, once the client's
// stream ends it sends a reply no command asked for and then repeats the
// error for the last substitute. It records every byte it receives and,
// per command, the reply it sent.
type fuzzServer struct {
	script    []byte
	misbehave bool
	tail      bool

	mu       sync.Mutex
	names    []string // substitute names received
	recv     bytes.Buffer
	frames   int      // top-level replies sent, pushes and attributes aside
	log      []served // per command received, in order
	tailSent bool
}

// served is one command the fuzz server received and what it answered.
type served struct {
	name    string
	reply   string // the reply frame, pushes and attributes aside
	times   int    // how many times it was sent
	trigger bool   // a passthrough trigger: the rest is relayed raw
	guard   bool   // POST or Host:, on which the relay closes at once
}

func (f *fuzzServer) serve(c net.Conn) {
	var recv bytes.Buffer
	n, frames, proto := 0, 0, 2
	var log []served
	in := io.TeeReader(c, &recv)
	defer func() {
		f.mu.Lock()
		f.recv, f.frames, f.log = recv, frames, log
		f.mu.Unlock()
	}()
	cr := resp.NewCommandReader(in)
	var out bytes.Buffer
	last := "" // the last substitute name
	eof := false
	for i := 0; ; i++ {
		if cr.Reader().Buffered() == 0 && out.Len() > 0 {
			if _, err := c.Write(out.Bytes()); err != nil {
				return
			}
			out.Reset()
		}
		k, err := cr.Next()
		if err != nil || k == resp.Inline {
			eof = errors.Is(err, io.EOF)
			if k == resp.Inline {
				log = append(log, served{name: "inline", times: 1, trigger: true})
			}
			break
		}
		if k != resp.Multibulk {
			continue
		}
		info, err := resp.Classify(cr)
		if err != nil || info.Guard {
			if err == nil {
				log = append(log, served{name: "guard", guard: true})
			}
			break
		}
		var name, arg1 string
		if cr.NArgs() > 0 {
			name = string(cr.Arg(0))
		}
		if cr.NArgs() > 1 {
			arg1 = string(cr.Arg(1))
		}
		if cr.WriteRest(io.Discard) != nil {
			break
		}
		b := byte(i)
		if len(f.script) > 0 {
			b = f.script[i%len(f.script)]
		}
		if substituteName.MatchString(name) {
			last = name
			f.mu.Lock()
			f.names = append(f.names, name)
			f.mu.Unlock()
		}
		if info.Passthrough == resp.PassReplication || info.Passthrough == resp.PassClientReply ||
			info.Passthrough == resp.PassSubscribe && proto == 3 {
			// No in-band reply; the rest is relayed raw.
			log = append(log, served{name: name, times: 1, trigger: true})
			break
		}
		times := 1
		if f.misbehave {
			times = int(b>>6) % 3 // 0: skip, 1: once, 2: twice
		}
		sv := served{name: name, times: times, trigger: info.Passthrough != ""}
		for range times {
			switch b & 7 {
			case 0:
				out.WriteString(">2\r\n+message\r\n+x\r\n")
			case 1:
				out.WriteString("|1\r\n+ttl\r\n:1\r\n")
			}
			frames++
			var rep string
			switch {
			case substituteName.MatchString(name) && f.misbehave && b&0x20 != 0:
				// The name past the part of the text read up front.
				rep = "-ERR " + strings.Repeat("x", int(b)*40) + " unknown command '" + name + "'\r\n"
			case substituteName.MatchString(name):
				rep = "-ERR unknown command '" + name + "', with args beginning with: \r\n"
			case strings.EqualFold(name, "discard"):
				rep = "+OK\r\n"
			case info.Class == resp.ClassReset:
				proto = 2
				rep = "+RESET\r\n"
			case info.Class == resp.ClassHello && arg1 != "2" && arg1 != "3":
				rep = "-NOPROTO unsupported protocol version\r\n"
			default:
				n++
				if info.Class == resp.ClassHello {
					proto = int(arg1[0] - '0')
				}
				rep = numbered(n, b>>3, proto, info.Class == resp.ClassHello)
			}
			out.WriteString(rep)
			sv.reply = rep
		}
		log = append(log, sv)
		if info.Passthrough != "" {
			break
		}
	}
	if eof && f.tail && last != "" {
		f.mu.Lock()
		f.tailSent = true
		f.mu.Unlock()
		out.WriteString("-DENIED unsolicited\r\n-ERR unknown command '" + last + "', with args beginning with: \r\n")
	}
	_, _ = c.Write(out.Bytes())
	_, _ = io.Copy(io.Discard, in)
}

// numbered renders reply n in a shape picked by b; a HELLO reply is a map
// in RESP3 and an array in RESP2, as the relay reads the version from it.
func numbered(n int, b byte, proto int, hello bool) string {
	v := strconv.Itoa(n)
	if hello {
		b = 3
	}
	switch b % 4 {
	case 1:
		return ":" + v + "\r\n"
	case 2:
		return "$" + strconv.Itoa(len(v)) + "\r\n" + v + "\r\n"
	case 3:
		if proto == 3 {
			return "%1\r\n+n\r\n:" + v + "\r\n"
		}
		return "*2\r\n:" + v + "\r\n$1\r\nx\r\n"
	}
	return "+" + v + "\r\n"
}

// replyNumber matches the replies numbered renders.
var replyNumber = regexp.MustCompile(`^(?:[+:]|\$\d+\r\n|\*2\r\n:|%1\r\n\+n\r\n:)(\d+)\r\n`)

// expectedUpstream is what the server must receive of client when the
// relay changes nothing: every request but the empty ones up to the end
// of the stream, a passthrough trigger or an inline request, after which
// the rest goes verbatim. Each cut is a request boundary (the length of
// want so far, the offset in client): a relay that turned uninspected
// there sends want[:cut[0]] followed by client[cut[1]:]. cmds counts the
// complete multibulk commands. end is nil when the stream ends at a
// request boundary or goes verbatim, and otherwise says why the last
// request is refused or unfinished: a *resp.ProtocolError,
// io.ErrUnexpectedEOF or errGuard.
func expectedUpstream(client []byte) (want []byte, cuts [][2]int, cmds int, end error) {
	var b bytes.Buffer
	src := &countReader{r: bytes.NewReader(client)}
	cr := resp.NewCommandReader(src)
	pos := func() int { return src.n - cr.Reader().Buffered() }
	cuts = [][2]int{{0, 0}}
	for {
		k, err := cr.Next()
		if errors.Is(err, io.EOF) {
			return b.Bytes(), cuts, cmds, nil
		}
		if err != nil {
			return b.Bytes(), cuts, cmds, err
		}
		switch k {
		case resp.Inline:
			b.Write(client[pos():])
			return b.Bytes(), cuts, cmds, nil
		case resp.Multibulk:
			info, err := resp.Classify(cr)
			if err == nil && info.Guard {
				err = errGuard
			}
			if err != nil {
				return b.Bytes(), cuts, cmds, err
			}
			b.Write(cr.Window())
			if err := cr.WriteRest(&b); err != nil {
				return b.Bytes(), cuts, cmds, err
			}
			if info.Passthrough != "" {
				b.Write(client[pos():])
				return b.Bytes(), cuts, cmds, nil
			}
			cmds++
		}
		cuts = append(cuts, [2]int{b.Len(), pos()})
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func fuzzFault(b byte) *Fault {
	switch b % 10 {
	case 0:
		return errFault("ERR", "injected")
	case 1:
		return kindFault(rules.KindRedisMiss)
	case 2:
		return kindFault(rules.KindRedisWatchAbort)
	case 3:
		if b < 64 {
			return kindFault(rules.KindRedisDrop)
		}
	case 4:
		if b < 32 {
			return kindFault(rules.KindRedisTerminate)
		}
	case 5:
		return &Fault{Delay: time.Millisecond, Kind: rules.KindRedisError, Error: &rules.RedisErrorAction{Code: "ERR"}}
	}
	return nil
}

// FuzzRelay runs a client byte stream through the relay against a fake
// server with a random decision stream. The client never sees the nonce,
// every token is settled exactly once, the connection reports at most one
// error and exactly one when the server's replies fall out of step with a
// substitute, and no goroutine outlives the connection. With a server
// that answers each command once, the client gets each reply, or the
// injected one, at its command's position, and after a bad request every
// reply due before it and then the protocol error line.
func FuzzRelay(f *testing.F) {
	seeds := []string{
		cmd("PING") + cmd("GET", "a") + cmd("MGET", "a", "b") + cmd("EXEC"),
		cmd("MULTI") + cmd("SET", "a", "1") + cmd("EXEC") + cmd("DISCARD"),
		cmd("HELLO", "3") + cmd("GET", "a") + cmd("EXEC"),
		cmd("PING") + cmd("REPLCONF", "ACK", "1") + cmd("PING"),
		cmd("SUBSCRIBE", "ch") + "garbage",
		cmd("PING") + "PING\r\n" + cmd("PING"),
		cmd("PING") + "*1\r\n$4\r\nPINGxx",
		cmd("PING") + cmd("POST", "/") + cmd("PING"),
		"*0\r\n\r\n" + cmd("GET", "a"),
		cmd("CLIENT", "REPLY", "SKIP") + cmd("PING"),
		"*1\r\n$6\r\nexec\x00x\r\n" + cmd("GET", "k"),
		cmd("XREAD", "BLOCK", "100", "STREAMS", "s", "0") + cmd("RESET") + cmd("EXEC"),
		cmd("HELLO", "3") + cmd("MULTI") + cmd("GET", "a") + cmd("EXEC") + cmd("SUBSCRIBE", "ch") + cmd("PING"),
		cmd("HELLO", "3") + cmd("EXEC") + cmd("HELLO", "2") + cmd("EXEC") + cmd("HELLO", "9") + cmd("EXEC"),
		cmd("PING") + "*2\r\n$3\r\nSET\r\n$70000\r\n" + strings.Repeat("v", 70000) + "xx",
		cmd("GET", strings.Repeat("k", 70000)) + cmd("GET", "a"),
		strings.Repeat(cmd("GET", "a"), maxPending+20) + cmd("HELLO", "3") + cmd("EXEC"),
		// A TLS record header first: refused, nothing dialed.
		"\x16\x03\x01\x00\x05" + cmd("PING"),
	}
	for i, s := range seeds {
		f.Add([]byte(s), []byte{byte(i), 0, 1, 2, 7, 9, 5}, i%3 == 0)
		// With a tail: the server repeats a substitute's error at the end.
		f.Add([]byte(s), []byte{0x80, 0, 1, 2, 9}, i%4 == 1)
	}
	// An injected error decided for a request that a bad byte or the end
	// of the stream then cuts short.
	big := "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$70000\r\n" + strings.Repeat("v", 70000)
	f.Add([]byte(cmd("PING")+big+"xx"), []byte{0}, false)
	f.Add([]byte(cmd("PING")+big), []byte{0}, false)
	// The server answers PING twice, so its second reply lands where the
	// substitute's error is due.
	f.Add([]byte(cmd("PING")+cmd("GET", "a")+cmd("PING")), []byte{0x80, 0x40, 10, 0x41, 8}, true)
	// PING is answered twice, so the relay goes uninspected; the bad or
	// cut request after it must then reach the server verbatim.
	f.Add([]byte(cmd("PING")+"*1\r\n$4\r\nPINGxx"+cmd("PING")), []byte{0x80}, true)
	f.Add([]byte(cmd("PING")+big+"xx"+cmd("PING")), []byte{0x80}, true)
	f.Add([]byte(cmd("PING")+big), []byte{0x80}, true)
	f.Fuzz(func(t *testing.T, client, decisions []byte, misbehave bool) {
		if len(client) > 1<<17 {
			return
		}
		before := runtime.NumGoroutine()
		fs := &fuzzServer{script: decisions, misbehave: misbehave, tail: len(decisions) > 0 && decisions[0]&0x80 != 0}
		// Unix sockets: thousands of loopback TCP connections a second
		// fill the TIME_WAIT table until new connections stall.
		dir := t.TempDir()
		ln, err := net.Listen("unix", filepath.Join(dir, "up"))
		if err != nil {
			t.Fatal(err)
		}
		var swg sync.WaitGroup
		swg.Go(func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			fs.serve(c)
		})
		var mu sync.Mutex
		i := 0
		inj := &testInjector{command: func(*resp.CommandInfo, []string) *Fault {
			mu.Lock()
			defer mu.Unlock()
			if len(decisions) == 0 {
				return nil
			}
			i++
			return fuzzFault(decisions[(i*7+3)%len(decisions)])
		}}
		dial := func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", ln.Addr().String())
		}
		r := New(dial, inj, Options{ReplyWait: 2 * time.Second})
		cs, ss := unixPair(t, filepath.Join(dir, "client"))
		done := make(chan error, 1)
		go func() { done <- r.HandleConn(context.Background(), ss, 1) }()
		go func() {
			_, _ = cs.Write(client)
			_ = cs.(*net.UnixConn).CloseWrite()
		}()
		_ = cs.SetReadDeadline(time.Now().Add(10 * time.Second))
		got, _ := io.ReadAll(cs)
		var herr error
		select {
		case herr = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("HandleConn did not return")
		}
		cs.Close()
		ln.Close()
		swg.Wait()

		inj.checkDone(t)
		fs.mu.Lock()
		for _, n := range fs.names {
			if bytes.Contains(got, []byte(n)) {
				t.Fatalf("the client received the nonce %s", n)
			}
		}
		fs.mu.Unlock()
		errs := inj.errors()
		nerrs := len(errs)
		if herr != nil && !benign(herr) {
			nerrs++
		}
		if nerrs > 1 {
			t.Fatalf("errors %q and %v", errs, herr)
		}
		fs.mu.Lock()
		log, tailSent := fs.log, fs.tailSent
		fs.mu.Unlock()
		clean := herr == nil && len(errs) == 0
		faulted, answered, terminated, dropped := false, true, false, false
		for _, tok := range inj.tokens() {
			faulted = faulted || tok.fault != nil
			switch tok.out.Kind {
			case OutcomeClosed, OutcomeDropped, OutcomeTerminated:
				clean = false
			}
			answered = answered && (tok.out.Kind == OutcomeReplied || tok.out.Kind == OutcomeSwapped)
			terminated = terminated || tok.out.Kind == OutcomeTerminated
			dropped = dropped || tok.out.Kind == OutcomeDropped
		}
		want, cuts, cmds, end := expectedUpstream(client)
		complete := end == nil
		// A moved reply that meets a substitute, or a reply left over, is
		// caught once: the connection ends with exactly one error. So is
		// the error for a substitute repeated after every command was
		// answered. A refused or unfinished last request ends the
		// connection at its position, before a reply left over is read.
		if !terminated && !dropped && complete && nerrs == 0 && misbehave && mustCatch(log) {
			t.Fatalf("a moved reply went unnoticed: client got %q", trim(got))
		}
		if tailSent && !misbehave && answered && complete && (len(errs) != 1 || herr != nil) {
			t.Fatalf("after an unsolicited reply and a repeated substitute error: errors %q and %v", errs, herr)
		}
		// A refused or unfinished last request is checked only once the
		// connection went uninspected before it: from then on it is relayed
		// verbatim like the rest.
		if herr == nil && !faulted && (complete || len(inj.errors()) > 0) {
			recv := fs.recv.Bytes()
			if clean {
				// Nothing was changed: the server got the client's bytes.
				if !bytes.Equal(recv, want) {
					t.Fatalf("server received %q, want %q", trim(recv), trim(want))
				}
			} else if len(inj.errors()) > 0 {
				// Uninspected from some request on, verbatim from there,
				// or from the end, where an unfinished blank line goes.
				ok := bytes.Equal(recv, want)
				if errors.Is(end, io.ErrUnexpectedEOF) {
					// Cut while still inspected: the unfinished request is
					// never forwarded, as the server would discard it.
					ok = ok || bytes.Equal(recv, want[:cuts[len(cuts)-1][0]])
				}
				for _, c := range cuts {
					if len(recv) == c[0]+len(client)-c[1] && bytes.Equal(recv[:c[0]], want[:c[0]]) && bytes.Equal(recv[c[0]:], client[c[1]:]) {
						ok = true
						break
					}
				}
				if !ok {
					t.Fatalf("server received %q of %q", trim(recv), trim(client))
				}
			}
		}
		if !misbehave {
			if herr != nil && (errors.Is(herr, errMismatch) || errors.Is(herr, errOrderLost)) {
				t.Fatalf("a well-behaved server lost step: %v", herr)
			}
			// Every numbered reply reaches the client once and in order,
			// and with nothing lost every reply sent got one in its place.
			rr := resp.NewReplyReader(bytes.NewReader(got))
			last := 0
			var frames []string
			for {
				rep, err := rr.Next()
				if err != nil {
					break
				}
				var fr bytes.Buffer
				if rr.Copy(&fr) != nil {
					break
				}
				if rep.Type == '>' || rep.Type == '|' {
					continue
				}
				frames = append(frames, fr.String())
				if m := replyNumber.FindSubmatch(fr.Bytes()); m != nil {
					n, _ := strconv.Atoi(string(m[1]))
					if n != last+1 {
						t.Fatalf("reply %d after %d in %q", n, last, trim(got))
					}
					last = n
				}
			}
			if clean && len(frames) != fs.frames {
				t.Fatalf("client got %d replies, server sent %d: %q", len(frames), fs.frames, trim(got))
			}
			// Below the cap every command is decided, so each answered
			// command has its reply, or its injected one, at its position.
			if len(cuts) <= maxPending {
				checkPositions(t, inj.tokens(), log, frames)
			}
			// After a bad request, or a stream that ends inside one, the
			// client gets every reply due before it and then the server's
			// protocol error line, if any, though it stopped sending at
			// once; the request itself gets no reply, injected or not.
			var pe *resp.ProtocolError
			var line string
			cut := errors.Is(end, io.ErrUnexpectedEOF)
			if errors.As(end, &pe) {
				line = string(resp.ErrorLine("ERR", pe.Error()))
				cut = herr != nil && herr.Error() == clientProtocolError(pe).Error()
			} else if cut {
				cut = herr == nil
			}
			if cut && !dropped && !terminated && len(errs) == 0 && len(cuts) <= maxPending {
				toks, closes := inj.tokens(), true
				for _, tok := range toks {
					if k := tok.out.Kind; k == OutcomePassthrough || k == OutcomeClosed && tok.fault != nil && tok.fault.Kind == rules.KindRedisWatchAbort {
						// Uninspected, or closed on an unknown protocol version.
						closes = false
					}
				}
				if closes {
					for i, tok := range toks {
						k := tok.out.Kind
						if i < cmds && k != OutcomeReplied && k != OutcomeSwapped {
							t.Fatalf("command %d (%s) %+v before the end", i, tok.name, tok.out)
						}
						if i >= cmds && (k != OutcomeClosed || tok.out.NotApplied != (tok.fault != nil && tok.fault.Kind != "")) {
							t.Fatalf("unfinished command %d (%s) %+v", i, tok.name, tok.out)
						}
					}
					wantFrames := cmds
					if line != "" {
						wantFrames++
					}
					if len(frames) != wantFrames || line != "" && frames[len(frames)-1] != line {
						t.Fatalf("client got %q: %d replies, want %d and then %q", trim(got), len(frames), cmds, line)
					}
				}
			}
		}
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				t.Fatalf("goroutine leak:\n%s", buf[:runtime.Stack(buf, true)])
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

// mustCatch reports whether the server's skipped or repeated replies put
// an unknown-command error where a forwarded reply is due, or another
// reply where that error is due, or left a reply over with no command
// outstanding: the relay must then end the inspection with an error.
// Replies are matched to commands by position, up to the first passthrough
// trigger; the trigger's replies still take positions before it.
func mustCatch(log []served) bool {
	var entries, replies []int // indexes in log
	raw := false
	for i, sv := range log {
		if sv.guard {
			// The relay closes without reading the replies still due.
			return false
		}
		if !sv.trigger {
			entries = append(entries, i)
		}
		for range sv.times {
			if sv.reply != "" {
				replies = append(replies, i)
			}
		}
		if sv.trigger {
			raw = true
			break
		}
	}
	for k := range min(len(entries), len(replies)) {
		e, r := log[entries[k]].name, log[replies[k]].name
		if substituteName.MatchString(e) != substituteName.MatchString(r) {
			return true
		}
	}
	return !raw && len(replies) > len(entries)
}

// checkPositions checks that the client got, for each command answered in
// turn (tokens in order, log the commands the server received), the
// server's reply or the injected one in its place.
func checkPositions(t *testing.T, toks []*testTok, log []served, frames []string) {
	t.Helper()
	si := 0
	for i, tok := range toks {
		k := tok.out.Kind
		if tok.info == nil || k != OutcomeReplied && k != OutcomeSwapped {
			return
		}
		if si >= len(log) {
			t.Fatalf("command %d (%s) answered but not received", i, tok.name)
		}
		sv := log[si]
		si++
		var want string
		switch {
		case k == OutcomeReplied:
			if base, _, _ := strings.Cut(tok.info.Name, "|"); base != "" && !strings.EqualFold(sv.name, base) {
				t.Fatalf("command %d (%s) out of step with the server's %q", i, tok.name, sv.name)
			}
			want = sv.reply
		case tok.fault.Kind == rules.KindRedisError:
			want = string(resp.ErrorLine(tok.fault.Error.Code, tok.fault.Error.Message))
		case tok.out.NotApplied:
			want = resp.ExecWithoutMulti
		default:
			want = "null"
		}
		if k == OutcomeSwapped && !substituteName.MatchString(sv.name) && sv.name != "DISCARD" {
			t.Fatalf("command %d (%s) swapped, but the server got %q", i, tok.name, sv.name)
		}
		if i >= len(frames) {
			t.Fatalf("command %d (%s): no reply, want %q", i, tok.name, want)
		}
		if got := frames[i]; got != want && (want != "null" || got != resp.NullArray && got != resp.Null) {
			t.Fatalf("command %d (%s): reply %q, want %q", i, tok.name, got, want)
		}
	}
}

// trim shortens b for a failure message.
func trim(b []byte) []byte {
	if len(b) > 2048 {
		return append(b[:1024:1024], "..."...)
	}
	return b
}

// unixPair returns both ends of a Unix stream connection.
func unixPair(t testing.TB, path string) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// FuzzNonceFilter splits a stream at random points and releases what is
// held back at some of them: without the substitute name it passes
// through unchanged and holds back less than the name; with it the filter
// ends the connection and never passes the whole name on.
func FuzzNonceFilter(f *testing.F) {
	f.Add([]byte("+OK\r\n"), []byte{2}, uint16(0), false)
	f.Add([]byte("-ERR unknown command '', with args\r\n"), []byte{1, 30}, uint16(22), true)
	f.Add([]byte("snag.snag.0123456789abcdesnag"), []byte{4, 1, 7}, uint16(9), false)
	f.Add([]byte("$5\r\nsnag.\r\n"), []byte{9}, uint16(4), true)
	f.Add([]byte("$4\r\nabcs"), []byte{0x87, 0x80, 3}, uint16(9), true)
	f.Fuzz(func(t *testing.T, data, splits []byte, at uint16, insert bool) {
		var out bytes.Buffer
		s := &session{cw: bufio.NewWriterSize(&out, resp.BufferSize)}
		copy(s.nonce[:], "\x01\x23\x45\x67\x89\xab\xcd\xef")
		s.name = []byte("snag." + s.nonce.Hex())
		if insert {
			p := int(at) % (len(data) + 1)
			data = append(data[:p:p], append(append([]byte(nil), s.name...), data[p:]...)...)
		}
		w := &nonceFilter{s: s}
		var err error
		rest := data
		for i := 0; len(rest) > 0 && err == nil; i++ {
			n, release := len(rest), false
			if len(splits) > 0 {
				b := splits[i%len(splits)]
				n, release = min(n, 1+int(b&0x7f)), b&0x80 != 0
			}
			if _, err = w.Write(rest[:n]); err == nil && len(w.buf) >= len(s.name) {
				t.Fatalf("held back %d bytes", len(w.buf))
			}
			if err == nil && release {
				err = w.release()
			}
			rest = rest[n:]
		}
		_ = s.cw.Flush()
		if !bytes.HasPrefix(data, out.Bytes()) {
			t.Fatalf("passed on %q, not a prefix of %q", out.Bytes(), data)
		}
		if bytes.Contains(data, s.name) {
			if !errors.Is(err, errEnded) || !errors.Is(s.err, errOrderLost) {
				t.Fatalf("name not caught: %v %v", err, s.err)
			}
			if bytes.Contains(out.Bytes(), s.name) {
				t.Fatal("name passed on")
			}
			return
		}
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		if got := append(out.Bytes(), w.held()...); !bytes.Equal(got, data) {
			t.Fatalf("passed on %q, want %q", got, data)
		}
	})
}
