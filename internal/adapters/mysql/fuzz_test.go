package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// recordedSeeds returns the server-to-client captures in testdata
// (TestRecordSeeds writes them).
func recordedSeeds(t testing.TB) [][]byte {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.s2c"))
	if len(files) == 0 {
		t.Fatal("no recorded seeds in testdata")
	}
	var out [][]byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func FuzzFrame(f *testing.F) {
	for _, s := range recordedSeeds(f) {
		f.Add(s)
	}
	f.Add(append(testHdr(maxFragment, 0), 1, 2, 3))                     // lying length
	f.Add(append(append(testHdr(maxFragment, 9), testHdr(0, 3)...), 0)) // bad chain seq (body missing)
	f.Add(append(append(testHdr(1, 255), 'x'), append(testHdr(0, 0), testHdr(2, 7)...)...))
	f.Fuzz(func(t *testing.T, in []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(in)))
		var prev byte
		inChain := false
	frames:
		for i := 0; ; i++ {
			n, seq, err := fr.readHeader()
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, ErrProtocol) {
					t.Fatalf("unexpected error %v", err)
				}
				if errors.Is(err, ErrProtocol) && (!inChain || seq == prev+1) {
					t.Fatalf("violation outside a broken chain: %v", err)
				}
				break
			}
			if inChain && seq != prev+1 {
				t.Fatalf("accepted seq %d after %d inside a chain", seq, prev)
			}
			if n < 0 || n > maxFragment || fr.chainContinues != (n == maxFragment) {
				t.Fatalf("n=%d continues=%v", n, fr.chainContinues)
			}
			prev, inChain = seq, fr.chainContinues
			switch i % 3 {
			case 0:
				b, err := fr.readBody(n)
				if err == nil && (len(b) != n || cap(b) > max(n, initialBodyChunk)) {
					t.Fatalf("body len %d cap %d for n=%d", len(b), cap(b), n)
				}
				if err == nil && n <= len(in) && !bytes.Contains(in, b) {
					t.Fatal("body bytes not from the input")
				}
				if unexpectedOnly(t, err) != nil {
					break frames
				}
			case 1:
				if unexpectedOnly(t, fr.discard(n)) != nil {
					break frames
				}
			default:
				if unexpectedOnly(t, fr.copyBody(io.Discard, n)) != nil {
					break frames
				}
			}
		}
		runtime.ReadMemStats(&after)
		// Memory follows the bytes that arrived, never a claimed length.
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(4*len(in)+4*initialBodyChunk) {
			t.Fatalf("allocated %d bytes for %d bytes of input", d, len(in))
		}

		// Writer round trip: any payload comes back whole, in order.
		var out bytes.Buffer
		start := byte(len(in))
		next, err := writePacket(&out, start, in)
		if err != nil || next != start+1 || out.Len() != len(in)+4 {
			t.Fatalf("writePacket: next=%d err=%v len=%d", next, err, out.Len())
		}
		fr = newFrameReader(bufio.NewReader(&out))
		n, seq, err := fr.readHeader()
		if err != nil || seq != start || n != len(in) {
			t.Fatalf("read back n=%d seq=%d err=%v", n, seq, err)
		}
		if b, err := fr.readBody(n); err != nil || !bytes.Equal(b, in) {
			t.Fatalf("read back body %v", err)
		}
	})
}

// unexpectedOnly fails on any body error other than a truncated input.
func unexpectedOnly(t *testing.T, err error) error {
	if err != nil && err != io.ErrUnexpectedEOF {
		t.Fatalf("body error %v, want io.ErrUnexpectedEOF", err)
	}
	return err
}

func FuzzLenenc(f *testing.F) {
	// Every recorded server packet starts with fields a lenenc reader may
	// meet: counts, OK packets, column definitions.
	for _, s := range recordedSeeds(f) {
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(s)))
		for {
			n, _, err := fr.readHeader()
			if err != nil {
				break
			}
			b, err := fr.readBody(n)
			if err != nil {
				break
			}
			f.Add(b)
			if len(b) > 1 {
				f.Add(b[1:])
			}
		}
	}
	for _, s := range [][]byte{{0xFB}, {0xFF}, {0xFC, 1, 0}, {0xFD, 1, 2, 3}, {0xFE, 0, 0, 0, 0, 0, 0, 0, 0x80, 'a'}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		v, n, ok := readLenenc(in)
		if !ok {
			if n != 0 || v != 0 {
				t.Fatalf("refusal returned %d, %d", v, n)
			}
		} else {
			if n < 1 || n > len(in) || n > 9 {
				t.Fatalf("consumed %d of %d bytes", n, len(in))
			}
			enc := appendLenenc(nil, v)
			if w, m, ok := readLenenc(enc); !ok || w != v || m != len(enc) {
				t.Fatalf("round trip of %d: %d, %d, %v", v, w, m, ok)
			}
			if len(enc) == n && !bytes.Equal(enc, in[:n]) {
				t.Fatalf("minimal encoding of %d is % x, input had % x", v, enc, in[:n])
			}
			if len(enc) > n {
				t.Fatalf("encoding of %d is longer (%d) than the input's (%d)", v, len(enc), n)
			}
		}
		limit := len(in) / 2
		s, rest, ok := readLenencString(in, limit)
		if !ok {
			if s != nil || rest != nil {
				t.Fatal("refusal returned slices")
			}
			return
		}
		if len(s) > limit || n+len(s)+len(rest) != len(in) || uint64(len(s)) != v {
			t.Fatalf("string len %d rest %d prefix %d of %d (limit %d)", len(s), len(rest), n, len(in), limit)
		}
		if len(s) > 0 && &s[0] != &in[n] {
			t.Fatal("string was copied")
		}
	})
}

// chainStream reads its input as fragment headers only and supplies each
// body itself (zero bytes), so the fuzzer can build chains of full fragments
// without 16 MiB inputs. Bodies stop after budget bytes.
type chainStream struct {
	in     []byte
	body   int // body bytes left for the current header
	budget int
	hdr    []byte
}

func (c *chainStream) Read(p []byte) (int, error) {
	switch {
	case len(c.hdr) > 0:
		n := copy(p, c.hdr)
		c.hdr = c.hdr[n:]
		return n, nil
	case c.body > 0:
		n := min(len(p), c.body)
		clear(p[:n])
		c.body -= n
		return n, nil
	case len(c.in) < 4:
		return 0, io.EOF
	}
	c.hdr, c.in = c.in[:4], c.in[4:]
	n := int(c.hdr[0]) | int(c.hdr[1])<<8 | int(c.hdr[2])<<16
	c.body = min(n, c.budget)
	c.budget -= c.body
	return c.Read(p)
}

func FuzzFrameChain(f *testing.F) {
	f.Add(append(testHdr(maxFragment, 7), testHdr(2, 8)...))
	f.Add(append(testHdr(maxFragment, 255), testHdr(0, 0)...))
	f.Add(append(testHdr(maxFragment, 3), testHdr(1, 5)...))
	f.Add(append(append(testHdr(maxFragment, 1), testHdr(maxFragment, 2)...), testHdr(5, 3)...))
	f.Fuzz(func(t *testing.T, in []byte) {
		fr := newFrameReader(bufio.NewReader(&chainStream{in: in, budget: 3 * maxFragment}))
		var prev byte
		inChain := false
		for i := 0; ; i++ {
			n, seq, err := fr.readHeader()
			if err != nil {
				if errors.Is(err, ErrProtocol) != (inChain && seq != prev+1 && len(in) >= 4*(i+1)) {
					t.Fatalf("header %d: %v (in chain %v, seq %d after %d)", i, err, inChain, seq, prev)
				}
				return
			}
			if inChain && seq != prev+1 {
				t.Fatalf("accepted seq %d after %d inside a chain", seq, prev)
			}
			if fr.chainContinues != (n == maxFragment) {
				t.Fatalf("n=%d continues=%v", n, fr.chainContinues)
			}
			prev, inChain = seq, fr.chainContinues
			var berr error
			if i%2 == 0 {
				berr = fr.discard(n)
			} else {
				berr = fr.copyBody(io.Discard, n)
			}
			if berr != nil {
				return // the body budget ran out
			}
		}
	})
}

// FuzzHandshake checks the greeting mask and the handshake response check
// against a model of what they must change, then runs the whole connection
// phase with the inputs on real sockets: no panic, an end within the
// timeouts, memory that follows the input, and the client always getting
// exactly the masked greeting first.
func FuzzHandshake(f *testing.F) {
	for _, s := range recordedSeeds(f) {
		g := s[4 : 4+(int(s[0])|int(s[1])<<8)]
		if _, err := maskGreeting(bytes.Clone(g)); err != nil {
			f.Fatalf("recorded greeting: %v", err)
		}
		f.Add(g, testResponse(cliCaps, 0), s[4+len(g):])
		f.Add(g, testResponse(0x001aa284, 0x8|0x1), s[4+len(g):])
	}
	f.Add(testGreeting(mariadbCaps, mariadbExt), testResponse(cliCaps|capSSL, 0)[:32], []byte{})
	f.Add(testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0), mysqltest.Packets(2, []byte{1, 4}, mysqltest.Err(1045, "28000", "x")))
	ln, err := net.Listen("unix", filepath.Join(f.TempDir(), "s"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { ln.Close() })
	f.Fuzz(func(t *testing.T, greet, resp, srv []byte) {
		buf := make([]byte, max(len(greet), len(resp)))
		p := buf[:len(greet)]
		copy(p, greet)
		g, err := maskGreeting(p)
		if err == nil {
			at := bytes.IndexByte(greet[1:], 0) + 1 + 1 + 4 + 8 + 1
			caps := uint32(binary.LittleEndian.Uint16(greet[at:])) | uint32(binary.LittleEndian.Uint16(greet[at+5:]))<<16
			want := bytes.Clone(greet)
			binary.LittleEndian.PutUint16(want[at:], uint16(caps&capAllow))
			binary.LittleEndian.PutUint16(want[at+5:], uint16((caps&capAllow)>>16))
			if caps&capLongPassword == 0 {
				binary.LittleEndian.PutUint32(want[at+14:], binary.LittleEndian.Uint32(greet[at+14:])&extExtendedMetadata)
			}
			if g.caps != caps || g.offered != caps&capAllow || g.offered&^capAllow != 0 || g.extOff&^extAllow != 0 || !bytes.Equal(p, want) {
				t.Fatalf("masked %+v\n% x\nwant\n% x", g, p, want)
			}
			if g2, err := maskGreeting(bytes.Clone(p)); err != nil || g2.offered != g.offered || g2.extOff != g.extOff {
				t.Fatalf("masking is not idempotent: %+v %v", g2, err)
			}
			if a := testing.AllocsPerRun(1, func() { copy(p, greet); _, _ = maskGreeting(p) }); a != 0 {
				t.Fatalf("maskGreeting allocated %v times", a)
			}
		} else if !errors.Is(err, ErrProtocol) {
			t.Fatalf("greeting error %v", err)
		}

		rg := g
		if err != nil {
			rg = mustGreeting(testGreeting([]uint32{mysqldCaps, mariadbCaps}[len(resp)%2], mariadbExt))
		}
		q := buf[:len(resp)]
		copy(q, resp)
		eff, ext, err := checkResponse(q, rg)
		var client, cext uint32
		refuse := len(resp) < 32
		if !refuse {
			client, cext = binary.LittleEndian.Uint32(resp), binary.LittleEndian.Uint32(resp[28:])
			mysqlClient := client&capLongPassword != 0
			refuse = client&capProtocol41 == 0 || client&capSSL != 0 || client&^rg.offered&capRefuse != 0 ||
				!rg.mariadb && cext != 0 || rg.mariadb && !mysqlClient && cext&^rg.extOff&extRefuse != 0
		}
		switch {
		case refuse != (err != nil):
			t.Fatalf("checkResponse % x: %v", resp[:min(len(resp), 32)], err)
		case err != nil:
			var rf refusal
			if !errors.Is(err, ErrProtocol) && !(errors.As(err, &rf) && errors.Is(rf.error, ErrProtocol)) || !bytes.Equal(q, resp) {
				t.Fatalf("refusal %v changed the response", err)
			}
		default:
			wantExt := uint32(0)
			if rg.mariadb && client&capLongPassword == 0 {
				wantExt = cext & rg.extOff
			}
			if eff != client&rg.offered || ext != wantExt || binary.LittleEndian.Uint32(q) != eff ||
				!bytes.Equal(q[4:28], resp[4:28]) || !bytes.Equal(q[32:], resp[32:]) ||
				rg.mariadb && binary.LittleEndian.Uint32(q[28:]) != ext || !rg.mariadb && !bytes.Equal(q[28:32], resp[28:32]) {
				t.Fatalf("eff %#x ext %#x rewritten % x from % x", eff, ext, q[:32], resp[:32])
			}
		}

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		upstreamBytes := append(mysqltest.Packets(0, greet), srv...)
		clientBytes := append(mysqltest.Packets(1, resp), srv...)
		got := fuzzConnPhase(t, ln, upstreamBytes, clientBytes)
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(8*(len(greet)+len(resp)+2*len(srv))+2<<20) {
			t.Fatalf("allocated %d bytes for %d bytes of input", d, len(greet)+len(resp)+len(srv))
		}
		if _, err := maskGreeting(bytes.Clone(greet)); err == nil && len(greet) <= maxGreeting {
			masked := bytes.Clone(greet)
			_, _ = maskGreeting(masked)
			if !bytes.HasPrefix(got, mysqltest.Packets(0, masked)) {
				t.Fatalf("client got % x, want the masked greeting first", got[:min(len(got), 64)])
			}
		}
	})
}

func mustGreeting(p []byte) greeting {
	g, err := maskGreeting(p)
	if err != nil {
		panic(err)
	}
	return g
}

// fuzzPair returns a connected unix socket pair through ln: it half-closes
// like TCP and leaves no TIME_WAIT behind.
func fuzzPair(t *testing.T, ln net.Listener) (net.Conn, net.Conn) {
	a, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

// fuzzConnPhase runs HandleConn with an upstream that sends upstreamBytes
// and a client that sends clientBytes, each then half-closing, and returns
// what the client received.
func fuzzConnPhase(t *testing.T, ln net.Listener, upstreamBytes, clientBytes []byte) []byte {
	cl, relayClient := fuzzPair(t, ln)
	up, relayUp := fuzzPair(t, ln)
	defer cl.Close()
	defer up.Close()
	r := New(func(context.Context) (net.Conn, error) { return relayUp, nil }, nil,
		Options{StartupTimeout: time.Second, ConnectTimeout: time.Second, UpstreamTLS: nil})
	done := make(chan error, 1)
	go func() { done <- r.HandleConn(context.Background(), relayClient, 1) }()
	go func() {
		_, _ = up.Write(upstreamBytes)
		_ = up.(*net.UnixConn).CloseWrite()
		_, _ = io.Copy(io.Discard, up)
	}()
	go func() {
		_, _ = cl.Write(clientBytes)
		_ = cl.(*net.UnixConn).CloseWrite()
	}()
	_ = cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(io.LimitReader(cl, 4<<20))
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, ErrProtocol) && !errors.Is(err, ErrFullAuthTLS) && !strings.HasPrefix(err.Error(), "upstream ") {
			t.Fatalf("HandleConn: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HandleConn did not return")
	}
	relayUp.Close()
	return got
}

// convEvent is one packet of a generated conversation.
type convEvent struct {
	client bool
	seq    byte
	p      []byte
}

// genConversation turns rnd into a valid command-phase conversation, one
// command at a time: an independent model of the response grammar.
func genConversation(rnd []byte, de, local bool) []convEvent {
	var out []convEvent
	pick := func(n int) int {
		if len(rnd) == 0 {
			return 0
		}
		v := int(rnd[0]) % n
		rnd = rnd[1:]
		return v
	}
	var seq byte
	srv := func(ps ...[]byte) {
		for _, p := range ps {
			out = append(out, convEvent{false, seq, p})
			seq++
		}
	}
	cli := func(p []byte) {
		out = append(out, convEvent{true, seq, p})
		seq++
	}
	eof := func(status uint16) {
		if !de {
			srv(mysqltest.EOF(status, 0))
		}
	}
	end := func(status uint16) []byte {
		if de {
			return mysqltest.OKTerm(status, 0)
		}
		return mysqltest.EOF(status, 0)
	}
	defs := func(n int) {
		for range n {
			srv(col("c"))
		}
		if n > 0 {
			eof(2)
		}
	}
	// rows reports whether the result set ended in an error, which ends
	// the response.
	rows := func(binary bool, status uint16) bool {
		n := 1 + pick(3)
		srv([]byte{byte(n)})
		defs(n)
		for range pick(4) {
			if binary {
				srv([]byte{0x00, 0x00, 0x01, 'x'})
			} else {
				srv(mysqltest.TextRow("x"))
			}
		}
		if pick(5) == 0 {
			srv(mysqltest.Err(1317, "70100", "interrupted"))
			return true
		}
		srv(end(status))
		return false
	}
	results := func(cmd byte) {
		for i := 0; ; i++ {
			more := i < 3 && pick(2) == 0
			status := uint16(2)
			if more {
				status |= statusMoreResults
			}
			switch pick(4) {
			case 0:
				srv(mysqltest.OK(1, 0, status, 0))
			case 1:
				srv(mysqltest.Err(1064, "42000", "x"))
				return
			case 2:
				if cmd == comStmtExecute && pick(2) == 0 {
					// OUT parameters, then the CALL's OK: mysqld sends
					// MORE_RESULTS only in the EOF after the definitions.
					srv([]byte{1}, col("x"))
					eof(statusPSOutParams | statusMoreResults | 2)
					srv([]byte{0x00, 0x00, 0x07})
					if de {
						srv(end(statusPSOutParams | statusMoreResults | 2))
					} else {
						srv(end(2))
					}
					srv(mysqltest.OK(0, 0, 2, 0))
					return
				}
				if cmd == comQuery && local {
					srv([]byte("\xfbf"))
					for range pick(3) {
						cli([]byte{0x03, 0, 0xFF})
					}
					cli(nil)
					srv(mysqltest.OK(1, 0, status, 0))
					break
				}
				fallthrough
			default:
				if rows(cmd == comStmtExecute, status) {
					return
				}
			}
			if !more {
				return
			}
		}
	}
	for len(rnd) > 0 && len(out) < 2000 {
		seq = 0
		switch c := pick(9); c {
		case 0:
			cli([]byte("\x03SELECT 1"))
			results(comQuery)
		case 1:
			cli([]byte("\x16SELECT ?"))
			if pick(4) == 0 {
				srv(mysqltest.Err(1064, "42000", "x"))
				break
			}
			cols, params := pick(3), pick(3)
			srv(mysqltest.PrepareOK(1, uint16(cols), uint16(params)))
			defs(params)
			defs(cols)
		case 2:
			if pick(3) == 0 {
				cli(execute(1, 1))
				srv([]byte{1}, col("c"))
				if de {
					srv(mysqltest.OKTerm(statusCursorExists|2, 0))
				} else {
					srv(mysqltest.EOF(statusCursorExists|2, 0))
				}
				break
			}
			cli(execute(1, 0))
			if !de && pick(4) == 0 {
				// mysqld, once the statement opened a cursor: an OK where
				// the EOF after the definitions belongs ends the response.
				srv([]byte{1}, col("c"), mysqltest.OK(0, 0, 0x22, 0))
				break
			}
			results(comStmtExecute)
		case 3:
			cli(append(append([]byte{comStmtFetch}, u32(1)...), u32(2)...))
			for range pick(3) {
				srv([]byte{0x00, 0x00, 0x01, 'y'})
			}
			srv(end(0x82))
		case 4:
			cli([]byte("\x04t\x00"))
			for range pick(3) {
				srv(col("c"))
			}
			srv(end(2))
		case 5:
			cli([]byte{[]byte{comPing, comInitDB, comRefresh, comProcessKill, comStmtReset, comResetConnection}[pick(6)], 1, 0, 0, 0})
			srv([][]byte{mysqltest.OK(0, 0, 2, 0), mysqltest.Err(1047, "08S01", "x")}[pick(2)])
		case 6:
			cli([]byte{[]byte{comSetOption, comDebug}[pick(2)], 0, 0})
			srv(end(2))
		case 7:
			cli([]byte{comStatistics})
			srv([]byte("Uptime: 1"))
		case 8:
			cli([]byte("\x11bob\x00\x00"))
			for range pick(3) {
				srv([]byte("\xfemysql_native_password\x00"))
				cli([]byte("pw"))
			}
			srv([][]byte{mysqltest.OK(0, 0, 2, 0), mysqltest.Err(1045, "28000", "x")}[pick(2)])
		}
	}
	return out
}

// FuzzTracker drives the tracker with a command script and server bytes.
// A conversation generated from the script must be followed to the end
// with nothing left due; arbitrary server bytes must end in a protocol
// violation or be followed, never panic, and keep the FIFO within its
// bound and the memory per packet constant.
func FuzzTracker(f *testing.F) {
	for _, s := range recordedSeeds(f) {
		var script []byte
		for _, c := range seedScript {
			script = append(script, c[0])
		}
		f.Add(byte(1), script, commandPhase(f, s))
		f.Add(byte(0), script, commandPhase(f, s))
	}
	f.Add(byte(3), []byte{0, 0, 2, 0, 5, 8, 1, 4}, mysqltest.Packets(1, []byte("\xfbf"), mysqltest.OK(0, 0, 2, 0)))
	f.Fuzz(func(t *testing.T, flags byte, script, server []byte) {
		eff := capProtocol41
		if flags&1 != 0 {
			eff |= capDeprecateEOF
		}
		if flags&2 != 0 {
			eff |= capLocalFiles
		}

		// The model: a valid conversation.
		tr := newTracker(eff, maxOutstanding)
		tr.mode = modeCommand
		for i, ev := range genConversation(script, flags&1 != 0, flags&2 != 0) {
			var err error
			if ev.client {
				var v int
				p := ev.p
				if v, err = tr.admit(len(p), ev.seq, p[:min(len(p), 6)]); err == nil && v == vWait {
					t.Fatalf("event %d: the client side waits", i)
				}
			} else {
				err = tr.next(len(ev.p), ev.seq, ev.p[:min(len(ev.p), peekMax)])
			}
			if err != nil {
				t.Fatalf("event %d (client %v, seq %d, % x): %v", i, ev.client, ev.seq, ev.p, err)
			}
		}
		if len(tr.fifo) != 0 || tr.mode != modeCommand || tr.st != stIdle || tr.eof() != nil {
			t.Fatalf("conversation left fifo %d mode %d state %d", len(tr.fifo), tr.mode, tr.st)
		}

		// Arbitrary server bytes against the script's commands.
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		max := 1 + int(flags>>2)%8
		tr = newTracker(eff, max)
		tr.mode = modeCommand
		cmds := script
		admit := func() error {
			for len(cmds) > 0 {
				var v int
				var err error
				switch tr.mode {
				case modeInfile:
					v, err = tr.admit(0, 2, nil)
				case modeAuth:
					v, err = tr.admit(2, 2, []byte("pw"))
				default:
					p := []byte{cmds[0], 1, 0, 0, 0, 0}
					v, err = tr.admit(len(p), 0, p)
					if v != vWait {
						cmds = cmds[1:]
					}
				}
				if err != nil || v == vWait || v == vOpaque || v == vQuit || tr.mode != modeCommand {
					return err
				}
			}
			return nil
		}
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(server)))
		err := admit()
		for err == nil {
			if len(tr.fifo) > max || cap(tr.fifo) > 2*max+64 {
				t.Fatalf("fifo %d/%d over %d", len(tr.fifo), cap(tr.fifo), max)
			}
			n, seq, rerr := fr.readHeader()
			if rerr != nil {
				break
			}
			p, perr := fr.br.Peek(min(n, peekMax))
			if perr != nil || tr.opaque() {
				// The upstream ended inside a packet, or the rest is not
				// followed.
				break
			}
			if err = tr.next(n, seq, p); err == nil {
				if fr.discard(n) != nil {
					break
				}
				err = admit()
			}
		}
		if err != nil && !errors.Is(err, ErrProtocol) {
			t.Fatalf("error %v does not wrap ErrProtocol", err)
		}
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(64*len(server)+16*len(script)+64<<10) {
			t.Fatalf("allocated %d bytes for %d bytes of input", d, len(server)+len(script))
		}
	})
}
