package mysql

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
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
// exactly the masked greeting first. With terminate set the relay
// terminates client TLS (and uses TLS upstream): it offers CLIENT_SSL, and
// what follows an SSLRequest is the client's TLS handshake.
func FuzzHandshake(f *testing.F) {
	for _, s := range recordedSeeds(f) {
		g := s[4 : 4+(int(s[0])|int(s[1])<<8)]
		if _, err := maskGreeting(bytes.Clone(g), capAllow); err != nil {
			f.Fatalf("recorded greeting: %v", err)
		}
		f.Add(g, testResponse(cliCaps, 0), s[4+len(g):], false)
		f.Add(g, testResponse(0x001aa284, 0x8|0x1), s[4+len(g):], false)
		f.Add(g, testResponse(cliCaps, 0), s[4+len(g):], true)
	}
	f.Add(testGreeting(mariadbCaps, mariadbExt), testResponse(cliCaps|capSSL, 0)[:32], []byte{}, false)
	f.Add(testGreeting(mysqldCaps, 0), testResponse(cliCaps, 0), mysqltest.Packets(2, []byte{1, 4}, mysqltest.Err(1045, "28000", "x")), false)
	// Terminate: an SSLRequest with a ClientHello in the same write, one
	// with plaintext after it, a long one, and an SSLRequest alone.
	hello := clientHello(f, &tls.Config{ServerName: "db.localhost"})
	sslReq := testResponse(cliCaps|capSSL, 0)[:32]
	f.Add(testGreeting(mysqldCaps, 0), sslReq, hello, true)
	f.Add(testGreeting(mariadbCaps, mariadbExt), sslReq, hello, true)
	f.Add(testGreeting(mysqldCaps, 0), sslReq, mysqltest.Packets(2, testResponse(cliCaps|capSSL, 0)), true)
	f.Add(testGreeting(mysqldCaps, 0), testResponse(cliCaps|capSSL, 0), []byte{}, true)
	f.Add(testGreeting(mysqldCaps, 0), sslReq, []byte{}, true)
	srvCfg, cliCfg := testTLS(f)
	ln, err := net.Listen("unix", filepath.Join(f.TempDir(), "s"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { ln.Close() })
	f.Fuzz(func(t *testing.T, greet, resp, srv []byte, terminate bool) {
		allow, opts := capAllow, Options{}
		if terminate {
			allow, opts = capAllow|capSSL, Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg, UpstreamTLS: cliCfg}
		}
		buf := make([]byte, max(len(greet), len(resp)))
		p := buf[:len(greet)]
		copy(p, greet)
		g, err := maskGreeting(p, allow)
		if err == nil {
			at := bytes.IndexByte(greet[1:], 0) + 1 + 1 + 4 + 8 + 1
			caps := uint32(binary.LittleEndian.Uint16(greet[at:])) | uint32(binary.LittleEndian.Uint16(greet[at+5:]))<<16
			want := bytes.Clone(greet)
			binary.LittleEndian.PutUint16(want[at:], uint16(caps&allow))
			binary.LittleEndian.PutUint16(want[at+5:], uint16((caps&allow)>>16))
			if caps&capLongPassword == 0 {
				binary.LittleEndian.PutUint32(want[at+14:], binary.LittleEndian.Uint32(greet[at+14:])&extExtendedMetadata)
			}
			if g.caps != caps || g.offered != caps&allow || g.offered&^allow != 0 || g.extOff&^extAllow != 0 || !bytes.Equal(p, want) {
				t.Fatalf("masked %+v\n% x\nwant\n% x", g, p, want)
			}
			if g2, err := maskGreeting(bytes.Clone(p), allow); err != nil || g2.offered != g.offered || g2.extOff != g.extOff {
				t.Fatalf("masking is not idempotent: %+v %v", g2, err)
			}
			if a := testing.AllocsPerRun(1, func() { copy(p, greet); _, _ = maskGreeting(p, allow) }); a != 0 {
				t.Fatalf("maskGreeting allocated %v times", a)
			}
		} else if !errors.Is(err, ErrProtocol) {
			t.Fatalf("greeting error %v", err)
		}

		rg := g
		if err != nil {
			rg, _ = maskGreeting(testGreeting([]uint32{mysqldCaps, mariadbCaps}[len(resp)%2], mariadbExt), allow)
		}
		q := buf[:len(resp)]
		copy(q, resp)
		eff, ext, err := checkResponse(q, rg)
		var client, cext uint32
		refuse := len(resp) < 32
		if !refuse {
			client, cext = binary.LittleEndian.Uint32(resp), binary.LittleEndian.Uint32(resp[28:])
			mysqlClient := client&capLongPassword != 0
			refuse = client&capProtocol41 == 0 || client&capSSL != 0 && rg.offered&capSSL == 0 || client&^rg.offered&capRefuse != 0 ||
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
		got := fuzzConnPhase(t, ln, upstreamBytes, clientBytes, opts)
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(8*(len(greet)+len(resp)+2*len(srv))+2<<20) {
			t.Fatalf("allocated %d bytes for %d bytes of input", d, len(greet)+len(resp)+len(srv))
		}
		if g, err := maskGreeting(bytes.Clone(greet), allow); err == nil && len(greet) <= maxGreeting && (!terminate || g.caps&capSSL != 0) {
			masked := bytes.Clone(greet)
			_, _ = maskGreeting(masked, allow)
			if !bytes.HasPrefix(got, mysqltest.Packets(0, masked)) {
				t.Fatalf("client got % x, want the masked greeting first", got[:min(len(got), 64)])
			}
		}
	})
}

func mustGreeting(p []byte) greeting {
	g, err := maskGreeting(p, capAllow)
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
func fuzzConnPhase(t *testing.T, ln net.Listener, upstreamBytes, clientBytes []byte, opts Options) []byte {
	cl, relayClient := fuzzPair(t, ln)
	up, relayUp := fuzzPair(t, ln)
	defer cl.Close()
	defer up.Close()
	opts.StartupTimeout, opts.ConnectTimeout = time.Second, time.Second
	r := New(func(context.Context) (net.Conn, error) { return relayUp, nil }, nil, opts)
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
		if err != nil && !errors.Is(err, ErrProtocol) && !errors.Is(err, ErrFullAuthTLS) && !strings.HasPrefix(err.Error(), "upstream ") &&
			!errors.As(err, new(*adapter.ClientHandshakeError)) && err != errClientTLSConn {
			t.Fatalf("HandleConn: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HandleConn did not return")
	}
	relayUp.Close()
	return got
}

// convEvent is one packet of a generated conversation. For a faulted
// statement it also says what the relay does instead: up holds the
// commands the server gets in place of a client packet (nil: the packet
// itself), and got what the client gets after a client packet or a server
// packet marked sub (an answer to a substitute command), nil for nothing.
type convEvent struct {
	client bool
	seq    byte
	p      []byte
	up     [][]byte
	sub    bool
	got    []byte
}

// convDecision is a statement the Injector is asked about, in order: its
// text, the InTx it must see, its fault and the outcome Done must get
// (outcomesOf form).
type convDecision struct {
	sql  string
	inTx bool
	f    *Fault
	want string
}

// conv is a generated conversation. It ends with the client's COM_QUIT,
// or, when closed is set, with the relay closing the connection and
// HandleConn returning err. inTx is what the relay last saw of
// SERVER_STATUS_IN_TRANS.
type conv struct {
	ev     []convEvent
	dec    []convDecision
	closed bool
	err    error
	inTx   bool
}

// convSpec is the error the generated conversations inject.
var convSpec = ErrorSpec{Errno: 1213, SQLState: "40001", Message: "m"}

// convExecute is an execute of statement 1 of params parameters, all
// NULL, with their types when bind is 1.
func convExecute(flags byte, params int, bind byte) []byte {
	p := append(append(append([]byte{comStmtExecute}, u32(1)...), flags), 1, 0, 0, 0)
	if params == 0 {
		return p
	}
	p = append(append(p, bytes.Repeat([]byte{0xFF}, (params+7)/8)...), bind)
	if bind == 1 {
		p = append(p, bytes.Repeat([]byte{mysqltest.TypeNull, 0}, params)...)
	}
	return p
}

// genConversation turns rnd into a valid command-phase conversation, one
// command at a time: an independent model of the response grammar. With
// subs, some statements get an Error, applied in each way the server can
// answer its substitute commands.
func genConversation(rnd []byte, de, local, subs bool) conv {
	var c conv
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
			c.ev = append(c.ev, convEvent{seq: seq, p: p})
			seq++
		}
	}
	cli := func(p []byte) {
		c.ev = append(c.ev, convEvent{client: true, seq: seq, p: p})
		seq++
	}
	// tx is the IN_TRANS flag of the statuses of the current response;
	// st adds it to a status that is sent.
	var tx uint16
	st := func(status uint16) uint16 {
		c.inTx = tx != 0
		return status | tx
	}
	eof := func(status uint16) {
		if !de {
			srv(mysqltest.EOF(st(status), 0))
		}
	}
	end := func(status uint16) []byte {
		if de {
			return mysqltest.OKTerm(st(status), 0)
		}
		return mysqltest.EOF(st(status), 0)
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
				srv(mysqltest.OK(1, 0, st(status), 0))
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
					srv(mysqltest.OK(0, 0, st(2), 0))
					return
				}
				if cmd == comQuery && local {
					srv([]byte("\xfbf"))
					for range pick(3) {
						cli([]byte{0x03, 0, 0xFF})
					}
					cli(nil)
					srv(mysqltest.OK(1, 0, st(status), 0))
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
	// Statement 1 as the relay knows it: prepared (known) with params
	// parameters, and whether types of a replaced execute are saved.
	known, saved, params := false, false, 0
	var k uint64 // substitutes sent
	decide := func(sql string, f *Fault, want string) {
		c.dec = append(c.dec, convDecision{sql: sql, inTx: c.inTx, f: f, want: want})
	}
	// fault replaces the command just generated, a statement of class
	// pre (its prelude without Rollback), with convSpec.
	fault := func(sql, pre string) {
		e := convSpec
		e.Rollback, e.Close = pick(3) == 0, pick(8) == 0
		if e.Rollback {
			pre = preludeRollback
		}
		f := &Fault{Error: &e}
		inTx := c.inTx // the prelude's OK changes it after the decision
		decide := func(sql string, f *Fault, want string) {
			c.dec = append(c.dec, convDecision{sql: sql, inTx: inTx, f: f, want: want})
		}
		sent := &c.ev[len(c.ev)-1]
		synthetic := errPacket(e.Errno, e.SQLState, e.Message)
		if e.Close {
			sent.up, sent.got = [][]byte{}, synthetic
			decide(sql, f, "4/false/1213/40001")
			c.closed = true
			return
		}
		k++
		if pre != "" {
			sent.up = append(sent.up, q(pre))
		}
		sent.up = append(sent.up, q(signal(&e, k)))
		var refused []byte
		if pre != "" {
			if pick(4) == 0 {
				refused = mysqltest.Err(1399, "XAE07", "XAER_RMFAIL")
				c.ev = append(c.ev, convEvent{seq: 1, p: refused, sub: true})
			} else {
				c.ev = append(c.ev, convEvent{seq: 1, p: mysqltest.OK(0, 0, st(2), 0), sub: true})
			}
		}
		answer := mysqltest.Err(1213, "40001", "m")
		if pick(3) == 0 {
			answer = mysqltest.Err(1053, "08S01", "Server shutdown in progress")
		}
		ev := convEvent{seq: 1, p: answer, sub: true}
		switch {
		case refused != nil && e.Rollback:
			ev.got = synthetic
			decide(sql, f, "4/true/1213/40001")
			c.closed, c.err = true, ErrRollbackRefused
		case refused != nil:
			ev.got = refused
			decide(sql, f, "4/true/1399/XAE07")
		case answer[1] == 0xBD: // 1213
			ev.got = synthetic
			decide(sql, f, "4/false/1213/40001")
		default:
			ev.got = answer
			decide(sql, f, "4/true/1053/08S01")
		}
		c.ev = append(c.ev, ev)
	}
	kinds := 9
	if subs {
		kinds = 11
	}
	for len(rnd) > 0 && len(c.ev) < 2000 && !c.closed {
		seq = 0
		if pick(3) == 0 {
			tx ^= statusInTrans
		}
		switch pick(kinds) {
		case 0:
			cli([]byte("\x03SELECT 1"))
			decide("SELECT 1", nil, "1/false/0/")
			results(comQuery)
		case 1:
			cli([]byte("\x16SELECT ?"))
			if pick(4) == 0 {
				srv(mysqltest.Err(1064, "42000", "x"))
				break
			}
			cols := pick(3)
			params = pick(3)
			known, saved = true, false
			srv(mysqltest.PrepareOK(1, uint16(cols), uint16(params)))
			defs(params)
			defs(cols)
		case 2:
			cursor, bind := pick(3) == 0, byte(pick(2))
			flags := byte(0)
			if cursor {
				flags = 1
			}
			cli(convExecute(flags, params, bind))
			if known {
				decide("SELECT ?", nil, "1/false/0/")
				if saved && params > 0 && bind == 0 {
					c.ev[len(c.ev)-1].up = [][]byte{convExecute(flags, params, 1)}
				}
				saved = false
			}
			if cursor {
				srv([]byte{1}, col("c"))
				if de {
					srv(mysqltest.OKTerm(st(statusCursorExists|2), 0))
				} else {
					srv(mysqltest.EOF(st(statusCursorExists|2), 0))
				}
				break
			}
			if !de && pick(4) == 0 {
				// mysqld, once the statement opened a cursor: an OK where
				// the EOF after the definitions belongs ends the response.
				srv([]byte{1}, col("c"), mysqltest.OK(0, 0, st(0x22), 0))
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
			cmd := []byte{comPing, comInitDB, comRefresh, comProcessKill, comStmtReset, comResetConnection}[pick(6)]
			cli([]byte{cmd, 1, 0, 0, 0})
			if pick(2) == 0 {
				srv(mysqltest.Err(1047, "08S01", "x"))
				break
			}
			if cmd == comResetConnection {
				known, saved = false, false
			}
			srv(mysqltest.OK(0, 0, st(2), 0))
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
			if pick(2) == 0 {
				srv(mysqltest.OK(0, 0, 2, 0))
			} else {
				srv(mysqltest.Err(1045, "28000", "x"))
			}
			// The server's statements and transaction are gone.
			known, saved, c.inTx = false, false, false
		case 9:
			s := []struct{ sql, pre string }{{"COMMIT", preludeRollback}, {"CREATE TABLE t (a INT)", preludeCommit}, {"SELECT 2", ""}}[pick(3)]
			cli(q(s.sql))
			fault(s.sql, s.pre)
		case 10:
			if !known {
				break
			}
			bind := byte(pick(2))
			cli(convExecute(0, params, bind))
			fault("SELECT ?", "")
			if params > 0 && bind == 1 && !c.closed {
				saved = true
			}
		}
	}
	return c
}

// heldRead does what the session does with a command admit held: it keeps
// a PREPARE's text, then starts relaying the command.
func heldRead(tr *tracker, v int, p []byte) {
	if v != vInspect {
		return
	}
	if p[0] == comStmtPrepare {
		tr.last().sql = string(p[1:])
	}
	tr.forwarding(true)
}

// FuzzTracker drives the tracker with a command script and server bytes.
// A conversation generated from the script must be followed to the end
// with nothing left due, by the tracker alone and by a session that also
// injects errors; arbitrary server bytes must end in a protocol violation
// or be followed, never panic, and keep the FIFO within its bound, the
// statement text and saved types within theirs and the memory per packet
// constant.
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
	// A faulted COMMIT whose prelude succeeds and whose SIGNAL the server
	// pre-empts with its own error.
	f.Add(byte(1), []byte{1, 9, 0, 0, 1, 1, 0, 0, 1, 2, 1, 10, 1, 1, 1, 0, 1, 2, 0, 0, 0, 0}, []byte{})
	// A prepare, then an execute whose 3 or 10 parameter types the session
	// would save: within MaxSavedTypeBytes, or not saved.
	for _, n := range []uint16{3, 10} {
		srv := [][]byte{mysqltest.PrepareOK(1, 0, n)}
		for range n {
			srv = append(srv, col("?"))
		}
		f.Add(byte(0x21), []byte{comStmtPrepare, comStmtExecute}, mysqltest.Packets(1, srv...))
	}
	dir := f.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		f.Fatal(err)
	}
	defer ln.Close()
	f.Fuzz(func(t *testing.T, flags byte, script, server []byte) {
		eff := capProtocol41
		if flags&1 != 0 {
			eff |= capDeprecateEOF
		}
		if flags&2 != 0 {
			eff |= capLocalFiles
		}

		// The model: a valid conversation.
		tr := newTracker(eff, (&Options{}).withDefaults(), false)
		tr.mode = modeCommand
		model := genConversation(script, flags&1 != 0, flags&2 != 0, false)
		for i, ev := range model.ev {
			var err error
			if ev.client {
				var v int
				p := ev.p
				if v, err = tr.admit(len(p), ev.seq, p[:min(len(p), 6)]); err == nil && v == vWait {
					t.Fatalf("event %d: the client side waits", i)
				}
				heldRead(&tr, v, p)
			} else {
				err = tr.next(len(ev.p), ev.seq, ev.p[:min(len(ev.p), peekMax)])
			}
			if err != nil {
				t.Fatalf("event %d (client %v, seq %d, % x): %v", i, ev.client, ev.seq, ev.p, err)
			}
		}
		if len(tr.fifo) != 0 || tr.mode != modeCommand || tr.st != stIdle || tr.eof() != nil || tr.inTx != model.inTx {
			t.Fatalf("conversation left fifo %d mode %d state %d inTx %v (want %v)", len(tr.fifo), tr.mode, tr.st, tr.inTx, model.inTx)
		}

		// Arbitrary server bytes against the script's commands.
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		max := 1 + int(flags>>2)%8
		o := (&Options{MaxOutstanding: max, MaxStatements: 1 + int(flags>>5), MaxStatementBytes: 12, MaxInspectBytes: 8, MaxSavedTypeBytes: 6}).withDefaults()
		tr = newTracker(eff, o, flags&0x80 != 0)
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
					p := make([]byte, 6+len(cmds)%5)
					p[0], p[1] = cmds[0], 1
					if len(cmds)%2 == 0 {
						copy(p[1:], u32(lastPrepared))
					}
					v, err = tr.admit(len(p), 0, p[:6])
					if v != vWait {
						cmds = cmds[1:]
					}
					if v == vInspect && p[0] != comStmtExecute && len(p) > o.MaxInspectBytes {
						t.Fatalf("%d-byte command inspected", len(p))
					}
					heldRead(&tr, v, p)
					if v == vInspect && p[0] == comStmtExecute {
						// As the session does: a replaced execute's types
						// are saved, a relayed one uses them up.
						x := tr.exec
						switch {
						case x.types != nil:
							tr.stmts.setTypes(x.id, nil)
						case len(cmds)%3 == 0 && x.nparams > 0 && tr.stmts.canSave(x.id, 2*x.nparams):
							tr.stmts.setTypes(x.id, make([]byte, 2*x.nparams))
						}
					}
				}
				if r := retained(&tr); r > o.MaxStatementBytes+o.MaxSavedTypeBytes {
					t.Fatalf("%d statement and type bytes held", r)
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

		runConversation(t, ln, genConversation(script, flags&1 != 0, flags&2 != 0, true), flags&1 != 0, flags&2 != 0)
	})
}

// TestConversations runs generated conversations through sessions, so
// that every way of applying an Error is covered without fuzzing.
func TestConversations(t *testing.T) {
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rnd := rand.New(rand.NewPCG(3, 4))
	seen := map[string]int{}
	for range 2000 {
		script := make([]byte, 20+rnd.IntN(60))
		for i := range script {
			script[i] = byte(rnd.Uint32())
		}
		de, local := rnd.IntN(2) == 0, rnd.IntN(2) == 0
		c := genConversation(script, de, local, true)
		for _, d := range c.dec {
			seen[d.want]++
		}
		for _, e := range c.ev {
			if e.client && len(e.up) == 1 && e.up[0][0] == comStmtExecute {
				seen["replay"]++
			}
		}
		switch {
		case c.err != nil:
			seen["refused"]++
		case c.closed:
			seen["closed"]++
		}
		runConversation(t, ln, c, de, local)
	}
	for _, k := range []string{"1/false/0/", "4/false/1213/40001", "4/true/1213/40001", "4/true/1399/XAE07", "4/true/1053/08S01", "replay", "refused", "closed"} {
		if seen[k] == 0 {
			t.Errorf("no %s in %v", k, seen)
		}
	}
}

// runConversation relays c through a session in lockstep with a scripted
// upstream and checks what each side gets, every decision and outcome,
// how the connection ends and that the tracker ends with nothing due.
func runConversation(t *testing.T, ln net.Listener, c conv, de, local bool) {
	cl, relayClient := fuzzPair(t, ln)
	up, relayUp := fuzzPair(t, ln)
	defer cl.Close()
	defer up.Close()
	_ = cl.SetDeadline(time.Now().Add(testIO))
	_ = up.SetDeadline(time.Now().Add(testIO))
	ends := make(chan string, 1)
	testHookEnd = func(tr *tracker) { ends <- fmt.Sprintf("mode %d, %d due", tr.mode, len(tr.fifo)) }
	defer func() { testHookEnd = nil }()
	var mu sync.Mutex
	decs := c.dec
	inj := &recordInjector{fault: func(st StatementInfo) *Fault {
		mu.Lock()
		defer mu.Unlock()
		if len(decs) == 0 {
			t.Errorf("unexpected decision %+v", st)
			return nil
		}
		d := decs[0]
		decs = decs[1:]
		if st.SQL != d.sql || st.InTx != d.inTx {
			t.Errorf("decision %q in transaction %v, want %q %v", st.SQL, st.InTx, d.sql, d.inTx)
		}
		return d.f
	}}
	chk := &checkInjector{t: t, inj: inj, open: map[uint64]int{}}
	r := New(func(context.Context) (net.Conn, error) { return relayUp, nil }, chk, Options{})
	done := make(chan error, 1)
	go func() { done <- r.HandleConn(context.Background(), relayClient, 1) }()

	flags := uint32(cliCaps &^ (capDeprecateEOF | capLocalFiles))
	if de {
		flags |= capDeprecateEOF
	}
	if local {
		flags |= capLocalFiles
	}
	login(t, cl, up, testGreeting(mysqldCaps, 0), testResponse(flags, 0))
	writePkt(t, up, 2, mysqltest.OK(0, 0, 2, 0))
	readPkt(t, cl)
	for i, ev := range c.ev {
		from, to, want := up, cl, [][]byte{ev.p}
		if ev.client {
			from, to = cl, up
			if ev.up != nil {
				want = ev.up
			}
		}
		writePkt(t, from, ev.seq, ev.p)
		if ev.sub {
			want = nil
		}
		for _, w := range want {
			if seq, got := readPkt(t, to); !bytes.Equal(got, w) || seq != ev.seq {
				t.Fatalf("event %d: got %d %q, want %d %q", i, seq, got, ev.seq, w)
			}
		}
		if ev.got != nil {
			expectPkt(t, cl, 1, ev.got)
		}
	}
	if !c.closed {
		writePkt(t, cl, 0, []byte{comQuit})
		expectCmd(t, up, []byte{comQuit})
		up.Close()
	} else {
		expectEOF(t, up, "server")
	}
	expectEOF(t, cl, "client")
	cl.Close()
	if err := <-done; err != c.err {
		t.Fatalf("HandleConn: %v, want %v", err, c.err)
	}
	chk.ended(1)
	if got := <-ends; got != fmt.Sprintf("mode %d, 0 due", modeCommand) {
		t.Fatalf("tracker ended in %s", got)
	}
	_, outs := inj.seen()
	var want []string
	for _, d := range c.dec {
		want = append(want, d.want)
	}
	if !slices.Equal(outcomesOf(outs), want) || len(decs) != 0 {
		t.Fatalf("outcomes %q, want %q", outcomesOf(outs), want)
	}
}

// FuzzExecuteRewrite: for any prefix, parameter count, saved types and
// fragment chain with its last fragment around the boundary the types
// push across, the rewritten execute parses back to the prefix with the
// bind flag set and the types, then the values byte for byte, in full
// fragments ending with a short one, sequence ids from 0, with each
// fragment's input sequence id reported, in bounded memory; a chain cut
// short is an error.
func FuzzExecuteRewrite(f *testing.F) {
	f.Add(uint16(2), []byte{8, 0}, byte(0), int16(-4), uint16(0), uint32(0), byte(0), uint64(9))
	f.Add(uint16(2), []byte{8, 0}, byte(1), int16(0), uint16(0), uint32(0), byte(0x55), uint64(0xFFFFFFFF))
	f.Add(uint16(1), []byte{3, 0x80}, byte(0x80), int16(1), uint16(0), uint32(0), byte(1), uint64(0x01_00000003))
	f.Add(uint16(65535), []byte{0xfd, 0}, byte(1), int16(-1), uint16(0), uint32(0), byte(0), uint64(1))
	f.Add(uint16(7), []byte{1, 2, 3}, byte(0x81), int16(0), uint16(40), uint32(0), byte(0), uint64(0))
	f.Add(uint16(2), []byte{8, 0}, byte(1), int16(0), uint16(0), uint32(maxFragment+20), byte(0), uint64(9))
	f.Fuzz(func(t *testing.T, np uint16, seed []byte, shape byte, delta int16, small uint16, cut uint32, bitmap byte, head uint64) {
		if np == 0 || len(seed) == 0 {
			return
		}
		nparams := int(np)
		types := make([]byte, 2*nparams)
		for i := range types {
			types[i] = seed[i%len(seed)] ^ byte(i)
		}
		// Any id, flags, iteration count and NULL bitmap; the bind flag
		// stays 0.
		p := execPrefix(nparams, 0)
		binary.LittleEndian.PutUint64(p[1:9], head)
		for i := 9; i < len(p)-1; i++ {
			p[i] = seed[i%len(seed)] ^ bitmap ^ byte(i)
		}
		k := len(types)
		full := int(shape % 3)
		last := maxFragment - k + int(delta%16)
		if shape&0x80 != 0 {
			last = int(small) % 4096
		}
		if full == 0 {
			last = max(last, len(p))
		}
		last = min(max(last, 0), maxFragment-1)
		frags := append(make([]int, full), last)
		for i := range full {
			frags[i] = maxFragment
		}
		total, stream := k, 0
		for _, l := range frags {
			total += l
			stream += 4 + l
		}
		s := &execStream{p: p, frags: frags, off: -4}
		if cut > 0 && int(cut) < stream {
			s.cut = int(cut)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		c, outs, err := rewrite(t, s, nparams, types)
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > uint64(4*(len(p)+k)+256<<10) {
			t.Fatalf("allocated %d bytes to rewrite %d+%d bytes of prefix and types", d, len(p), k)
		}
		if s.cut > 0 {
			if err == nil {
				t.Fatal("a cut execute was rewritten without an error")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		checkRewrite(t, c, outs, total)
	})
}
