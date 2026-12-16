package pg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// frontendSeeds are valid client message streams used as fuzz seeds.
func frontendSeeds() [][]byte {
	enc := func(msgs ...pgproto3.FrontendMessage) []byte {
		var b []byte
		for _, m := range msgs {
			b, _ = m.Encode(b)
		}
		return b
	}
	return [][]byte{
		enc(&pgproto3.Query{String: "SELECT 1"}),
		enc(&pgproto3.Query{String: "COMMIT"}),
		enc(&pgproto3.Parse{Name: "s1", Query: "SELECT $1"}, &pgproto3.Bind{DestinationPortal: "p", PreparedStatement: "s1"},
			&pgproto3.Describe{ObjectType: 'P', Name: "p"}, &pgproto3.Execute{Portal: "p"}, &pgproto3.Sync{}),
		enc(&pgproto3.Parse{Query: "SELECT 1"}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Flush{},
			&pgproto3.Close{ObjectType: 'S', Name: ""}, &pgproto3.Sync{}, &pgproto3.Terminate{}),
		enc(&pgproto3.CopyData{Data: []byte("1\n")}, &pgproto3.CopyDone{}),
		{'Q', 0, 0, 0, 3},
		{'Q', 0x40, 0, 0, 1},
		{'P', 0, 0, 0, 4},
		{'B', 0, 0, 0, 6, 'a', 0},
	}
}

// faultyInjector fails every statement, exercising the substitution paths.
type faultyInjector struct{ n int }

func (f *faultyInjector) Startup(uint64, string, string) *Fault { return nil }
func (f *faultyInjector) Statement(uint64, string, bool) *Fault {
	f.n++
	if f.n%3 == 0 {
		return nil
	}
	return serialization()
}

func fuzzSession(in []byte, upstreamIn []byte) (*session, *bytes.Buffer, *bytes.Buffer) {
	r := New(nil, &faultyInjector{}, Options{})
	toUpstream, toClient := &bytes.Buffer{}, &bytes.Buffer{}
	s := &session{
		inj:         r.inj,
		opts:        &r.opts,
		log:         r.opts.Logger,
		cr:          newFrameReader(bufio.NewReader(bytes.NewReader(in))),
		cw:          bufio.NewWriter(toClient),
		uw:          bufio.NewWriter(toUpstream),
		ur:          newFrameReader(bufio.NewReader(bytes.NewReader(upstreamIn))),
		stmts:       newSQLCache(16, 1<<10),
		portals:     newSQLCache(16, 1<<10),
		noncePrefix: "snag_fuzz_",
		rfqSent:     1, // the login's ReadyForQuery, already relayed
		rfqSeen:     1,
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.ready.Store(true)
	s.status.Store('I')
	return s, toUpstream, toClient
}

// FuzzFrontendFraming feeds arbitrary client bytes through the framing
// layer and the frontend relay loop. It must never panic, must reject
// out-of-bounds lengths, and must forward only well-framed messages.
func FuzzFrontendFraming(f *testing.F) {
	for _, s := range frontendSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		// Framing layer alone.
		fr := newFrameReader(bufio.NewReader(bytes.NewReader(in)))
		for {
			typ, n, err := fr.next()
			if err != nil {
				if errors.Is(err, errFrameLength) {
					raw := binary.BigEndian.Uint32(fr.hdr[1:])
					if raw >= minMessageLen && raw <= maxMessageLen {
						t.Fatalf("rejected valid length %d", raw)
					}
				}
				break
			}
			_ = typ
			if n < 0 || n > maxMessageLen-4 {
				t.Fatalf("accepted body length %d", n)
			}
			body, err := fr.readBody(n)
			if err != nil {
				break
			}
			if len(body) != n {
				t.Fatalf("body %d bytes, want %d", len(body), n)
			}
		}

		// Whole frontend loop with every statement faulted.
		s, up, _ := fuzzSession(in, nil)
		ferr := s.frontend()
		_ = s.uw.Flush()
		// Everything sent upstream must itself be well framed.
		ur := newFrameReader(bufio.NewReader(bytes.NewReader(up.Bytes())))
		for {
			_, n, err := ur.next()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("relay produced bad framing upstream: %v", err)
				}
				break
			}
			if err := ur.discard(n); err != nil && !errors.Is(ferr, io.ErrUnexpectedEOF) {
				// Only a client that died mid-message may leave the last
				// forwarded message incomplete; the session ends then.
				t.Fatalf("relay produced a truncated message upstream: %v", err)
			}
		}
	})
}

// FuzzBackendFraming feeds arbitrary server bytes through the backend
// relay loop with substitutions outstanding.
func FuzzBackendFraming(f *testing.F) {
	enc := func(msgs ...pgproto3.BackendMessage) []byte {
		var b []byte
		for _, m := range msgs {
			b, _ = m.Encode(b)
		}
		return b
	}
	f.Add(enc(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
	f.Add(enc(&pgproto3.CommandComplete{CommandTag: []byte("ROLLBACK")},
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "22P02", Message: `invalid input syntax for type integer: "snag_fuzz_1z"`},
		&pgproto3.ReadyForQuery{TxStatus: 'I'}))
	f.Add(enc(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "34000", Message: `portal "snag_fuzz_2z" does not exist`},
		&pgproto3.NoticeResponse{Message: "x"}, &pgproto3.ReadyForQuery{TxStatus: 'E'}))
	f.Add([]byte{'Z', 0, 0, 0, 2})
	f.Fuzz(func(t *testing.T, in []byte) {
		s, _, toClient := fuzzSession(nil, in)
		s.addPending(pendingFault{nonce: 1, errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), commit: true, seg: 2})
		s.addPending(pendingFault{nonce: 2, errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 3})
		berr := s.backend()
		s.flushClient()
		cr := newFrameReader(bufio.NewReader(bytes.NewReader(toClient.Bytes())))
		for {
			_, n, err := cr.next()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("relay produced bad framing to client: %v", err)
				}
				break
			}
			if err := cr.discard(n); err != nil && !errors.Is(berr, io.ErrUnexpectedEOF) {
				t.Fatalf("relay produced a truncated message to client: %v", err)
			}
		}
	})
}

// TestSwapIsLanguageIndependent checks that a substitute's error is found
// by its nonce whatever quote characters the server's language uses, and
// that one nonce never matches another that extends it.
func TestSwapIsLanguageIndependent(t *testing.T) {
	enc := func(msgs ...pgproto3.BackendMessage) []byte {
		var b []byte
		for _, m := range msgs {
			b, _ = m.Encode(b)
		}
		return b
	}
	in := enc(
		&pgproto3.ErrorResponse{Severity: "FEHLER", Code: "42601", Message: "Syntaxfehler bei »snag_fuzz_31z«"},
		&pgproto3.ReadyForQuery{TxStatus: 'I'},
		&pgproto3.ErrorResponse{Severity: "FEHLER", Code: "42601", Message: "Syntaxfehler bei »snag_fuzz_3z«"},
		&pgproto3.ReadyForQuery{TxStatus: 'E'},
	)
	s, _, toClient := fuzzSession(nil, in)
	s.addPending(pendingFault{nonce: 3, errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 3})
	if err := s.backend(); !errors.Is(err, io.EOF) {
		t.Fatalf("backend: %v", err)
	}
	s.flushClient()
	fe := pgproto3.NewFrontend(bytes.NewReader(toClient.Bytes()), io.Discard)
	var codes []string
	for {
		m, err := fe.Receive()
		if err != nil {
			break
		}
		switch v := m.(type) {
		case *pgproto3.ErrorResponse:
			codes = append(codes, v.Code)
		case *pgproto3.ReadyForQuery:
			codes = append(codes, "Z"+string(v.TxStatus))
		}
	}
	if got := fmt.Sprint(codes); got != "[42601 ZI 40001 ZE]" {
		t.Fatalf("client saw %s", got)
	}
}

// TestPendingPrunedAtSegmentEnd checks that a substitute the server
// skipped is forgotten at the ReadyForQuery closing its segment, while
// substitutes of later segments stay live however many are queued.
func TestPendingPrunedAtSegmentEnd(t *testing.T) {
	enc := func(msgs ...pgproto3.BackendMessage) []byte {
		var b []byte
		for _, m := range msgs {
			b, _ = m.Encode(b)
		}
		return b
	}
	// Segment 2: a real error made the server skip substitute 1z.
	// Segment 3: substitute 2z raises its error.
	in := enc(
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "22012", Message: "division by zero"},
		&pgproto3.ReadyForQuery{TxStatus: 'I'},
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "34000", Message: `portal "snag_fuzz_2z" does not exist`},
		&pgproto3.ReadyForQuery{TxStatus: 'I'},
	)
	s, _, toClient := fuzzSession(nil, in)
	s.addPending(pendingFault{nonce: 1, errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 2})
	s.addPending(pendingFault{nonce: 2, errMsg: encodeError(ErrorSpec{SQLState: "40P01"}, "ERROR"), seg: 3})
	for i := range maxPending - 2 {
		s.addPending(pendingFault{nonce: uint64(100 + i), seg: uint64(4 + i)})
	}
	if !s.pendingFull() {
		t.Fatal("pending queue should report full")
	}
	if err := s.backend(); !errors.Is(err, io.EOF) {
		t.Fatalf("backend: %v", err)
	}
	s.flushClient()
	fe := pgproto3.NewFrontend(bytes.NewReader(toClient.Bytes()), io.Discard)
	var codes []string
	for {
		m, err := fe.Receive()
		if err != nil {
			break
		}
		if er, ok := m.(*pgproto3.ErrorResponse); ok {
			codes = append(codes, er.Code)
		}
	}
	if got := fmt.Sprint(codes); got != "[22012 40P01]" {
		t.Fatalf("client saw %s", got)
	}
	if n := len(s.pending); n != maxPending-2 {
		t.Fatalf("%d entries left, want %d", n, maxPending-2)
	}
	if s.pendingFull() {
		t.Fatal("queue still full after two segments closed")
	}
}

// countingInjector faults every statement and counts the calls.
type countingInjector struct{ calls int }

func (c *countingInjector) Startup(uint64, string, string) *Fault { return nil }
func (c *countingInjector) Statement(uint64, string, bool) *Fault {
	c.calls++
	return serialization()
}

// TestPendingFullBypassesInjector checks that once maxPending
// substitutions are outstanding, statements are forwarded unchanged
// without consulting the injector, and that the portal is still forgotten
// so a later row-limited Execute is not faulted mid-fetch.
func TestPendingFullBypassesInjector(t *testing.T) {
	var in []byte
	for _, m := range []pgproto3.FrontendMessage{
		&pgproto3.Query{String: "SELECT 1"},
		&pgproto3.Parse{Query: "SELECT 2"},
		&pgproto3.Bind{DestinationPortal: "p"},
		&pgproto3.Execute{Portal: "p", MaxRows: 1},
	} {
		in, _ = m.Encode(in)
	}
	s, up, _ := fuzzSession(in, nil)
	inj := &countingInjector{}
	s.inj = inj
	for i := range maxPending {
		s.addPending(pendingFault{nonce: uint64(i), seg: 1000})
	}
	if err := s.frontend(); !errors.Is(err, io.EOF) {
		t.Fatalf("frontend: %v", err)
	}
	// The queue drains; the continuation Execute must still pass.
	s.pmu.Lock()
	s.dropPendingLocked(len(s.pending))
	s.pmu.Unlock()
	s.cr = newFrameReader(bufio.NewReader(bytes.NewReader(mustEncode(&pgproto3.Execute{Portal: "p", MaxRows: 1}, &pgproto3.Sync{}))))
	if err := s.frontend(); !errors.Is(err, io.EOF) {
		t.Fatalf("frontend: %v", err)
	}
	_ = s.uw.Flush()
	if inj.calls != 0 {
		t.Fatalf("injector consulted %d times", inj.calls)
	}
	if bytes.Contains(up.Bytes(), []byte("snag_fuzz")) {
		t.Fatal("a substitute was sent while the queue was full")
	}
	be := pgproto3.NewBackend(bytes.NewReader(up.Bytes()), io.Discard)
	var got []string
	for {
		m, err := be.Receive()
		if err != nil {
			break
		}
		switch v := m.(type) {
		case *pgproto3.Query:
			got = append(got, "Q:"+v.String)
		case *pgproto3.Execute:
			got = append(got, "E:"+v.Portal)
		}
	}
	if fmt.Sprint(got) != "[Q:SELECT 1 E:p E:p]" {
		t.Fatalf("forwarded %v", got)
	}
}

func mustEncode(msgs ...pgproto3.FrontendMessage) []byte {
	var b []byte
	for _, m := range msgs {
		var err error
		if b, err = m.Encode(b); err != nil {
			panic(err)
		}
	}
	return b
}

// FuzzPGStartupTerminate drives the startup of a terminating relay with
// arbitrary bytes. The kind is mode%4: sent at once (0, where a leading
// 0x16 starts direct TLS), after SSLRequest and 'S' as raw bytes in place
// of a ClientHello (1, or after GSSENCRequest and 'N' as plaintext when
// mode/8%2 == 1), or inside a TLS session completed after an SSLRequest
// (2) or directly with ALPN postgresql (3); mode/4%2 == 1 also sets
// RequireClientTLS. The relay must not panic, must return, must never
// start a handshake for an SSLRequest that came with more bytes, must
// start one for a connection whose first byte is 0x16, must keep the TLS
// library's text out of its error, must leave no goroutine, must pass a
// valid StartupMessage sent inside TLS and, with RequireClientTLS, must
// never pass a startup that did not come inside TLS.
func FuzzPGStartupTerminate(f *testing.F) {
	ssl := startupPacket(codeSSLRequest, nil)
	gss := startupPacket(codeGSSENCRequest, nil)
	cancelReq := startupPacket(codeCancelRequest, []byte{0, 0, 0, 7, 1, 2, 3, 4})
	sm := startupMessage("u", "d")
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c, 0x03, 0x03}
	fullHello := clientHello(f)
	for _, s := range []struct {
		mode byte
		b    []byte
	}{
		{0, sm}, {0, ssl}, {0, append(append([]byte{}, ssl...), sm...)}, {0, append(append([]byte{}, ssl...), hello...)},
		{0, append(append([]byte{}, gss...), ssl...)}, {0, cancelReq}, {0, []byte{0, 0, 0, 3}}, {0, []byte{0x7f, 0xff, 0xff, 0xff}},
		{0, []byte{0, 0, 0x27, 0x11, 0, 3, 0, 0}}, {0, hello},
		{1, hello}, {1, sm}, {1, nil}, {1, []byte{0x16, 0x03, 0x03, 0xff, 0xff}},
		{2, sm}, {2, ssl}, {2, gss}, {2, cancelReq}, {2, append(append([]byte{}, sm...), ssl...)}, {2, []byte{0, 0, 0, 0}}, {2, nil},
		{0, fullHello}, {0, fullHello[:1]}, {0, fullHello[:5]}, {0, fullHello[:len(fullHello)-1]}, {0, append(append([]byte{}, fullHello...), sm...)},
		{0, append(append([]byte{}, fullHello...), ssl...)},
		{3, sm}, {3, ssl}, {3, gss}, {3, cancelReq}, {3, append(append([]byte{}, sm...), ssl...)}, {3, nil},
		{4, sm}, {4, append(append([]byte{}, gss...), sm...)}, {4, cancelReq}, {4, append(append([]byte{}, ssl...), sm...)},
		{4, hello}, {4, fullHello}, {4, append(append([]byte{}, fullHello...), sm...)},
		{5, sm}, {5, hello}, {6, sm}, {6, cancelReq}, {7, sm}, {7, cancelReq},
		{9, sm}, {9, cancelReq}, {13, sm}, {13, cancelReq}, {13, append(append([]byte{}, ssl...), sm...)},
	} {
		f.Add(s.mode, s.b)
	}
	cfg, pool := serverTLS(f)
	f.Fuzz(func(t *testing.T, mode byte, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		checkGoroutines(t)
		var started atomic.Bool // set by the relay when a client handshake starts
		inj := &testInjector{}
		require := mode/4%2 == 1
		r := New(func(context.Context) (net.Conn, error) { return nil, errors.New("no upstream") }, inj,
			Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: cfg, StartupTimeout: time.Second, RequireClientTLS: require,
				OnClientHandshake: func(uint64) { started.Store(true) }})
		cl, srv := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- r.HandleConn(context.Background(), srv, 1) }()
		var wg sync.WaitGroup
		_ = cl.SetDeadline(time.Now().Add(5 * time.Second))
		switch mode % 4 {
		case 0:
			wg.Go(func() { _, _ = cl.Write(data); cl.Close() })
		case 1, 2, 3:
			if mode%4 == 1 && mode/8%2 == 1 {
				if askPipe(cl, codeGSSENCRequest) != 'N' {
					t.Fatal("no N")
				}
			} else if mode%4 != 3 && askPipe(cl, codeSSLRequest) != 'S' {
				t.Fatal("no S")
			}
			if mode%4 == 1 {
				wg.Go(func() { _, _ = cl.Write(data); cl.Close() })
				break
			}
			tc := tls.Client(cl, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"postgresql"}})
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			wg.Go(func() { _, _ = tc.Write(data); _ = tc.CloseWrite() })
			_, _ = io.Copy(io.Discard, tc)
			cl.Close()
		}
		_, _ = io.Copy(io.Discard, cl)
		cl.Close()
		wg.Wait()
		select {
		case err := <-done:
			if err != nil && strings.Contains(err.Error(), "tls:") {
				t.Fatalf("TLS text in %q", err)
			}
			// net.Pipe hands the whole write to the relay's reader in one
			// fill, so trailing bytes are always seen before 'S'.
			if mode%4 == 0 && bytes.HasPrefix(data, ssl) && len(data) > len(ssl) && started.Load() {
				t.Fatalf("'S' answered to an SSLRequest with %d more bytes", len(data)-len(ssl))
			}
			// A connection that starts like a TLS record goes to the TLS
			// handshake, never to startup framing (the client end closes
			// before any answer could be read, so only the hook shows it).
			if mode%4 == 0 && len(data) > 0 && data[0] == 0x16 && !started.Load() {
				t.Fatal("direct TLS did not start a handshake")
			}
			// Kinds 0 and 1 never complete a handshake: nothing they send
			// comes inside TLS.
			inj.mu.Lock()
			n := len(inj.ids)
			inj.mu.Unlock()
			if require && mode%4 < 2 && n != 0 {
				t.Fatalf("startup passed without TLS under RequireClientTLS: %v", err)
			}
			if mode%4 >= 2 && bytes.Equal(data, sm) && n != 1 {
				t.Fatalf("valid startup inside TLS: %d injector calls, err %v", n, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("HandleConn did not return")
		}
	})
}

// askPipe sends the encryption request code on c and returns the answer
// byte, 0 on error.
func askPipe(c net.Conn, code uint32) byte {
	if _, err := c.Write(startupPacket(code, nil)); err != nil {
		return 0
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return 0
	}
	return b[0]
}
