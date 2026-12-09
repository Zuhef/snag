package pg

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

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
		s.addPending(pendingFault{token: "snag_fuzz_1z", errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), commit: true, seg: 2})
		s.addPending(pendingFault{token: "snag_fuzz_2z", errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 3})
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
		&pgproto3.ErrorResponse{Severity: "FEHLER", Code: "42601", Message: "Syntaxfehler bei »snag_x_31z«"},
		&pgproto3.ReadyForQuery{TxStatus: 'I'},
		&pgproto3.ErrorResponse{Severity: "FEHLER", Code: "42601", Message: "Syntaxfehler bei »snag_x_3z«"},
		&pgproto3.ReadyForQuery{TxStatus: 'E'},
	)
	s, _, toClient := fuzzSession(nil, in)
	s.addPending(pendingFault{token: "snag_x_3z", errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 3})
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
	s.addPending(pendingFault{token: "snag_fuzz_1z", errMsg: encodeError(ErrorSpec{SQLState: "40001"}, "ERROR"), seg: 2})
	s.addPending(pendingFault{token: "snag_fuzz_2z", errMsg: encodeError(ErrorSpec{SQLState: "40P01"}, "ERROR"), seg: 3})
	for i := range maxPending - 2 {
		s.addPending(pendingFault{token: fmt.Sprintf("snag_fuzz_%dz", 100+i), seg: uint64(4 + i)})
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
		s.addPending(pendingFault{token: fmt.Sprintf("snag_fuzz_%dz", i), seg: 1000})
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
