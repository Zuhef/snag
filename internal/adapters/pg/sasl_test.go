package pg

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

const bindingHint = "authentication failed; the server offers SCRAM-SHA-256-PLUS, whose channel binding cannot pass TLS termination (client: channel_binding=disable)"

func saslList(names ...string) []byte {
	var b []byte
	for _, n := range names {
		b = append(append(b, n...), 0)
	}
	return append(b, 0)
}

func TestSASLOffersPlus(t *testing.T) {
	for _, c := range []struct {
		name string
		list []byte
		want bool
	}{
		{"server over TLS", saslList("SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"), true},
		{"plus last", saslList("SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"), true},
		{"no plus", saslList("SCRAM-SHA-256"), false},
		{"empty list", saslList(), false},
		{"empty", nil, false},
		{"prefix only", saslList("SCRAM-SHA-256-PLUSX"), false},
		{"no list terminator", []byte("SCRAM-SHA-256-PLUS\x00"), false},
		{"no name terminator", []byte("SCRAM-SHA-256-PLUS"), false},
		{"bytes after the list", append(saslList("SCRAM-SHA-256-PLUS"), 'x'), false},
		{"at the cap", saslList("SCRAM-SHA-256-PLUS", strings.Repeat("a", maxSASLList-21)), true},
		{"over the cap", saslList("SCRAM-SHA-256-PLUS", strings.Repeat("a", maxSASLList-20)), false},
	} {
		if got := saslOffersPlus(c.list); got != c.want {
			t.Errorf("%s (%d bytes): %v, want %v", c.name, len(c.list), got, c.want)
		}
	}
}

// FuzzSASLMechanisms: the mechanism list parser never panics and agrees
// with a plain split: yes exactly for a list within the cap, made of
// non-empty names each ended by NUL and then an empty name, that names
// SCRAM-SHA-256-PLUS.
func FuzzSASLMechanisms(f *testing.F) {
	f.Add(saslList("SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"))
	f.Add(saslList("SCRAM-SHA-256"))
	f.Add([]byte("SCRAM-SHA-256-PLUS\x00"))
	f.Add([]byte{0})
	f.Add([]byte{})
	f.Add(saslList("SCRAM-SHA-256-PLUS", strings.Repeat("a", maxSASLList)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4*maxSASLList {
			return
		}
		want := false
		if len(b) <= maxSASLList && bytes.HasSuffix(b, []byte{0, 0}) {
			want = true
			plus := false
			for _, n := range bytes.Split(b[:len(b)-2], []byte{0}) {
				want = want && len(n) > 0
				plus = plus || string(n) == "SCRAM-SHA-256-PLUS"
			}
			want = want && plus
		}
		if got := saslOffersPlus(b); got != want {
			t.Fatalf("saslOffersPlus(%q) = %v, want %v", b, got, want)
		}
	})
}

// saslMsg is an AuthenticationSASL message with the raw mechanism list.
func saslMsg(list []byte) []byte {
	return append([]byte{'R', 0, 0, 0, 0, 0, 0, 0, 10}, list...)
}

// msgLen fills in the length field of a message built by hand.
func msgLen(m []byte) []byte {
	n := len(m) - 1
	m[1], m[2], m[3], m[4] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	return m
}

func errMsg(t *testing.T, code string) []byte {
	b, err := (&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: "authentication failed", Routine: "auth_failed"}).Encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSCRAMBindingHint: on a TLS client leg, an ErrorResponse 28000 that
// follows an AuthenticationSASL offering SCRAM-SHA-256-PLUS, before
// AuthenticationOk, makes HandleConn return the explanation, once. Every
// byte the server sent reaches the client unchanged. Wrong passwords
// (28P01), lists without PLUS, errors after AuthenticationOk, plaintext
// client legs, deny and passthrough get no explanation.
func TestSCRAMBindingHint(t *testing.T) {
	checkGoroutines(t)
	plus := msgLen(saslMsg(saslList("SCRAM-SHA-256-PLUS", "SCRAM-SHA-256")))
	cont := msgLen(append([]byte{'R', 0, 0, 0, 0, 0, 0, 0, 11}, "r=nonce,s=salt,i=4096"...))
	authOK := msgLen([]byte{'R', 0, 0, 0, 0, 0, 0, 0, 0})
	big := msgLen(saslMsg(saslList("SCRAM-SHA-256-PLUS", strings.Repeat("a", maxSASLList))))
	e28000, e28P01 := errMsg(t, "28000"), errMsg(t, "28P01")
	cat := func(m ...[]byte) []byte { return bytes.Join(m, nil) }
	for _, c := range []struct {
		name string
		leg  string // tls, direct, plain (terminate), deny, passthrough
		sent []byte
		hint bool
	}{
		{"binding check failed", "tls", cat(plus, cont, e28000), true},
		{"binding check failed, direct TLS", "direct", cat(plus, e28000), true},
		{"wrong password", "tls", cat(plus, cont, e28P01), false},
		{"no PLUS", "tls", cat(msgLen(saslMsg(saslList("SCRAM-SHA-256"))), e28000), false},
		{"after AuthenticationOk", "tls", cat(plus, authOK, e28000), false},
		{"list over 1 KiB", "tls", cat(big, e28000), false},
		{"malformed list", "tls", cat(msgLen(saslMsg([]byte("SCRAM-SHA-256-PLUS"))), e28000), false},
		{"short authentication message", "tls", cat(msgLen([]byte{'R', 0, 0, 0, 0, 0, 10}), e28000), false},
		{"plaintext client leg", "plain", cat(plus, e28000), false},
		{"deny", "deny", cat(plus, e28000), false},
		{"passthrough", "passthrough", cat(plus, e28000), false},
	} {
		up := fakeUpstream(t, func(conn net.Conn) {
			if _, err := pgproto3.NewBackend(conn, conn).ReceiveStartupMessage(); err != nil {
				t.Errorf("%s: upstream startup: %v", c.name, err)
				return
			}
			_, _ = conn.Write(c.sent)
		})
		opts, pool, _ := terminateOpts(t)
		switch c.leg {
		case "deny":
			opts = Options{}
		case "passthrough":
			opts = Options{ClientTLS: ClientTLSPassthrough}
		}
		cl, srv := tcpPair(t)
		r := New(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up)
		}, nil, opts)
		done := make(chan error, 1)
		go func() { done <- r.HandleConn(t.Context(), srv, 1) }()
		_ = cl.SetDeadline(time.Now().Add(10 * time.Second))
		var conn net.Conn = cl
		switch c.leg {
		case "tls":
			if askTLS(t, cl, codeSSLRequest) != 'S' {
				t.Fatalf("%s: no S", c.name)
			}
			fallthrough
		case "direct":
			tc, err := clientHandshake(cl, pool, "postgresql")
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			conn = tc
		}
		if _, err := conn.Write(startupMessage("alice", "shop")); err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(conn)
		cl.Close()
		var err error
		select {
		case err = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: HandleConn did not return", c.name)
		}
		if !bytes.Equal(got, c.sent) {
			t.Errorf("%s: client got\n%q\nwant\n%q", c.name, got, c.sent)
		}
		if c.hint != (err != nil && err.Error() == bindingHint) || !c.hint && err != nil {
			t.Errorf("%s: HandleConn returned %v", c.name, err)
		}
	}
}
