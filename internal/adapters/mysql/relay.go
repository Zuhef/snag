package mysql

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// Token is the Injector's handle on one statement's pending event. The
// relay never looks inside it; it hands it back to DelayActive and,
// exactly once, to Done.
type Token any

// Injector decides the faults of a connection and records what became of
// each statement. The rules engine implements it; the relay only acts on
// what it returns. Implementations must be safe for concurrent use and
// must not block for long.
type Injector interface {
	// Startup is consulted once per accepted connection, before any byte
	// is read and before the upstream is dialed: the server speaks first,
	// so nothing about the client is known yet. A Fault with an Error
	// makes the relay answer with that error and close; anything else
	// lets the connection through.
	Startup(connID uint64) *Fault
	// Statement is consulted once per inspected execution, before any
	// byte of it is relayed: every COM_QUERY that arrives as one fragment
	// of at most Options.MaxInspectBytes, and every COM_STMT_EXECUTE of a
	// prepared statement whose text the relay holds. The returned Fault
	// (nil to relay the command untouched) is acted on; Done reports a
	// terminal action the relay could not carry out as NotApplied.
	Statement(connID uint64, st StatementInfo) (*Fault, Token)
	// DelayActive returns the part of the token's delay whose rules are
	// still in force. The relay ends a delay early when it drops.
	DelayActive(tok Token) time.Duration
	// Done reports the end of a token's statement. It is called exactly
	// once per token returned by Statement, before HandleConn returns.
	Done(tok Token, out Outcome)
}

// StatementInfo describes one execution for the Injector.
type StatementInfo struct {
	// SQL is the text of the COM_QUERY, multi-statements included, or of
	// the prepared statement that COM_STMT_EXECUTE runs.
	SQL string
	// Command is "query" (COM_QUERY) or "execute" (COM_STMT_EXECUTE).
	Command string
	// InTx is SERVER_STATUS_IN_TRANS of the last OK or EOF packet the
	// server sent. Responses still due to pipelined commands and errors
	// are not reflected, so it is informational only.
	InTx bool
	// Skip is why an Error cannot be applied to this execution, "" when
	// nothing rules it out: "long_data" for an execute whose parameters
	// were sent with COM_STMT_SEND_LONG_DATA, which the server keeps for
	// it; "bind_budget" for an execute whose parameter types the relay
	// would have to keep for the next execute beyond
	// Options.MaxSavedTypeBytes or the last free statement slot. It is
	// known before the Fault, so it rules out every Error, Close included;
	// a Delay and Terminate still apply.
	Skip string
	// Class is the statement's transaction class from the MySQL lexer:
	// "commit", "implicit", "other" or "unclassified". It picks the
	// statement that runs before an Error's SIGNAL (see ErrorSpec); an
	// Error without Rollback is not applied to an "unclassified" one.
	Class string
}

// Values of StatementInfo.Command and Skip.
const (
	commandQuery   = "query"
	commandExecute = "execute"
	skipLongData   = "long_data"
	skipBindBudget = "bind_budget"
)

// Fault is what the relay does to a connection or a statement. For a
// statement the Delay is served first, then Terminate or, without it, the
// Error.
type Fault struct {
	// Delay holds the statement, and everything pipelined behind it,
	// before it is relayed. Statements only.
	Delay time.Duration
	// Error, at startup, refuses the connection with this error instead
	// of the server's greeting. On a statement the client gets this error
	// in place of the response and the statement never runs (see
	// ErrorSpec).
	Error *ErrorSpec
	// Terminate closes both connections at the decision, writing nothing
	// to the client, so the statement never reaches the server.
	// Statements only.
	Terminate bool
}

// ErrorSpec describes a synthetic ERR packet.
//
// On a statement the relay has the server raise the error itself, so that
// SHOW WARNINGS and GET DIAGNOSTICS show it as after a real one: it drops
// the client's command and sends SIGNAL SQLSTATE '<SQLState>' SET
// MYSQL_ERRNO = <Errno>, MESSAGE_TEXT = <the first 128 characters of
// Message>. A transaction statement goes before it by Class: a faulted
// COMMIT gets ROLLBACK AND NO CHAIN NO RELEASE, so a client's retry cannot
// commit the failed attempt; an implicitly committing statement gets COMMIT
// AND NO CHAIN NO RELEASE, as its real failure commits earlier work; and
// Rollback makes it ROLLBACK for any class. The client gets an ERR with
// Errno, SQLState and Message in UTF-8 (cut as Message says), whatever the
// session's character_set_results; the diagnostics show the message in that
// character set, with characters beyond the Basic Multilingual Plane as
// '?'. An error that cannot be applied is reported NotApplied and the
// statement runs untouched: an Errno of 0 or 65535, a SQLState that is
// not five characters of 0-9 and A-Z or whose class is 00 or 01 (servers
// refuse those or answer OK), a StatementInfo.Skip, and an "unclassified"
// statement without Rollback.
type ErrorSpec struct {
	// Errno is the error number. At startup 0 means 1043
	// (ER_HANDSHAKE_ERROR).
	Errno uint16
	// SQLState is the five-character SQLSTATE. A refusal sent in place of
	// the greeting carries none, as servers send it before any capability
	// is negotiated, so it is not used there.
	SQLState string
	// Message is the error text, cut to 512 bytes at a character
	// boundary; invalid UTF-8 becomes U+FFFD. Empty uses a generic text.
	Message string
	// Rollback rolls the open transaction back before the error, whatever
	// the statement. When the server refuses (inside XA), the client
	// still gets the error, then the connection closes and HandleConn
	// returns ErrRollbackRefused. Statements only.
	Rollback bool
	// Close answers the statement with the error, without sending
	// anything to the server, once the responses before it are relayed,
	// then closes both connections; the server rolls back. Statements
	// only.
	Close bool
}

// OutcomeKind says what became of a statement.
type OutcomeKind uint8

const (
	// OutcomeReplied: the client got the server's response.
	OutcomeReplied OutcomeKind = iota + 1
	// OutcomeClosed: the connection ended before the whole response
	// reached the client.
	OutcomeClosed
	// OutcomeTerminated: Terminate closed the connection before the
	// statement was relayed.
	OutcomeTerminated
	// OutcomeErrored: the client got an error packet in place of the
	// statement's response: the Fault's Error (NotApplied when the server
	// refused the Rollback prelude) or, with NotApplied, the error the
	// server answered the substitute or its prelude with. Outcome.Errno
	// and SQLState name it.
	OutcomeErrored
)

// Outcome is what Done learns about a statement.
type Outcome struct {
	Kind OutcomeKind
	// Dur runs from the first byte of the command to the last packet of
	// its response entering the client writer, or to Done for an outcome
	// without one.
	Dur time.Duration
	// NotApplied reports that the Fault's terminal action was not carried
	// out: the connection ended during its delay or before the error
	// reached the client, the Error could not be applied to the statement,
	// the server answered the substitute with another error, or it
	// refused the rollback.
	NotApplied bool
	// Errno and SQLState are those of the error the client got, with
	// OutcomeErrored.
	Errno    uint16
	SQLState string
}

// ClientTLSMode says how the relay treats a client that wants TLS.
type ClientTLSMode int

const (
	// ClientTLSDeny never offers TLS to the client, so the relay sees
	// every packet; a client that asks for TLS anyway is refused.
	ClientTLSDeny ClientTLSMode = iota
	// ClientTLSPassthrough relays the connection byte for byte without
	// interpreting it, so the client can negotiate TLS end to end with the
	// upstream. Only L4 faults are possible in this mode.
	ClientTLSPassthrough
	// ClientTLSTerminate offers TLS in the greeting and terminates the
	// client's TLS after its SSLRequest with Options.ClientTLSConfig, so
	// statements can still be inspected; clients that do not ask for TLS
	// continue in plaintext. It needs Options.UpstreamTLS: a client on a
	// TLS leg answers caching_sha2_password full authentication with its
	// password in cleartext, which must not cross a plaintext upstream.
	ClientTLSTerminate
)

// DialFunc opens a new connection to the upstream server. ctx bounds the
// connection attempt only; the connection must stay usable after it.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Hard upper bounds of the Options; larger values are lowered to them.
const (
	maxTimeout        = 10 * time.Minute
	maxOutstanding    = 1024
	maxInspect        = maxFragment - 1
	maxStatements     = 4096
	maxStatementBytes = 8 << 20
	maxSavedTypeBytes = 1 << 20
)

// Options configures a Relay. The zero value is usable.
type Options struct {
	// ClientTLS selects how a client's TLS request is handled.
	ClientTLS ClientTLSMode
	// ClientTLSConfig is the server TLS config presented to clients in
	// ClientTLSTerminate mode; it is not modified.
	ClientTLSConfig *tls.Config
	// OnClientTLS, when set, is called with the connection ID once a
	// client's TLS handshake completed, before its handshake response is
	// read.
	OnClientTLS func(connID uint64, cs tls.ConnectionState)
	// OnClientHandshake, when set, is called with the connection ID just
	// before a client TLS handshake starts.
	OnClientHandshake func(connID uint64)
	// UpstreamTLS, when non-nil, makes the relay start TLS with the
	// upstream after the client's handshake response, which the upstream
	// must then offer. It is cloned per connection. Ignored in
	// ClientTLSPassthrough mode.
	UpstreamTLS *tls.Config
	// Logger receives connection-level diagnostics. It never receives
	// authentication data or statement text. Nil discards.
	Logger *slog.Logger
	// StartupTimeout bounds the connection phase: the client must have
	// logged in within it. Zero means 60s; at most 10m.
	StartupTimeout time.Duration
	// ConnectTimeout bounds the dial, the wait for the server's greeting
	// and, with UpstreamTLS, the TLS handshake. Zero means 30s; at most
	// 10m.
	ConnectTimeout time.Duration
	// MaxOutstanding bounds the commands a client may have sent whose
	// responses are still due; past it the relay stops reading the
	// client until responses arrive. Zero means 1024, the most allowed.
	MaxOutstanding int
	// MaxInspectBytes is the longest COM_QUERY or COM_STMT_PREPARE whose
	// text the relay reads; longer ones, and any of 16 MiB or more, are
	// relayed uninspected. Zero means 0xFFFFFE bytes, the most allowed.
	MaxInspectBytes int
	// MaxStatements bounds the prepared statements the relay remembers
	// per connection. Zero means 4096, the most allowed.
	MaxStatements int
	// MaxStatementBytes bounds the statement text the relay holds per
	// connection, prepared statements and PREPAREs awaiting their answer
	// together. Zero means 8 MiB, the most allowed.
	MaxStatementBytes int
	// MaxSavedTypeBytes bounds the parameter types the relay keeps per
	// connection for statements whose execute an Error replaced: the
	// client sends them only once, so the relay adds them to the next
	// execute. Zero means 1 MiB, the most allowed.
	MaxSavedTypeBytes int
}

func (o *Options) withDefaults() Options {
	c := *o
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	bound := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
		*d = min(*d, maxTimeout)
	}
	bound(&c.StartupTimeout, 60*time.Second)
	bound(&c.ConnectTimeout, 30*time.Second)
	limit := func(v *int, max int) {
		if *v <= 0 || *v > max {
			*v = max
		}
	}
	limit(&c.MaxOutstanding, maxOutstanding)
	limit(&c.MaxInspectBytes, maxInspect)
	limit(&c.MaxStatements, maxStatements)
	limit(&c.MaxStatementBytes, maxStatementBytes)
	limit(&c.MaxSavedTypeBytes, maxSavedTypeBytes)
	return c
}

// Relay is a MySQL and MariaDB wire-protocol relay. One Relay serves any
// number of connections concurrently.
type Relay struct {
	dial DialFunc
	inj  Injector
	opts Options
}

// New returns a Relay that dials the upstream with dial and consults inj.
// A nil inj injects nothing.
func New(dial DialFunc, inj Injector, opts Options) *Relay {
	if inj == nil {
		inj = nopInjector{}
	}
	return &Relay{dial: dial, inj: inj, opts: opts.withDefaults()}
}

type nopInjector struct{}

func (nopInjector) Startup(uint64) *Fault                           { return nil }
func (nopInjector) Statement(uint64, StatementInfo) (*Fault, Token) { return nil, nil }
func (nopInjector) DelayActive(Token) time.Duration                 { return 0 }
func (nopInjector) Done(Token, Outcome)                             {}

// ErrFullAuthTLS is returned by HandleConn when authentication failed
// after the server asked for caching_sha2_password full authentication
// over a TLS upstream: the server then expects the password in cleartext,
// which a client on the plaintext leg to snag will not send.
var ErrFullAuthTLS = errors.New("authentication failed after caching_sha2_password full authentication; with tls.upstream the server expects a cleartext password the plaintext client leg will not send (warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough)")

// ErrRollbackRefused is returned by HandleConn when the server refused the
// ROLLBACK that an Error with Rollback put before its SIGNAL: the client
// got the error, and the connection was closed so that the server's own
// end rolls the transaction back.
var ErrRollbackRefused = errors.New("rollback refused by server; connection closed so snag never reports a rollback that did not happen")

// errTerminateNoTLS refuses a connection to a terminating relay that lacks
// a client TLS config or TLS to the upstream.
var errTerminateNoTLS = errors.New("mysql.client_tls: terminate needs a client TLS config and TLS to the server (tls.upstream)")

// errHandshake is the errno of snag's own refusals (ER_HANDSHAKE_ERROR).
const errHandshake = 1043

// HandleConn relays one client connection, with id as its connection ID
// for the Injector, and closes it before returning. It returns nil when
// the connection ended normally: either side closed, the server refused
// or ended it with an error packet, or the relay ended it on purpose (a
// startup fault, a terminated statement, an Error with Close, a client
// too slow to log in). Otherwise it returns an error whose text describes
// the proxy error: ErrFullAuthTLS, ErrRollbackRefused, an error wrapping
// ErrProtocol, an *adapter.ClientHandshakeError for a failed client TLS
// handshake (also one the server ended), errTerminateNoTLS for a
// terminating relay without TLS on both legs, errClientTLSConn for a TLS
// failure on the client leg after the handshake (without the TLS
// library's text), or the reason the upstream could not be reached.
func (r *Relay) HandleConn(ctx context.Context, client net.Conn, id uint64) error {
	switch {
	case r.opts.ClientTLS == ClientTLSPassthrough:
		return r.passthrough(ctx, client)
	case r.opts.ClientTLS == ClientTLSTerminate && (r.opts.UpstreamTLS == nil || r.opts.ClientTLSConfig == nil):
		_, _ = client.Write(firstErr(errHandshake, "snag: "+errTerminateNoTLS.Error()))
		lingerClose(client)
		return errTerminateNoTLS
	}
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	if f := r.inj.Startup(id); f != nil && f.Error != nil {
		code, msg := f.Error.Errno, f.Error.Message
		if code == 0 {
			code = errHandshake
		}
		if msg == "" {
			msg = "snag: injected startup error"
		}
		_, _ = client.Write(firstErr(code, msg))
		lingerClose(client)
		return nil
	}
	s, err := r.connect(ctx, client, id)
	if s == nil {
		return err
	}
	s.id = id
	return s.run()
}

// passthrough relays bytes in both directions without interpretation.
func (r *Relay) passthrough(ctx context.Context, client net.Conn) error {
	defer client.Close()
	dctx, cancel := context.WithTimeout(ctx, r.opts.ConnectTimeout)
	upstream, err := r.dial(dctx)
	cancel()
	if err != nil {
		err = fmt.Errorf("upstream unavailable: %w", err)
		_, _ = client.Write(firstErr(errHandshake, "snag: "+err.Error()))
		lingerClose(client)
		return err
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		closeWrite(upstream)
	}()
	_, _ = io.Copy(client, upstream)
	client.Close()
	<-done
	return nil
}

// firstErr is an ERR packet sent in place of the greeting: sequence id 0
// and no SQLSTATE, as servers send "Too many connections".
func firstErr(code uint16, msg string) []byte {
	p := append([]byte{0xFF, byte(code), byte(code >> 8)}, errText(msg)...)
	return append([]byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), 0}, p...)
}

// maxErrMsg is the longest error text clients accept (MYSQL_ERRMSG_SIZE).
const maxErrMsg = 512

// errText is msg as valid UTF-8, cut to maxErrMsg bytes at a character
// boundary.
func errText(msg string) string {
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	if len(msg) <= maxErrMsg {
		return msg
	}
	i := maxErrMsg
	for i > 0 && !utf8.RuneStart(msg[i]) {
		i--
	}
	return msg[:i]
}

// closeWrite half-closes c, or closes it when it cannot half-close.
func closeWrite(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); !ok || hc.CloseWrite() != nil {
		c.Close()
	}
}

// benign reports whether err is an ordinary end of a connection.
func benign(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// lingerTimeout bounds how long a closing connection is drained.
const lingerTimeout = 500 * time.Millisecond

// lingerClose half-closes c, drains what the peer still sends for a short
// while, then closes. Closing with unread input would make the kernel send
// a reset that can destroy a just-written error packet.
func lingerClose(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(lingerTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 1<<20))
	c.Close()
}
