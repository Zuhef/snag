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
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/adapter"
)

// Injector decides which faults apply to a connection. The rules engine
// implements it; the relay only acts on what it returns. Implementations
// must be safe for concurrent use and must not block for long.
type Injector interface {
	// Startup is consulted once per connection after the StartupMessage
	// has been read and before the upstream is dialed. connID is the
	// connection's ID, the same one later passed to Statement. A nil Fault
	// lets the connection through.
	Startup(connID uint64, user, database string) *Fault
	// Statement is consulted once per statement execution: for every
	// simple-protocol Query and for the first extended-protocol Execute of
	// each bound portal whose SQL text is known. inTx reports whether the last ReadyForQuery status
	// was 'T' or 'E'. A nil Fault lets the statement through.
	Statement(connID uint64, sql string, inTx bool) *Fault
}

// Fault is what the relay does to a connection or statement. Delay is
// applied first; then Terminate or Error, if set. A Fault with only Delay
// delays the statement and forwards it unchanged.
type Fault struct {
	// Delay holds the statement (or the connection, at startup) before
	// it is acted on.
	Delay time.Duration
	// Error, when set, replaces the statement's result with this error.
	// Severity FATAL or PANIC closes the connection after the error.
	Error *ErrorSpec
	// Terminate sends FATAL 57P01 (admin_shutdown) and closes both sides.
	Terminate bool
}

// ErrorSpec describes a synthetic ErrorResponse.
type ErrorSpec struct {
	// Severity is ERROR, FATAL or PANIC. Empty means ERROR for statements
	// and FATAL at startup. Startup errors are always sent as FATAL.
	Severity string
	// SQLState is the five-character SQLSTATE code.
	SQLState string
	// Message is the primary error message. Empty uses a generic text.
	Message string
}

// ClientTLSMode says how the relay answers a client's encryption request.
type ClientTLSMode int

const (
	// ClientTLSDeny answers SSLRequest and GSSENCRequest with 'N' so the
	// client continues in plaintext and the relay can see every message.
	ClientTLSDeny ClientTLSMode = iota
	// ClientTLSPassthrough relays the connection byte for byte without
	// interpreting it, so the client can negotiate TLS end to end with the
	// upstream. Only L4 faults are possible in this mode.
	ClientTLSPassthrough
	// ClientTLSTerminate answers SSLRequest with 'S' and terminates the
	// client's TLS with Options.ClientTLSConfig, so statements can still be
	// inspected. A client that starts the connection with a ClientHello
	// (direct TLS) gets the same, and must negotiate ALPN "postgresql". A
	// client that does not ask for TLS continues in plaintext, as in
	// ClientTLSDeny, unless Options.RequireClientTLS.
	ClientTLSTerminate
)

// DialFunc opens a new connection to the upstream server. ctx bounds the
// connection attempt only (as with net.Dialer.DialContext); the returned
// connection must stay usable after ctx is done.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Options configures a Relay. The zero value is usable.
type Options struct {
	// ClientTLS selects how client encryption requests are handled.
	ClientTLS ClientTLSMode
	// ClientTLSConfig is the server TLS config presented to clients in
	// ClientTLSTerminate mode; it is not modified. Its NextProtos must
	// include "postgresql": a direct TLS client must negotiate it. Without
	// a config, SSLRequest is answered with 'N' and a direct ClientHello
	// gets FATAL 08P01, as in ClientTLSDeny.
	ClientTLSConfig *tls.Config
	// RequireClientTLS refuses a StartupMessage that does not come inside
	// TLS with FATAL 28000 and ErrClientTLSRequired, so a client
	// certificate check in ClientTLSConfig cannot be skipped by not
	// asking for TLS. A plaintext CancelRequest is still forwarded.
	RequireClientTLS bool
	// OnClientTLS, when set, is called with the connection ID once a
	// client's TLS handshake completed, before its StartupMessage is read.
	OnClientTLS func(connID uint64, cs tls.ConnectionState)
	// OnClientHandshake, when set, is called with the connection ID just
	// before a client TLS handshake starts: before the 'S' that answers an
	// SSLRequest, or once the first byte of a direct TLS connection is in.
	OnClientHandshake func(connID uint64)
	// UpstreamTLS, when non-nil, makes the relay negotiate TLS with the
	// upstream (SSLRequest, then a TLS handshake) before forwarding the
	// StartupMessage or a CancelRequest. The upstream must accept TLS. The
	// config should set ServerName (or InsecureSkipVerify); it is cloned
	// per connection. Ignored in ClientTLSPassthrough mode.
	UpstreamTLS *tls.Config
	// Logger receives connection-level diagnostics. It never receives
	// passwords, SASL data or statement text. Nil discards.
	Logger *slog.Logger
	// NextConnID allocates connection IDs. Nil uses a per-Relay counter
	// starting at 1.
	NextConnID func() uint64
	// StartupTimeout bounds the time a client may take to send its
	// startup packets. Zero means 60s.
	StartupTimeout time.Duration
	// CancelTimeout bounds forwarding a CancelRequest. Zero means 10s.
	CancelTimeout time.Duration
	// ConnectTimeout bounds opening an upstream connection: the dial and,
	// with UpstreamTLS, the TLS negotiation. Zero means 30s.
	ConnectTimeout time.Duration
	// MaxStatements bounds the per-connection prepared statement and
	// portal maps used to resolve Execute to SQL text. Zero means 4096.
	MaxStatements int
	// MaxStatementBytes bounds the SQL text kept in those maps per
	// connection. Zero means 8 MiB.
	MaxStatementBytes int
	// MaxInspectBytes is the largest Query or Parse message whose SQL is
	// inspected. Larger ones pass through untouched. Zero means 16 MiB.
	MaxInspectBytes int
}

func (o *Options) withDefaults() Options {
	c := *o
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.StartupTimeout <= 0 {
		c.StartupTimeout = 60 * time.Second
	}
	if c.CancelTimeout <= 0 {
		c.CancelTimeout = 10 * time.Second
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 30 * time.Second
	}
	if c.MaxStatements <= 0 {
		c.MaxStatements = 4096
	}
	if c.MaxStatementBytes <= 0 {
		c.MaxStatementBytes = 8 << 20
	}
	if c.MaxInspectBytes <= 0 {
		c.MaxInspectBytes = 16 << 20
	}
	return c
}

// Relay is a Postgres wire-protocol relay. One Relay serves any number of
// connections concurrently.
type Relay struct {
	dial   DialFunc
	inj    Injector
	opts   Options
	connID atomic.Uint64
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

func (nopInjector) Startup(uint64, string, string) *Fault { return nil }
func (nopInjector) Statement(uint64, string, bool) *Fault { return nil }

// Server accepts connections on ln and relays each one until ctx is
// cancelled or ln fails. Running out of file descriptors pauses accepting
// instead of failing. When it stops, Server closes ln, ends every open
// session and waits for its handler to finish. A cancelled ctx returns
// nil; a listener failure returns the Accept error.
func Server(ctx context.Context, ln net.Listener, dial DialFunc, inj Injector, opts Options) error {
	return New(dial, inj, opts).Serve(ctx, ln)
}

// Serve is Server for an existing Relay.
func (r *Relay) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if temporaryAccept(err) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				r.opts.Logger.Warn("pg: accept failed; retrying", "err", err, "backoff", backoff)
				select {
				case <-time.After(backoff):
					continue
				case <-ctx.Done():
					return nil
				}
			}
			ln.Close()
			// End the open sessions now; the deferred wait then returns
			// promptly instead of waiting for clients to leave.
			cancel()
			return err
		}
		backoff = 0
		wg.Go(func() {
			if err := r.Handle(ctx, c); err != nil {
				r.opts.Logger.Debug("pg: connection ended", "err", err)
			}
		})
	}
}

// temporaryAccept reports whether an Accept error is worth retrying:
// timeouts and resource exhaustion that clears as connections close.
func temporaryAccept(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED)
}

// Protocol codes carried in startup-phase packets.
const (
	codeCancelRequest   = 80877102
	codeSSLRequest      = 80877103
	codeGSSENCRequest   = 80877104
	protocolMajorShift  = 16
	supportedMajorProto = 3
)

// SQLSTATE codes used by the relay itself.
const (
	sqlstateProtocolViolation = "08P01"
	sqlstateConnectionFailure = "08006"
	sqlstateUnableToConnect   = "08001"
	sqlstateAdminShutdown     = "57P01"
	sqlstateFeatureNotSupp    = "0A000"
)

// Handle relays one client connection and closes it before returning. It
// returns nil when the session ended normally (either side closed) and an
// error describing why it was cut short otherwise. A login the server
// refused because SCRAM channel binding cannot pass the client TLS
// termination also returns an error, one that explains this.
func (r *Relay) Handle(ctx context.Context, client net.Conn) error {
	var id uint64
	if r.opts.NextConnID != nil {
		id = r.opts.NextConnID()
	} else {
		id = r.connID.Add(1)
	}
	return r.HandleConn(ctx, client, id)
}

// HandleConn is Handle with a connection ID chosen by the caller instead
// of one allocated from Options.NextConnID. The ID is passed to the
// Injector for every decision on this connection. Use it when connections
// are accepted elsewhere (snag's proxy manager allocates one process-wide
// ID per accepted connection).
func (r *Relay) HandleConn(ctx context.Context, client net.Conn, id uint64) error {
	if r.opts.ClientTLS == ClientTLSPassthrough {
		return r.passthrough(ctx, client)
	}
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()

	cl := newClientLeg(client, false)
	_ = client.SetReadDeadline(time.Now().Add(r.opts.StartupTimeout))
	startup, user, database, err := r.readStartup(ctx, id, client, cl)
	if err != nil || startup == nil {
		if err == nil && cl.tls {
			_ = cl.conn.Close() // close_notify after a cancel sent inside TLS
		}
		client.Close()
		return err
	}

	if f := r.inj.Startup(id, user, database); f != nil {
		if err := sleepCtx(ctx, f.Delay); err != nil {
			client.Close()
			return err
		}
		if f.Terminate || f.Error != nil {
			spec := adminShutdown()
			if !f.Terminate {
				spec = *f.Error
			}
			spec.Severity = "FATAL"
			sendFatal(cl.cw, cl.conn, spec)
			return fmt.Errorf("pg: startup fault %s", spec.SQLState)
		}
	}

	upstream, err := r.connectUpstream(ctx)
	if err != nil {
		code := sqlstateConnectionFailure
		if errors.Is(err, errUpstreamNoTLS) {
			code = sqlstateUnableToConnect
		}
		sendFatal(cl.cw, cl.conn, ErrorSpec{SQLState: code, Message: "snag: " + err.Error()})
		return err
	}
	stopU := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopU()

	if err := writeStartup(upstream, startup); err != nil {
		upstream.Close()
		client.Close()
		return fmt.Errorf("pg: forward startup: %w", err)
	}
	_ = client.SetReadDeadline(time.Time{})

	s := newSession(ctx, r, id, cl, upstream)
	return s.run()
}

// clientLeg is how the relay reads and writes the client: the raw conn,
// or the TLS conn once the client's TLS was terminated.
type clientLeg struct {
	conn net.Conn
	cr   *frameReader
	cw   *bufio.Writer
	tls  bool
}

func newClientLeg(c net.Conn, isTLS bool) *clientLeg {
	return &clientLeg{conn: c, cr: newFrameReader(bufio.NewReaderSize(c, 32<<10)), cw: bufio.NewWriterSize(c, 32<<10), tls: isTLS}
}

// readStartup reads startup-phase packets until a StartupMessage arrives.
// It answers encryption requests and forwards CancelRequests itself; in
// that case it returns a nil startup body and the caller just closes.
// When it terminates the client's TLS on raw, cl reads and writes the TLS
// conn from then on.
func (r *Relay) readStartup(ctx context.Context, id uint64, raw net.Conn, cl *clientLeg) (startup []byte, user, database string, err error) {
	var sawSSL, sawGSS bool
	terminate := r.opts.ClientTLS == ClientTLSTerminate && r.opts.ClientTLSConfig != nil
	if terminate {
		// A TLS handshake record (0x16) can never start a startup packet,
		// whose length would exceed the limit: it is direct TLS, which
		// PostgreSQL accepts only as the first bytes of a connection.
		b, err := cl.cr.peek(1)
		if err != nil {
			return nil, "", "", err
		}
		if b[0] == 0x16 {
			if err := r.terminateTLS(ctx, id, raw, cl, true); err != nil {
				return nil, "", "", err
			}
		}
	}
	for {
		cr, cw, client := cl.cr, cl.cw, cl.conn
		body, err := cr.readStartup()
		if err != nil {
			if errors.Is(err, errFrameLength) {
				sendFatal(cw, client, ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "invalid startup packet length"})
			}
			return nil, "", "", err
		}
		code := binary.BigEndian.Uint32(body[:4])
		switch {
		case (code == codeSSLRequest || code == codeGSSENCRequest) && cl.tls:
			sendFatal(cw, client, ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "encryption already negotiated"})
			return nil, "", "", errors.New("pg: encryption request inside TLS")
		case code == codeSSLRequest || code == codeGSSENCRequest:
			dup := (code == codeSSLRequest && sawSSL) || (code == codeGSSENCRequest && sawGSS)
			if len(body) != 4 || dup {
				sendFatal(cw, client, ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "invalid encryption request"})
				return nil, "", "", errors.New("pg: invalid encryption request")
			}
			sawSSL = sawSSL || code == codeSSLRequest
			sawGSS = sawGSS || code == codeGSSENCRequest
			if cr.buffered() {
				// Data after an encryption request, before the answer, is
				// a buffer-stuffing attempt; PostgreSQL rejects it too.
				sendFatal(cw, client, ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "received unencrypted data after encryption request"})
				return nil, "", "", errors.New("pg: data after encryption request")
			}
			if code == codeSSLRequest && terminate {
				if err := r.terminateTLS(ctx, id, raw, cl, false); err != nil {
					return nil, "", "", err
				}
				continue
			}
			if _, err := client.Write([]byte{'N'}); err != nil {
				return nil, "", "", err
			}
		case code == codeCancelRequest:
			// Code, process ID and a 4 to 256 byte secret key (protocol 3.2).
			if len(body) < 12 || len(body) > 8+256 {
				sendFatal(cw, client, ErrorSpec{SQLState: sqlstateProtocolViolation, Message: "invalid cancel request"})
				return nil, "", "", errors.New("pg: invalid cancel request")
			}
			r.forwardCancel(ctx, body)
			return nil, "", "", nil
		case code>>protocolMajorShift == supportedMajorProto:
			if r.opts.RequireClientTLS && !cl.tls {
				sendFatal(cw, client, ErrorSpec{SQLState: sqlstateClientTLSRequired, Message: "snag: this proxy requires TLS (it checks client certificates)"})
				return nil, "", "", ErrClientTLSRequired
			}
			user, database = startupParams(body[4:])
			return body, user, database, nil
		default:
			sendFatal(cw, client, ErrorSpec{SQLState: sqlstateFeatureNotSupp, Message: fmt.Sprintf("unsupported frontend protocol %d.%d", code>>16, code&0xffff)})
			return nil, "", "", fmt.Errorf("pg: unsupported protocol %#x", code)
		}
	}
}

// classALPN is the class the adapter's classifier gives an ALPN failure.
const classALPN = "no common application protocol (ALPN)"

// terminateTLS runs the server handshake on raw, never on the old
// buffered reader. After an SSLRequest it first answers 'S' (the reader
// held nothing past the request). For direct TLS the bytes the reader
// already holds are the client's own ClientHello: they are replayed to
// the handshake ahead of raw, and ALPN "postgresql" is required, as
// PostgreSQL requires it. A failure is returned as an
// *adapter.ClientHandshakeError and the client gets no FATAL: only TLS
// may follow.
func (r *Relay) terminateTLS(ctx context.Context, id uint64, raw net.Conn, cl *clientLeg, direct bool) error {
	if r.opts.OnClientHandshake != nil {
		r.opts.OnClientHandshake(id)
	}
	conn := raw
	if direct {
		conn = &replayConn{Conn: raw, buf: bytes.Clone(cl.cr.pending())}
	} else if _, err := raw.Write([]byte{'S'}); err != nil {
		return err
	}
	tc, hc, err := adapter.ServerHandshake(ctx, conn, r.opts.ClientTLSConfig)
	if err != nil {
		// raw, not conn: the classifier reads the L4 state of raw.
		return &adapter.ClientHandshakeError{Class: adapter.ClassifyClientHandshake(err, raw, hc), SNI: hc.SNI()}
	}
	if direct && tc.ConnectionState().NegotiatedProtocol != "postgresql" {
		// Go accepts a ClientHello without ALPN; PostgreSQL does not.
		_ = tc.Close()
		return &adapter.ClientHandshakeError{Class: classALPN, SNI: hc.SNI()}
	}
	if r.opts.OnClientTLS != nil {
		r.opts.OnClientTLS(id, tc.ConnectionState())
	}
	*cl = *newClientLeg(tlsClientConn{tc}, true)
	return nil
}

// replayConn reads buf, then the conn.
type replayConn struct {
	net.Conn
	buf []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.buf == nil {
		return c.Conn.Read(p)
	}
	n := copy(p, c.buf)
	if c.buf = c.buf[n:]; len(c.buf) == 0 {
		c.buf = nil // let the copy go for the rest of the session
	}
	return n, nil
}

// ErrClientTLSRequired is returned for a plaintext StartupMessage refused
// under Options.RequireClientTLS; the client got FATAL 28000.
var ErrClientTLSRequired = errors.New("pg: plaintext startup refused: client TLS required")

// sqlstateClientTLSRequired (invalid_authorization_specification) is what
// PostgreSQL sends when pg_hba.conf allows only TLS connections.
const sqlstateClientTLSRequired = "28000"

// errClientTLS stands for a TLS failure on the client leg after the
// handshake; the TLS library's text must not reach events or logs.
var errClientTLS = errors.New("pg: client TLS error")

// tlsClientConn is a terminated client connection whose read and write
// errors, other than the ordinary ends of a connection, are errClientTLS.
type tlsClientConn struct{ *tls.Conn }

func (c tlsClientConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, cleanTLSErr(err)
}

func (c tlsClientConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, cleanTLSErr(err)
}

func cleanTLSErr(err error) error {
	if benign(err) {
		return err
	}
	return errClientTLS
}

// startupParams extracts user and database from StartupMessage parameters.
// Other parameters are never retained.
func startupParams(b []byte) (user, database string) {
	for len(b) > 0 && b[0] != 0 {
		k, rest, ok := cstring(b)
		if !ok {
			return user, database
		}
		v, rest, ok := cstring(rest)
		if !ok {
			return user, database
		}
		switch k {
		case "user":
			user = v
		case "database":
			database = v
		}
		b = rest
	}
	if database == "" {
		database = user
	}
	return user, database
}

func writeStartup(w io.Writer, body []byte) error {
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(buf)))
	copy(buf[4:], body)
	_, err := w.Write(buf)
	return err
}

var errUpstreamNoTLS = errors.New("upstream server does not support TLS")

// connectUpstream dials the upstream and, when configured, negotiates TLS,
// all within Options.ConnectTimeout.
func (r *Relay) connectUpstream(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opts.ConnectTimeout)
	defer cancel()
	c, err := r.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("upstream unavailable: %w", err)
	}
	if r.opts.UpstreamTLS == nil {
		return c, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var req [8]byte
	binary.BigEndian.PutUint32(req[:4], 8)
	binary.BigEndian.PutUint32(req[4:], codeSSLRequest)
	if _, err := c.Write(req[:]); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream TLS request: %w", err)
	}
	// Read exactly one byte, unbuffered: anything the server sends before
	// the handshake must not be mistaken for protocol data.
	var resp [1]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream TLS response: %w", err)
	}
	if resp[0] != 'S' {
		c.Close()
		if resp[0] == 'N' {
			return nil, errUpstreamNoTLS
		}
		return nil, fmt.Errorf("upstream TLS response: unexpected byte %#x", resp[0])
	}
	tc := tls.Client(c, r.opts.UpstreamTLS.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream TLS handshake: %w", err)
	}
	if !stop() {
		// The timeout fired after the handshake and may have set an
		// expired deadline on the connection: it is not usable.
		c.Close()
		return nil, fmt.Errorf("upstream TLS: %w", context.Cause(ctx))
	}
	return tc, nil
}

// forwardCancel relays a CancelRequest to a fresh upstream connection. The
// protocol gives no reply, so failures are only logged.
func (r *Relay) forwardCancel(ctx context.Context, body []byte) {
	ctx, cancel := context.WithTimeout(ctx, r.opts.CancelTimeout)
	defer cancel()
	c, err := r.connectUpstream(ctx)
	if err != nil {
		r.opts.Logger.Debug("pg: cancel request not forwarded", "err", err)
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(r.opts.CancelTimeout))
	if err := writeStartup(c, body); err != nil {
		r.opts.Logger.Debug("pg: cancel request not forwarded", "err", err)
		return
	}
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	// The server closes the connection once it has processed the request.
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 1<<10))
}

// passthrough relays bytes in both directions without interpretation.
func (r *Relay) passthrough(ctx context.Context, client net.Conn) error {
	defer client.Close()
	dctx, cancel := context.WithTimeout(ctx, r.opts.ConnectTimeout)
	upstream, err := r.dial(dctx)
	cancel()
	if err != nil {
		return fmt.Errorf("pg: upstream unavailable: %w", err)
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		upstream.Close()
	}()
	_, _ = io.Copy(client, upstream)
	client.Close()
	<-done
	return nil
}

// adminShutdown is the error PostgreSQL sends when a backend is terminated.
func adminShutdown() ErrorSpec {
	return ErrorSpec{Severity: "FATAL", SQLState: sqlstateAdminShutdown, Message: "terminating connection due to administrator command"}
}

// encodeError builds an ErrorResponse message for spec.
func encodeError(spec ErrorSpec, defaultSeverity string) []byte {
	sev := strings.ToUpper(spec.Severity)
	if sev == "" {
		sev = defaultSeverity
	}
	code := spec.SQLState
	if code == "" {
		code = "XX000"
	}
	msg := spec.Message
	if msg == "" {
		msg = "snag: injected fault"
	}
	b, err := (&pgproto3.ErrorResponse{Severity: sev, SeverityUnlocalized: sev, Code: code, Message: msg}).Encode(nil)
	if err != nil {
		// Only reachable with a message over 1 GiB; fall back to a short one.
		b, _ = (&pgproto3.ErrorResponse{Severity: sev, SeverityUnlocalized: sev, Code: code, Message: "snag: injected fault"}).Encode(nil)
	}
	return b
}

// sendFatal writes a FATAL ErrorResponse and closes the connection
// gracefully so the message is not lost to a reset.
func sendFatal(w *bufio.Writer, c net.Conn, spec ErrorSpec) {
	spec.Severity = "FATAL"
	_, _ = w.Write(encodeError(spec, "FATAL"))
	_ = w.Flush()
	lingerClose(c)
}

// lingerTimeout bounds how long a closing connection is drained.
const lingerTimeout = 500 * time.Millisecond

// lingerClose half-closes c, drains what the peer still sends for a short
// while, then closes. Closing with unread input would make the kernel send
// a reset that can destroy a just-written error message.
func lingerClose(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(lingerTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 1<<20))
	c.Close()
}

// sleepCtx waits d or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
