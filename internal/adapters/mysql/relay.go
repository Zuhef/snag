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
	"syscall"
	"time"
	"unicode/utf8"
)

// Injector decides the faults of a connection. The rules engine
// implements it; the relay only acts on what it returns. Implementations
// must be safe for concurrent use and must not block for long.
type Injector interface {
	// Startup is consulted once per accepted connection, before any byte
	// is read and before the upstream is dialed: the server speaks first,
	// so nothing about the client is known yet. A Fault with an Error
	// makes the relay answer with that error and close; nil lets the
	// connection through.
	Startup(connID uint64) *Fault
}

// Fault is what the relay does to a connection.
type Fault struct {
	// Error, when set, refuses the connection with this error instead of
	// the server's greeting.
	Error *ErrorSpec
}

// ErrorSpec describes a synthetic ERR packet.
type ErrorSpec struct {
	// Errno is the error number; 0 means 1043 (ER_HANDSHAKE_ERROR).
	Errno uint16
	// SQLState is the five-character SQLSTATE. A refusal sent in place of
	// the greeting carries none, as servers send it before any capability
	// is negotiated, so it is not used there.
	SQLState string
	// Message is the error text, cut to 512 bytes at a character
	// boundary. Empty uses a generic text.
	Message string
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
)

// DialFunc opens a new connection to the upstream server. ctx bounds the
// connection attempt only; the connection must stay usable after it.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Hard upper bounds of the Options; larger values are lowered to them.
const (
	maxTimeout     = 10 * time.Minute
	maxOutstanding = 1024
)

// Options configures a Relay. The zero value is usable.
type Options struct {
	// ClientTLS selects how a client's TLS request is handled.
	ClientTLS ClientTLSMode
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
	if c.MaxOutstanding <= 0 || c.MaxOutstanding > maxOutstanding {
		c.MaxOutstanding = maxOutstanding
	}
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

func (nopInjector) Startup(uint64) *Fault { return nil }

// ErrFullAuthTLS is returned by HandleConn when authentication failed
// after the server asked for caching_sha2_password full authentication
// over a TLS upstream: the server then expects the password in cleartext,
// which a client on the plaintext leg to snag will not send.
var ErrFullAuthTLS = errors.New("authentication failed after caching_sha2_password full authentication; with tls.upstream the server expects a cleartext password the plaintext client leg will not send (warm the server's auth cache with one login over TLS or a socket, or use client_tls: passthrough)")

// errHandshake is the errno of snag's own refusals (ER_HANDSHAKE_ERROR).
const errHandshake = 1043

// HandleConn relays one client connection, with id as its connection ID
// for the Injector, and closes it before returning. It returns nil when
// the connection ended normally: either side closed, the server refused
// or ended it with an error packet, or the relay ended it on purpose (a
// startup fault, a client too slow to log in). Otherwise it returns an
// error whose text describes the proxy error: ErrFullAuthTLS, an error
// wrapping ErrProtocol, or the reason the upstream could not be reached.
func (r *Relay) HandleConn(ctx context.Context, client net.Conn, id uint64) error {
	if r.opts.ClientTLS == ClientTLSPassthrough {
		return r.passthrough(ctx, client)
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
	s, err := r.connect(ctx, client)
	if s == nil {
		return err
	}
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

// errText cuts msg to maxErrMsg bytes at a character boundary.
func errText(msg string) string {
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
