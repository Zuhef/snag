package redis

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/zuhef/snag/internal/resp"
	"github.com/zuhef/snag/internal/rules"
)

// Token is the Injector's handle on one command's pending event. The relay
// never looks inside it; it hands it back to DelayActive and, exactly once,
// to Done.
type Token any

// Injector decides the faults of a connection and records what became of
// each command. The rules engine implements it. Implementations must be
// safe for concurrent use and must not block for long.
type Injector interface {
	// Startup is consulted once per accepted connection, before anything
	// is read or dialed. A Fault of kind redis_error makes the relay write
	// its error line and close; anything else lets the connection through.
	Startup(connID uint64) *Fault
	// Command is consulted once per inspected multibulk command. keys are
	// the examined key arguments, in the order of c.Keys. The returned
	// Fault (nil to forward the command untouched) must respect the
	// applicability inputs of c; an action the relay cannot carry out for
	// c is not carried out and Done reports NotApplied.
	Command(connID uint64, c *resp.CommandInfo, keys []string) (*Fault, Token)
	// Passthrough is consulted for an inline request, which is never
	// decided: reason is resp.PassInline.
	Passthrough(connID uint64, reason string) Token
	// DelayActive returns the part of the token's delay whose rules are
	// still in force: 0 once panic mode is on, less once a contributing
	// rule is removed, disabled or expires. The relay ends a delay early
	// when it drops.
	DelayActive(tok Token) time.Duration
	// Done reports the end of a token's command. It is called exactly once
	// per token returned by Command or Passthrough, before HandleConn
	// returns.
	Done(tok Token, out Outcome)
	// Error reports a proxy error after which the connection carries on
	// uninspected. Errors that end the connection are returned by
	// HandleConn instead; once Error was called for a connection,
	// HandleConn returns nil, so each connection reports at most one.
	Error(connID uint64, detail string)
}

// Fault is what the relay does to one command. Delay is served first; then
// Kind, the terminal action, is carried out.
type Fault struct {
	// Delay holds the command, and everything pipelined after it, before
	// it is acted on.
	Delay time.Duration
	// Kind is the terminal action: "" forwards the command, else one of
	// rules.KindRedisError, KindRedisMiss, KindRedisWatchAbort,
	// KindRedisDrop and KindRedisTerminate.
	Kind rules.ActionKind
	// Error is the compiled redis_error action, with Code and Message
	// resolved, when Kind is rules.KindRedisError. The relay renders it
	// when the reply is swapped, so it must not change until Done.
	Error *rules.RedisErrorAction
}

// OutcomeKind says what became of a command.
type OutcomeKind uint8

const (
	// OutcomeReplied: the client got the server's reply.
	OutcomeReplied OutcomeKind = iota + 1
	// OutcomeSwapped: the client got a line written by the relay in place
	// of the server's reply: the injected one or, with NotApplied, what the
	// server answers EXEC when no MULTI is open.
	OutcomeSwapped
	// OutcomeClosed: the connection ended before the reply reached the
	// client.
	OutcomeClosed
	// OutcomeDropped: redis_drop closed the connection without relaying the
	// command's reply.
	OutcomeDropped
	// OutcomeTerminated: redis_terminate closed before sending the command.
	OutcomeTerminated
	// OutcomePassthrough: the connection is relayed uninspected from this
	// command on (Outcome.Passthrough says why).
	OutcomePassthrough
)

// Outcome is what Done learns about a command.
type Outcome struct {
	Kind OutcomeKind
	// Dur runs from the first byte of the command to its reply (or the
	// injected line) entering the client writer, or to Done for an
	// outcome without a reply.
	Dur time.Duration
	// NotApplied reports that the Fault's terminal action was not carried
	// out: it did not apply to the command, the connection ended during
	// its delay or became uninspected before the command was sent, a bad
	// byte or the end of the client's stream cut the request short, or the
	// server's answer ruled it out (redis_watch_abort when DISCARD failed
	// or showed no MULTI open, or the protocol version is unknown), or a
	// proxy error ended the connection before a redis_drop's reply arrived.
	NotApplied bool
	// Passthrough is the reason for OutcomePassthrough: a resp.Pass* reason
	// of the command itself, or "framing" or "unsolicited" when the
	// server's replies could no longer be followed.
	Passthrough string
}

// Passthrough reasons set by the relay itself.
const (
	passFraming     = "framing"
	passUnsolicited = "unsolicited"
)

// DialFunc opens a new connection to the upstream server. ctx bounds the
// connection attempt only; the connection must stay usable after it.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Options configures a Relay. The zero value is usable.
type Options struct {
	// UpstreamTLS, when non-nil, makes the relay run a TLS handshake with
	// the upstream right after dialing. It is cloned per connection.
	UpstreamTLS *tls.Config
	// ConnectTimeout bounds opening an upstream connection, the TLS
	// handshake included. Zero means 30s.
	ConnectTimeout time.Duration
	// ReplyWait bounds the wait for the server's replies up to a
	// redis_drop or a client protocol error, and after the client stopped
	// sending. Zero means 30s.
	ReplyWait time.Duration
}

func (o *Options) withDefaults() Options {
	c := *o
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 30 * time.Second
	}
	if c.ReplyWait <= 0 {
		c.ReplyWait = 30 * time.Second
	}
	return c
}

// Relay is a Redis protocol relay. One Relay serves any number of
// connections concurrently.
type Relay struct {
	dial DialFunc
	inj  Injector
	opts Options
}

// New returns a Relay that dials the upstream with dial and consults inj,
// which must not be nil.
func New(dial DialFunc, inj Injector, opts Options) *Relay {
	return &Relay{dial: dial, inj: inj, opts: opts.withDefaults()}
}

// Errors that end a connection, returned by HandleConn. Their text is the
// whole message of the proxy error event.
var (
	errClientTLS       = errors.New("client sent a TLS handshake; this redis proxy relays plaintext (use protocol tcp to relay TLS untouched)")
	errGuard           = errors.New("client sent an HTTP request; closing as Redis does")
	errMismatch        = errors.New("reply did not match the substituted command; closing to keep the client in step")
	errOrderLost       = errors.New("reply order lost (the server answered a different number of times than expected); closing")
	errProtocolUnknown = errors.New("protocol version unknown after HELLO inside MULTI; closing instead of guessing the EXEC reply")
)

// errEnded ends a goroutine of a session that a fault or the other side
// already closed; it is never reported.
var errEnded = errors.New("redis: session ended")

// Fixed texts of the proxy errors after which the connection carries on.
const unsolicitedDetail = "upstream sent a reply with no command outstanding; relaying the connection uninspected"

func framingDetail(reason string, closing bool) string {
	if closing {
		return "upstream reply not understood (" + reason + "); closing"
	}
	return "upstream reply not understood (" + reason + "); relaying the connection uninspected"
}

func clientProtocolError(pe *resp.ProtocolError) error {
	return errors.New("client sent an invalid request (" + pe.Error() + "); closing as Redis does")
}

// HandleConn relays one client connection, with id as its connection ID
// for the Injector, and closes it before returning. Every token the
// Injector handed out for the connection has been settled with Done by
// then. It returns nil when the connection ended normally (either side
// closed, or an injected fault closed it) and an error whose text
// describes the proxy error otherwise.
func (r *Relay) HandleConn(ctx context.Context, client net.Conn, id uint64) error {
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()

	if f := r.inj.Startup(id); f != nil && f.Kind == rules.KindRedisError && f.Error != nil {
		_, _ = client.Write(resp.ErrorLine(f.Error.Code, f.Error.Message))
		lingerClose(client)
		return nil
	}

	in := &stampReader{flushReader: flushReader{r: client}}
	cr := resp.NewCommandReader(in)
	// The upstream is dialed only once the client has sent something, so
	// port probes and idle connections hold no server connection.
	b, err := cr.Reader().Peek(1)
	if err != nil {
		client.Close()
		if benign(err) {
			return nil
		}
		return err
	}
	if b[0] == 0x16 {
		client.Close()
		return errClientTLS
	}

	upstream, err := r.connectUpstream(ctx)
	if err != nil {
		client.Close()
		return err
	}
	return newSession(ctx, r, id, client, in, cr, upstream).run()
}

// connectUpstream dials the upstream and, when configured, runs the TLS
// handshake, all within Options.ConnectTimeout.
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
	tc := tls.Client(c, r.opts.UpstreamTLS.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream TLS handshake: %w", err)
	}
	if !stop() {
		// The timeout fired after the handshake and may have left an
		// expired deadline on the connection: it is not usable.
		c.Close()
		return nil, fmt.Errorf("upstream TLS: %w", context.Cause(ctx))
	}
	return tc, nil
}

// flushReader passes on what w holds before each read from r, which may
// block: a complete request or reply must not wait behind the start of the
// next one.
type flushReader struct {
	r io.Reader
	w *bufio.Writer // nil until the session starts
}

func (f *flushReader) Read(p []byte) (int, error) {
	if f.w != nil && f.w.Buffered() > 0 {
		if err := f.w.Flush(); err != nil {
			return 0, err
		}
	}
	return f.r.Read(p)
}

// stampReader records when reads from the client returned data, so a
// command's time starts when its first byte arrived, not when the
// frontend reached it behind a delayed command.
type stampReader struct {
	flushReader
	first time.Time // the first read since it was last cleared
	last  time.Time // the latest read
}

func (s *stampReader) Read(p []byte) (int, error) {
	n, err := s.flushReader.Read(p)
	if n > 0 {
		s.last = time.Now()
		if s.first.IsZero() {
			s.first = s.last
		}
	}
	return n, err
}

// WriteTo copies raw relays without stamping each read: they need no time
// and flush the upstream writer before they start.
func (s *stampReader) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, s.r) }

// benign reports whether err is an ordinary end of a connection.
func benign(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, errEnded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// lingerTimeout bounds how long a closing connection is drained.
const lingerTimeout = 500 * time.Millisecond

// lingerClose half-closes c, drains what the peer still sends for a short
// while, then closes. Closing with unread input would make the kernel send
// a reset that can destroy a just-written error line.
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
