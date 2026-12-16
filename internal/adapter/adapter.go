// Package adapter defines the boundary between the proxy runtime
// (internal/proxy) and the protocol adapters (internal/adapters/...).
//
// The proxy manager owns listeners: it accepts a connection, allocates a
// globally unique connection ID, applies connection-phase rules (refuse,
// accept_delay, L4 shaping via l4.WrapConn), emits conn_open/conn_close
// events, calls RuleSet.ForgetConn on close and enforces max_conns. It then
// hands the shaped connection to the protocol's Handler.
package adapter

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"syscall"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/rules"
)

// Env is what a protocol adapter gets from the runtime. It is fixed for the
// life of one Handler: a change to the proxy's spec stops the old Handler
// and builds a new one.
type Env struct {
	// Spec is a private deep copy of the proxy's spec. Do not mutate.
	Spec rules.ProxySpec

	// RuleSet returns the current rule set. Never nil. Load it once per
	// request/statement and use that snapshot for the whole decision.
	RuleSet func() *rules.RuleSet

	// Log returns the current logging settings (capture_bodies,
	// max_body_bytes, pg_statements, redis_keys, mysql_statements). Cheap;
	// call per request.
	Log func() rules.LogConfig

	// Emit publishes an event. Never blocks. Seq is always assigned by the
	// bus; Time is filled in when zero. Proxy and Protocol are filled in
	// from Spec when empty.
	Emit func(events.Event)

	// Dial opens a plain TCP connection to Spec.Upstream (no TLS), bounded
	// by ctx and a connect timeout.
	Dial func(ctx context.Context) (net.Conn, error)

	// UpstreamTLS is the client TLS config for the upstream when
	// Spec.TLS.Upstream is set, else nil. It verifies certificates unless
	// insecure_skip_verify was set explicitly, has MinVersion TLS 1.2,
	// RootCAs from ca_file when given, and ServerName from server_name or
	// the upstream host. Adapters must Clone it before setting NextProtos.
	UpstreamTLS *tls.Config

	// ClientTLS is the server TLS config when snag terminates client TLS
	// (tls.client: terminate, pg.client_tls: terminate or
	// mysql.client_tls: terminate), else nil.
	// Adapters must not mutate it.
	ClientTLS *tls.Config

	// NextReqID allocates request IDs, unique across the process.
	NextReqID func() uint64

	// Logger receives operational diagnostics (never secrets or bodies).
	Logger *slog.Logger

	// Captures returns the recorders the proxy's exchanges are recorded
	// into. A nil func and a nil result both mean none. Call it once per
	// request, at its start; it is cheap (no allocation). The slice is
	// shared and must not be modified.
	Captures func() []*har.Recorder
}

// Handler serves connections for one proxy.
type Handler interface {
	// ServeConn takes ownership of c, which already carries L4 shaping,
	// and serves it until the client or upstream is done or ctx is
	// canceled. It must close c before returning. It is called
	// concurrently, once per accepted connection, and may block for the
	// life of the connection. connID is the manager's connection ID and
	// must be used in Facts.ConnID and Event.ConnID.
	ServeConn(ctx context.Context, c net.Conn, connID uint64)

	// Shutdown stops serving: no new requests are started, idle
	// connections are closed, and in-flight work is given until ctx is
	// done before connections are force-closed. It returns after every
	// goroutine started by the Handler has exited. Safe to call more than
	// once.
	Shutdown(ctx context.Context) error
}

// Factory builds a Handler for one proxy.
type Factory func(env *Env) (Handler, error)

// ClientHangup reports whether err is the ordinary end of a client
// connection: EOF, a reset, or a use of the closed connection.
func ClientHangup(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// L4FaultEnded reports whether c is a shaped connection that an L4 fault
// (reset_peer, limit_data, a stall timeout) closed; the manager already
// reported that fault.
func L4FaultEnded(c net.Conn) bool {
	sc, ok := c.(interface{ Stats() l4.Stats })
	if !ok {
		return false
	}
	switch sc.Stats().End {
	case l4.EndReset, l4.EndLimit, l4.EndStallTimeout:
		return true
	}
	return false
}
