package grpcx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Limits and timeouts of the gRPC adapter.
const (
	// MaxConcurrentStreams is the number of concurrent RPCs one client
	// connection may have open.
	MaxConcurrentStreams = 1000

	// MaxHeaderBytes and MaxHeaderFields bound the request metadata
	// (header block) of one RPC as accepted from clients. Header blocks
	// are not flow-controlled and the parsed metadata stays in memory for
	// the whole call, so with MaxConcurrentStreams calls per connection
	// these limits, not HTTP/2 flow control, size most of what an idle
	// call costs: the net/http defaults (1 MiB, 500 fields) let one
	// connection pin about 0.5 GB. The HTTP/2 server counts name, value
	// and 32 bytes per field plus 320 bytes of slack, counts
	// pseudo-headers as fields, and answers a larger block with HTTP 431
	// (or a connection error) before the handler runs. It applies the
	// same limits separately to the names declared in a "trailer" field
	// and to the request trailers block, so one RPC can hold up to about
	// three times as much (measured about 300 KiB).
	MaxHeaderBytes  = 64 << 10
	MaxHeaderFields = 100

	// MaxResponseHeaderBytes bounds the response metadata (headers or
	// trailers) of one RPC as accepted from the upstream.
	MaxResponseHeaderBytes = 1 << 20

	// upstreamStreamWindow is the HTTP/2 flow-control window snag grants
	// the upstream per RPC: the most response data one RPC can hold in
	// snag's memory while its client does not read. Go's default (4 MiB)
	// let a client that stops reading pin 4 MiB per open RPC.
	upstreamStreamWindow = 64 << 10

	upstreamIdle      = 90 * time.Second
	tlsHandshakeLimit = 15 * time.Second
	copyBufferBytes   = 32 << 10
)

// Client connection timeouts. Variables only so that tests can shorten
// them; they are never changed at run time.
var (
	// readHeaderTimeout bounds how long a new connection may take to
	// send the HTTP/2 preface.
	readHeaderTimeout = 30 * time.Second
	// idleTimeout closes client connections without open streams.
	idleTimeout = 120 * time.Second
)

var _ adapter.Factory = New

// handler is the adapter.Handler of one gRPC proxy.
type handler struct {
	env    *adapter.Env
	log    *slog.Logger
	scheme string // "http" (h2c) or "https" (h2 over TLS)
	host   string // :authority sent upstream

	ln        *chanListener
	srv       *http.Server
	transport *http.Transport
	upstream  *upstreamConns
	serveDone chan struct{}

	mu        sync.Mutex
	closed    bool
	conns     map[*trackedConn]struct{}
	wg        sync.WaitGroup // one per ServeConn call that got past the closed check
	calls     int            // RPC handlers currently running
	callsIdle chan struct{}  // closed and replaced when calls drops to 0 while someone waits
}

// New builds the Handler of a gRPC proxy. It implements adapter.Factory.
func New(env *adapter.Env) (adapter.Handler, error) {
	if env == nil {
		return nil, errors.New("grpcx: nil env")
	}
	if env.RuleSet == nil || env.Emit == nil || env.Dial == nil || env.NextReqID == nil {
		return nil, errors.New("grpcx: env must set RuleSet, Emit, Dial and NextReqID")
	}
	if env.Spec.TerminatesClientTLS() && env.ClientTLS == nil {
		return nil, errors.New("grpcx: tls.client: terminate needs a server TLS config")
	}
	host, port, err := net.SplitHostPort(env.Spec.Upstream)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("grpcx: invalid upstream %q: want host:port", env.Spec.Upstream)
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	h := &handler{
		env:       env,
		log:       logger,
		scheme:    "http",
		host:      net.JoinHostPort(host, port),
		ln:        newChanListener(),
		upstream:  &upstreamConns{conns: map[*upstreamConn]struct{}{}},
		serveDone: make(chan struct{}),
		conns:     map[*trackedConn]struct{}{},
	}

	var upProtos http.Protocols
	h.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            h.dialUpstream,
		Protocols:              &upProtos,
		DisableCompression:     true,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    64,
		IdleConnTimeout:        upstreamIdle,
		TLSHandshakeTimeout:    tlsHandshakeLimit,
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		// Bound what the upstream may send ahead of a slow client per
		// RPC. The per-connection window keeps Go's default: upstream
		// connections are shared, and a small connection window would let
		// one stalled client block every other client's RPCs on it.
		HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: upstreamStreamWindow},
	}
	if env.UpstreamTLS != nil {
		h.scheme = "https"
		cfg := env.UpstreamTLS.Clone()
		cfg.NextProtos = []string{"h2"}
		h.transport.TLSClientConfig = cfg
		upProtos.SetHTTP2(true)
	} else {
		upProtos.SetUnencryptedHTTP2(true)
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	h.srv = &http.Server{
		Handler:                      h,
		ReadHeaderTimeout:            readHeaderTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               MaxHeaderBytes,
		MaxHeaderValueCount:          MaxHeaderFields,
		Protocols:                    &protos,
		HTTP2:                        &http.HTTP2Config{MaxConcurrentStreams: MaxConcurrentStreams},
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		ConnContext:                  connContext,
		ConnState:                    connState,
	}
	go func() {
		defer close(h.serveDone)
		// Shutdown closes the listener first, so Serve can also end with
		// net.ErrClosed on a normal shutdown.
		if err := h.srv.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			h.log.Warn("grpc proxy server stopped", "proxy", env.Spec.Name, "err", err)
		}
	}()
	return h, nil
}

// ServeConn implements adapter.Handler.
func (h *handler) ServeConn(ctx context.Context, c net.Conn, connID uint64) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		c.Close()
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	tc := &trackedConn{
		raw:      c,
		id:       connID,
		ctx:      cctx,
		cancel:   cancel,
		finished: make(chan struct{}),
	}
	h.conns[tc] = struct{}{}
	h.wg.Add(1)
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.conns, tc)
		h.mu.Unlock()
		h.wg.Done()
	}()
	defer cancel()
	// Canceling the connection context (caller's ctx or a forced
	// shutdown) closes the connection, which ends the handshake, the
	// HTTP/2 server loop serving it and every RPC on it.
	stop := context.AfterFunc(cctx, func() { tc.closeRaw() })
	defer stop()

	if cfg := h.env.ClientTLS; cfg != nil {
		tlsConn, hc, err := adapter.ServerHandshake(cctx, c, cfg)
		if err != nil {
			h.handshakeFailed(err, tc, hc)
			tc.closeRaw()
			return
		}
		cs := tlsConn.ConnectionState()
		tc.state, tc.info = cs, adapter.TLSInfoFrom(cs)
		tc.tlsc.Store(tlsConn)
	}

	tc.handedOff.Store(true)
	select {
	case h.ln.ch <- tc:
	case <-h.ln.done:
		tc.Close()
		return
	case <-cctx.Done():
		tc.Close()
		return
	}
	<-tc.finished
	tc.Close()
}

// handshakeFailed publishes the error event of a failed client handshake,
// if it gets one.
func (h *handler) handshakeFailed(err error, tc *trackedConn, hc *adapter.HelloConn) {
	class := adapter.ClassifyClientHandshake(err, tc.raw, hc)
	if class == "" {
		h.log.Debug("client TLS handshake ended", "proxy", h.env.Spec.Name, "conn_id", tc.id, "err", err)
		return
	}
	h.env.Emit(events.Event{
		Kind:   events.KindError,
		ConnID: tc.id,
		Detail: (&adapter.ClientHandshakeError{Class: class, SNI: hc.SNI()}).Error(),
	})
}

// Shutdown implements adapter.Handler.
func (h *handler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	// Connections still in their TLS handshake hold no RPC: end them now
	// instead of waiting for a stalled client.
	for tc := range h.conns {
		if !tc.handedOff.Load() {
			tc.cancel()
		}
	}
	h.mu.Unlock()
	h.ln.Close()

	// Graceful: GOAWAY to every client connection, then wait until their
	// streams are done (or ctx expires).
	err := h.srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}

	all := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(all)
	}()
	select {
	case <-all:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	// Force: close whatever is left. Closing a connection cancels the
	// contexts of its RPCs, which unblocks their handlers.
	h.mu.Lock()
	for tc := range h.conns {
		tc.cancel()
	}
	h.mu.Unlock()
	<-all
	<-h.serveDone
	h.waitCalls()
	h.transport.CloseIdleConnections()
	// No RPC handler is left, but a connection whose last stream was
	// canceled while waiting for response headers may not count as idle
	// yet; close every upstream connection so none outlives Shutdown.
	h.upstream.closeAll()
	return err
}

// dialUpstream is the transport's DialContext: it dials the upstream
// through Env.Dial and tracks the connection until it is closed.
func (h *handler) dialUpstream(ctx context.Context, _, _ string) (net.Conn, error) {
	c, err := h.env.Dial(ctx)
	if err != nil {
		return nil, err
	}
	uc := &upstreamConn{Conn: c, set: h.upstream}
	if !h.upstream.add(uc) {
		c.Close()
		return nil, errShutdown
	}
	return uc, nil
}

// errShutdown is returned for upstream dials after Shutdown.
var errShutdown = errors.New("grpcx: handler shut down")

// upstreamConns is the set of open upstream connections.
type upstreamConns struct {
	mu     sync.Mutex
	closed bool
	conns  map[*upstreamConn]struct{}
}

// add tracks c. It reports false after closeAll.
func (s *upstreamConns) add(c *upstreamConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

// remove stops tracking c.
func (s *upstreamConns) remove(c *upstreamConn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// closeAll closes every tracked connection and refuses new ones.
func (s *upstreamConns) closeAll() {
	s.mu.Lock()
	s.closed = true
	conns := make([]*upstreamConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// upstreamConn is a tracked upstream connection.
type upstreamConn struct {
	net.Conn
	set  *upstreamConns
	once sync.Once
	err  error
}

// Close closes the connection once and stops tracking it.
func (c *upstreamConn) Close() error {
	c.once.Do(func() {
		c.set.remove(c)
		c.err = c.Conn.Close()
	})
	return c.err
}

// enterCall registers a running RPC handler.
func (h *handler) enterCall() {
	h.mu.Lock()
	h.calls++
	h.mu.Unlock()
}

// leaveCall unregisters a running RPC handler.
func (h *handler) leaveCall() {
	h.mu.Lock()
	h.calls--
	if h.calls == 0 && h.callsIdle != nil {
		close(h.callsIdle)
		h.callsIdle = nil
	}
	h.mu.Unlock()
}

// waitCalls blocks until no RPC handler is running. It is only called
// after every client connection was closed, so every remaining handler
// has a canceled context and returns promptly.
func (h *handler) waitCalls() {
	for {
		h.mu.Lock()
		if h.calls == 0 {
			h.mu.Unlock()
			return
		}
		if h.callsIdle == nil {
			h.callsIdle = make(chan struct{})
		}
		ch := h.callsIdle
		h.mu.Unlock()
		<-ch
	}
}

// chanListener is a net.Listener fed by ServeConn.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

// Accept implements net.Listener.
func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr implements net.Listener.
func (l *chanListener) Addr() net.Addr { return chanAddr{} }

type chanAddr struct{}

func (chanAddr) Network() string { return "snag" }
func (chanAddr) String() string  { return "snag-grpc-adapter" }

// trackedConn is a client connection handed to the server. finished is
// closed when the server is done with it. On a proxy that terminates
// client TLS it reads and writes through the TLS conn once the handshake
// completed; raw is the connection below it.
type trackedConn struct {
	raw    net.Conn
	tlsc   atomic.Pointer[tls.Conn]
	id     uint64
	ctx    context.Context
	cancel context.CancelFunc

	// The TLS session, written before tlsc is set and the conn is handed
	// to the server, read-only afterwards. info is nil without TLS.
	info  *events.TLSInfo
	state tls.ConnectionState

	handedOff atomic.Bool // sent to the server: the handshake is over
	closeOnce sync.Once
	closeErr  error
	finOnce   sync.Once
	finished  chan struct{}
}

// conn is the connection RPCs are read from and written to.
func (c *trackedConn) conn() net.Conn {
	if t := c.tlsc.Load(); t != nil {
		return t
	}
	return c.raw
}

func (c *trackedConn) Read(p []byte) (int, error)         { return c.conn().Read(p) }
func (c *trackedConn) Write(p []byte) (int, error)        { return c.conn().Write(p) }
func (c *trackedConn) SetDeadline(t time.Time) error      { return c.conn().SetDeadline(t) }
func (c *trackedConn) SetReadDeadline(t time.Time) error  { return c.conn().SetReadDeadline(t) }
func (c *trackedConn) SetWriteDeadline(t time.Time) error { return c.conn().SetWriteDeadline(t) }
func (c *trackedConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *trackedConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }

// Close closes the connection once; a TLS connection sends its
// close_notify first.
func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.conn().Close() })
	return c.closeErr
}

// closeRaw closes the connection below TLS once, without a close_notify.
func (c *trackedConn) closeRaw() error {
	c.closeOnce.Do(func() { c.closeErr = c.raw.Close() })
	return c.closeErr
}

// NetConn returns the connection below TLS.
func (c *trackedConn) NetConn() net.Conn { return c.raw }

func (c *trackedConn) finish() { c.finOnce.Do(func() { close(c.finished) }) }

type connKey struct{}

// connContext ties the server's per-connection context to the ServeConn
// context, keeping the server's context values.
func connContext(ctx context.Context, c net.Conn) context.Context {
	tc, ok := c.(*trackedConn)
	if !ok {
		return ctx
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, connKey{}, tc))
	context.AfterFunc(tc.ctx, cancel)
	return ctx
}

// connState marks a connection finished when the server closes it.
func connState(c net.Conn, s http.ConnState) {
	tc, ok := c.(*trackedConn)
	if !ok {
		return
	}
	if s == http.StateClosed {
		tc.finish()
	}
}

// connOf returns the connection stored by connContext.
func connOf(ctx context.Context) *trackedConn {
	tc, _ := ctx.Value(connKey{}).(*trackedConn)
	return tc
}

// ruleSet returns the current rule set (never nil).
func (h *handler) ruleSet() *rules.RuleSet {
	return h.env.RuleSet()
}
