package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Limits and timeouts of the HTTP adapter.
const (
	// MaxMutateBytes caps the response body buffered for a body-mutating
	// action. Larger bodies pass through unmodified.
	MaxMutateBytes = 8 << 20

	readHeaderTimeout = 30 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 1 << 20
	tlsHandshakeLimit = 15 * time.Second
	maxCaptureBytes   = 1 << 20
)

var _ adapter.Factory = New

// handler is the adapter.Handler of one HTTP proxy.
type handler struct {
	env      *adapter.Env
	log      *slog.Logger
	scheme   string // "http" or "https"
	upstream string // host:port dialed (informational; Dial ignores it); "" for none
	host     string // Host header sent upstream (unused without an upstream)

	ln        *chanListener
	srv       *http.Server
	proxy     *httputil.ReverseProxy
	transport *http.Transport
	serveDone chan struct{}

	mu     sync.Mutex
	closed bool
	conns  map[*trackedConn]struct{}
	wg     sync.WaitGroup // one per ServeConn call that got past the closed check
}

// New builds the Handler of an HTTP proxy. It implements adapter.Factory.
func New(env *adapter.Env) (adapter.Handler, error) {
	if env == nil {
		return nil, errors.New("httpx: nil env")
	}
	if env.RuleSet == nil || env.Emit == nil || env.Dial == nil || env.NextReqID == nil {
		return nil, errors.New("httpx: env must set RuleSet, Emit, Dial and NextReqID")
	}
	if env.Spec.TerminatesClientTLS() && env.ClientTLS == nil {
		return nil, errors.New("httpx: tls.client: terminate needs a server TLS config")
	}
	// An upstream-less proxy answers from its mock block only.
	var host, port string
	if env.Spec.Upstream != "" {
		var err error
		host, port, err = net.SplitHostPort(env.Spec.Upstream)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("httpx: invalid upstream %q: want host:port", env.Spec.Upstream)
		}
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	h := &handler{
		env:       env,
		log:       logger,
		scheme:    "http",
		upstream:  env.Spec.Upstream,
		ln:        newChanListener(),
		serveDone: make(chan struct{}),
		conns:     map[*trackedConn]struct{}{},
	}
	if env.UpstreamTLS != nil {
		h.scheme = "https"
	}
	h.host = hostHeader(host, port, h.scheme)

	var protos http.Protocols
	protos.SetHTTP1(true)

	h.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return env.Dial(ctx) },
		ForceAttemptHTTP2:      false,
		Protocols:              &protos,
		DisableCompression:     true,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    64,
		IdleConnTimeout:        90 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
	if env.UpstreamTLS != nil {
		base := env.UpstreamTLS
		h.transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialTLS(ctx, env.Dial, base)
		}
	}

	h.proxy = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		Transport:      mockTransport{h: h, next: h.transport},
		FlushInterval:  -1,
		BufferPool:     copyBuffers,
		ErrorLog:       slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		ModifyResponse: h.modifyResponse,
		ErrorHandler:   h.errorHandler,
	}

	h.srv = &http.Server{
		Handler:                      h,
		ReadHeaderTimeout:            readHeaderTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               maxHeaderBytes,
		Protocols:                    &protos,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		ConnContext:                  connContext,
		ConnState:                    connState,
	}
	go func() {
		defer close(h.serveDone)
		// Shutdown closes the listener first, so Serve can also end with
		// net.ErrClosed on a normal shutdown.
		if err := h.srv.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			h.log.Warn("http proxy server stopped", "proxy", env.Spec.Name, "err", err)
		}
	}()
	return h, nil
}

// copyBufferBytes is the size of the buffers ReverseProxy copies response
// bodies with; it is the size ReverseProxy allocates when it has no pool.
const copyBufferBytes = 32 << 10

// bufferPool recycles the response copy buffers of every HTTP proxy.
// Without it ReverseProxy allocates a fresh 32 KiB buffer for every
// response, which dominated the allocation profile of the no-rule path.
type bufferPool struct{ p sync.Pool }

var copyBuffers httputil.BufferPool = &bufferPool{p: sync.Pool{New: func() any {
	b := make([]byte, copyBufferBytes)
	return &b
}}}

// Get implements httputil.BufferPool.
func (bp *bufferPool) Get() []byte { return *bp.p.Get().(*[]byte) }

// Put implements httputil.BufferPool. Buffers of other sizes are dropped.
func (bp *bufferPool) Put(b []byte) {
	if cap(b) != copyBufferBytes {
		return
	}
	b = b[:copyBufferBytes]
	bp.p.Put(&b)
}

// hostHeader is the Host header sent upstream: the upstream address
// without the scheme's default port.
func hostHeader(host, port, scheme string) string {
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		if needsBrackets(host) {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func needsBrackets(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] == ':' {
			return true
		}
	}
	return false
}

// dialTLS dials the upstream and runs a TLS handshake with a clone of base
// restricted to HTTP/1.1.
func dialTLS(ctx context.Context, dial func(context.Context) (net.Conn, error), base *tls.Config) (net.Conn, error) {
	raw, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	tc := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, tlsHandshakeLimit)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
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
	// server goroutine serving it and any hijacked relay.
	stop := context.AfterFunc(cctx, func() { tc.closeRaw(false) })
	defer stop()

	if cfg := h.env.ClientTLS; cfg != nil {
		tlsConn, hc, err := adapter.ServerHandshake(cctx, c, cfg)
		if err != nil {
			h.handshakeFailed(err, tc, hc)
			tc.closeRaw(false)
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
// if it gets one, and answers a plaintext HTTP request with net/http's
// own 400.
func (h *handler) handshakeFailed(err error, tc *trackedConn, hc *adapter.HelloConn) {
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) && rhe.Conn != nil && looksLikeHTTP(rhe.RecordHeader) {
		_, _ = io.WriteString(rhe.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	}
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

// looksLikeHTTP reports whether the first bytes of a connection are the
// start of an HTTP request, as net/http tells them apart.
func looksLikeHTTP(hdr [5]byte) bool {
	switch string(hdr[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

// Shutdown implements adapter.Handler.
func (h *handler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	// Connections still in their TLS handshake hold no request: end them
	// now instead of waiting for a stalled client.
	for tc := range h.conns {
		if !tc.handedOff.Load() {
			tc.cancel()
		}
	}
	h.mu.Unlock()
	h.ln.Close()

	err := h.srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}

	// Hijacked connections (WebSocket relays) are not tracked by the
	// server: give them the rest of the grace period too.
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
	h.mu.Lock()
	for tc := range h.conns {
		tc.cancel()
	}
	h.mu.Unlock()
	<-all
	<-h.serveDone
	h.transport.CloseIdleConnections()
	return err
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
func (chanAddr) String() string  { return "snag-http-adapter" }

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
	hijacked  atomic.Bool
	// cut makes Close end a TLS connection below TLS, without a
	// close_notify, so a client that requires one reports the truncation.
	cut       atomic.Bool
	closeOnce sync.Once
	closeErr  error
	finOnce   sync.Once
	finished  chan struct{}
}

// conn is the connection requests are read from and written to.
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
// close_notify first unless cut is set.
func (c *trackedConn) Close() error {
	t := c.tlsc.Load()
	if t == nil || c.cut.Load() {
		return c.closeRaw(false)
	}
	c.closeOnce.Do(func() { c.closeErr = t.Close() })
	return c.closeErr
}

// closeRaw closes the connection below TLS once, with a reset when reset
// is set, so no close_notify is sent.
func (c *trackedConn) closeRaw(reset bool) error {
	c.closeOnce.Do(func() {
		if tcp := tcpOf(c.raw); reset && tcp != nil {
			_ = tcp.SetLinger(0)
		}
		c.closeErr = c.raw.Close()
	})
	return c.closeErr
}

// CloseWrite half-closes the connection when it supports it: a TLS
// connection sends its close_notify. Otherwise it returns
// errors.ErrUnsupported: reporting success without half-closing would make
// an upgraded relay wait for the client after the upstream ended, leaving
// the client waiting for data that never comes.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.conn().(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// NetConn returns the connection below TLS.
func (c *trackedConn) NetConn() net.Conn { return c.raw }

func (c *trackedConn) finish() { c.finOnce.Do(func() { close(c.finished) }) }

type connKey struct{}

// connContext ties the server's per-connection context to the
// ServeConn context, keeping the server's context values.
func connContext(ctx context.Context, c net.Conn) context.Context {
	tc, ok := c.(*trackedConn)
	if !ok {
		return ctx
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, connKey{}, tc))
	context.AfterFunc(tc.ctx, cancel)
	return ctx
}

func connState(c net.Conn, s http.ConnState) {
	tc, ok := c.(*trackedConn)
	if !ok {
		return
	}
	switch s {
	case http.StateHijacked:
		tc.hijacked.Store(true)
	case http.StateClosed:
		tc.finish()
	}
}

// tcpOf finds the *net.TCPConn under c, following NetConn methods.
func tcpOf(c net.Conn) *net.TCPConn {
	for range 8 {
		switch v := c.(type) {
		case *net.TCPConn:
			return v
		case interface{ NetConn() net.Conn }:
			c = v.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// ruleSet returns the current rule set (never nil).
func (h *handler) ruleSet() *rules.RuleSet {
	return h.env.RuleSet()
}

// logConfig returns the current logging settings.
func (h *handler) logConfig() rules.LogConfig {
	if h.env.Log == nil {
		return rules.LogConfig{}
	}
	return h.env.Log()
}
