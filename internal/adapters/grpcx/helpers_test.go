package grpcx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/rules"
)

const waitLimit = 10 * time.Second

// rawCodec passes *[]byte messages through unchanged. Clients select it
// with grpc.CallContentSubtype("raw").
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("raw codec: unexpected %T", v)
	}
	return *b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("raw codec: unexpected %T", v)
	}
	*b = append([]byte(nil), data...)
	return nil
}

func (rawCodec) Name() string { return "raw" }

func init() { encoding.RegisterCodec(rawCodec{}) }

var raw = grpc.CallContentSubtype("raw")

// recorder collects emitted events.
type recorder struct {
	mu     sync.Mutex
	evs    []events.Event
	notify chan struct{}
}

func newRecorder() *recorder { return &recorder{notify: make(chan struct{}, 1)} }

func (r *recorder) emit(e events.Event) {
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

func (r *recorder) all() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]events.Event(nil), r.evs...)
}

func isTerminal(e events.Event) bool { return e.Kind == events.KindPass || e.Kind == events.KindFault }

func (r *recorder) terminals() []events.Event {
	var out []events.Event
	for _, e := range r.all() {
		if isTerminal(e) {
			out = append(out, e)
		}
	}
	return out
}

func (r *recorder) errors() []events.Event {
	var out []events.Event
	for _, e := range r.all() {
		if e.Kind == events.KindError {
			out = append(out, e)
		}
	}
	return out
}

// waitTerminals waits until at least n terminal events were emitted.
func (r *recorder) waitTerminals(t testing.TB, n int) []events.Event {
	t.Helper()
	deadline := time.NewTimer(waitLimit)
	defer deadline.Stop()
	for {
		if ts := r.terminals(); len(ts) >= n {
			return ts
		}
		select {
		case <-r.notify:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %d terminal events; have %+v", n, r.all())
		}
	}
}

// ---- upstream gRPC server ----

// upstream is a real grpc-go server with the health service and a
// hand-registered raw-bytes echo service "test.Echo".
type upstream struct {
	t      testing.TB
	srv    *grpc.Server
	health *health.Server
	ln     *trackingListener
	addr   string
	calls  atomic.Int64

	mu     sync.Mutex
	lastMD metadata.MD
}

type echoAPI interface{}

func (u *upstream) record(ctx context.Context) metadata.MD {
	u.calls.Add(1)
	md, _ := metadata.FromIncomingContext(ctx)
	u.mu.Lock()
	u.lastMD = md.Copy()
	u.mu.Unlock()
	return md
}

func (u *upstream) md() metadata.MD {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastMD.Copy()
}

func (u *upstream) desc() *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: "test.Echo",
		HandlerType: (*echoAPI)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "Unary", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var in []byte
				if err := dec(&in); err != nil {
					return nil, err
				}
				md := u.record(ctx)
				if v := md.Get("x-req"); len(v) > 0 {
					_ = grpc.SetHeader(ctx, metadata.Pairs("x-echo", v[0]))
				}
				if v := md.Get("x-bin-bin"); len(v) > 0 {
					_ = grpc.SetHeader(ctx, metadata.Pairs("x-echo-bin", v[0]))
				}
				_ = grpc.SetTrailer(ctx, metadata.Pairs("x-trailer", "t1"))
				out := append([]byte("echo:"), in...)
				return &out, nil
			}},
			{MethodName: "Fail", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var in []byte
				if err := dec(&in); err != nil {
					return nil, err
				}
				u.record(ctx)
				_ = grpc.SetTrailer(ctx, metadata.Pairs("x-fail-trailer", "yes"))
				return nil, status.Error(codes.NotFound, "nope: "+string(in))
			}},
		},
		Streams: []grpc.StreamDesc{
			{StreamName: "Chat", ServerStreams: true, ClientStreams: true, Handler: func(_ any, ss grpc.ServerStream) error {
				md := u.record(ss.Context())
				// Send the headers before any message so that clients can
				// observe them early.
				hdr := metadata.Pairs("x-chat", "hello")
				if v := md.Get("x-req"); len(v) > 0 {
					hdr.Set("x-echo", v[0])
				}
				if err := ss.SendHeader(hdr); err != nil {
					return err
				}
				ss.SetTrailer(metadata.Pairs("x-trailer", "bye"))
				for {
					var m []byte
					if err := ss.RecvMsg(&m); err != nil {
						if err == io.EOF {
							return nil
						}
						return err
					}
					out := append([]byte("echo:"), m...)
					if err := ss.SendMsg(&out); err != nil {
						return err
					}
				}
			}},
		},
	}
}

// trackingListener remembers accepted connections so tests can kill them.
type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *trackingListener) killAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.Close()
	}
	l.conns = nil
}

func newUpstream(t testing.TB, creds credentials.TransportCredentials) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var opts []grpc.ServerOption
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	u := &upstream{t: t, srv: grpc.NewServer(opts...), health: health.NewServer(), ln: &trackingListener{Listener: ln}, addr: ln.Addr().String()}
	healthpb.RegisterHealthServer(u.srv, u.health)
	u.srv.RegisterService(u.desc(), struct{}{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = u.srv.Serve(u.ln)
	}()
	t.Cleanup(func() {
		u.health.Shutdown()
		u.srv.Stop()
		<-done
	})
	return u
}

// ---- proxy harness ----

type harness struct {
	t      testing.TB
	h      adapter.Handler
	ln     net.Listener
	addr   string
	rec    *recorder
	rs     atomic.Pointer[rules.RuleSet]
	reqIDs atomic.Uint64
	served atomic.Int64 // ServeConn calls that returned
	// pool trusts the proxy's certificate when clientTLS is set.
	pool   *x509.CertPool
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	up     string
}

type harnessOpts struct {
	wrapL4 bool
	tls    *tls.Config
	// clientTLS makes the proxy terminate client TLS with a throwaway
	// certificate for testCertNames; hs.pool trusts it. It implies
	// wrapL4, as the proxy manager always wraps client conns.
	clientTLS bool
	// emit, when set, also receives every event.
	emit func(events.Event)
	// l4 shapes client connections (implies wrapL4).
	l4 l4.Params
}

// compileRules compiles a rules YAML fragment (list items) for the gRPC
// proxy "rpc" with the given upstream.
func compileRules(t testing.TB, upstream, rulesYAML string) *rules.RuleSet {
	t.Helper()
	doc := fmt.Sprintf("version: 1\nseed: 7\nproxies:\n  - name: rpc\n    protocol: grpc\n    listen: 127.0.0.1:18081\n    upstream: %s\n", upstream)
	if strings.TrimSpace(rulesYAML) == "" {
		doc += "rules: []\n"
	} else {
		doc += "rules:\n" + rulesYAML
	}
	cfg, err := rules.Load([]byte(doc))
	if err != nil {
		t.Fatalf("load config: %v\n%s", err, doc)
	}
	rs, err := rules.Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

func newHarness(t testing.TB, upstream, rulesYAML string, opts ...harnessOpts) *harness {
	t.Helper()
	var o harnessOpts
	if len(opts) > 0 {
		o = opts[0]
	}
	hs := &harness{t: t, rec: newRecorder(), up: upstream}
	hs.rs.Store(compileRules(t, upstream, rulesYAML))
	env := &adapter.Env{
		Spec:    rules.ProxySpec{Name: "rpc", Protocol: rules.ProtocolGRPC, Listen: "127.0.0.1:18081", Upstream: upstream, Enabled: true},
		RuleSet: func() *rules.RuleSet { return hs.rs.Load() },
		Log:     func() rules.LogConfig { return rules.LogConfig{} },
		Emit:    hs.rec.emit,
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream)
		},
		NextReqID:   func() uint64 { return hs.reqIDs.Add(1) },
		Logger:      slog.New(slog.DiscardHandler),
		UpstreamTLS: o.tls,
	}
	if !o.l4.IsZero() {
		o.wrapL4 = true
	}
	if o.clientTLS {
		o.wrapL4 = true
		env.ClientTLS, hs.pool = serverTLS(t)
		env.Spec.TLS = &rules.TLSSpec{Client: rules.ClientTLSTerminate, CertNames: testCertNames}
	}
	if o.emit != nil {
		env.Emit = func(e events.Event) { o.emit(e); hs.rec.emit(e) }
	}
	h, err := New(env)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hs.h = h
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	hs.ln = ln
	hs.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	hs.cancel = cancel
	hs.wg.Add(1)
	go func() {
		defer hs.wg.Done()
		var id uint64 = 100
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id++
			var conn net.Conn = c
			if o.wrapL4 {
				conn = l4.WrapConn(ctx, c, l4.Static(o.l4), l4.Up, l4.Down, l4.Options{Seed: id})
			}
			hs.wg.Add(1)
			go func(conn net.Conn, id uint64) {
				defer hs.wg.Done()
				h.ServeConn(ctx, conn, id)
				hs.served.Add(1)
			}(conn, id)
		}
	}()
	t.Cleanup(hs.close)
	return hs
}

// close shuts the handler down and waits for every ServeConn call.
func (hs *harness) close() {
	hs.once.Do(func() {
		hs.ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.h.Shutdown(ctx)
		hs.cancel()
		hs.wg.Wait()
	})
}

func (hs *harness) setRules(rulesYAML string) {
	hs.rs.Store(compileRules(hs.t, hs.up, rulesYAML))
}

// dial returns a grpc-go client connection to the proxy (plaintext,
// HTTP/2 prior knowledge), closed at cleanup.
func (hs *harness) dial(t testing.TB) *grpc.ClientConn {
	t.Helper()
	cc, err := grpc.NewClient("passthrough:///"+hs.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

// unary calls /test.Echo/Unary with the raw codec.
func unary(ctx context.Context, cc *grpc.ClientConn, msg string, opts ...grpc.CallOption) (string, error) {
	in := []byte(msg)
	var out []byte
	err := cc.Invoke(ctx, "/test.Echo/Unary", &in, &out, append([]grpc.CallOption{raw}, opts...)...)
	return string(out), err
}

func testCtx(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	t.Cleanup(cancel)
	return ctx
}

func wantCode(t testing.TB, err error, want codes.Code) *status.Status {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("error %v is not a gRPC status", err)
	}
	if st.Code() != want {
		t.Fatalf("code = %v (%q), want %v", st.Code(), st.Message(), want)
	}
	return st
}

// waitGoroutines waits until the goroutine count drops to base.
func waitGoroutines(t testing.TB, base int) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for {
		n := runtime.NumGoroutine()
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines: %d, baseline %d\n%s", n, base, buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}
