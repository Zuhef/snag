package grpcx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/events"
)

// shortTimeouts shortens the client connection timeouts for one test.
func shortTimeouts(t *testing.T, rh, idle time.Duration) {
	t.Helper()
	oldRH, oldIdle := readHeaderTimeout, idleTimeout
	readHeaderTimeout, idleTimeout = rh, idle
	t.Cleanup(func() { readHeaderTimeout, idleTimeout = oldRH, oldIdle })
}

// closedWithin reads from c until the server closes it and returns how long
// that took. It fails the test when the server keeps it open for limit.
func closedWithin(t *testing.T, c net.Conn, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(limit))
	buf := make([]byte, 4096)
	for {
		if _, err := c.Read(buf); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("server kept the connection open for %v", limit)
			}
			return time.Since(start)
		}
	}
}

// TestStalledClientConnectionsTimeOut: a client that never completes the
// HTTP/2 preface is dropped after readHeaderTimeout, and one that completes
// it but never opens a stream is dropped after idleTimeout. Neither needs
// Shutdown.
func TestStalledClientConnectionsTimeOut(t *testing.T) {
	shortTimeouts(t, 200*time.Millisecond, 400*time.Millisecond)
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	dial := func() net.Conn {
		c, err := net.Dial("tcp", hs.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	const limit = 5 * time.Second

	silent := dial()
	if el := closedWithin(t, silent, limit); el < 100*time.Millisecond {
		t.Fatalf("silent connection closed after %v, before the read-header timeout", el)
	}

	half := dial()
	if _, err := io.WriteString(half, "PRI * HTTP/2.0\r\n"); err != nil {
		t.Fatal(err)
	}
	closedWithin(t, half, limit)

	idle := dial()
	// Full preface plus an empty SETTINGS frame, then nothing.
	if _, err := idle.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	closedWithin(t, idle, limit)

	if n := len(hs.rec.terminals()); n != 0 {
		t.Fatalf("stalled connections produced %d request events", n)
	}
}

// TestRemoveUserAgent: removing user-agent from the request metadata
// removes it; the upstream transport must not substitute its own default.
func TestRemoveUserAgent(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: strip-ua
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - remove_headers: { request: [user-agent] }
`)
	cc := hs.dial(t)
	if _, err := unary(testCtx(t), cc, "x"); err != nil {
		t.Fatal(err)
	}
	for _, ua := range up.md().Get("user-agent") {
		if strings.Contains(ua, "Go-http-client") {
			t.Fatalf("upstream user-agent = %q: the transport injected its default", ua)
		}
	}
	// Without the rule the client's user-agent passes unchanged.
	in := []byte("x")
	var out []byte
	err := cc.Invoke(testCtx(t), "/test.Echo/Fail", &in, &out, raw)
	wantCode(t, err, codes.NotFound)
	ua := up.md().Get("user-agent")
	if len(ua) != 1 || !strings.Contains(ua[0], "grpc-go") {
		t.Fatalf("upstream user-agent = %v", ua)
	}
}

// collectServer is an upstream with a client-streaming method that fails
// after the first message, while the client is still sending.
func collectServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "test.Collect",
		HandlerType: (*echoAPI)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "Early", ClientStreams: true, Handler: func(_ any, ss grpc.ServerStream) error {
			var m []byte
			if err := ss.RecvMsg(&m); err != nil {
				return err
			}
			ss.SetTrailer(metadata.Pairs("x-early", "1"))
			// Quote only a prefix: grpc-message travels in a header block,
			// which is bounded by MaxResponseHeaderBytes.
			return status.Error(codes.FailedPrecondition, "early: "+string(m[:min(len(m), 5)]))
		}}},
	}, struct{}{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	return ln.Addr().String()
}

// TestClientStreamingEarlyUpstreamError: the upstream answers while the
// client still streams 1 MiB messages. The client gets the upstream's
// status and trailer, nothing hangs, and the event records the code.
func TestClientStreamingEarlyUpstreamError(t *testing.T) {
	addr := collectServer(t)
	hs := newHarness(t, addr, "")
	cc := hs.dial(t)
	ctx := testCtx(t)
	s, err := cc.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, "/test.Collect/Early", raw)
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 1<<20)
	copy(big, "first")
	// Keep sending until the stream reports the upstream's answer; flow
	// control blocks a sender that nobody reads, so a hang here would
	// time out on ctx.
	for i := 0; i < 64; i++ {
		msg := big
		if err := s.SendMsg(&msg); err != nil {
			break
		}
	}
	var out []byte
	err = s.RecvMsg(&out)
	st := wantCode(t, err, codes.FailedPrecondition)
	if st.Message() != "early: first" {
		t.Fatalf("message = %.40q", st.Message())
	}
	if v := s.Trailer().Get("x-early"); len(v) != 1 || v[0] != "1" {
		t.Fatalf("trailer = %v", s.Trailer())
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindPass || e.Status != int(codes.FailedPrecondition) || e.Path != "/test.Collect/Early" {
		t.Fatalf("event = %+v", e)
	}
}

// TestConcurrentRPCsAcrossRuleChanges runs many unary and streaming RPCs on
// several client connections while the rule set changes, then shuts the
// Handler down with streams still open. Every RPC gets exactly one
// terminal event and no goroutine outlives the test.
func TestConcurrentRPCsAcrossRuleChanges(t *testing.T) {
	base := runtime.NumGoroutine()
	t.Run("work", func(t *testing.T) {
		up := newUpstream(t, nil)
		ruleSets := []string{
			"",
			`
  - name: third
    proxy: rpc
    match: { grpc_method: Unary }
    trigger: { every_nth: 3 }
    actions:
      - abort: { code: 14, message: "nth" }
`,
			`
  - name: slow
    proxy: rpc
    actions:
      - delay: { ms: 2 }
`,
		}
		hs := newHarness(t, up.addr, ruleSets[0], harnessOpts{wrapL4: true})
		ctx := testCtx(t)
		const conns, workers, perWorker = 3, 8, 15

		stopFlip := make(chan struct{})
		flipDone := make(chan struct{})
		go func() {
			defer close(flipDone)
			for i := 0; ; i++ {
				select {
				case <-stopFlip:
					return
				case <-time.After(3 * time.Millisecond):
				}
				hs.setRules(ruleSets[i%len(ruleSets)])
			}
		}()

		var wg sync.WaitGroup
		errc := make(chan error, conns*workers)
		var mu sync.Mutex
		calls := 0
		for ci := 0; ci < conns; ci++ {
			cc, err := grpc.NewClient("passthrough:///"+hs.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cc.Close() })
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					for i := 0; i < perWorker; i++ {
						mu.Lock()
						calls++
						mu.Unlock()
						if (w+i)%4 == 0 {
							s, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/test.Echo/Chat", raw)
							if err != nil {
								errc <- err
								return
							}
							for j := 0; j < 3; j++ {
								in := []byte(fmt.Sprintf("m%d", j))
								if err := s.SendMsg(&in); err != nil {
									break
								}
								var out []byte
								if err := s.RecvMsg(&out); err != nil {
									break
								}
								if string(out) != "echo:"+string(in) {
									errc <- fmt.Errorf("chat got %q", out)
									return
								}
							}
							_ = s.CloseSend()
							var out []byte
							for s.RecvMsg(&out) == nil {
							}
							continue
						}
						got, err := unary(ctx, cc, "u")
						if err != nil {
							if status.Code(err) != codes.Unavailable {
								errc <- err
								return
							}
							continue
						}
						if got != "echo:u" {
							errc <- fmt.Errorf("unary got %q", got)
							return
						}
					}
				}(w)
			}
		}
		wg.Wait()
		close(stopFlip)
		<-flipDone
		close(errc)
		for err := range errc {
			t.Fatal(err)
		}

		ts := hs.rec.waitTerminals(t, calls)
		seen := map[uint64]bool{}
		for _, e := range ts {
			if e.ReqID == 0 || seen[e.ReqID] {
				t.Fatalf("missing or duplicate ReqID in %+v", e)
			}
			seen[e.ReqID] = true
		}
		if len(ts) != calls {
			t.Fatalf("terminal events = %d, RPCs = %d", len(ts), calls)
		}

		// Open streams across a forced Shutdown, with the upstream still up.
		cc := hs.dial(t)
		for i := 0; i < 5; i++ {
			s := openChat(t, ctx, cc)
			chatRoundTrip(t, s, "open")
		}
		sctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := hs.h.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v", err)
		}
		if n := len(hs.rec.terminals()); n != calls+5 {
			t.Fatalf("terminal events after Shutdown = %d, want %d", n, calls+5)
		}
		hs.close()
		// With the upstream still up, Shutdown left no upstream connection
		// behind (an idle one would otherwise live for upstreamIdle).
		deadline := time.Now().Add(waitLimit)
		for upstreamConnGoroutines() > 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%d upstream connection goroutines outlived Shutdown", upstreamConnGoroutines())
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	waitGoroutines(t, base)
}

// upstreamConnGoroutines counts goroutines of net/http client connections,
// which only the adapter's upstream transport creates in these tests.
func upstreamConnGoroutines() int {
	buf := make([]byte, 8<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "net/http/internal/http2.(*ClientConn)") || strings.Contains(g, "net/http.(*persistConn)") {
			n++
		}
	}
	return n
}

// TestMissingUserAgentStaysMissing: a request without user-agent reaches
// the upstream without one.
func TestMissingUserAgentStaysMissing(t *testing.T) {
	addr := stdUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, has := r.Header["User-Agent"]
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("X-Had-Ua", fmt.Sprint(has))
		w.Header().Set("Grpc-Status", "0")
	}))
	hs := newHarness(t, addr, "")
	req, err := http.NewRequest(http.MethodPost, "http://"+hs.addr+"/pkg.Svc/M", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header["User-Agent"] = nil // the test client sends none
	res, err := h2cClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got := res.Header.Get("X-Had-Ua"); got != "false" {
		t.Fatalf("upstream saw a user-agent: X-Had-Ua = %q", got)
	}
}

// hangServer is an upstream whose unary method test.Hang/Wait reports on
// entered and then blocks, without sending headers, until the call ends.
func hangServer(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 64)
	srv := grpc.NewServer()
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "test.Hang",
		HandlerType: (*echoAPI)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Wait", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			var in []byte
			if err := dec(&in); err != nil {
				return nil, err
			}
			entered <- struct{}{}
			<-ctx.Done()
			return nil, status.FromContextError(ctx.Err()).Err()
		}}},
	}, struct{}{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	return ln.Addr().String(), entered
}

// TestForcedShutdownWhileWaitingForHeaders forces Shutdown while handlers
// still wait inside the upstream round trip for response headers. With the
// upstream still up, no upstream connection may outlive Shutdown.
func TestForcedShutdownWhileWaitingForHeaders(t *testing.T) {
	for i := 0; i < 30; i++ {
		addr, entered := hangServer(t)
		hs := newHarness(t, addr, "")
		cc := hs.dial(t)
		const n = 4
		errc := make(chan error, n)
		for j := 0; j < n; j++ {
			go func() {
				in := []byte("x")
				var out []byte
				errc <- cc.Invoke(context.Background(), "/test.Hang/Wait", &in, &out, raw)
			}()
		}
		for j := 0; j < n; j++ {
			select {
			case <-entered:
			case <-time.After(waitLimit):
				t.Fatal("upstream never saw the calls")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		err := hs.h.Shutdown(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want deadline exceeded", err)
		}
		for j := 0; j < n; j++ {
			if err := <-errc; err == nil {
				t.Fatal("hung call succeeded")
			}
		}
		deadline := time.Now().Add(2 * time.Second)
		for upstreamConnGoroutines() > 0 {
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: %d upstream connection goroutines outlived Shutdown", i, upstreamConnGoroutines())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := len(hs.rec.terminals()); got != n {
			t.Fatalf("terminal events = %d, want %d", got, n)
		}
		hs.close()
		cc.Close()
	}
}
