package grpcx

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

// TestQuietStreamOutlivesTimeouts holds a server stream silent for longer
// than the read-header and idle timeouts: neither may close a connection
// with an open stream.
func TestQuietStreamOutlivesTimeouts(t *testing.T) {
	oldRH, oldIdle := readHeaderTimeout, idleTimeout
	readHeaderTimeout, idleTimeout = 300*time.Millisecond, 600*time.Millisecond
	t.Cleanup(func() { readHeaderTimeout, idleTimeout = oldRH, oldIdle })

	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "", harnessOpts{wrapL4: true})
	cc := hs.dial(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	up.health.SetServingStatus("svc", healthpb.HealthCheckResponse_SERVING)
	w, err := healthpb.NewHealthClient(cc).Watch(ctx, &healthpb.HealthCheckRequest{Service: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	if m, err := w.Recv(); err != nil || m.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("first = %v, %v", m, err)
	}
	time.Sleep(1500 * time.Millisecond)
	up.health.SetServingStatus("svc", healthpb.HealthCheckResponse_NOT_SERVING)
	if m, err := w.Recv(); err != nil || m.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("after quiet period = %v, %v", m, err)
	}
}

// TestGracefulShutdownRefusesNewRPCs: during the grace period an open
// stream keeps working while new RPCs never reach the upstream.
func TestGracefulShutdownRefusesNewRPCs(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	s := openChat(t, testCtx(t), cc)
	chatRoundTrip(t, s, "a")

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- hs.h.Shutdown(ctx)
	}()
	// Shutdown runs concurrently: RPCs issued before its GOAWAY is out may
	// still succeed. Poll until one is refused, then check that the
	// refused one never reached the upstream.
	deadline := time.Now().Add(waitLimit)
	for {
		b := up.calls.Load()
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := unary(cctx, cc, "x")
		cancel()
		if err != nil {
			if got := up.calls.Load(); got != b {
				t.Fatalf("a refused RPC reached the upstream (%d calls)", got-b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new RPCs still succeed during shutdown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	chatRoundTrip(t, s, "still-open")
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var out []byte
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("RecvMsg = %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
	case <-time.After(waitLimit):
		t.Fatal("Shutdown did not return")
	}
}

// TestBadClientConnections: HTTP/1.1, garbage and silent clients never
// hold a ServeConn call past Shutdown and never panic.
func TestBadClientConnections(t *testing.T) {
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
	closedByServer := func(c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(waitLimit))
		buf := make([]byte, 4096)
		for {
			if _, err := c.Read(buf); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Fatal("server did not close the connection")
				}
				return
			}
		}
	}

	h1 := dial()
	if _, err := io.WriteString(h1, "POST /pkg.Svc/M HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	closedByServer(h1)

	garbage := dial()
	if _, err := garbage.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x04\xff\xff\xff\xff\xff\xffgarbage-garbage-garbage")); err != nil {
		t.Fatal(err)
	}
	closedByServer(garbage)

	silent := dial()
	// Make sure the silent connection reached ServeConn before shutting
	// down.
	time.Sleep(100 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = hs.h.Shutdown(ctx)
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("Shutdown held for %v", el)
	}
	closedByServer(silent)
	hs.close()
	if n := len(hs.rec.terminals()); n != 0 {
		t.Fatalf("bad connections produced %d request events", n)
	}
}

// TestEventsAreRedacted: metadata values, query strings and fault
// messages never reach events, on a plaintext proxy and on one that
// terminates client TLS.
func TestEventsAreRedacted(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) {
			const secret = "s3cr3t-value"
			hs := newHarness(t, closedAddr(t), `
  - name: kill
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - delay: { ms: 1 }
      - abort: { code: 14, message: "msg `+secret+`" }
`, harnessOpts{clientTLS: tlsOn})
			cc, hc, scheme := hs.dial(t), h2cClient(t), "http"
			if tlsOn {
				cc, scheme = hs.dialTLS(t), "https"
				tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: hs.pool, ServerName: "api.test"}, ForceAttemptHTTP2: true}
				t.Cleanup(tr.CloseIdleConnections)
				hc = &http.Client{Transport: tr}
			}
			ctx := metadata.AppendToOutgoingContext(testCtx(t), "authorization", "Bearer "+secret, "x-api-key", secret,
				"cookie", "sid="+secret, "x-auth-token", secret, "x-plain", secret)
			_, err := unary(ctx, cc, secret)
			wantCode(t, err, codes.Unavailable)
			// Upstream failure path (the upstream is down) with metadata.
			if _, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{Service: secret}); err == nil {
				t.Fatal("Check succeeded with the upstream down")
			}
			// A raw request with a query string.
			req, _ := http.NewRequest(http.MethodPost, scheme+"://"+hs.addr+"/pkg.Svc/M?token="+secret, strings.NewReader(secret))
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("Authorization", "Bearer "+secret)
			res, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()

			evs := hs.rec.waitTerminals(t, 3)
			b, err := json.Marshal(hs.rec.all())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), secret) {
				t.Fatalf("events leak a secret: %s", b)
			}
			if evs[2].Path != "/pkg.Svc/M" {
				t.Fatalf("path = %q", evs[2].Path)
			}
			for _, e := range evs {
				if (e.TLS != nil) != tlsOn {
					t.Fatalf("event %+v tls %+v", e, e.TLS)
				}
			}
		})
	}
}
